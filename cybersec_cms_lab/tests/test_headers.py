"""Calidad de las cabeceras de seguridad: criterios y sus guardas.

Lo que fijan estas pruebas no es que el criterio detecte -- eso lo mide
`lab/recon_validation.py` contra el objetivo de control. Lo que fijan es
que NO dispare contra una configuracion correcta, que es el falso
positivo mas caro y el que ya costo caro dos veces en este proyecto
(TLS 1.3 y las claves EC).

Medido el 29/09/2026 con el arnes del recon, relajando las guardas en
memoria:

    con las guardas:   TP=11  FP=0  FN=0  TN=119
    relajadas:         TP=11  FP=2  FN=0  TN=119

Los dos falsos positivos salen contra la politica BIEN configurada, y
relajarlas no gana ni una deteccion.
"""

from __future__ import annotations

import inspect

import pytest

from attacks import headers as H
from attacks import recon_verify


def _kinds(valor, scheme="https"):
    return {h["kind"] for h in H.csp_findings(valor)} | {
        h["kind"] for h in H.hsts_findings(valor, scheme)}


# ---------------------------------------------------------------
# Lo que SI es una debilidad
# ---------------------------------------------------------------
@pytest.mark.parametrize("csp,esperado", [
    ("script-src 'unsafe-inline'", "csp-unsafe-inline"),
    ("script-src 'unsafe-inline' https://cdn.ejemplo.com", "csp-unsafe-inline"),
    ("default-src 'self'; script-src 'unsafe-inline'", "csp-unsafe-inline"),
    ("default-src *", "csp-comodin"),
    ("script-src *", "csp-comodin"),
    ("default-src 'self'; script-src https:", "csp-comodin"),
    ("default-src 'self'; script-src data:", "csp-comodin"),
    ("img-src 'self'", "csp-sin-script-src"),
])
def test_csp_debil_se_detecta(csp, esperado):
    assert esperado in {h["kind"] for h in H.csp_findings(csp)}


def test_csp_sin_proteccion_da_los_dos_hallazgos():
    """La CSP del modo expuesto del fixture. Dos debilidades, dos avisos."""
    kinds = {h["kind"] for h in H.csp_findings(
        "default-src *; script-src 'unsafe-inline' *")}
    assert kinds == {"csp-unsafe-inline", "csp-comodin"}


# ---------------------------------------------------------------
# Las guardas: configuracion CORRECTA que un criterio laxo marcaria
# ---------------------------------------------------------------
def test_nonce_hace_que_unsafe_inline_se_ignore():
    """CSP nivel 3: con un nonce en la misma directiva el navegador
    ignora 'unsafe-inline'. Ponerlo es la pauta de compatibilidad hacia
    atras recomendada, no un descuido."""
    assert H.csp_findings("script-src 'nonce-Xk9dR2mQ7v' 'unsafe-inline'") == []


def test_hash_tambien_hace_que_se_ignore():
    assert H.csp_findings(
        "script-src 'sha256-abc+def/123=' 'unsafe-inline'") == []


def test_strict_dynamic_hace_que_el_esquema_se_ignore():
    """Con 'strict-dynamic' el navegador descarta las expresiones de
    host y de esquema: ese `https:` es compatibilidad, no permisividad."""
    assert H.csp_findings(
        "script-src 'nonce-abc123' 'strict-dynamic' https:") == []


def test_la_pauta_recomendada_completa_no_dispara():
    """La CSP del modo LIMPIO del fixture: lleva 'unsafe-inline' Y
    `https:`, los dos marcadores que un analizador ingenuo persigue, y
    aun asi es correcta. Es la trampa que hace visible el falso
    positivo: relajar cualquiera de las dos guardas lo sube a 2."""
    assert H.csp_findings(
        "default-src 'self'; script-src 'nonce-Xk9dR2mQ7v' "
        "'unsafe-inline' 'strict-dynamic' https:") == []


@pytest.mark.parametrize("csp", [
    "script-src 'self'",
    "script-src 'none'",
    "default-src 'self'",
    "default-src 'none'; script-src 'self' https://cdn.ejemplo.com",
])
def test_csp_correcta_no_dispara(csp):
    assert H.csp_findings(csp) == []


# ---------------------------------------------------------------
# HSTS
# ---------------------------------------------------------------
@pytest.mark.parametrize("valor,esperado", [
    ("max-age=31536000; includeSubDomains", set()),
    ("max-age=15768000", set()),                      # el minimo exacto
    ("max-age=0", {"hsts-desactivada"}),
    ("max-age=3600", {"hsts-corta"}),
    ("includeSubDomains", {"hsts-invalida"}),
    ("", set()),
])
def test_hsts(valor, esperado):
    assert {h["kind"] for h in H.hsts_findings(valor)} == esperado


def test_hsts_solo_sobre_https():
    """RFC 6797: el agente ignora la cabecera recibida por HTTP.
    Afirmar algo de ella seria hablar de lo que el navegador descarto."""
    assert H.hsts_findings("max-age=0", scheme="http") == []


def test_max_age_cero_no_se_lee_como_ventana_corta():
    """max-age=0 no es un descuido: la norma dice que ordena DEJAR de
    tratar al host como HSTS. Son dos hallazgos distintos y el de
    apagado es mas grave."""
    kinds = {h["kind"] for h in H.hsts_findings("max-age=0")}
    assert kinds == {"hsts-desactivada"}
    assert "hsts-corta" not in kinds


# ---------------------------------------------------------------
# Estructura: que nada quede sin corroborar en silencio
# ---------------------------------------------------------------
def test_los_valores_de_control_no_disparan():
    """El control negativo de la corroboracion es una cabecera que se
    sabe correcta. Si el criterio dispara con ella, TODO hallazgo de
    ese tipo sale refutado y la deteccion se pierde sin ruido."""
    assert H.csp_findings(H.CSP_CONTROL) == []
    assert H.hsts_findings(H.HSTS_CONTROL) == []


def test_todo_kind_emitido_tiene_procedimiento_de_corroboracion():
    """Un tipo sin procedimiento queda INCONCLUSIVE y NO es reportable:
    se perderia la deteccion en silencio. El despachador enruta por
    prefijo, asi que todo kind nuevo debe empezar por uno de ellos."""
    fuente = inspect.getsource(recon_verify.verify_checks)
    assert 'kind.startswith(("csp-", "hsts-"))' in fuente

    emitidos = set()
    for valor in ("default-src *; script-src 'unsafe-inline' *", "img-src 'self'"):
        emitidos |= {h["kind"] for h in H.csp_findings(valor)}
    for valor in ("max-age=0", "max-age=3600", "includeSubDomains"):
        emitidos |= {h["kind"] for h in H.hsts_findings(valor)}

    sin_ruta = {k for k in emitidos
                if not k.startswith(("csp-", "hsts-"))}
    assert not sin_ruta, f"sin procedimiento de corroboracion: {sin_ruta}"


def test_todo_hallazgo_trae_detalle_y_evidencia():
    """Un hallazgo sin detalle no es accionable, y sin evidencia no es
    comprobable por quien lee el informe."""
    for valor in ("default-src *; script-src 'unsafe-inline' *",
                  "img-src 'self'"):
        for h in H.csp_findings(valor):
            assert h["detail"].strip(), h["kind"]
            assert h["evidence"].strip(), h["kind"]
    for valor in ("max-age=0", "max-age=3600", "includeSubDomains"):
        for h in H.hsts_findings(valor):
            assert h["detail"].strip(), h["kind"]
            assert h["evidence"].strip(), h["kind"]


def test_severidad_es_del_vocabulario_del_proyecto():
    validas = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
    for valor in ("default-src *; script-src 'unsafe-inline' *",
                  "img-src 'self'"):
        for h in H.csp_findings(valor):
            assert h["severity"] in validas
    for valor in ("max-age=0", "max-age=3600", "includeSubDomains"):
        for h in H.hsts_findings(valor):
            assert h["severity"] in validas


def test_la_primera_directiva_gana():
    """Es lo que hace el navegador ante una directiva repetida. Leer la
    ultima daria un veredicto distinto del que el usuario sufre."""
    d = H.parse_csp("script-src 'self'; script-src 'unsafe-inline'")
    assert d["script-src"] == ["'self'"]
    assert H.csp_findings(
        "script-src 'self'; script-src 'unsafe-inline'") == []


# ---------------------------------------------------------------
# Clickjacking: se afirma por el EFECTO, no por la cabecera
# ---------------------------------------------------------------
def test_frame_ancestors_protege_sin_x_frame_options():
    """`frame-ancestors` impide el embebido igual que X-Frame-Options y
    con mas control. Exigir la cabecera sin mirar la CSP afirma una
    exposicion que no existe, contra quien uso el mecanismo mas
    moderno de los dos.

    Medido con el arnes: sin esta guarda, FP = 0 -> 1.
    """
    assert H.clickjacking_protegido(
        {"content-security-policy": "default-src 'self'; "
                                    "frame-ancestors 'none'"})


def test_x_frame_options_sigue_valiendo():
    """No esta obsoleto: un sitio que solo manda XFO esta protegido."""
    assert H.clickjacking_protegido({"x-frame-options": "DENY"})
    assert H.clickjacking_protegido({"x-frame-options": "SAMEORIGIN"})


@pytest.mark.parametrize("headers", [
    {},
    {"content-security-policy": "default-src 'self'"},          # sin la directiva
    {"content-security-policy": "frame-ancestors"},             # declarada vacia
    {"x-frame-options": "   "},                                 # presente pero vacia
])
def test_sin_ninguna_de_las_dos_no_hay_proteccion(headers):
    assert not H.clickjacking_protegido(headers)


def test_frame_ancestors_no_hereda_de_default_src():
    """`frame-ancestors` no cae a `default-src`: o se declara o no
    protege. Darla por heredada perderia el hallazgo."""
    assert not H.clickjacking_protegido(
        {"content-security-policy": "default-src 'none'"})


# ---------------------------------------------------------------
# Cookies: SameSite
# ---------------------------------------------------------------
def test_samesite_none_sin_secure_se_reporta():
    """La norma exige Secure con SameSite=None. Sin el, el navegador
    RECHAZA la cookie: esta puesta y no funciona."""
    f = H.cookie_findings("sesion", "None", secure=False)
    assert [h["kind"] for h in f] == ["cookie-samesite-none"]


def test_samesite_none_con_secure_no_se_reporta():
    """Es la combinacion valida. Una cookie que debe viajar entre
    sitios la necesita, y marcarla seria penalizar el uso correcto."""
    assert H.cookie_findings("sesion", "None", secure=True) == []


@pytest.mark.parametrize("valor", ["", "Lax", "Strict", "lax", None])
def test_ausencia_de_samesite_no_se_reporta(valor):
    """Los navegadores aplican `Lax` por omision, asi que una cookie
    sin el atributo sigue sin viajar entre sitios. Marcarla seria un
    falso positivo contra el comportamiento por defecto."""
    assert H.cookie_findings("sesion", valor or "", secure=False) == []


def test_samesite_se_compara_sin_distinguir_mayusculas():
    assert H.cookie_findings("s", "none", secure=False)
    assert H.cookie_findings("s", "NONE", secure=False)
    assert H.cookie_findings("s", " None ", secure=False)


def test_cookie_samesite_tiene_procedimiento_de_corroboracion():
    fuente = inspect.getsource(recon_verify.verify_checks)
    assert 'kind == "cookie-samesite-none"' in fuente


# ---------------------------------------------------------------
# Que la matriz ejerza TODOS los criterios de HSTS
# ---------------------------------------------------------------
# HSTS solo puede medirse sobre HTTPS: el RFC 6797 obliga al agente a
# IGNORAR la cabecera recibida por HTTP, asi que `hsts_findings` se
# calla y durante un tiempo la matriz del recon no ejercio NI UNO de
# sus criterios -estaban cubiertos por pruebas unitarias y nada mas,
# que es lo que este proyecto llama "no medido"-.
#
# Ahora el objetivo de control tiene modo `--tls` y el arnes corre una
# fase sobre HTTPS. Este test impide que vuelva a quedarse a medias:
# es el mismo guardia estructural que el del recon de dominio, donde
# 13 criterios de 32 no los ejercia ninguna zona y la matriz salia
# perfecta igual.
def test_todo_criterio_de_hsts_lo_ejerce_algun_escenario():
    import re as _re
    from pathlib import Path

    from attacks import headers as _h
    from lab.recon_validation import HSTS_EJERCIDOS

    fuente = Path(_h.__file__).read_text(encoding="utf-8")
    # Los `kind` que la funcion puede emitir, leidos del codigo: asi
    # un criterio nuevo entra solo en la comparacion.
    cuerpo = fuente[fuente.index("def hsts_findings"):]
    cuerpo = cuerpo[:cuerpo.index("\ndef ", 1)]
    emitidos = set(_re.findall(r'"kind":\s*"([^"]+)"', cuerpo))

    assert emitidos, "no se leyo ningun kind de hsts_findings"
    sin_trampa = emitidos - HSTS_EJERCIDOS
    assert not sin_trampa, (
        f"criterios de HSTS que ninguna fase ejerce: {sorted(sin_trampa)}. "
        "Subirian el TN sin que nadie compruebe que saben detectar.")


def test_los_escenarios_de_hsts_no_declaran_criterios_inexistentes():
    """El otro lado: declarar que se ejerce algo que la funcion no
    emite daria una cobertura falsa."""
    import re as _re
    from pathlib import Path

    from attacks import headers as _h
    from lab.recon_validation import HSTS_EJERCIDOS

    fuente = Path(_h.__file__).read_text(encoding="utf-8")
    emitidos = set(_re.findall(r'"kind":\s*"(hsts-[^"]+)"', fuente))
    assert HSTS_EJERCIDOS <= emitidos, sorted(HSTS_EJERCIDOS - emitidos)


# ---------------------------------------------------------------
# CSP servida solo en modo informe
# ---------------------------------------------------------------
# Tercera vez que aparece la misma leccion -- `max-age=0` en HSTS y la
# CSP con `'unsafe-inline'` fueron las dos primeras --: la cabecera
# esta, y no protege. El informe dice "tiene CSP" y quien lo lee
# concluye que hay proteccion.
def test_csp_solo_en_modo_informe_se_reporta():
    ks = {h["kind"] for h in
          H.csp_report_only_findings("", "default-src 'self'; report-to g")}
    assert "csp-solo-informe" in ks


def test_modo_informe_sin_destino_no_bloquea_y_ademas_no_informa():
    ks = {h["kind"] for h in
          H.csp_report_only_findings("", "default-src 'self'")}
    assert ks == {"csp-solo-informe", "csp-informe-sin-destino"}


def test_modo_informe_junto_a_la_que_obliga_NO_se_reporta():
    """La trampa: es la pauta recomendada para estrenar una politica.

    Mandar las dos a la vez es exactamente lo que hay que hacer para
    probar una CSP sin romper el sitio. Marcarlo penalizaria a quien lo
    esta haciendo bien, que es el falso positivo mas caro de este
    proyecto y ya se pago con CSP3, con TLS 1.3 y con las claves EC.
    """
    assert H.csp_report_only_findings(*H.CSP_RO_CONTROL) == []


def test_sin_cabecera_de_informe_no_hay_nada_que_decir():
    assert H.csp_report_only_findings("default-src 'self'", "") == []


# ---------------------------------------------------------------
# Prefijos de cookie (RFC 6265bis)
# ---------------------------------------------------------------
def test_host_sin_secure_se_reporta():
    ks = {h["kind"] for h in
          H.cookie_prefix_findings("__Host-s", False, False, "/")}
    assert ks == {"cookie-prefijo-invalido"}


def test_host_con_domain_se_reporta():
    ks = {h["kind"] for h in
          H.cookie_prefix_findings("__Host-s", True, True, "/")}
    assert ks == {"cookie-prefijo-invalido"}


def test_host_con_path_distinto_de_raiz_se_reporta():
    ks = {h["kind"] for h in
          H.cookie_prefix_findings("__Host-s", True, False, "/app")}
    assert ks == {"cookie-prefijo-invalido"}


def test_secure_prefijo_solo_exige_secure():
    """`__Secure-` no impone Domain ni Path: exigirlos seria inventar."""
    assert H.cookie_prefix_findings("__Secure-t", True, True, "/x") == []
    assert H.cookie_prefix_findings("__Secure-t", False, False, "/")


def test_el_prefijo_bien_acompanado_NO_se_reporta():
    assert H.cookie_prefix_findings(
        *H.COOKIE_PREFIJO_CONTROL) == []


@pytest.mark.parametrize("nombre", ["sesion", "csrf_token", "JSESSIONID"])
def test_la_ausencia_de_prefijo_NO_se_reporta(nombre):
    """El prefijo es endurecimiento, no un requisito.

    Una cookie sin `__Host-` es lo normal y funciona. El propio
    escaner de Nextcloud lo clasifica como "hardening, no una
    vulnerabilidad": marcarlo seria reprochar una configuracion
    correcta.
    """
    assert H.cookie_prefix_findings(nombre, False, True, "/app") == []


@pytest.mark.parametrize("nombre", ["__host-sesion", "Host__sesion",
                                    "__secure-token", "__Host_sesion"])
def test_lo_que_se_parece_al_prefijo_y_no_lo_es_se_avisa(nombre):
    """La comparacion es SENSIBLE a mayusculas y termina en guion.

    `__host-sesion` no recibe ninguna proteccion aunque se lea igual, y
    quien lo escribio cree que si. Es un error documentado: hubo un
    producto cuyo nombre por omision era `Host__` y el prefijo no hacia
    absolutamente nada.
    """
    ks = {h["kind"] for h in
          H.cookie_prefix_findings(nombre, False, False, "/")}
    assert ks == {"cookie-prefijo-aparente"}


def test_todo_criterio_nuevo_de_cabeceras_lo_ejerce_alguna_trampa():
    """Un criterio sin trampa no esta medido aunque este en el universo.

    Ya paso con 13 criterios de 32 en el recon de dominio: subian el TN
    en las cuatro zonas sin que nadie comprobara que saben detectar.
    """
    import re as _re
    from pathlib import Path

    from attacks import headers as _h
    from lab.recon_validation import (
        AFIRMACIONES_EXPUESTO,
        AFIRMACIONES_SOLO_INFORME,
        AFIRMACIONES_TLS_EXPUESTO,
    )

    fuente = Path(_h.__file__).read_text(encoding="utf-8")
    emitidos = set()
    for nombre in ("csp_report_only_findings", "cookie_prefix_findings"):
        cuerpo = fuente[fuente.index(f"def {nombre}"):]
        cuerpo = cuerpo[:cuerpo.index("\ndef ", 1)]
        emitidos |= set(_re.findall(r'"kind":\s*"([^"]+)"', cuerpo))

    assert emitidos, "no se leyo ningun kind"
    ejercidos = (AFIRMACIONES_EXPUESTO | AFIRMACIONES_TLS_EXPUESTO
                 | AFIRMACIONES_SOLO_INFORME)
    sin_trampa = emitidos - ejercidos
    assert not sin_trampa, (
        f"criterios que ninguna fase del arnes ejerce: {sorted(sin_trampa)}")
