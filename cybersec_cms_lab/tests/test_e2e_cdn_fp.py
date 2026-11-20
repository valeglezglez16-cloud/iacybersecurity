"""E2E: el recon contra un sitio tras plataforma administrada.

`test_e2e_recon_fp.py` mide contra un SPA con ruta catch-all y da
FP = 0. Una revision externa midio contra un sitio real detras de una
plataforma administrada con CDN y obtuvo 2 hallazgos reales de 9: siete
falsos positivos que el objetivo de control de entonces no podia
reproducir, porque sus trampas eran otras.

Este test levanta el segundo objetivo de control
(`tests/fixtures/cdn_target.py`) en sus tres modos y comprueba el
ground-truth de cada uno. Lo que se cuenta son las AFIRMACIONES
corroboradas --`rep.checks` con veredicto reportable y las exposiciones
reportables--, no las lineas de `findings`: las salvedades de
atribucion y los avisos de "no concluyente" viven en `rep.salvedades`,
que es otro campo justamente para que nadie las cuente como hallazgos.
"""
import sys
from pathlib import Path

import pytest

from attacks.recon import run_recon
from lab import procutil

pytestmark = pytest.mark.slow

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "cdn_target.py"


def _recon(modo: str):
    """Levanta el objetivo en ese modo y le pasa el recon."""
    puerto = procutil.free_port()
    argv = [sys.executable, str(FIXTURE), str(puerto)]
    if modo != "limpio":
        argv.append(f"--{modo}")
    proc = procutil.spawn_target(argv, FIXTURE.parent)
    try:
        if not procutil.wait_port(puerto, total=25.0):
            pytest.skip(f"el objetivo de control no abrio en {puerto}")
        return run_recon(f"http://127.0.0.1:{puerto}", deep=True)
    finally:
        procutil.kill_process_tree(proc)


def _afirmaciones(rep):
    """Las afirmaciones que el informe sostiene de verdad."""
    fuera = []
    for c in rep.checks:
        v = c.get("verdict") or {}
        if v.get("reportable"):
            clave = c["kind"]
            cab = (c.get("probe") or {}).get("header")
            fuera.append(f"{clave}:{cab}" if cab else clave)
    for s in rep.sensitive_exposed:
        v = s.get("verdict") or {}
        if v.get("reportable"):
            fuera.append(f"exposicion:{s.get('path')}")
    return sorted(fuera)


# ---------------------------------------------------------------
# Modo limpio: 0 hallazgos. Todo lo reportado es falso positivo.
# ---------------------------------------------------------------
@pytest.fixture(scope="module")
def limpio():
    return _recon("limpio")


def test_limpio_sin_falsos_positivos(limpio):
    """La condicion principal. Antes de este blindaje, un objetivo asi
    producia siete afirmaciones falsas: tres cabeceras 'ausentes' que
    estaban en el documento, y cuatro archivos 'expuestos' que eran
    redirecciones de canonicalizacion."""
    assert _afirmaciones(limpio) == []


def test_limpio_la_canonicalizacion_no_es_exposicion(limpio):
    """Las rutas de la wordlist responden 301, no 404. Ninguna puede
    acabar en hallazgos, y todas tienen que quedar a la vista con su
    motivo."""
    assert limpio.sensitive_exposed == []
    canonicas = [u for u in limpio.unconfirmed
                 if u.get("estado") == "CANONICA"]
    assert len(canonicas) >= 10, (
        f"solo {len(canonicas)} rutas marcadas como canonicalizacion: "
        f"si no se reconocen, se cuelan como existencia")
    assert all("existencia" in u["motivo"] or "generica" in u["motivo"]
               for u in canonicas)


def test_limpio_audita_varias_rutas_no_solo_la_portada(limpio):
    """La muestra de cabeceras tiene que incluir rutas internas: con
    una sola, la portada, el resultado es el mas favorable posible y se
    extiende al sitio entero."""
    assert len(limpio.matriz_cabeceras) >= 3


def test_limpio_la_muestra_excluye_lo_que_no_es_documento(limpio):
    """Un endpoint JSON y una hoja de estilo no llevan X-Frame-Options
    y no tienen por que llevarlo: meterlos en la muestra inventaria una
    inconsistencia. El .css lo descarta la extension; el /api/estado
    --enlazado y sin extension-- solo lo descarta el Content-Type."""
    assert not any("/api/estado" in u for u in limpio.matriz_cabeceras)
    assert not any(".css" in u for u in limpio.matriz_cabeceras)


def test_limpio_reconoce_el_cdn_sin_mirar_server(limpio):
    """El proveedor sale de `cf-ray`, una cabecera que Cloudflare
    documenta. `Server` no se usa para esto: nombra software de
    servidor y no promete nombrar un CDN."""
    assert limpio.borde["proveedor"] == "cloudflare"
    assert limpio.borde["atribucion"] == "borde"
    assert "cf-ray" in " ".join(limpio.borde["evidencia"]).lower()


def test_limpio_avisa_de_la_atribucion(limpio):
    """Con un CDN delante, lo observado puede ser del borde. El informe
    lo dice en vez de atribuirselo al cliente."""
    assert any("atribucion" in f for f in limpio.salvedades)


def test_limpio_la_pagina_que_cita_un_reto_no_es_un_reto(limpio):
    """Trampa 5: la pagina habla de Cloudflare y cita "Just a moment..."
    y "Attention Required!". Un criterio por substring concluiria que
    hubo un reto y dejaria el sitio sin auditar."""
    assert limpio.confianza["estado"] == "AUDITABLE"
    assert limpio.security_score > 0


# ---------------------------------------------------------------
# Modo inconsistente: exactamente 1 hallazgo, y de un tipo concreto
# ---------------------------------------------------------------
@pytest.fixture(scope="module")
def inconsistente():
    return _recon("inconsistente")


def test_inconsistente_detecta_la_cabecera_por_ruta(inconsistente):
    """El hallazgo que faltaba. `/hackathon` no trae X-Frame-Options ni
    `frame-ancestors`; la portada si. Ni "ausente" (es falso) ni nada
    (basta una ruta sin cubrir para embeber el sitio)."""
    assert ("header-inconsistente:x-frame-options"
            in _afirmaciones(inconsistente))


def test_inconsistente_no_lo_llama_ausencia(inconsistente):
    """Afirmar la ausencia seria falso: en la portada esta puesta."""
    assert ("header-missing:x-frame-options"
            not in _afirmaciones(inconsistente))


def test_inconsistente_no_arrastra_nada_mas(inconsistente):
    """Un solo hallazgo. Si aparecen mas, son falsos positivos del
    mismo objetivo."""
    assert _afirmaciones(inconsistente) == [
        "cookie", "header-inconsistente:x-frame-options"]


def test_inconsistente_ve_la_cookie_que_nace_en_el_acceso(inconsistente):
    """Trampa 7. La cookie de sesion no se emite en la portada, asi que
    auditar solo la raiz no la ve -- y corroborar solo en la raiz la
    PIERDE, que es peor: se detecta y desaparece. Medido mutando la
    corroboracion para que mire solo la raiz: **FN 0 -> 2**, recall
    1.000 -> 0.600."""
    hallazgo = next((c for c in inconsistente.checks
                     if c["kind"] == "cookie"), None)
    assert hallazgo is not None, "no se detecto la cookie del acceso"
    assert hallazgo["probe"]["cookie"] == "ci_session"
    assert hallazgo["probe"]["flag"] == "httponly"
    assert (hallazgo["verdict"] or {}).get("reportable") is True, (
        "se detecto y no se sostuvo: es el falso negativo silencioso")
    emisora = next(c for c in inconsistente.cookies
                   if c["name"] == "ci_session")
    assert "entrar" in emisora["origen"]


def test_la_cookie_del_cdn_no_se_audita_como_propia(limpio):
    """Trampa 6. `__cf_bm` la pone el CDN, no el sitio. Auditarla seria
    reprocharle al cliente los atributos de una cookie que no emite ni
    puede cambiar -- la misma falta de atribucion que dar por suyas las
    cabeceras del borde. Se LISTA para que se vea que estaba."""
    cf = next((c for c in limpio.cookies if c["name"] == "__cf_bm"), None)
    assert cf is not None, "no se listo: el informe debe decir que estaba"
    assert cf["auditada"] is False
    assert "borde" in cf["origen"]
    assert not any(c["kind"].startswith("cookie")
                   and (c.get("probe") or {}).get("cookie") == "__cf_bm"
                   for c in limpio.checks), (
        "se afirmo algo sobre una cookie del proveedor")


def test_limpio_la_cookie_bien_puesta_no_se_reporta(limpio):
    """La direccion simetrica: en modo limpio el acceso emite
    `ci_session` con `HttpOnly` y `SameSite=Lax`. Si aun asi sale algo,
    es un falso positivo contra una cookie correcta."""
    sesion = next((c for c in limpio.cookies
                   if c["name"] == "ci_session"), None)
    assert sesion is not None, "la muestra no llego al acceso"
    assert sesion["httponly"] is True
    assert not any((c.get("probe") or {}).get("cookie") == "ci_session"
                   for c in limpio.checks)


def test_el_muestreo_prioriza_las_rutas_que_importan(limpio):
    """El menu empieza por lo que menos importa. Con un limite pequeno,
    el orden del documento decide la muestra y el acceso se queda
    fuera: la cookie de sesion no se veria."""
    rutas = " ".join(limpio.matriz_cabeceras)
    assert "entrar" in rutas


def test_inconsistente_la_evidencia_nombra_la_ruta(inconsistente):
    """Un hallazgo que no ensena DONDE falta no se puede actuar."""
    hallazgo = next(c for c in inconsistente.checks
                    if c["kind"] == "header-inconsistente")
    assert "hackathon" in hallazgo["evidence"]


# ---------------------------------------------------------------
# Modo hostil: el reto anti-bot. 0 hallazgos y una salvedad explicita.
# ---------------------------------------------------------------
@pytest.fixture(scope="module")
def hostil():
    return _recon("hostil")


def test_hostil_no_audita_la_pagina_del_filtro(hostil):
    """Lo que contesto fue un interstitial sin ninguna cabecera de
    seguridad. Auditarlo daba tres falsos positivos de una sentada:
    sin CSP, sin HSTS, sin X-Frame-Options."""
    assert hostil.confianza["estado"] == "RETO"
    assert hostil.confianza["auditable"] is False
    assert _afirmaciones(hostil) == []


def test_hostil_lo_dice_en_el_informe(hostil):
    """Callarlo seria peor que el falso positivo: un informe sin
    hallazgos se lee como "esta bien configurado"."""
    assert any("NO concluyente" in f for f in hostil.salvedades)


def test_hostil_no_castiga_el_score_por_no_haber_medido(hostil):
    """"No se pudo medir" no es "esta mal configurado". Un numero se
    cita sin leer la salvedad, asi que el numero no puede mentir."""
    assert hostil.security_score == 0
    assert hostil.security_headers.get("content-security-policy") is None
    assert hostil.exposure_score <= 5


def test_hostil_el_barrido_se_declara_no_concluyente(hostil):
    """Todo responde 403, exista o no: el barrido no discrimina. Es el
    equivalente del `-sf` de ffuf, dicho en el informe."""
    assert any("barrido de rutas NO concluyente" in f
               for f in hostil.salvedades)
    assert hostil.paths_found == []
