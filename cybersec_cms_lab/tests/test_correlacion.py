"""Cadenas de hallazgos: agrupar sin exagerar.

Las cadenas no se pueden ejercer contra los objetivos de control: las
dos primeras necesitan hallazgos de DOMINIO (SPF, DMARC, HTTPS), y el
analisis de dominio se omite a proposito contra una IP o contra el
laboratorio local. Asi que se miden como el arnes de dominio mide sus
zonas: INYECTANDO el conjunto de etiquetas y corriendo el MISMO codigo.

Lo que se fija aqui es sobre todo lo que la correlacion NO debe hacer,
que es donde estan los dos modos de fallo:

  · completar una cadena a la que le falta un eslabon -- eso convierte
    un escenario en una especulacion;
  · componerla con hallazgos sin corroborar, que heredaria la
    incertidumbre de todos sus eslabones a la vez.
"""
import pytest

from attacks import correlacion as C

# Etiquetas que, juntas, son el escenario de secuestro de sesion.
SESION = {"no-https-redirect", "header-missing:strict-transport-security",
          "cookie:secure"}
CORREO = {"spf-missing", "dmarc-missing"}
TRANSPORTE = {"mta-sts-missing", "tls-rpt-missing"}


def _claves(cadenas):
    return sorted(c.clave for c in cadenas)


# ---------------------------------------------------------------
# Las tres cadenas se ejercen: ninguna esta muerta
# ---------------------------------------------------------------
def test_cadena_de_secuestro_de_sesion():
    cadenas = C.correlacionar(SESION)
    assert _claves(cadenas) == ["secuestro-de-sesion"]
    c = cadenas[0]
    assert c.severidad == "HIGH"
    # Los eslabones son las etiquetas CONCRETAS que la sostienen, no un
    # recuento: un escenario sin ellos a la vista no se puede auditar,
    # igual que un hallazgo sin evidencia.
    assert set(c.eslabones) <= SESION
    assert len(c.eslabones) == 3
    assert c.impacto and c.remedio


def test_cadena_de_suplantacion_de_correo():
    cadenas = C.correlacionar(CORREO)
    assert _claves(cadenas) == ["suplantacion-de-correo"]
    assert cadenas[0].severidad == "HIGH"


def test_cadena_de_transporte_de_correo():
    cadenas = C.correlacionar(TRANSPORTE)
    assert _claves(cadenas) == ["transporte-de-correo-sin-vigilancia"]


def test_varias_cadenas_a_la_vez():
    cadenas = C.correlacionar(SESION | CORREO | TRANSPORTE)
    assert _claves(cadenas) == ["secuestro-de-sesion",
                                "suplantacion-de-correo",
                                "transporte-de-correo-sin-vigilancia"]


def test_toda_cadena_definida_se_puede_ejercer():
    """Estructura: una cadena que ningun conjunto pueda completar esta
    muerta, y una cadena muerta no avisa de nada. Es la version
    compuesta de "un criterio sin trampa no esta medido"."""
    ejercidas = set(_claves(C.correlacionar(SESION | CORREO | TRANSPORTE)))
    definidas = {d.clave for d in C.CADENAS}
    assert definidas == ejercidas, (
        f"cadenas sin ningun conjunto de prueba que las complete: "
        f"{sorted(definidas - ejercidas)}")


# ---------------------------------------------------------------
# Lo que NO debe hacer
# ---------------------------------------------------------------
@pytest.mark.parametrize("quitar", sorted(SESION))
def test_sin_un_eslabon_no_hay_cadena(quitar):
    """La guarda principal. Sin HTTPS obligatorio y sin HSTS, pero con
    la cookie bien marcada, la sesion NO viaja en claro: afirmar el
    escenario seria inventarlo. Y al reves: una cookie sin `Secure` en
    un sitio que fuerza HTTPS y manda HSTS no es interceptable."""
    assert C.correlacionar(SESION - {quitar}) == []


def test_una_cookie_sin_httponly_no_es_la_cadena_de_sesion():
    """El detalle importa: la cadena necesita `cookie:secure`, que es
    lo que hace que viaje en claro. `HttpOnly` protege de otra cosa
    (del javascript), y confundirlos subiria a HIGH un escenario que no
    existe. Es por lo que las etiquetas llevan `kind:detalle`."""
    etiquetas = (SESION - {"cookie:secure"}) | {"cookie:httponly"}
    assert C.correlacionar(etiquetas) == []


def test_sin_etiquetas_no_hay_cadenas():
    assert C.correlacionar(set()) == []
    assert C.correlacionar([]) == []


def test_un_eslabon_repetido_no_completa_la_cadena():
    """Tres veces el mismo defecto no son tres defectos distintos."""
    assert C.correlacionar({"no-https", "no-https-redirect"}) == []


# ---------------------------------------------------------------
# De donde salen las etiquetas
# ---------------------------------------------------------------
def test_solo_entran_los_hallazgos_corroborados():
    """Una cadena compuesta de afirmaciones sin corroborar hereda la
    incertidumbre de todas a la vez. La regla dura del proyecto
    —sin veredicto no se reporta— tiene que alcanzar tambien a esto."""
    checks = [
        {"kind": "cookie", "probe": {"cookie": "sid", "flag": "secure"},
         "verdict": {"reportable": True}},
        {"kind": "header-missing",
         "probe": {"header": "strict-transport-security"},
         "verdict": {"reportable": False}},       # refutado
        {"kind": "waf-block", "probe": {}},        # sin veredicto
    ]
    etiquetas = C.etiquetas_de(checks)
    assert "cookie:secure" in etiquetas
    assert "header-missing:strict-transport-security" not in etiquetas
    assert "waf-block" not in etiquetas


def test_la_etiqueta_de_cookie_lleva_el_atributo():
    """El nombre de la cookie no sirve para correlacionar: `sid` no
    dice nada. El ATRIBUTO si."""
    checks = [{"kind": "cookie",
               "probe": {"cookie": "ci_session", "flag": "httponly"},
               "verdict": {"reportable": True}}]
    etiquetas = C.etiquetas_de(checks)
    assert "cookie:httponly" in etiquetas
    assert "cookie:ci_session" in etiquetas      # tambien, para el informe


def test_sin_corroborar_se_puede_pedir_pero_hay_que_pedirlo():
    checks = [{"kind": "waf-block", "probe": {}}]
    assert C.etiquetas_de(checks) == set()
    assert "waf-block" in C.etiquetas_de(checks, solo_reportables=False)
