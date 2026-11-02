"""Mitigar rompiendo la aplicacion no es mitigar.

Las guardas de `apply_patch` son de SINTAXIS: compila, conserva las
firmas `def`, el respaldo coincide, y desde hoy el marcador de la base
es el del motor. Ninguna puede ver que un parche cierre su vector y
deje un endpoint sin servicio.

Medido corriendo el ciclo real contra el CMS vivo: con los fixes del
CATALOGO los cinco endpoints aguantan las doce aplicaciones; con los
del MODELO, a veces cae uno — y varia entre corridas, porque el modelo
no es determinista. El informe decia "vulnerabilidad cerrada" y el
sitio se quedaba a cuatro de cinco.

Ahora se fotografia la salud ANTES de parchear y se compara despues. Si
hubo regresion y el fix era del modelo, entra el del catalogo, que es
el que sostiene la preservacion funcional del 100 % del Capitulo IV.
"""
from __future__ import annotations

import pytest

from dashboard.tabs.patches import _regresiones


def test_detecta_el_endpoint_que_dejo_de_funcionar():
    antes = {"/": True, "/login": True, "/search": True}
    despues = {"/": True, "/login": True, "/search": False}
    assert _regresiones(antes, despues) == ["/search"]


def test_lo_que_ya_estaba_roto_no_es_una_regresion():
    """La guarda que evita el falso positivo.

    Si un endpoint ya fallaba antes del parche, culpar al parche seria
    reprochar algo que no hizo. Es la misma regla de siempre: preguntar
    primero a quien marcaria el que esta BIEN.
    """
    antes = {"/": True, "/admin": False}
    despues = {"/": True, "/admin": False}
    assert _regresiones(antes, despues) == []


def test_un_endpoint_que_se_arregla_tampoco_se_reporta():
    antes = {"/api/users": False}
    despues = {"/api/users": True}
    assert _regresiones(antes, despues) == []


def test_objetivo_caido_cuenta_todo_lo_que_funcionaba():
    """Si el parche tumba el proceso, la salud vuelve vacia.

    Es el caso de la escritura no atomica: el recargador de Flask leia
    el archivo a medias y el hijo moria. Entonces NADA responde, y eso
    tiene que salir como regresion de todo lo que antes funcionaba, no
    como "sin datos".
    """
    antes = {"/": True, "/login": True}
    assert _regresiones(antes, {}) == ["/", "/login"]


def test_sin_foto_previa_no_se_inventa_una_regresion():
    """No haber podido medir no es haber detectado un fallo.

    Es `INCONCLUSIVE != REFUTED` aplicado aqui: si la salud previa no
    se pudo tomar, no hay con que comparar.
    """
    assert _regresiones({}, {"/": False}) == []


def test_el_orden_es_estable():
    """El mensaje al usuario no debe bailar entre ejecuciones."""
    antes = {"/z": True, "/a": True, "/m": True}
    despues = {"/z": False, "/a": False, "/m": False}
    assert _regresiones(antes, despues) == ["/a", "/m", "/z"]


@pytest.mark.parametrize("faltante", [
    "_salud_endpoints", "_regresiones", "_aplicar_catalogo_y_verificar",
])
def test_las_piezas_siguen_existiendo(faltante):
    """Por estructura: la pestana las usa por nombre.

    Renombrar una deja el rescate sin efecto y en silencio, que es el
    modo de fallo mas caro de este proyecto.
    """
    import dashboard.tabs.patches as m

    assert hasattr(m, faltante), (
        f"{faltante} desaparecio; el rescate tras una regresion "
        f"funcional dejaria de ejecutarse sin que nada lo diga")


# ---------------------------------------------------------------------
# La limpieza vive en UN sitio, y encendida
# ---------------------------------------------------------------------

def test_verify_patch_closes_limpia_el_estado_por_omision():
    """Apagarlo por omision devuelve el falso "sigue abierta".

    El fix de XSS almacenado sanea la ENTRADA: el comentario guardado
    durante el ataque se sigue sirviendo y el vector acierta con el
    parche puesto. Medido en el ciclo real: 1 de 12 sin limpiar, 0 de
    12 limpiando.
    """
    import inspect

    from ai_patcher.llm_analyzer import LLMSecurityAnalyzer

    sig = inspect.signature(LLMSecurityAnalyzer.verify_patch_closes)
    assert "limpiar_estado" in sig.parameters, (
        "desaparecio el parametro: la verificacion volveria a medir "
        "sobre datos de la fase de ataque")
    assert sig.parameters["limpiar_estado"].default is True, (
        "la limpieza dejo de estar encendida por omision")


def test_la_limpieza_no_esta_duplicada_en_las_pestanas():
    """Un criterio en dos sitios es el error de `marcador_en_txt`.

    Con dos copias, corregir una deja a la otra midiendo lo de antes.
    La llamada a `/lab/reset` para verificar vive en
    `verify_patch_closes` y en ningun otro sitio del tablero.
    """
    from pathlib import Path

    tabs = Path(__file__).resolve().parent.parent / "dashboard"
    culpables = []
    for f in tabs.rglob("*.py"):
        if "__pycache__" in str(f):
            continue
        for n, linea in enumerate(
                f.read_text(encoding="utf-8").splitlines(), 1):
            if "/lab/reset" in linea and not linea.lstrip().startswith("#"):
                culpables.append(f"{f.name}:{n}")

    assert not culpables, (
        "el tablero vuelve a llamar a /lab/reset por su cuenta para "
        f"verificar: {culpables}. Esa limpieza es de "
        "`verify_patch_closes`, o acaban siendo dos criterios")
