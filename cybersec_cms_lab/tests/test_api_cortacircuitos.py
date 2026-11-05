"""La API que no contesta no puede costar media hora.

Medido contra una red que TRAGA el paquete en vez de rechazarlo —una
wifi con portal cautivo, un firewall que descarta— con la configuracion
que tenia el analizador (`timeout=45`, `max_retries=3`):

    una llamada .......................  87,5 s
    x `max_attempts=2` ................ 175,0 s por vulnerabilidad
    x 12 vulnerabilidades ............. ~35 minutos

Paso en una presentacion y costo puntos. No es el caso "sin internet"
—ahi el DNS falla en milisegundos y el catalogo entra enseguida—, es el
intermedio, que es justo el que da una red ajena, y el que no ejercia
ninguna prueba ni ninguna matriz: los arneses corren contra localhost,
donde la red nunca cuelga.

`health_check()` existia desde hacia tiempo y resolvia esto en 8 s...
pero NADIE la llamaba antes de analizar: solo alimentaba el LED del
arranque. Es el mismo agujero que `load_dotenv()`, que tambien estaba
escrito y sin llamar.

Dos frenos, y los dos viven en el analizador y no en los cuatro sitios
que recorren las vulnerabilidades, porque un criterio repetido en
cuatro sitios acaba con tres copias viejas.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from ai_patcher.llm_analyzer import LLMSecurityAnalyzer
from attacks.cms_attacker import AttackResult

RAIZ = Path(__file__).resolve().parent.parent


def _hallazgo(key: str = "sql") -> AttackResult:
    return AttackResult(
        success=True, key=key, attack_type="SQL Injection",
        target_url="http://127.0.0.1:5000", payload="' OR '1'='1",
        response_snippet="", severity="CRITICAL", description="demo",
        timestamp="2026-11-04T00:00:00", target_file="cms/app.py")


class _Salud:
    def __init__(self, ok: bool, msg: str = "sin red"):
        self.ok = ok
        self._msg = msg

    def mensaje(self) -> str:
        return self._msg


def _analizador(salud_ok: bool, llamadas: list, fallar: bool = False):
    """Un analizador con la red simulada y sin tocar la red de verdad."""
    a = LLMSecurityAnalyzer(api_key="")
    a.client = object()                      # basta con que no sea None
    a.health_check = lambda timeout=8.0: _Salud(salud_ok)

    def _call(prompt):
        llamadas.append(prompt)
        if fallar:
            raise RuntimeError("la red se cayo")
        return {"vulnerability_name": "SQL Injection", "cvss_score": 9.8}

    a._call_model = _call
    return a


# ------------------------------------------------------- el preflight

def test_sin_api_no_se_intenta_ni_una_llamada():
    """El caso de la presentacion: 12 vulnerabilidades, 0 timeouts."""
    llamadas = []
    a = _analizador(salud_ok=False, llamadas=llamadas)

    for _ in range(12):
        an = a.analyze_vulnerability(_hallazgo())
        assert an.source == "fallback"

    assert llamadas == [], (
        f"se llamo al modelo {len(llamadas)} veces con la API caida; "
        f"cada una cuesta hasta 87,5 s")


def test_el_preflight_se_hace_UNA_vez(monkeypatch):
    """Comprobar la red doce veces tampoco vale: cuesta doce peticiones."""
    veces = []
    a = _analizador(salud_ok=True, llamadas=[])
    a.health_check = lambda timeout=8.0: (veces.append(1), _Salud(True))[1]

    for _ in range(5):
        a.analyze_vulnerability(_hallazgo())

    assert len(veces) == 1, f"health_check se llamo {len(veces)} veces"


def test_el_motivo_se_puede_leer_desde_fuera():
    """El informe tiene que poder decir POR QUE entro el catalogo."""
    a = _analizador(salud_ok=False, llamadas=[])
    a.analyze_vulnerability(_hallazgo())
    assert a.motivo_catalogo, "el catalogo entro sin explicar por que"
    assert "api" in a.motivo_catalogo.lower()


def test_con_la_api_sana_no_hay_motivo_ni_estorbo():
    """La guarda no debe ensuciar el camino que funciona."""
    llamadas = []
    a = _analizador(salud_ok=True, llamadas=llamadas)
    an = a.analyze_vulnerability(_hallazgo())
    assert an.source == "ai"
    assert a.motivo_catalogo == ""
    assert len(llamadas) == 1


# --------------------------------------------- el corte a mitad de lote

def test_si_la_red_cae_a_mitad_se_deja_de_insistir():
    """El preflight cubre empezar sin red; esto, perderla a mitad."""
    llamadas = []
    a = _analizador(salud_ok=True, llamadas=llamadas, fallar=True)

    for _ in range(12):
        assert a.analyze_vulnerability(_hallazgo()).source == "fallback"

    # `umbral_fallos` vulnerabilidades fallidas, cada una con
    # `max_attempts` intentos. Lo que no puede es seguir las doce.
    tope = a.umbral_fallos * a.max_attempts
    assert len(llamadas) <= tope, (
        f"{len(llamadas)} llamadas; con el corte deberian ser {tope} "
        f"como mucho")


def test_un_fallo_suelto_NO_apaga_la_api():
    """Un 429 aislado no puede costar el resto de la corrida.

    Es la guarda que evita el falso positivo de este criterio: cortar
    de mas deja dossiers del catalogo teniendo API buena, que es
    perder calidad sin que nada lo diga.
    """
    estado = {"fallar": True}
    llamadas = []
    a = LLMSecurityAnalyzer(api_key="")
    a.client = object()
    a.health_check = lambda timeout=8.0: _Salud(True)

    def _call(prompt):
        llamadas.append(prompt)
        if estado["fallar"]:
            estado["fallar"] = False
            raise RuntimeError("429 puntual")
        return {"vulnerability_name": "X", "cvss_score": 1.0}

    a._call_model = _call

    a.analyze_vulnerability(_hallazgo())      # falla y luego acierta
    assert a.motivo_catalogo == "", "un fallo suelto apago la API"
    assert a.analyze_vulnerability(_hallazgo()).source == "ai"


def test_el_contador_se_reinicia_con_una_respuesta_buena():
    estado = {"n": 0}
    a = LLMSecurityAnalyzer(api_key="")
    a.client = object()
    a.health_check = lambda timeout=8.0: _Salud(True)

    def _call(prompt):
        estado["n"] += 1
        if estado["n"] == 1:
            raise RuntimeError("fallo 1")
        return {"vulnerability_name": "X", "cvss_score": 1.0}

    a._call_model = _call
    a.analyze_vulnerability(_hallazgo())
    assert a._fallos_seguidos == 0


# ------------------------------------------------ el criterio, en un sitio

@pytest.mark.parametrize("archivo", [
    "dashboard/tabs/pipeline.py",
    "dashboard/tabs/ai_analysis.py",
    "lab/validation.py",
    "start.py",
])
def test_ningun_llamador_reimplementa_la_comprobacion(archivo):
    """Los cuatro recorren las vulnerabilidades; ninguno decide por su cuenta.

    Es la leccion de `marcador_en_txt`: con el criterio en dos sitios,
    corregir uno deja al otro midiendo lo de antes.
    """
    texto = (RAIZ / archivo).read_text(encoding="utf-8")
    assert "_api_utilizable" not in texto, (
        f"{archivo} reimplementa la decision; vive en el analizador")


def test_las_piezas_siguen_existiendo():
    """Por estructura: renombrarlas dejaria el freno sin efecto."""
    for pieza in ("_api_utilizable", "_anotar_fallo_api",
                  "motivo_catalogo", "umbral_fallos"):
        assert hasattr(LLMSecurityAnalyzer, pieza) or hasattr(
            LLMSecurityAnalyzer(api_key=""), pieza), (
            f"desaparecio {pieza}: la corrida volveria a costar "
            f"35 minutos sin que nada lo diga")
