"""Corroboracion de hallazgos: la logica de decision, sin red.

Contra un host desplegado no hay ground-truth, asi que el veredicto de
este modulo es lo unico que separa "encontre una vulnerabilidad" de
"la pagina hizo algo raro una vez". Cada regla se fija aqui.
"""
from attacks.verify import (
    CONFIRMED,
    INCONCLUSIVE,
    PROBABLE,
    REFUTED,
    control_for,
    corroborate,
    judge,
    known_techniques,
    summarize,
)


# ---------------------------------------------------------------
# La prueba diferencial: el control manda
# ---------------------------------------------------------------
def test_control_que_dispara_refuta_aunque_se_reproduzca_siempre():
    """El caso que motiva todo el modulo. Un criterio puede reproducirse
    3/3 y aun asi ser basura: si el valor BENIGNO tambien lo dispara,
    el criterio no esta midiendo la inyeccion."""
    v = judge(payload_hits=3, payload_attempts=3,
              control_hits=3, control_attempts=3)
    assert v.status == REFUTED
    assert v.reportable is False
    assert "control benigno tambien dispara" in v.reasons[0]


def test_un_solo_disparo_del_control_basta_para_refutar():
    """No se promedia: si el control disparo aunque sea una vez, el
    criterio es sospechoso y el hallazgo no se reporta."""
    v = judge(payload_hits=3, payload_attempts=3,
              control_hits=1, control_attempts=3)
    assert v.status == REFUTED


def test_control_limpio_y_reproduccion_total_confirma():
    v = judge(payload_hits=3, payload_attempts=3,
              control_hits=0, control_attempts=3)
    assert v.status == CONFIRMED
    assert v.confidence == "high"
    assert v.reportable is True


# ---------------------------------------------------------------
# Reproducibilidad
# ---------------------------------------------------------------
def test_sin_reproduccion_se_refuta():
    v = judge(payload_hits=0, payload_attempts=3,
              control_hits=0, control_attempts=3)
    assert v.status == REFUTED
    assert "no reprodujo" in v.reasons[0]


def test_reproduccion_parcial_es_probable_no_confirmado():
    """2 de 3 no es una vulnerabilidad confirmada: es una pagina
    inestable o una condicion de carrera. Se reporta, pero marcada."""
    v = judge(payload_hits=2, payload_attempts=3,
              control_hits=0, control_attempts=3)
    assert v.status == PROBABLE
    assert v.confidence == "medium"
    assert v.reportable is True


def test_sin_intentos_es_inconcluyente_no_refutado():
    """Si la red se cayo no se puede afirmar NI negar. Confundir
    'no pude medir' con 'no existe' esconde vulnerabilidades reales."""
    v = judge(payload_hits=0, payload_attempts=0,
              control_hits=0, control_attempts=0)
    assert v.status == INCONCLUSIVE
    assert v.reportable is False


# ---------------------------------------------------------------
# Calidad de la medicion
# ---------------------------------------------------------------
def test_baseline_inestable_baja_la_confianza():
    """La pagina cambia sola entre peticiones identicas: el hallazgo
    sigue en pie, pero no con confianza alta."""
    v = judge(payload_hits=3, payload_attempts=3,
              control_hits=0, control_attempts=3,
              baseline_unstable=True)
    assert v.status == CONFIRMED
    assert v.confidence == "medium"
    assert any("cambia entre peticiones" in r for r in v.reasons)


def test_baseline_inestable_degrada_probable_a_baja():
    v = judge(payload_hits=2, payload_attempts=3,
              control_hits=0, control_attempts=3,
              baseline_unstable=True)
    assert v.status == PROBABLE
    assert v.confidence == "low"


def test_sin_control_se_deja_constancia():
    """Confirmar sin control negativo es peor evidencia; el veredicto lo
    dice en vez de fingir que fue una prueba completa."""
    v = judge(payload_hits=3, payload_attempts=3,
              control_hits=0, control_attempts=0)
    assert v.status == CONFIRMED
    assert any("sin control negativo" in r for r in v.reasons)


def test_errores_se_registran():
    v = judge(payload_hits=2, payload_attempts=2,
              control_hits=0, control_attempts=3, errors=4)
    assert any("fallaron" in r for r in v.reasons)


# ---------------------------------------------------------------
# Controles por tecnica
# ---------------------------------------------------------------
def test_control_de_xss_no_lleva_markup():
    """Si el control llevara '<', probaria lo mismo que el payload."""
    c = control_for("reflected-marker")
    assert "<" not in c and ">" not in c


def test_control_de_ssti_no_lleva_llaves():
    c = control_for("template-eval")
    assert "{" not in c and "}" not in c


def test_control_de_cmd_es_un_host_legitimo():
    assert control_for("echo-token") == "127.0.0.1"


def test_control_de_redirect_es_relativo():
    c = control_for("redirect")
    assert c.startswith("/") and "//" not in c


def test_tecnica_desconocida_cae_a_control_generico():
    assert control_for("inventada") == "1"
    assert control_for("") == "1"
    assert control_for(None) == "1"


def test_todas_las_tecnicas_tienen_control():
    assert len(known_techniques()) >= 8


# ---------------------------------------------------------------
# Ejecucion con probe inyectado (sin red)
# ---------------------------------------------------------------
def test_corroborate_vulnerabilidad_real():
    """El probe solo dispara con el payload, nunca con el control."""
    payload = "1' OR '1'='1"

    def probe(value):
        return value == payload

    v = corroborate(probe, payload, technique="boolean-blind", reps=3)
    assert v.status == CONFIRMED
    assert v.payload_hits == 3 and v.control_hits == 0


def test_corroborate_falso_positivo_la_pagina_siempre_dispara():
    """El probe dispara con cualquier cosa: es el sintoma de un criterio
    que mide una caracteristica de la pagina, no la inyeccion."""
    def probe(value):
        return True

    v = corroborate(probe, "1' OR '1'='1", technique="boolean-blind", reps=3)
    assert v.status == REFUTED


def test_corroborate_intermitente():
    llamadas = {"n": 0}
    payload = "X"

    def probe(value):
        if value != payload:
            return False
        llamadas["n"] += 1
        return llamadas["n"] == 1      # solo la primera vez

    v = corroborate(probe, payload, reps=3)
    assert v.status == PROBABLE
    assert v.payload_hits == 1 and v.payload_attempts == 3


def test_corroborate_red_caida_es_inconcluyente():
    v = corroborate(lambda value: None, "X", reps=3)
    assert v.status == INCONCLUSIVE
    assert v.errors == 6               # 3 payload + 3 control


def test_corroborate_reps_minimo_uno():
    v = corroborate(lambda value: True, "X", control="X", reps=0)
    assert v.payload_attempts == 1


def test_corroborate_control_explicito_gana_al_de_la_tecnica():
    vistos = []

    def probe(value):
        vistos.append(value)
        return False

    corroborate(probe, "payload", control="MI-CONTROL",
                technique="boolean-blind", reps=1)
    assert "MI-CONTROL" in vistos


# ---------------------------------------------------------------
# Resumen
# ---------------------------------------------------------------
def test_summarize_cuenta_por_estado():
    vs = [judge(3, 3, 0, 3),        # CONFIRMED
          judge(2, 3, 0, 3),        # PROBABLE
          judge(0, 3, 0, 3),        # REFUTED
          judge(0, 0, 0, 0)]        # INCONCLUSIVE
    got = summarize(vs)
    assert got[CONFIRMED] == 1
    assert got[PROBABLE] == 1
    assert got[REFUTED] == 1
    assert got[INCONCLUSIVE] == 1


def test_to_dict_serializa_reportable():
    d = judge(3, 3, 0, 3).to_dict()
    assert d["reportable"] is True
    assert d["status"] == CONFIRMED
