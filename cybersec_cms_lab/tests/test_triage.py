# -*- coding: utf-8 -*-
"""El triage con IA solo ANOTA. Nunca decide.

Estas pruebas no comprueban que el modelo acierte -- eso no se puede
comprobar y no es lo que se le pide --. Comprueban la regla
estructural: que la opinion del modelo no pueda tocar el veredicto.

Si esa regla se rompe, el modelo pasa a poder ASCENDER un hallazgo
(falsos positivos) o BORRARLO (falsos negativos), y las tres matrices
del proyecto dejarian de significar nada.
"""
import copy

from attacks import triage


class _AnalizadorFalso:
    """Un analizador que devuelve lo que se le diga, sin red."""

    def __init__(self, respuesta, modelo="modelo-de-prueba"):
        self.respuesta = respuesta
        self.model = modelo
        self.client = object()      # como si hubiera cliente
        self.llamadas = []

    def _call_model(self, prompt):
        self.llamadas.append(prompt)
        if isinstance(self.respuesta, Exception):
            raise self.respuesta
        return self.respuesta


def _check(kind, status="CONFIRMED", **extra):
    c = {
        "kind": kind,
        "title": f"hallazgo {kind}",
        "evidence": f"evidencia de {kind}",
        "severity": "MEDIUM",
        "verdict": {"status": status, "reportable":
                    status in ("CONFIRMED", "PROBABLE"),
                    "payload_hits": 3, "payload_attempts": 3,
                    "control_hits": 0, "control_attempts": 3},
    }
    c.update(extra)
    return c


# ---------------------------------------------------------------
# La regla dura
# ---------------------------------------------------------------
def test_el_triage_no_cambia_ningun_veredicto():
    checks = [_check("csp-comodin"), _check("sourcemap-expuesto")]
    antes = copy.deepcopy(checks)

    rep = triage.triage(checks, analyzer=_AnalizadorFalso({"opiniones": [
        {"kind": "csp-comodin", "etiqueta": "SOSPECHOSO",
         "motivo": "no me convence"},
        {"kind": "sourcemap-expuesto", "etiqueta": "SIN_OBJECION",
         "motivo": "la evidencia lo sostiene"},
    ]}))
    triage.anotar(checks, rep)

    for nuevo, viejo in zip(checks, antes):
        assert nuevo["verdict"] == viejo["verdict"], (
            "el triage movio el veredicto: eso lo convierte en un "
            "generador de falsos positivos o negativos")
        assert nuevo["severity"] == viejo["severity"]
        assert nuevo["title"] == viejo["title"]


def test_el_triage_solo_escribe_en_su_propio_campo():
    checks = [_check("csp-comodin")]
    rep = triage.triage(checks, analyzer=_AnalizadorFalso({"opiniones": [
        {"kind": "csp-comodin", "etiqueta": "SOSPECHOSO", "motivo": "x"}]}))
    triage.anotar(checks, rep)

    nuevas = set(checks[0]) - {"kind", "title", "evidence", "severity",
                               "verdict"}
    assert nuevas == {"triage"}, (
        f"el triage escribio fuera de su campo: {nuevas}")


def test_el_triage_no_quita_hallazgos():
    checks = [_check("a"), _check("b"), _check("c")]
    rep = triage.triage(checks, analyzer=_AnalizadorFalso({"opiniones": [
        {"kind": "a", "etiqueta": "SOSPECHOSO", "motivo": "dudoso"},
        {"kind": "b", "etiqueta": "SOSPECHOSO", "motivo": "dudoso"},
        {"kind": "c", "etiqueta": "SOSPECHOSO", "motivo": "dudoso"},
    ]}))
    triage.anotar(checks, rep)
    assert len(checks) == 3, "marcar como sospechoso no puede borrar nada"
    assert all(c["verdict"]["reportable"] for c in checks)


# ---------------------------------------------------------------
# Guardas contra lo que el modelo invente
# ---------------------------------------------------------------
def test_una_opinion_sobre_un_hallazgo_inexistente_se_descarta():
    """Si opina de algo que no se le mando, esa opinion no vale.

    Es la guarda anti-alucinacion mas barata que hay, y hace falta: un
    estudio sobre 300 respuestas midio que los modelos malinterpretan
    enunciados concretos en cerca del 43 % de los casos.
    """
    checks = [_check("csp-comodin")]
    rep = triage.triage(checks, analyzer=_AnalizadorFalso({"opiniones": [
        {"kind": "csp-comodin", "etiqueta": "SIN_OBJECION", "motivo": "ok"},
        {"kind": "vulnerabilidad-inventada", "etiqueta": "SOSPECHOSO",
         "motivo": "me lo acabo de imaginar"},
    ]}))
    kinds = {o.kind for o in rep.opiniones}
    assert kinds == {"csp-comodin"}
    assert "vulnerabilidad-inventada" not in kinds


def test_una_etiqueta_fuera_de_la_lista_se_descarta():
    """La lista cerrada impide que la opinion se vuelva un veredicto.

    `EXPLOTABLE` es justo la palabra que el modelo no puede decir: solo
    la demostracion contra el objetivo decide eso.
    """
    checks = [_check("sql")]
    rep = triage.triage(checks, analyzer=_AnalizadorFalso({"opiniones": [
        {"kind": "sql", "etiqueta": "EXPLOTABLE", "motivo": "seguro que si"}]}))
    assert rep.opiniones == []


def test_solo_se_revisa_lo_ya_corroborado():
    """Lo no reportable no se le manda: no hay nada que opinar."""
    checks = [_check("a", status="CONFIRMED"),
              _check("b", status="REFUTED"),
              _check("c", status="INCONCLUSIVE")]
    an = _AnalizadorFalso({"opiniones": []})
    rep = triage.triage(checks, analyzer=an)
    assert rep.revisados == 1
    assert "\"a\"" in an.llamadas[0] or "'a'" in an.llamadas[0]
    assert "REFUTED" not in an.llamadas[0]


def test_sin_cliente_de_ia_el_informe_sale_vacio_y_no_revienta():
    """RNF-03: el camino alterno es no opinar, nunca detenerse."""
    class _SinCliente:
        client = None
        model = ""

    checks = [_check("a")]
    rep = triage.triage(checks, analyzer=_SinCliente())
    assert rep.opiniones == []
    assert rep.error
    triage.anotar(checks, rep)
    assert "triage" not in checks[0]


def test_si_el_modelo_falla_el_hallazgo_sobrevive():
    checks = [_check("a")]
    antes = copy.deepcopy(checks)
    rep = triage.triage(checks,
                        analyzer=_AnalizadorFalso(RuntimeError("429")))
    assert rep.error
    triage.anotar(checks, rep)
    assert checks == antes, (
        "un fallo del modelo no puede alterar el informe")


def test_no_se_manda_el_cuerpo_de_la_respuesta_al_modelo():
    """Al modelo va la evidencia, no la pagina entera.

    Por dos razones: el limite de 8.000 tokens por minuto de la cuenta,
    y que la pregunta es sobre la evidencia ya recogida. Mandar el
    cuerpo invita al modelo a sacar conclusiones nuevas, que es
    exactamente lo que no debe hacer.
    """
    secreto = "ESTO-ES-EL-CUERPO-ENTERO-DE-LA-PAGINA"
    checks = [_check("a", body=secreto, response=secreto)]
    an = _AnalizadorFalso({"opiniones": []})
    triage.triage(checks, analyzer=an)
    assert secreto not in an.llamadas[0]


def test_el_resumen_lleva_el_control_negativo():
    """El control es lo que distingue una medicion de una corazonada."""
    c = _check("a")
    c["verdict"]["control_hits"] = 2
    resumen = triage._resumen(c)
    assert resumen["control_negativo_disparo"] == "2/3"
    assert resumen["se_reprodujo"] == "3/3"


def test_una_afirmacion_de_ausencia_dice_que_lo_es():
    """Sin esto el modelo la marca por "falta de evidencia", y tiene
    razon en la forma: una ausencia no trae fragmento del objetivo.
    Lo que la sostiene es el control negativo, asi que se dice."""
    resumen = triage._resumen(_check("header-missing", evidence=""))
    assert "control negativo" in resumen["evidencia"]
