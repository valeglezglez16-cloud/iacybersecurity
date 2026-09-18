"""Integracion fuzzer <-> corroboracion de hallazgos.

`attacks/verify.py` decide; aqui se prueba que el fuzzer le entrega las
observaciones correctas: el valor realmente enviable, el criterio que
detecto el hallazgo (ni mas laxo ni mas estricto) y el filtrado final.
"""
import html

from attacks.fuzzer import (
    _CMDTOK,
    _DELAY_PAYLOAD,
    _MARK,
    _SSTI_EXPECT,
    Finding,
    FuzzReport,
    _probe_for,
    _verify_value_for,
    verify_finding,
)
from attacks.verify import CONFIRMED, REFUTED

URL = "http://127.0.0.1:5000/buscar?q=1"


class _Resp:
    def __init__(self, text="", status=200, headers=None):
        self.text = text
        self.status_code = status
        self.headers = headers or {}


class _Ctx:
    """Contexto falso: responde segun el valor enviado, sin red."""

    def __init__(self, responder):
        self.responder = responder
        self.calls = []

    def get(self, url):
        self.calls.append(url)
        # el valor viaja en el query param
        from urllib.parse import parse_qs, urlparse
        qs = parse_qs(urlparse(url).query)
        value = (qs.get("q") or [""])[0]
        return self.responder(value)


def _f(technique, payload, param="q"):
    return Finding(url=URL, param=param, vuln="X", severity="HIGH",
                   payload=payload, evidence="", technique=technique)


# ---------------------------------------------------------------
# Valor enviable
# ---------------------------------------------------------------
def test_boolean_blind_traduce_la_etiqueta_a_un_valor_real():
    """El payload guardado es una etiqueta legible, no algo enviable."""
    f = _f("boolean-blind", "OR '1'='1  vs  AND '1'='2")
    assert _verify_value_for(f) == "1' AND '1'='2"


def test_time_based_usa_el_payload_de_retardo():
    f = _f("time-based", "WITH RECURSIVE (delay)")
    assert _verify_value_for(f) == _DELAY_PAYLOAD


def test_las_demas_tecnicas_reenvian_su_payload():
    f = _f("error-based", "'\"`)")
    assert _verify_value_for(f) == "'\"`)"


# ---------------------------------------------------------------
# El probe re-aplica el mismo criterio
# ---------------------------------------------------------------
def test_probe_xss_exige_markup_original():
    marker = f"<x{_MARK}>"

    def responder(value):
        # el servidor refleja tal cual lo que recibe
        return _Resp(f"<div>{value}</div>")

    probe = _probe_for(_Ctx(responder), _f("reflected-marker", marker), "", 0)
    assert probe(marker) is True
    assert probe("ZzQw7k") is False          # control benigno


def test_probe_xss_no_confirma_si_el_servidor_escapa():
    marker = f"<x{_MARK}>"

    def responder(value):
        return _Resp(f"<div>{html.escape(value)}</div>")

    probe = _probe_for(_Ctx(responder), _f("reflected-marker", marker), "", 0)
    assert probe(marker) is False


def test_probe_ssti_exige_el_resultado_aritmetico():
    def responder(value):
        if "{{" in value:
            return _Resp(f"<p>{_SSTI_EXPECT}</p>")
        return _Resp(f"<p>{value}</p>")

    probe = _probe_for(_Ctx(responder), _f("template-eval", "{{8888*8888}}"),
                       "", 0)
    assert probe("{{8888*8888}}") is True
    assert probe("8888 por 8888") is False


def test_probe_cmd_descarta_el_eco_escapado():
    """El criterio endurecido tiene que viajar tambien a la verificacion."""
    payload = f"127.0.0.1 && echo {_CMDTOK}"

    def responder(value):
        return _Resp(f'<input value="{html.escape(value)}">')

    probe = _probe_for(_Ctx(responder), _f("echo-token", payload), "", 0)
    assert probe(payload) is False           # solo eco: no es ejecucion


def test_probe_cmd_confirma_ejecucion_real():
    payload = f"127.0.0.1 && echo {_CMDTOK}"

    def responder(value):
        eco = f'<input value="{html.escape(value)}">'
        if _CMDTOK in value:
            return _Resp(eco + f"<pre>{_CMDTOK}</pre>")
        return _Resp(eco)

    probe = _probe_for(_Ctx(responder), _f("echo-token", payload), "", 0)
    assert probe(payload) is True
    assert probe("127.0.0.1") is False


def test_probe_redirect_compara_host_no_substring():
    def responder(value):
        return _Resp("", status=302,
                     headers={"Location": "/%5C/evil.example.com"})

    probe = _probe_for(_Ctx(responder),
                       _f("redirect", "https://evil.example.com"), "", 0)
    assert probe("https://evil.example.com") is False


def test_probe_error_based_ignora_error_ya_presente_en_baseline():
    """Una pagina de documentacion que muestra 'sql syntax' como ejemplo
    no puede confirmar nada."""
    base = "ejemplo de error: you have an error in your sql syntax"

    def responder(value):
        return _Resp(base)

    probe = _probe_for(_Ctx(responder), _f("error-based", "'"), base, 0)
    assert probe("'") is False


def test_probe_boolean_usa_el_margen_del_ruido():
    """Con ruido natural alto, una diferencia moderada no confirma."""
    base = "x" * 5000

    def responder(value):
        return _Resp("x" * 4600)          # 400 B de diferencia

    f = _f("boolean-blind", "etiqueta")
    assert _probe_for(_Ctx(responder), f, base, 0)("v") is True
    # ruido natural de 200 B -> margen 800 B -> 400 B ya no alcanza
    assert _probe_for(_Ctx(responder), f, base, 200)("v") is False


def test_probe_devuelve_none_si_la_peticion_falla():
    probe = _probe_for(_Ctx(lambda v: None), _f("error-based", "'"), "", 0)
    assert probe("'") is None


# ---------------------------------------------------------------
# verify_finding adjunta el veredicto
# ---------------------------------------------------------------
def test_verify_finding_confirma_y_adjunta_veredicto():
    marker = f"<x{_MARK}>"
    f = _f("reflected-marker", marker)

    def responder(value):
        return _Resp(f"<div>{value}</div>")

    v = verify_finding(_Ctx(responder), f, "", 0, reps=3)
    assert v.status == CONFIRMED
    assert f.verdict["status"] == CONFIRMED
    assert f.verdict["reportable"] is True


def test_verify_finding_refuta_cuando_el_control_dispara():
    """Una pagina que siempre devuelve lo mismo dispara con el control."""
    f = _f("boolean-blind", "etiqueta")

    def responder(value):
        return _Resp("y" * 100)          # siempre diverge del baseline

    v = verify_finding(_Ctx(responder), f, "x" * 5000, 0, reps=3)
    assert v.status == REFUTED
    assert f.verdict["reportable"] is False


# ---------------------------------------------------------------
# Filtrado del reporte
# ---------------------------------------------------------------
def test_reportable_sin_verificacion_devuelve_todo():
    rep = FuzzReport(target="t", timestamp="ts")
    rep.findings = [_f("error-based", "'"), _f("redirect", "x")]
    assert len(rep.reportable) == 2


def test_reportable_filtra_los_refutados():
    rep = FuzzReport(target="t", timestamp="ts")
    ok = _f("error-based", "'")
    ok.verdict = {"status": CONFIRMED, "reportable": True}
    malo = _f("redirect", "x")
    malo.verdict = {"status": REFUTED, "reportable": False}
    rep.findings = [ok, malo]
    rep.verdicts = {CONFIRMED: 1, REFUTED: 1}

    assert len(rep.findings) == 2        # no se borran
    assert rep.reportable == [ok]        # pero no se reportan


def test_to_dict_expone_los_veredictos():
    rep = FuzzReport(target="t", timestamp="ts")
    rep.verdicts = {CONFIRMED: 2, REFUTED: 1}
    assert rep.to_dict()["verdicts"][CONFIRMED] == 2
