"""Tests unitarios del motor de ataques."""
from attacks.cms_attacker import VULN_CATALOG, AttackResult, CMSAttacker
from lab.catalog import CATALOG, KEYS, SEVERITY_WEIGHT


def _r(success=False, key="sql", severity="CRITICAL", **kw):
    defaults = dict(
        success=success, key=key, attack_type="x", target_url="u",
        payload="p", response_snippet="", severity=severity,
        description="", timestamp="t",
    )
    defaults.update(kw)
    return AttackResult(**defaults)


def test_catalog_completeness():
    assert len(CATALOG) == 12
    expected = {"sql", "xss_stored", "xss_reflected", "rce", "idor",
                "path", "cmd", "info", "ssrf", "ssti", "redirect", "csrf"}
    assert set(KEYS) == expected
    for v in CATALOG.values():
        assert v.severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
        assert v.cwe.startswith("CWE-")
        assert v.owasp.startswith("A")


def test_vuln_catalog_compat_dict():
    """El dict de compat sigue funcionando para codigo legacy."""
    assert len(VULN_CATALOG) == 12
    assert "sql" in VULN_CATALOG
    assert VULN_CATALOG["sql"]["sev"] == "CRITICAL"


def test_attack_result_defaults():
    r = _r()
    assert r.duration_ms == 0
    assert r.request_count == 0
    assert r.evidence == {}
    assert r.cwe == ""
    assert r.error == ""
    assert r.key == "sql"


def test_attack_result_to_dict():
    r = _r(success=True, duration_ms=42, request_count=3,
           evidence={"k": "v"})
    d = r.to_dict()
    assert d["success"] is True
    assert d["duration_ms"] == 42
    assert d["evidence"] == {"k": "v"}
    assert d["key"] == "sql"


def test_posture_score_perfect_when_no_results():
    a = CMSAttacker("http://localhost:5000")
    a.results = []
    assert a.security_posture_score() == 100.0


def test_posture_score_drops_with_critical_hit():
    a = CMSAttacker("http://localhost:5000")
    a.results = [_r(success=True)]
    score = a.security_posture_score()
    assert score < 100.0
    assert 75.0 < score < 100.0


def test_posture_zero_when_all_hits():
    a = CMSAttacker("http://localhost:5000")
    a.results = [_r(success=True, key=v.key, severity=v.severity)
                 for v in CATALOG.values()]
    assert a.security_posture_score() == 0.0


def test_get_summary_aggregates():
    a = CMSAttacker("http://localhost:5000")
    a.results = [
        _r(success=True, severity="CRITICAL", duration_ms=100,
           request_count=2),
        _r(success=False, key="xss_reflected", severity="HIGH",
           duration_ms=50, request_count=1),
    ]
    s = a.get_summary()
    assert s["total_attacks"] == 2
    assert s["successful"] == 1
    assert s["by_severity"]["CRITICAL"] == 1
    assert s["by_severity"]["HIGH"] == 0   # solo cuenta exitosos
    assert s["total_duration_ms"] == 150
    assert s["total_requests"] == 3
    assert "posture_score" in s


def test_severity_weights():
    assert SEVERITY_WEIGHT["CRITICAL"] > SEVERITY_WEIGHT["HIGH"]
    assert SEVERITY_WEIGHT["HIGH"] > SEVERITY_WEIGHT["MEDIUM"]
    assert SEVERITY_WEIGHT["MEDIUM"] > SEVERITY_WEIGHT["LOW"]


def test_run_attack_by_name_unknown():
    a = CMSAttacker("http://localhost:5000")
    assert a.run_attack_by_name("does-not-exist") is None


def test_health_check_retries_before_declaring_dead(monkeypatch):
    """Un blip transitorio no debe reportar el target como caido.

    El dashboard pinta "target offline" con este resultado, y los e2e
    fallaban por un unico timeout en un arranque lento.
    """
    import attacks.cms_attacker as mod

    calls = {"n": 0}

    class _Resp:
        status_code = 200
        content = b"ok"

    def _fake_get(url, **kw):
        calls["n"] += 1
        if calls["n"] == 1:
            raise mod.requests.RequestException("timeout simulado")
        return _Resp()

    monkeypatch.setattr(mod.requests, "get", _fake_get)
    monkeypatch.setattr(mod.time, "sleep", lambda *_: None)
    hc = mod.CMSAttacker("http://localhost:5000").health_check()
    assert hc["alive"] is True
    assert hc["errors"] == []
    assert calls["n"] > 1


def test_health_check_gives_up_after_all_attempts(monkeypatch):
    import attacks.cms_attacker as mod

    def _always_fail(url, **kw):
        raise mod.requests.RequestException("target caido")

    monkeypatch.setattr(mod.requests, "get", _always_fail)
    monkeypatch.setattr(mod.time, "sleep", lambda *_: None)
    a = mod.CMSAttacker("http://localhost:5000")
    hc = a.health_check()
    assert hc["alive"] is False
    assert len(hc["errors"]) == a.HEALTH_ATTEMPTS


# ---------------------------------------------------------------
# Un hallazgo sale de una respuesta real, o no sale
# ---------------------------------------------------------------
# La regla del proyecto -cada hallazgo viene de una peticion que se
# lanzo y de una respuesta que volvio- estaba garantizada solo por
# como estan escritos los 12 vectores: todos comprueban
# `if r is None: continue` antes de concluir. Es una garantia por
# CONVENCION, y una convencion no la comprueba nadie: un vector nuevo
# que concluya de un valor por defecto, de una excepcion tragada o de
# una constante entraria al informe como hallazgo legitimo.
#
# `_ok()` lo convierte en invariante. Estos tests la fijan.
def _atacante():
    return CMSAttacker("http://127.0.0.1:5999", target_file="cms/app.py")


def test_no_hay_hallazgo_sin_respuesta_del_objetivo():
    a = _atacante()
    a._start_clock()                 # 0 respuestas recibidas
    r = a._ok("sql", "http://127.0.0.1:5999/login", "payload",
              "snippet", "deberia descartarse")
    assert r.success is False
    assert "sin respuesta" in r.error


def test_con_una_respuesta_recibida_el_hallazgo_sale():
    """El control: la invariante no puede tragarse hallazgos reales."""
    a = _atacante()
    a._start_clock()
    a._resp_count = 1                # como si hubiera vuelto una
    r = a._ok("sql", "http://127.0.0.1:5999/login", "payload",
              "snippet", "hallazgo legitimo")
    assert r.success is True
    assert r.key == "sql"


def test_los_intentos_no_cuentan_como_respuestas():
    """`_req_count` se incrementa ANTES de salir a la red y sigue
    contando aunque la peticion reviente. Si la invariante mirara ese
    contador, un objetivo caido daria hallazgos: cada intento fallido
    lo subiria igual."""
    a = _atacante()
    a._start_clock()
    # El puerto 5999 no escucha: los intentos suben, las respuestas no.
    a._get("http://127.0.0.1:5999/nada")
    a._post("http://127.0.0.1:5999/nada", data={})
    assert a._req_count == 2
    assert a._resp_count == 0
    assert a._ok("sql", "u", "p", "s", "d").success is False


def test_el_reloj_reinicia_las_respuestas_entre_ataques():
    """Cada vector llama a `_start_clock()` al entrar. Si el contador
    no se reiniciara, la respuesta de un ataque anterior dejaria pasar
    al siguiente sin que este hubiera tocado el objetivo."""
    a = _atacante()
    a._start_clock()
    a._resp_count = 5
    a._start_clock()
    assert a._resp_count == 0
