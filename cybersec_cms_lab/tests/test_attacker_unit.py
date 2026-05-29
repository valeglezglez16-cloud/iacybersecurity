"""Tests unitarios del motor de ataques."""
from attacks.cms_attacker import CMSAttacker, AttackResult, VULN_CATALOG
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
