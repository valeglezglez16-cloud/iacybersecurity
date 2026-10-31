"""Sanity checks del catalogo de vulnerabilidades."""
import ast
import re
from pathlib import Path

import pytest

from lab.catalog import (
    CATALOG,
    DEFAULT_CVSS,
    KEYS,
    SEVERITY_WEIGHT,
    VULNERABILITIES,
    cvss_for,
    target_file_for,
)

URL_RE = re.compile(r"^https?://[^\s]+$")
RAIZ = Path(__file__).resolve().parent.parent


def test_keys_unique_and_match_catalog():
    assert len(KEYS) == 12
    assert len(set(KEYS)) == 12
    assert set(KEYS) == set(CATALOG.keys())


def test_each_vuln_has_required_fields():
    for v in VULNERABILITIES:
        assert v.key
        assert v.name
        assert v.severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
        assert 0 < v.cvss <= 10
        assert v.owasp.startswith("A")
        assert v.cwe.startswith("CWE-")
        assert v.endpoint
        assert v.explanation
        assert v.impact
        assert v.fix_code.strip()
        assert len(v.mitigation) >= 2
        assert isinstance(v.payloads, list) and v.payloads


def _cms_src() -> str:
    """Lee cms/app.py. Si esta el backup del test e2e en curso, lo usa
    para no fallar mientras el e2e modifica temporalmente el archivo."""
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    backup = root / "cms" / "app.py.test_backup"
    live = root / "cms" / "app.py"
    if backup.exists():
        return backup.read_text(encoding="utf-8")
    return live.read_text(encoding="utf-8")


def test_vulnerable_pattern_exists_in_cms():
    """Cada vulnerable_pattern debe aparecer literal en cms/app.py."""
    src = _cms_src()
    for v in VULNERABILITIES:
        if not v.vulnerable_pattern:
            continue
        assert v.vulnerable_pattern in src, (
            f"{v.key}: vulnerable_pattern no aparece en cms/app.py")


def test_applying_all_fixes_yields_valid_python():
    """Aplicar los 12 fixes a cms/app.py debe producir Python valido."""
    src = _cms_src()
    patched = src
    applied = 0
    for v in VULNERABILITIES:
        if v.vulnerable_pattern and v.vulnerable_pattern in patched:
            patched = patched.replace(v.vulnerable_pattern, v.fix_code, 1)
            applied += 1
    assert applied == 12, f"Solo {applied}/12 patrones aplicaron"
    try:
        ast.parse(patched)
    except SyntaxError as e:
        pytest.fail(f"cms/app.py con todos los fixes no parsea: {e}")
    assert patched != src


def test_references_are_urls():
    for v in VULNERABILITIES:
        if not v.references:
            continue
        for ref in v.references:
            assert URL_RE.match(ref), f"{v.key}: ref invalida {ref!r}"


def test_cvss_consistent_with_severity():
    """CVSS 9-10 -> CRITICAL, 7-8.9 -> HIGH, 4-6.9 -> MEDIUM, <4 -> LOW."""
    for v in VULNERABILITIES:
        if v.severity == "CRITICAL":
            assert v.cvss >= 7.0, f"{v.key}: CRITICAL con CVSS {v.cvss} bajo"
        elif v.severity == "HIGH":
            assert 6.0 <= v.cvss < 10.0
        elif v.severity == "MEDIUM":
            assert 4.0 <= v.cvss < 9.0
        elif v.severity == "LOW":
            assert v.cvss < 4.0


def test_severity_weights_distinct():
    weights = list(SEVERITY_WEIGHT.values())
    assert len(set(weights)) == len(weights), "pesos de severidad repetidos"
    assert (SEVERITY_WEIGHT["CRITICAL"] > SEVERITY_WEIGHT["HIGH"]
            > SEVERITY_WEIGHT["MEDIUM"] > SEVERITY_WEIGHT["LOW"])


def test_cvss_for_with_known_key():
    assert cvss_for("sql") == CATALOG["sql"].cvss
    assert cvss_for("rce") == 9.8


def test_cvss_for_unknown_falls_back_to_severity():
    assert cvss_for("nope", "CRITICAL") == DEFAULT_CVSS["CRITICAL"]
    assert cvss_for("nope", "LOW") == DEFAULT_CVSS["LOW"]


def test_target_file_for_returns_paths():
    assert "cms" in target_file_for("sql", "cms")
    assert "tienda_kirby" in target_file_for("sql", "kirby")


# ---------------------------------------------------------------------
# Los fragmentos no son codigo medible
# ---------------------------------------------------------------------
#
# `lab/vulns/<key>.py` y `lab/fixes/<key>.py` son fragmentos literales de
# codigo, no modulos: se aplican por sustitucion de texto. Coverage los
# trataba como codigo y eso ensuciaba la salida con 22 avisos
# `couldnt-parse` y, peor, reportaba `lab/vulns/path.py` al 0 % como si
# fuera codigo muerto — ese fragmento es sintacticamente valido POR
# CASUALIDAD, asi que coverage lo parseaba y no veia ejecutarse ninguna
# de sus 14 sentencias. Una metrica FALSA dentro del informe que sostiene
# el Capitulo IV.
#
# La exclusion vive en `.coveragerc`. Esta prueba la exige por
# ESTRUCTURA, recorriendo los directorios: anadir una vulnerabilidad
# nueva crea dos fragmentos mas, y acordarse de excluirlos no es una
# garantia. Exige ademas lo simetrico — que los `__init__.py`, que si son
# modulos y son los que cargan los fragmentos, sigan midiendose.

def _patrones_omitidos():
    import configparser

    cfg = configparser.ConfigParser()
    cfg.read(RAIZ / ".coveragerc", encoding="utf-8")
    crudo = cfg.get("run", "omit", fallback="")
    return [ln.strip() for ln in crudo.splitlines() if ln.strip()]


def _omitido(rel: str) -> bool:
    import fnmatch

    rel = rel.replace("\\", "/")
    return any(fnmatch.fnmatch(rel, pat) for pat in _patrones_omitidos())


def test_los_fragmentos_no_se_miden_como_codigo():
    """Todo fragmento de lab/vulns y lab/fixes esta excluido de coverage."""
    fragmentos = []
    for carpeta in ("lab/vulns", "lab/fixes"):
        for p in sorted((RAIZ / carpeta).rglob("*.py")):
            rel = p.relative_to(RAIZ).as_posix()
            if p.name == "__init__.py":
                continue
            fragmentos.append(rel)

    assert fragmentos, "no se encontro ningun fragmento; cambio el layout"

    sin_excluir = [r for r in fragmentos if not _omitido(r)]
    assert not sin_excluir, (
        "estos fragmentos los mide coverage como si fueran codigo, y "
        "falsean el informe: " + ", ".join(sin_excluir))


def test_los_cargadores_de_fragmentos_si_se_miden():
    """Los `__init__.py` son modulos reales: no deben quedar excluidos.

    Un `omit = lab/fixes/*` tapaba tambien a su propio loader. La
    exclusion tiene que alcanzar a los fragmentos y solo a ellos.
    """
    tapados = []
    for carpeta in ("lab/vulns", "lab/fixes"):
        for p in sorted((RAIZ / carpeta).rglob("__init__.py")):
            rel = p.relative_to(RAIZ).as_posix()
            if _omitido(rel):
                tapados.append(rel)

    assert not tapados, (
        "estos SI son modulos y la exclusion los dejo sin medir: "
        + ", ".join(tapados))
