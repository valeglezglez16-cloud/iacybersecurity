"""Tests del aplicador de parches."""
import textwrap
from pathlib import Path

from ai_patcher.gpt_analyzer import GPTSecurityAnalyzer


def _write(tmp_path, content):
    f = tmp_path / "target.py"
    f.write_text(content, encoding="utf-8")
    return str(f)


def test_apply_patch_literal(tmp_path):
    src = "def foo():\n    a = 1\n    b = 2\n    return a+b\n"
    path = _write(tmp_path, src)
    a = GPTSecurityAnalyzer(api_key="")
    ok = a.apply_patch(path,
                       vulnerable_code=textwrap.dedent("""\
                           a = 1
                           b = 2"""),
                       fixed_code=textwrap.dedent("""\
                           a = 10
                           b = 20"""))
    # Note: apply_patch hace match con leading-whitespace tolerante
    # pero el match literal exacto no incluye indent. Por eso forzamos
    # via match normalizado (segunda fase del algoritmo).
    assert ok
    content = Path(path).read_text(encoding="utf-8")
    assert "a = 10" in content
    assert "b = 20" in content
    backups = list(Path(tmp_path).glob("target.py.backup.*"))
    assert len(backups) == 1


def test_apply_patch_normalized(tmp_path):
    src = "def foo():\n    a = 1\n    b = 2\n    return a+b\n"
    path = _write(tmp_path, src)
    a = GPTSecurityAnalyzer(api_key="")
    ok = a.apply_patch(path,
                       vulnerable_code="a = 1\n    b = 2",
                       fixed_code="a = 10\nb = 20")
    assert ok
    content = Path(path).read_text(encoding="utf-8")
    assert "a = 10" in content


def test_apply_patch_fails_when_no_match(tmp_path):
    src = "x = 1\ny = 2\n"
    path = _write(tmp_path, src)
    a = GPTSecurityAnalyzer(api_key="")
    ok = a.apply_patch(path,
                       vulnerable_code="totalmente diferente codigo aqui ZZZ",
                       fixed_code="reemplazo = 1")
    assert not ok
    assert Path(path).read_text(encoding="utf-8") == src


def test_apply_patch_rejects_invalid_python(tmp_path):
    """Si el fix no compila, no se escribe."""
    src = "x = 1\n"
    path = _write(tmp_path, src)
    a = GPTSecurityAnalyzer(api_key="")
    ok = a.apply_patch(path,
                       vulnerable_code="x = 1",
                       fixed_code="def broken(:")
    assert not ok
    assert Path(path).read_text(encoding="utf-8") == src


def test_apply_patch_respects_project_root(tmp_path):
    """Si project_root se da, no permite escribir fuera."""
    src = "x = 1\n"
    outside = tmp_path / "outside.py"
    outside.write_text(src, encoding="utf-8")

    project_root = tmp_path / "project"
    project_root.mkdir()
    (project_root / "ok.py").write_text(src, encoding="utf-8")

    a = GPTSecurityAnalyzer(api_key="")
    # Path fuera del project_root debe fallar
    ok = a.apply_patch(str(outside),
                       vulnerable_code="x = 1",
                       fixed_code="x = 2",
                       project_root=str(project_root))
    assert not ok
    # Path dentro funciona
    ok = a.apply_patch(str(project_root / "ok.py"),
                       vulnerable_code="x = 1",
                       fixed_code="x = 2",
                       project_root=str(project_root))
    assert ok


def test_apply_patch_creates_backup(tmp_path):
    src = "x = 1\n"
    path = _write(tmp_path, src)
    a = GPTSecurityAnalyzer(api_key="")
    a.apply_patch(path, "no encuentra esto", "tampoco_match = 1")
    assert list(Path(tmp_path).glob("target.py.backup.*"))
