"""Carga lazy del CSS del dashboard desde theme.css."""
from pathlib import Path

_CSS_FILE = Path(__file__).resolve().parent / "theme.css"


def _load() -> str:
    if _CSS_FILE.exists():
        return f"<style>\n{_CSS_FILE.read_text(encoding='utf-8')}\n</style>"
    return "<style></style>"


CSS = _load()
