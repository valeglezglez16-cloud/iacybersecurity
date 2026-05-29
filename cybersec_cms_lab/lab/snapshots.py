"""Snapshots inmutables del codigo vulnerable.

Guarda una copia de referencia (`<archivo>.pristine`) del estado
vulnerable de cms/app.py y tienda_kirby/app.py. El boton "Reset lab"
restaura desde aqui para volver a poder atacar tras parchear.

El .pristine se crea UNA sola vez (cuando el codigo aun esta vulnerable)
y nunca se sobreescribe, para que un parche aplicado no contamine la
referencia.
"""
from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from typing import Dict

_BASE = Path(__file__).resolve().parent.parent          # cybersec_cms_lab/
_PROJECT = _BASE.parent                                  # repo root

TARGETS: Dict[str, Path] = {
    "cms":   _BASE / "cms" / "app.py",
    "kirby": _PROJECT / "tienda_kirby" / "app.py",
}


def _pristine_path(target: str) -> Path:
    src = TARGETS[target]
    return src.with_suffix(src.suffix + ".pristine")


def ensure_pristine(target: str) -> Path:
    """Crea el .pristine si no existe. Devuelve su path.

    OJO: solo llamar cuando el codigo esta en estado vulnerable.
    """
    src = TARGETS[target]
    dst = _pristine_path(target)
    if not dst.exists() and src.exists():
        shutil.copy2(src, dst)
    return dst


def ensure_all() -> Dict[str, bool]:
    out = {}
    for t in TARGETS:
        try:
            p = ensure_pristine(t)
            out[t] = p.exists()
        except Exception:
            out[t] = False
    return out


def has_pristine(target: str) -> bool:
    return _pristine_path(target).exists()


def _sha(path: Path) -> str:
    if not path.exists():
        return ""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def is_patched(target: str) -> bool:
    """True si el archivo vivo difiere del pristine (hay parches aplicados)."""
    src = TARGETS[target]
    pri = _pristine_path(target)
    if not pri.exists() or not src.exists():
        return False
    return _sha(src) != _sha(pri)


def restore(target: str) -> bool:
    """Restaura el archivo vivo desde el .pristine (vuelve a vulnerable).

    Tocar el archivo dispara el auto-reloader de Flask (debug=True), asi
    el proceso recarga el codigo vulnerable sin reiniciar a mano.
    """
    src = TARGETS[target]
    pri = _pristine_path(target)
    if not pri.exists():
        return False
    shutil.copy2(pri, src)
    return True


def restore_all() -> Dict[str, bool]:
    return {t: restore(t) for t in TARGETS if has_pristine(t)}


# Al importar el modulo, asegurar los pristine si el codigo esta vulnerable.
# (Idempotente: no sobreescribe si ya existen.)
try:
    ensure_all()
except Exception:
    pass
