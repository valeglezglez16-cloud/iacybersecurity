"""Todo import de terceros tiene que estar cubierto por requirements.txt.

`cryptography` estuvo importado y sin declarar. Aqui no se notaba porque
lo arrastran paquetes ajenos al proyecto (paramiko, scapy) y porque
dnspython lo ofrece como extra; en una instalacion limpia faltaba y
`domain_recon._leer_clave_y_firma()` devolvia "no medido" para todo
certificado real, dejando de detectar clave debil y firma SHA-1/MD5.

Lo importante de ese fallo es por donde se colo: **las tres matrices
seguian en verde**. La de dominio llama a esa funcion cero veces, porque
las zonas de control inyectan `key_type`, `key_bits` y `sig_algo` ya
resueltos — mide el criterio, no el lector que en la realidad lo
alimenta. Una dependencia que falta no la ve ninguna matriz, asi que
hace falta una comprobacion de otra naturaleza.

Cubierto significa una de dos cosas, y las dos valen:
  - declarado en requirements.txt; o
  - dependencia OBLIGATORIA de algo declarado (no un extra). Es el caso
    de `itsdangerous` via flask y de `urllib3` via requests: pip los
    instala siempre, asi que exigir que se declaren seria ruido.
Un extra NO cuenta: `dnspython[dnssec]` no se instala con
`dnspython>=2.6`, que es justo como se escapo `cryptography`.
"""
from __future__ import annotations

import ast
import importlib.metadata as md
import sys
from pathlib import Path

import pytest

RAIZ = Path(__file__).resolve().parent.parent

# `lab/vulns` y `lab/fixes` son fragmentos, no modulos.
EXCLUIR = ("lab/vulns/", "lab/fixes/", "__pycache__/", ".venv/", "logs/",
           "reports/", "build/", "dist/")

PROPIOS = {"lab", "attacks", "ai_patcher", "dashboard", "cms",
           "tienda_kirby", "tests"}

# El nombre que se importa no siempre es el del paquete en PyPI.
ALIAS = {
    "bs4": "beautifulsoup4",
    "dns": "dnspython",
    "dotenv": "python-dotenv",
    "magic": "python-magic",
    "yaml": "pyyaml",
    "PIL": "pillow",
    "fitz": "pymupdf",
}


def _norm(nombre: str) -> str:
    return nombre.strip().lower().replace("_", "-")


def _imports_de_terceros() -> dict:
    """{paquete_pypi: [archivos que lo importan]}"""
    stdlib = set(sys.stdlib_module_names)
    out: dict = {}
    for p in sorted(RAIZ.rglob("*.py")):
        rel = p.relative_to(RAIZ).as_posix()
        if any(x in rel + "/" for x in EXCLUIR):
            continue
        try:
            arbol = ast.parse(p.read_text(encoding="utf-8"))
        except (SyntaxError, UnicodeDecodeError):
            continue
        for n in ast.walk(arbol):
            if isinstance(n, ast.Import):
                raices = [a.name.split(".")[0] for a in n.names]
            elif isinstance(n, ast.ImportFrom) and n.level == 0 and n.module:
                raices = [n.module.split(".")[0]]
            else:
                continue
            for r in raices:
                if r in stdlib or r in PROPIOS:
                    continue
                out.setdefault(_norm(ALIAS.get(r, r)), set()).add(rel)
    return {k: sorted(v) for k, v in out.items()}


def _declarados() -> set:
    req = RAIZ / "requirements.txt"
    assert req.exists(), "no hay requirements.txt"
    fuera = set()
    for linea in req.read_text(encoding="utf-8").splitlines():
        linea = linea.split("#")[0].split(";")[0].strip()
        if not linea:
            continue
        nombre = linea.split("[")[0]
        for sep in ("==", ">=", "<=", "~=", "!=", ">", "<"):
            nombre = nombre.split(sep)[0]
        fuera.add(_norm(nombre))
    return fuera


def _cierre_obligatorio(semilla: set) -> set:
    """Semilla + sus dependencias obligatorias, recursivamente.

    Se SALTAN los extras: un `requires` con marcador `extra == "..."`
    solo se instala si se pide el extra, y confundirlos fue el fallo
    original.
    """
    visto, pendiente = set(), list(semilla)
    while pendiente:
        actual = pendiente.pop()
        if actual in visto:
            continue
        visto.add(actual)
        try:
            dist = md.distribution(actual)
        except md.PackageNotFoundError:
            continue
        for bruto in (dist.requires or []):
            if "extra ==" in bruto:
                continue
            base = bruto.split(";")[0].strip()
            for sep in ("==", ">=", "<=", "~=", "!=", ">", "<", "[", " ",
                        "("):
                base = base.split(sep)[0]
            base = _norm(base)
            if base and base not in visto:
                pendiente.append(base)
    return visto


def test_todo_import_de_terceros_esta_cubierto():
    usados = _imports_de_terceros()
    assert usados, "no se detecto ningun import externo; cambio el layout"

    cubiertos = _cierre_obligatorio(_declarados())

    sin_cubrir = {k: v for k, v in usados.items() if k not in cubiertos}
    detalle = "\n".join(
        f"    {pkg}  <-  {', '.join(donde[:3])}"
        for pkg, donde in sorted(sin_cubrir.items()))
    assert not sin_cubrir, (
        "estos paquetes se importan y no los instala requirements.txt "
        "(ni directamente ni como dependencia obligatoria de algo "
        f"declarado). En esta maquina estan por casualidad:\n{detalle}")


def test_cryptography_sigue_declarado():
    """Regresion del fallo concreto, por si el cierre de deps cambia.

    `cryptography` tiene que estar DECLARADO, no cubierto por herencia:
    el unico que lo ofrecia era `dnspython` y solo como extra.
    """
    assert "cryptography" in _declarados(), (
        "requirements.txt dejo de declarar cryptography; sin ella "
        "`_leer_clave_y_firma()` devuelve 'no medido' para todo "
        "certificado real y se pierden los criterios de clave debil y "
        "firma SHA-1/MD5, sin que ninguna matriz lo note")


# ---------------------------------------------------------------------
# Lo que importan los FIXES tambien cuenta
# ---------------------------------------------------------------------
#
# `lab/fixes/` esta excluido del escaneo de arriba porque son fragmentos
# de texto, no modulos — y ese fue justo el punto ciego: el fix de XSS
# almacenado intentaba `import bleach`, que no estaba declarado. No
# fallaba, porque tenia `except ImportError` y caia a `html.escape`.
# Resultado: la rama que el comentario presentaba como la buena NO se
# ejecutaba nunca, aqui ni en ninguna parte, y si alguien instalaba
# bleach el fix cambiaba de comportamiento solo (bleach con strip=True
# BORRA el marcado; escape lo convierte en texto).
#
# Un parche cuyo resultado depende de lo que haya instalado en la
# maquina no se puede medir, y el arnes lo habria dado por bueno en
# los dos casos. Se comprueba sobre el codigo YA PARCHEADO, que es lo
# que de verdad se ejecuta.

def _imports_del_target_parcheado(target: str) -> set:
    import ast as _ast

    from lab.catalog import KEYS, patch_for
    from lab.snapshots import resolve_target_path

    src = resolve_target_path(target).read_text(encoding="utf-8")
    for k in KEYS:
        pat, fix = patch_for(k, target)
        if pat and pat in src:
            src = src.replace(pat, fix, 1)

    arbol = _ast.parse(src)
    fuera = set()
    for n in _ast.walk(arbol):
        if isinstance(n, _ast.Import):
            fuera.update(a.name.split(".")[0] for a in n.names)
        elif isinstance(n, _ast.ImportFrom) and n.level == 0 and n.module:
            fuera.add(n.module.split(".")[0])
    return fuera


@pytest.mark.parametrize("target", ["cms", "kirby"])
def test_el_target_parcheado_no_importa_nada_sin_declarar(target):
    stdlib = set(sys.stdlib_module_names)
    cubiertos = _cierre_obligatorio(_declarados())

    sin_cubrir = sorted(
        m for m in _imports_del_target_parcheado(target)
        if m not in stdlib
        and _norm(ALIAS.get(m, m)) not in cubiertos
        and m not in PROPIOS
    )
    assert not sin_cubrir, (
        f"el {target} YA PARCHEADO importa {sin_cubrir}, que "
        f"requirements.txt no instala. Si el fix lo envuelve en "
        f"try/except el parche se degrada en silencio y el arnes lo da "
        f"por bueno igual")


@pytest.mark.parametrize("target", ["cms", "kirby"])
def test_ningun_fix_depende_de_bleach(target):
    """Regresion del caso concreto, y de su forma.

    No basta con que bleach este o no: el problema era la BIFURCACION.
    Un fix con dos caminos segun lo instalado produce dos
    comportamientos distintos y solo se mide uno.
    """
    assert "bleach" not in _imports_del_target_parcheado(target), (
        "volvio el import de bleach al fix de XSS almacenado; o se "
        "declara en requirements.txt o se quita, pero no puede quedar "
        "en un try/except que decide el comportamiento del parche")
