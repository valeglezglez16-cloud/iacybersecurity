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
