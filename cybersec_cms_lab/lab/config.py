"""Configuracion y secretos del laboratorio, en un solo sitio.

`python-dotenv` llevaba tiempo en `requirements.txt` y `.env.example`
decia "copia este archivo a .env y completa los valores"... pero NADIE
llamaba a `load_dotenv()`. El resultado: la clave de Groq solo llegaba
al proceso si se exportaba a mano en el entorno o si se pegaba en la
barra lateral — y eso, en CADA arranque. De ahi que "la API no se
conectara sola".

Aqui vive esa carga, y una sola vez:

  · `load_env()` busca `.env` subiendo desde el paquete y lo carga sin
    pisar lo que ya este en el entorno. Una variable exportada a mano
    GANA sobre el archivo: es lo que espera cualquiera que lance el
    lab con `GROQ_API_KEY=... python start.py`.
  · Si `python-dotenv` no esta instalado hay un parser minimo. El
    laboratorio tiene que arrancar igual; la dependencia es una
    comodidad, no un requisito.
  · `save_groq_key()` persiste la clave en `.env` (que esta en
    `.gitignore`) conservando el resto del archivo. Solo se llama
    desde una accion EXPLICITA del usuario: escribir un secreto a
    disco es decision suya, no del programa.
  · `mask()` es la unica forma en que una clave sale por pantalla o a
    un log. Nunca se imprime entera.
"""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Dict, Optional, Tuple

# Raiz del paquete (cybersec_cms_lab/) y del repositorio.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
REPO_ROOT = PROJECT_ROOT.parent

# Donde se busca el .env, en orden. El primero que exista gana; si no
# hay ninguno, `env_path()` devuelve el preferido para crearlo.
_CANDIDATES: Tuple[Path, ...] = (
    PROJECT_ROOT / ".env",
    REPO_ROOT / ".env",
)

GROQ_KEY_VAR = "GROQ_API_KEY"

# Formato de clave de Groq. La validacion de forma es barata y evita
# una llamada de red condenada al fallo, pero NO sustituye a la
# comprobacion real: una clave con forma correcta puede estar revocada.
GROQ_KEY_RE = re.compile(r"^gsk_[A-Za-z0-9]{40,}$")

_LINEA_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")

_estado: Dict[str, object] = {"cargado": False, "path": None, "vars": 0}


def env_path() -> Path:
    """Ruta del `.env` en uso, o la preferida si aun no existe."""
    for c in _CANDIDATES:
        if c.is_file():
            return c
    return _CANDIDATES[0]


def _parse(texto: str) -> Dict[str, str]:
    """Parser minimo de .env, por si falta python-dotenv."""
    out: Dict[str, str] = {}
    for linea in texto.splitlines():
        if not linea.strip() or linea.lstrip().startswith("#"):
            continue
        m = _LINEA_RE.match(linea)
        if not m:
            continue
        clave, valor = m.group(1), m.group(2).strip()
        # Comentario al final de la linea, solo si el valor no va entre
        # comillas: `KEY=valor  # nota`.
        if valor[:1] not in ("'", '"') and " #" in valor:
            valor = valor.split(" #", 1)[0].strip()
        if len(valor) >= 2 and valor[0] == valor[-1] and valor[0] in "'\"":
            valor = valor[1:-1]
        out[clave] = valor
    return out


# Nombre del producto, en UN solo sitio. Estaba repetido en diez
# archivos -- informes, reglas Sigma, cabeceras de PDF, plantillas-- y
# tres pruebas lo afirmaban literal, asi que renombrarlo obligaba a
# cazarlo a mano y cualquier olvido quedaba como marca vieja en un
# informe. Es la misma regla que el criterio en un solo sitio.
PRODUCTO = "Kirby IA Cibersecurity"


def load_env(force: bool = False) -> Dict[str, object]:
    """Carga el `.env` al entorno del proceso. Idempotente.

    No pisa variables ya presentes: quien exporta a mano manda. Devuelve
    un resumen con la ruta usada y cuantas variables se cargaron, para
    que el arranque pueda decirlo en voz alta.
    """
    if _estado["cargado"] and not force:
        return dict(_estado)

    ruta = env_path()
    cargadas = 0
    if ruta.is_file():
        datos: Dict[str, str] = {}
        try:
            from dotenv import dotenv_values
            datos = {k: v for k, v in dotenv_values(ruta).items()
                     if v is not None}
        except ImportError:
            try:
                datos = _parse(ruta.read_text(encoding="utf-8"))
            except OSError:
                datos = {}
        except Exception:
            datos = {}
        for k, v in datos.items():
            if k not in os.environ or not os.environ.get(k):
                os.environ[k] = v
                cargadas += 1

    _estado.update({"cargado": True, "path": str(ruta) if ruta.is_file()
                    else "", "vars": cargadas})
    return dict(_estado)


def groq_api_key(reload: bool = False) -> str:
    """Clave de Groq: del entorno, y si no, del `.env`."""
    load_env(force=reload)
    return (os.environ.get(GROQ_KEY_VAR) or "").strip()


def has_groq_key() -> bool:
    return bool(groq_api_key())


def is_valid_groq_key(key: str) -> bool:
    """Forma correcta. No dice nada de si la clave sigue viva."""
    return bool(key and GROQ_KEY_RE.match(key.strip()))


def mask(key: Optional[str]) -> str:
    """Representacion segura de una clave, para pantalla y logs.

    Muestra el prefijo —que identifica al proveedor— y los cuatro
    ultimos caracteres, suficiente para distinguir dos claves sin
    revelar ninguna.
    """
    k = (key or "").strip()
    if not k:
        return "(sin clave)"
    if len(k) <= 12:
        return k[:3] + "..."
    return f"{k[:7]}...{k[-4:]}"


def set_groq_key(key: str) -> None:
    """Pone la clave en el entorno del proceso (sin tocar disco)."""
    limpia = (key or "").strip()
    if limpia:
        os.environ[GROQ_KEY_VAR] = limpia
    else:
        os.environ.pop(GROQ_KEY_VAR, None)


def save_groq_key(key: str, path: Optional[Path] = None) -> Path:
    """Guarda la clave en `.env`, conservando el resto del archivo.

    Solo debe llamarse desde una accion explicita del usuario. El
    archivo esta en `.gitignore`, asi que no puede acabar en un commit
    por accidente.
    """
    limpia = (key or "").strip()
    if not limpia:
        raise ValueError("clave vacia")
    destino = Path(path) if path else env_path()
    # Nunca escribir fuera del proyecto.
    destino = destino.resolve()
    if not (str(destino).startswith(str(PROJECT_ROOT))
            or str(destino).startswith(str(REPO_ROOT))):
        raise ValueError(f"ruta fuera del proyecto: {destino}")

    lineas = []
    if destino.is_file():
        try:
            lineas = destino.read_text(encoding="utf-8").splitlines()
        except OSError:
            lineas = []

    nueva = f"{GROQ_KEY_VAR}={limpia}"
    reemplazada = False
    for i, linea in enumerate(lineas):
        m = _LINEA_RE.match(linea)
        if m and m.group(1) == GROQ_KEY_VAR:
            lineas[i] = nueva
            reemplazada = True
            break
    if not reemplazada:
        if lineas and lineas[-1].strip():
            lineas.append("")
        lineas.append("# Clave de Groq (guardada desde el dashboard).")
        lineas.append(nueva)

    destino.parent.mkdir(parents=True, exist_ok=True)
    destino.write_text("\n".join(lineas) + "\n", encoding="utf-8")
    try:
        os.chmod(destino, 0o600)      # no-op practico en Windows
    except OSError:
        pass
    set_groq_key(limpia)
    _estado.update({"cargado": True, "path": str(destino)})
    return destino


def summary() -> Dict[str, object]:
    """Estado de la configuracion, sin revelar secretos."""
    load_env()
    ruta = env_path()
    key = groq_api_key()
    return {
        "env_file": str(ruta) if ruta.is_file() else "",
        "env_exists": ruta.is_file(),
        "groq_key": mask(key),
        "groq_key_present": bool(key),
        "groq_key_valid_format": is_valid_groq_key(key),
        "vars_loaded": _estado.get("vars", 0),
    }
