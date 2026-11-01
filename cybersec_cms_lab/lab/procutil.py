"""Arranque y parada de los targets Flask del laboratorio.

Los targets corren con `debug=True`, asi que Flask levanta un proceso
hijo (el reloader) que es el que realmente escucha en el puerto.
`proc.terminate()` mata solo al padre: el hijo sobrevive con el puerto
tomado. Como los e2e y el arnes de validacion hacen skip cuando el
puerto ya esta ocupado, eso dejaba corridas "verdes" que en realidad no
habian verificado nada. Por eso todo pasa por `kill_process_tree`.

Vive en `lab/` y no en `tests/` porque lo usan los dos:
`lab.validation` para medir y `tests/_procutil.py` para los e2e.
"""
from __future__ import annotations

import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Optional, Sequence


def port_open(port: int, host: str = "127.0.0.1",
              timeout: float = 0.4) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except (OSError, socket.timeout):
        return False


def wait_port(port: int, total: float = 25.0,
              host: str = "127.0.0.1") -> bool:
    """Espera a que el puerto acepte conexiones. True si llego a tiempo."""
    t0 = time.time()
    while time.time() - t0 < total:
        if port_open(port, host):
            return True
        time.sleep(0.25)
    return False


def wait_port_closed(port: int, total: float = 10.0,
                     host: str = "127.0.0.1") -> bool:
    """Espera a que el puerto DEJE de aceptar conexiones.

    `kill_process_tree` devuelve cuando el proceso padre ha terminado,
    pero el puerto —y los archivos que ese arbol tenia abiertos— pueden
    tardar un instante mas en liberarse. Quien mata un target y acto
    seguido borra su base de datos esta compitiendo con esa ventana: en
    Windows el `unlink` falla con `PermissionError` (WinError 32) y, si
    alguien se lo traga, la base de la fase anterior sobrevive.

    Medido: omitir la limpieza de la fase B reproduce exactamente el
    fallo intermitente de `xss_stored` — el comentario con el payload
    sigue guardado EN CRUDO de la fase vulnerable, asi que el vector
    acierta aunque el parche este puesto. Mitigacion 91,7 % en vez de
    100 %, un solo escenario, con `parche_aplicado=True`.

    Que el puerto este cerrado no garantiza que todo handle se haya
    soltado, asi que no sustituye al borrado con reintento: lo hace
    innecesario en el caso normal.
    """
    t0 = time.time()
    while time.time() - t0 < total:
        if not port_open(port, host, timeout=0.2):
            return True
        time.sleep(0.1)
    return not port_open(port, host, timeout=0.2)


def free_port(preferred: int = 0) -> int:
    """Devuelve un puerto TCP libre, probando primero `preferred`.

    Se prueba contra 0.0.0.0, no contra 127.0.0.1, porque es la
    comprobacion CONSERVADORA: bindear 0.0.0.0 falla si alguien escucha
    en ese puerto por cualquier interfaz, mientras que bindear
    127.0.0.1 puede tener exito aunque otro proceso ya lo ocupe en otra
    y daria un falso "libre".

    (Los targets ahora bindean 127.0.0.1 — antes era 0.0.0.0, y de ahi
    venia la redaccion anterior de este docstring. La comprobacion
    sigue siendo valida, y por el mismo motivo: conviene que sobre-
    detecte la ocupacion antes que infra-detectarla.)
    """
    def _bindable(port: int) -> bool:
        sock = socket.socket()
        try:
            sock.bind(("0.0.0.0", port))
            return True
        except OSError:
            return False
        finally:
            sock.close()

    if preferred and _bindable(preferred):
        return preferred
    sock = socket.socket()
    try:
        sock.bind(("0.0.0.0", 0))
        return sock.getsockname()[1]
    finally:
        sock.close()


def kill_process_tree(proc, timeout: float = 5.0) -> None:
    """Mata el proceso y toda su descendencia. Idempotente."""
    if proc is None or proc.poll() is not None:
        return
    if sys.platform == "win32":
        subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       check=False)
    else:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            proc.terminate()
    try:
        proc.wait(timeout=timeout)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def spawn_target(argv: Sequence[str], cwd,
                 extra_env: Optional[dict] = None):
    """Lanza un target en su propio grupo de procesos, para poder matarlo
    entero despues con `kill_process_tree`."""
    env = {**os.environ, "PYTHONUNBUFFERED": "1",
           "PYTHONIOENCODING": "utf-8", "PYTHONUTF8": "1"}
    env.update(extra_env or {})
    kwargs = {}
    if sys.platform != "win32":
        kwargs["start_new_session"] = True
    return subprocess.Popen(list(argv), cwd=str(cwd),
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, env=env, **kwargs)


def force_port(src: str, default_port: int, port: int) -> str:
    """Reescribe el `app.run(..., port=N)` del source para usar `port`.

    Los targets fijan su puerto en el `__main__`. Para levantar una copia
    sin chocar con la instancia de desarrollo hay que reescribirlo.
    """
    if port == default_port:
        return src
    return (src.replace(f"port={default_port}", f"port={port}"))


def launch_source(path: Path, source: str, port: int,
                  default_port: int, cwd=None, total: float = 30.0):
    """Escribe `source` en `path` (forzando `port`) y lo levanta.

    Devuelve `(proc, ok)`. Si `ok` es False el puerto nunca abrio y el
    proceso ya fue terminado.
    """
    path.write_text(force_port(source, default_port, port),
                    encoding="utf-8")
    proc = spawn_target([sys.executable, str(path)], cwd or path.parent)
    if not wait_port(port, total=total):
        kill_process_tree(proc)
        return proc, False
    return proc, True
