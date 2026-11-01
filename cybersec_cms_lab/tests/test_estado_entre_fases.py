"""La base de la fase A no puede sobrevivir a la fase B.

El fallo que originó este archivo: `xss_stored` salió sin mitigar en
una de tres repeticiones contra el CMS, y la mitigación del Capítulo IV
bajó de 100 % a 98,6 %. No reprodujo en ~18 repeticiones, así que no se
podía diagnosticar mirándolo correr.

Se demostró construyendo la condición en vez de esperándola: omitiendo
la limpieza previa a la fase B, el fallo sale EXACTO — un solo
escenario, `xss_stored`, con `parche_aplicado=True`, payload
`<script>alert('XSS-stored-1')</script>` y mitigación 91,7 %.

El mecanismo es que el fix de XSS almacenado sanea en la ENTRADA.
Escapar lo que entra no limpia las filas que ya estaban: el comentario
que la fase A guardó EN CRUDO se sigue sirviendo, la plantilla lo pinta
con `|safe` y el vector acierta aunque el parche esté puesto. Eso no es
un parche que falla, es una medición tomada sobre estado sucio — y
darla por buena es peor que no tenerla.

Por qué fallaba el borrado: en Windows el árbol de procesos del target
puede tardar un instante en soltar el SQLite después de morir, y el
`unlink` lanza `PermissionError` (WinError 32). Estaba envuelto en un
`except OSError: pass`.

Tres defensas, y cada una cubre un hueco de la anterior:
  1. esperar a que el puerto se cierre antes de limpiar (quita la
     carrera en el caso normal);
  2. borrar con reintento (el puerto cerrado no garantiza que todo
     handle se haya soltado);
  3. LANZAR si al cabo no se pudo (una medición sobre estado sucio no
     es una medición).
"""
from __future__ import annotations

import ast
import inspect
import textwrap
import threading
import time

import pytest

from lab import procutil
from lab.validation import EstadoSucio, _borrar_con_reintento, _clean_state

# ------------------------------------------------ el borrado insiste

def test_borra_cuando_el_handle_se_suelta_tarde(tmp_path):
    """Es el caso real: el proceso murio y el archivo tarda un poco."""
    f = tmp_path / "kirby.db"
    f.write_bytes(b"datos de la fase A")

    fh = open(f, "rb")
    threading.Thread(
        target=lambda: (time.sleep(0.6), fh.close()), daemon=True).start()

    t0 = time.time()
    _borrar_con_reintento(f, total=5.0)
    assert not f.exists(), "no borro el archivo aunque se solto el handle"
    assert time.time() - t0 >= 0.5, (
        "borro al instante: el handle no llego a retenerlo y la prueba "
        "no esta ejerciendo lo que dice")


def test_lanza_si_nunca_puede_borrar(tmp_path):
    """Callarse aqui es lo que produjo la medicion falsa."""
    f = tmp_path / "kirby.db"
    f.write_bytes(b"datos de la fase A")

    fh = open(f, "rb")
    try:
        try:
            _borrar_con_reintento(f, total=1.0)
        except EstadoSucio as e:
            assert "no se pudo borrar" in str(e)
            return
        # En POSIX se puede desenlazar un archivo abierto, asi que ahi
        # el borrado funciona y no hay nada que reprochar.
        assert not f.exists(), (
            "no lanzo Y el archivo sigue ahi: ese es exactamente el "
            "fallo silencioso que se estaba arreglando")
    finally:
        fh.close()


def test_no_se_traga_los_errores_del_borrado():
    """Por estructura: `_clean_state` no puede volver a tener un
    `except OSError: pass`.

    La prueba de arriba usa un archivo suelto; esta vigila el codigo,
    porque el fallo original vivio ahi durante meses sin que ninguna
    matriz lo viera.

    Va por el AST, no por el texto: la primera version buscaba la
    palabra "pass" y casaba con el docstring que EXPLICA el
    `except OSError: pass` viejo. Es el mismo error que este proyecto
    documenta una y otra vez — tomar por codigo algo que es prosa.
    """
    for fn in (_clean_state, _borrar_con_reintento):
        arbol = ast.parse(textwrap.dedent(inspect.getsource(fn)))
        for nodo in ast.walk(arbol):
            if not isinstance(nodo, ast.ExceptHandler):
                continue
            solo_pass = all(isinstance(c, ast.Pass) for c in nodo.body)
            assert not solo_pass, (
                f"{fn.__name__} volvio a tener un `except ...: pass`; "
                f"un borrado que falla en silencio deja datos de la "
                f"fase anterior y la medicion deja de significar lo "
                f"que dice")


# ------------------------------------- se espera a que el puerto cierre

def test_wait_port_closed_existe_y_se_usa_antes_de_limpiar():
    """La espera tiene que estar ENTRE matar la fase A y limpiar.

    Si se limpia primero, se compite con el arbol de procesos que
    todavia puede tener la base abierta — que es la carrera original.
    """
    from lab import validation

    assert hasattr(procutil, "wait_port_closed")

    fuente = inspect.getsource(validation._run_one)
    i_kill = fuente.find("kill_process_tree")
    i_wait = fuente.find("wait_port_closed")
    i_clean = fuente.find("_clean_state(cfg)", i_kill if i_kill >= 0 else 0)

    assert i_wait > 0, (
        "`_run_one` ya no espera a que el puerto cierre tras matar la "
        "fase A")
    assert i_kill < i_wait < i_clean, (
        "el orden tiene que ser matar -> esperar el puerto -> limpiar; "
        f"se encontro kill={i_kill} wait={i_wait} clean={i_clean}")


def test_wait_port_closed_devuelve_true_con_puerto_libre():
    puerto = procutil.free_port(0)
    t0 = time.time()
    assert procutil.wait_port_closed(puerto, total=3.0) is True
    assert time.time() - t0 < 1.0, "no deberia esperar si ya esta cerrado"


def test_wait_port_closed_devuelve_false_si_sigue_abierto():
    """Un servidor que ACEPTA, no solo un socket en escucha.

    La primera version hacia `listen(1)` sin aceptar nunca: la sonda
    llena el backlog en tres o cuatro intentos, el siguiente connect es
    rechazado y `wait_port_closed` concluia —con razon— que el puerto
    ya no responde. La prueba medía su propio backlog, no la funcion.
    """
    import socket

    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)
    puerto = srv.getsockname()[1]
    parar = threading.Event()

    def aceptar():
        srv.settimeout(0.2)
        while not parar.is_set():
            try:
                cli, _ = srv.accept()
                cli.close()
            except OSError:
                pass

    hilo = threading.Thread(target=aceptar, daemon=True)
    hilo.start()
    try:
        assert procutil.wait_port_closed(puerto, total=0.8) is False, (
            "dijo que el puerto cerro y hay un servidor aceptando")
    finally:
        parar.set()
        hilo.join(timeout=2)
        srv.close()


# ------------------------------------------------- el fix es de entrada

def test_el_fix_de_xss_almacenado_sanea_la_entrada_no_la_salida():
    """Deja constancia de POR QUE hay que limpiar entre fases.

    No es un defecto del parche: escapar al guardar es correcto. Pero
    no limpia lo ya guardado, asi que una fila escrita antes del parche
    se sigue sirviendo. Si algun dia el fix pasara a escapar en la
    SALIDA, esta prueba falla y toca revisar si la limpieza entre fases
    sigue siendo necesaria.

    Se miran las SENTENCIAS, no el texto: la primera version buscaba
    `|safe` y casaba con el comentario del propio fix, que dice "la
    plantilla lo pinta con |safe". Prosa, no codigo.
    """
    from lab.catalog import patch_for

    for target in ("cms", "kirby"):
        _, fix = patch_for("xss_stored", target)
        codigo = "\n".join(
            ln for ln in textwrap.dedent(fix).splitlines()
            if not ln.lstrip().startswith("#"))

        assert "escape(" in codigo, (
            f"el fix de xss_stored en {target} ya no escapa la entrada")
        assert "|safe" not in codigo, (
            f"el fix de {target} toca la plantilla: si ahora escapa en "
            f"la salida, revisar si sigue haciendo falta limpiar entre "
            f"fases")


@pytest.mark.slow
def test_sin_limpiar_entre_fases_la_medicion_miente():
    """El experimento que demostro la causa, como prueba.

    Se omite la limpieza previa a la fase B y se exige que la medicion
    se ROMPA. Si no se rompiera, la limpieza no estaria protegiendo
    nada y las defensas de arriba sobrarian.
    """
    from lab import validation

    llamadas = {"n": 0}
    real = validation._clean_state

    def clean_salta_fase_b(cfg):
        llamadas["n"] += 1
        if llamadas["n"] % 3 == 2:      # la de antes de la fase B
            return
        return real(cfg)

    validation._clean_state = clean_salta_fase_b
    try:
        rep = validation.run_validation(targets=("cms",), reps=1,
                                        analyze=False)
    finally:
        validation._clean_state = real

    sin_cerrar = [s for r in rep.runs for s in r.scenarios
                  if s.mitigado_despues is False]
    claves = {s.key for s in sin_cerrar}

    assert "xss_stored" in claves, (
        "sin limpiar entre fases, xss_stored deberia salir sin mitigar "
        "porque el comentario en crudo de la fase A sigue en la base. "
        f"Salieron: {sorted(claves) or 'ninguno'}")

    caso = next(s for s in sin_cerrar if s.key == "xss_stored")
    assert caso.parche_aplicado is True, (
        "el parche SI se aplico: el fallo es de estado sucio, no de "
        "un parche que no entro")
    assert caso.evidencia_fallo.get("payload"), (
        "un escenario sin cerrar tiene que dejar su payload en el "
        "informe, o no hay con que diagnosticarlo")
