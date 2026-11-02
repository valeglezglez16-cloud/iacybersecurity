"""El registro de la tienda: existe, alimenta el robo, y NO es la 13a falla.

Se anadio para que la demostracion sea concreta: con solo las tres filas
de ejemplo, "se filtran los usuarios" es una frase; con gente que acaba
de darse de alta, `/api/users` devuelve SUS correos y SUS contrasenas.

Y se anadio con una condicion que estas pruebas vigilan: el registro va
escrito SIN fallas. El catalogo tiene 12 vulnerabilidades y es la fuente
unica de la que se derivan el atacante, los parches, las reglas Sigma y
el mapeo ATT&CK. Una decimotercera metida por la puerta de atras seria
un agujero sin fix, sin deteccion y sin medir — peor que no tenerlo.
"""
from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

RAIZ = Path(__file__).resolve().parent.parent
RUTA_REGISTRO = "@app.route('/register'"


def _fuente_kirby() -> str:
    from lab.snapshots import resolve_target_path

    return resolve_target_path("kirby").read_text(encoding="utf-8")


def _plantillas() -> Path:
    return RAIZ.parent / "tienda_kirby" / "templates"


def _funcion(nombre: str, src: str) -> ast.FunctionDef:
    arbol = ast.parse(src)
    for n in ast.walk(arbol):
        if isinstance(n, ast.FunctionDef) and n.name == nombre:
            return n
    raise AssertionError(f"la tienda no define {nombre}()")


# ---------------------------------------------------------------- existe

def test_la_tienda_tiene_registro():
    src = _fuente_kirby()
    assert RUTA_REGISTRO in src, (
        "sin /register la demostracion vuelve a apoyarse en los tres "
        "usuarios de ejemplo")
    _funcion("register", src)


def test_hay_plantillas_de_registro():
    for nombre in ("register.html", "register_success.html"):
        assert (_plantillas() / nombre).is_file(), (
            f"falta la plantilla {nombre}")


def test_se_puede_llegar_al_registro_desde_la_interfaz():
    """Una ruta a la que no enlaza nada no la encuentra quien presenta."""
    enlaces = "".join(
        (_plantillas() / n).read_text(encoding="utf-8")
        for n in ("base.html", "login.html"))
    assert "url_for('register')" in enlaces, (
        "ni la barra ni el login enlazan a /register")


# ------------------------------------------- no es la 13a vulnerabilidad

def test_el_registro_no_concatena_sql():
    """Parametrizada, no concatenada.

    El `/login` de la tienda es vulnerable A PROPOSITO y concatena; el
    registro no debe copiar ese estilo. Se comprueba sobre el AST de la
    funcion, no con un grep del archivo, para no confundirla con el
    login que esta unas lineas mas arriba.
    """
    fn = _funcion("register", _fuente_kirby())

    for nodo in ast.walk(fn):
        es_execute = (
            isinstance(nodo, ast.Call)
            and isinstance(nodo.func, ast.Attribute)
            and nodo.func.attr in ("execute", "executemany")
        )
        if not es_execute or not nodo.args:
            continue
        consulta = nodo.args[0]
        assert isinstance(consulta, ast.Constant), (
            "la consulta del registro se construye en tiempo de "
            f"ejecucion ({type(consulta).__name__}): eso es inyeccion")
        assert len(nodo.args) >= 2, (
            "execute() sin parametros: si hay valores del usuario tienen "
            "que ir como argumentos, no dentro del texto")


def test_el_registro_no_renderiza_sin_escapar():
    """Las plantillas del registro no usan |safe.

    `page.html` lo usa a proposito (es el XSS almacenado). El registro
    pinta lo que escribio un desconocido, asi que ahi no.
    """
    for nombre in ("register.html", "register_success.html"):
        texto = (_plantillas() / nombre).read_text(encoding="utf-8")
        assert "|safe" not in texto, (
            f"{nombre} usa |safe y pinta datos de quien se registra")
        assert "autoescape false" not in texto.lower()


def test_el_catalogo_sigue_teniendo_doce():
    """El registro no anadio una vulnerabilidad al catalogo."""
    from lab.catalog import KEYS

    assert len(KEYS) == 12


def test_los_doce_patrones_siguen_en_la_tienda():
    """Anadir el registro no desincronizo ningun patron.

    Es la comprobacion que exige CLAUDE.md al tocar un `app.py`.
    """
    from lab.catalog import KEYS, patch_for

    src = _fuente_kirby()
    faltan = [k for k in KEYS
              if (patch_for(k, "kirby")[0] or "") not in src]
    assert not faltan, f"patrones que ya no casan: {faltan}"


def test_los_doce_parches_siguen_aplicando():
    """Y el archivo resultante sigue compilando, con el registro dentro."""
    from lab.catalog import KEYS, patch_for

    p = _fuente_kirby()
    aplicados = 0
    for k in KEYS:
        pat, fix = patch_for(k, "kirby")
        if pat and pat in p:
            p = p.replace(pat, fix, 1)
            aplicados += 1
    assert aplicados == 12, f"solo aplicaron {aplicados}/12"
    ast.parse(p)
    assert RUTA_REGISTRO in p, (
        "algun fix se come la ruta de registro: la tienda parcheada se "
        "quedaria sin pagina de alta y eso es perdida de funcionalidad")


def test_el_pristine_tambien_trae_el_registro():
    """Si no, el primer `restore()` borra la pagina de registro."""
    from lab.snapshots import resolve_target_path

    pristine = resolve_target_path("kirby").with_suffix(".py.pristine")
    assert pristine.is_file()
    texto = pristine.read_text(encoding="utf-8")
    assert RUTA_REGISTRO in texto, (
        "el snapshot es anterior al registro: restaurar el codigo "
        "vulnerable dejaria la tienda sin pagina de alta")
    # Y lo que ya exigia test_target_policy, por si acaso.
    assert re.findall(r"host=['\"]127\.0\.0\.1['\"]", texto)


# ------------------------------------------------------------ advertencia

def test_el_formulario_avisa_de_no_usar_una_contrasena_real():
    """Quien se registra en la demo no sabe que se va a proyectar.

    La contrasena se guarda en claro a proposito — es lo que hace la
    fuga demostrable — asi que el aviso es parte de la funcionalidad,
    no decoracion.
    """
    texto = (_plantillas() / "register.html").read_text(
        encoding="utf-8").lower()

    # Se exige la SUSTANCIA, no la frase exacta: una prueba atada a la
    # redaccion obliga a tocarla cada vez que se mejora el texto, y asi
    # es como una guarda acaba relajandose.
    assert "contrasena real" in texto or "contrasena que uses" in texto, (
        "el formulario ya no desaconseja usar una contrasena real")
    assert "texto plano" in texto, (
        "ya no se dice que la contrasena se guarda sin cifrar")
    assert "demo1234" in texto, (
        "se quito el ejemplo de contrasena desechable, que es lo que "
        "hace facil seguir el consejo")


# ------------------------------------------------------------------- e2e

@pytest.mark.slow
def test_demo_completa_registro_robo_y_cierre():
    """Alta -> se roba la contrasena -> parche -> 401 y sin password.

    Es la demostracion que se ensena, asi que se comprueba como tal y no
    por partes.
    """
    import requests

    from lab import procutil
    from lab.catalog import KEYS, patch_for
    from lab.snapshots import resolve_target_path

    ruta = resolve_target_path("kirby")
    original = ruta.read_text(encoding="utf-8")
    puerto = procutil.free_port(8071)
    base = f"http://127.0.0.1:{puerto}"
    db = ruta.parent / "kirby.db"

    parcheado = original
    for k in KEYS:
        pat, fix = patch_for(k, "kirby")
        if pat and pat in parcheado:
            parcheado = parcheado.replace(pat, fix, 1)
    ast.parse(parcheado)

    cli = {"username": "cliente_e2e", "email": "e2e@demo.test",
           "password": "demo1234"}
    proc = None
    try:
        # --- vulnerable: la contrasena se roba sin sesion ---
        if db.exists():
            db.unlink()
        proc, ok = procutil.launch_source(ruta, original, puerto, 8000,
                                          cwd=ruta.parent)
        if not ok:
            pytest.skip(f"la tienda no levanto en :{puerto}")

        s = requests.Session()
        r = s.post(f"{base}/register", data=cli, timeout=10)
        assert r.status_code == 200, f"el alta fallo: {r.status_code}"

        r = requests.get(f"{base}/api/users", timeout=10)
        assert r.status_code == 200, "sin parche deberia estar abierto"
        mios = [u for u in r.json()["users"]
                if u["username"] == cli["username"]]
        assert mios, "el cliente recien registrado no aparece"
        assert mios[0].get("password") == cli["password"], (
            "la fuga ya no entrega la contrasena del cliente nuevo: la "
            "demostracion dejo de demostrar lo que dice")

        procutil.kill_process_tree(proc)
        proc = None

        # --- parcheado: 401, y con sesion sin campo password ---
        if db.exists():
            db.unlink()
        proc, ok = procutil.launch_source(ruta, parcheado, puerto, 8000,
                                          cwd=ruta.parent)
        if not ok:
            pytest.skip(f"la tienda parcheada no levanto en :{puerto}")

        s2 = requests.Session()
        r = s2.post(f"{base}/register", data=cli, timeout=10)
        assert r.status_code == 200, (
            "el parche rompio el registro; eso es perdida de "
            "funcionalidad, no mitigacion")

        r = requests.get(f"{base}/api/users", timeout=10)
        assert r.status_code == 401, (
            f"sin sesion deberia dar 401, dio {r.status_code}")

        r = s2.get(f"{base}/api/users", timeout=10)
        assert r.status_code == 200, "con sesion valida deberia dejar pasar"
        campos = set(r.json()["users"][0].keys())
        assert "password" not in campos, (
            f"el campo de la contrasena sigue viajando: {sorted(campos)}")
    finally:
        if proc is not None:
            procutil.kill_process_tree(proc)
        ruta.write_text(original, encoding="utf-8")
        if db.exists():
            try:
                db.unlink()
            except OSError:
                pass
