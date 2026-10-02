"""Snapshots inmutables del codigo vulnerable (RF-11: restaurar el lab).

Se prueba contra archivos temporales, no contra los targets reales, para
no tocar cms/app.py ni tienda_kirby/app.py durante la suite.
"""
import pytest

from lab import snapshots as S

VULN = "def login(u, p):\n    q = \"SELECT * FROM user WHERE u='\" + u + \"'\"\n    return q\n"
PATCHED = "def login(u, p):\n    q = 'SELECT * FROM user WHERE u=?'\n    return q\n"


@pytest.fixture
def fake_target(tmp_path, monkeypatch):
    """Un target de mentira con un solo patron vulnerable conocido."""
    src = tmp_path / "app.py"
    src.write_text(VULN, encoding="utf-8")
    monkeypatch.setitem(S.TARGETS, "fake", src)
    monkeypatch.setattr(
        S, "is_fully_vulnerable",
        lambda target, path=None: "+ u +" in (path or S.TARGETS[target])
        .read_text(encoding="utf-8"))
    return src


def test_creates_pristine_when_missing(fake_target):
    dst = S.ensure_pristine("fake")
    assert dst.exists()
    assert dst.read_text(encoding="utf-8") == VULN
    assert not S.is_patched("fake")


def test_patched_file_is_detected(fake_target):
    S.ensure_pristine("fake")
    fake_target.write_text(PATCHED, encoding="utf-8")
    assert S.is_patched("fake")


def test_restore_brings_back_the_vulnerable_code(fake_target):
    S.ensure_pristine("fake")
    fake_target.write_text(PATCHED, encoding="utf-8")
    assert S.restore("fake")
    assert fake_target.read_text(encoding="utf-8") == VULN
    assert not S.is_patched("fake")


def test_pristine_never_overwritten_by_patched_code(fake_target):
    """La garantia central: un parche no puede contaminar la referencia."""
    S.ensure_pristine("fake")
    fake_target.write_text(PATCHED, encoding="utf-8")
    S.ensure_pristine("fake")          # no debe pisar nada
    assert S._pristine_path("fake").read_text(encoding="utf-8") == VULN


def test_pristine_refreshes_when_target_gains_legit_changes(fake_target):
    """Un cambio legitimo al target sigue siendo vulnerable: se refresca.

    Sin esto el snapshot se queda atras y `is_patched` da True para
    siempre, aunque no haya ningun parche aplicado.
    """
    S.ensure_pristine("fake")
    evolved = VULN + "\ndef nueva_funcion():\n    return 1\n"
    fake_target.write_text(evolved, encoding="utf-8")
    assert S.is_patched("fake")        # difiere del snapshot viejo
    S.ensure_pristine("fake")
    assert S._pristine_path("fake").read_text(encoding="utf-8") == evolved
    assert not S.is_patched("fake")


def test_real_targets_are_in_sync(tmp_path):
    """Los targets reales del repo deben estar en estado vulnerable.

    Si esto falla, alguien dejo un parche aplicado o el snapshot quedo
    desincronizado: en ambos casos el ciclo 12 -> 0 -> 12 no arranca.
    """
    for target in ("cms", "kirby"):
        assert S.TARGETS[target].is_file()
        assert S.is_fully_vulnerable(target), (
            f"{target}: al target le faltan patrones del catalogo "
            f"(codigo parcheado?). Corre el reset del lab.")


# ---------------------------------------------------------------
# El puerto es parte del estado bueno del target
# ---------------------------------------------------------------
# El arnes de validacion REESCRIBE `app.run(port=...)` para levantar
# una copia en un puerto libre y lo restaura en su `finally`. Si lo
# matan antes -un timeout externo, un Ctrl-C-, el archivo se queda con
# el puerto de pruebas.
#
# Los 12 patrones del catalogo no bastan como guardia: la reescritura
# los deja intactos, asi que el archivo contaminado se copiaba al
# snapshot. A partir de ahi lo unico que podia devolver el target a su
# sitio queda contaminado tambien, y `restore()` repone el puerto
# equivocado. Paso DOS veces con Kirby, que acabo arrancando en 8061.
_CON_PUERTO = (VULN + "\nif __name__ == '__main__':\n"
               "    app.run(host='0.0.0.0', port=8000, debug=True)\n")


@pytest.fixture
def target_con_puerto(tmp_path, monkeypatch):
    src = tmp_path / "app.py"
    src.write_text(_CON_PUERTO, encoding="utf-8")
    monkeypatch.setitem(S.TARGETS, "fake", src)
    monkeypatch.setitem(S.TARGET_PORTS, "fake", 8000)
    monkeypatch.setattr(
        S, "is_fully_vulnerable",
        lambda target, path=None: "+ u +" in (path or S.TARGETS[target])
        .read_text(encoding="utf-8"))
    return src


def test_lee_el_puerto_que_fija_el_target(target_con_puerto):
    assert S.run_port("fake") == 8000


def test_un_puerto_reescrito_no_pisa_el_snapshot(target_con_puerto):
    """El caso real: el arnes dejo 8061 y el archivo sigue teniendo
    todos sus patrones vulnerables."""
    dst = S.ensure_pristine("fake")
    original = dst.read_text(encoding="utf-8")

    target_con_puerto.write_text(
        _CON_PUERTO.replace("port=8000", "port=8061"), encoding="utf-8")
    S.ensure_pristine("fake")

    assert dst.read_text(encoding="utf-8") == original
    assert "port=8000" in dst.read_text(encoding="utf-8")


def test_un_cambio_legitimo_si_refresca_el_snapshot(target_con_puerto):
    """El control: el guardia no puede bloquear lo que `ensure_pristine`
    existe para hacer. Mismo puerto, codigo nuevo -> si se refresca."""
    dst = S.ensure_pristine("fake")
    nuevo = _CON_PUERTO.replace("return q\n", "return q  # nota nueva\n")
    target_con_puerto.write_text(nuevo, encoding="utf-8")
    S.ensure_pristine("fake")
    assert "nota nueva" in dst.read_text(encoding="utf-8")


def test_sin_puerto_legible_no_se_bloquea_el_refresco(tmp_path, monkeypatch):
    """No haber podido leer el puerto no es haber comprobado que esta
    mal. El guardia existe para un caso concreto, no para frenar un
    refresco legitimo porque el archivo cambio de forma."""
    src = tmp_path / "app.py"
    src.write_text(VULN, encoding="utf-8")      # sin `app.run(...)`
    monkeypatch.setitem(S.TARGETS, "fake", src)
    monkeypatch.setitem(S.TARGET_PORTS, "fake", 8000)
    monkeypatch.setattr(
        S, "is_fully_vulnerable", lambda target, path=None: True)
    dst = S.ensure_pristine("fake")
    src.write_text(VULN + "# cambio\n", encoding="utf-8")
    S.ensure_pristine("fake")
    assert "# cambio" in dst.read_text(encoding="utf-8")


def test_los_targets_reales_declaran_su_puerto_documentado():
    """5000 y 8000 son los puertos que documenta el README y que usa
    `start.py`. Si alguien los cambia, que sea a proposito."""
    assert S.TARGET_PORTS == {"cms": 5000, "kirby": 8000}
    assert set(S.TARGET_PORTS) == set(S.TARGETS)
