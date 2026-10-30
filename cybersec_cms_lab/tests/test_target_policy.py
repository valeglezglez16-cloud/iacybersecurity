"""RNF-02: el laboratorio no debe poder apuntarse a sistemas de terceros.

La regla vivia solo en el dashboard, asi que importar los modulos la
saltaba. Estos tests fijan que ahora la apliquen los motores.
"""
import pytest

from lab import target_policy as TP
from lab.target_policy import TargetNotAllowed


@pytest.mark.parametrize("url", [
    "http://localhost:5000",
    "http://127.0.0.1:8000",
    "http://[::1]:5000",
    "https://mi-sitio.lab",
    "http://target.lab:8080/x",
])
def test_local_targets(url):
    assert TP.is_local(url)


@pytest.mark.parametrize("url", [
    "https://example.com",
    "http://192.168.1.50",
    "http://8.8.8.8",
    "https://banco.com.mx/login",
])
def test_external_targets(url):
    assert not TP.is_local(url)


def test_check_allows_local():
    TP.check("http://localhost:5000")


def test_check_blocks_external_without_authorization():
    with pytest.raises(TargetNotAllowed):
        TP.check("https://example.com")


def test_check_allows_external_when_authorized():
    TP.check("https://example.com", authorized=True)


def test_check_rejects_garbage_url():
    with pytest.raises(TargetNotAllowed):
        TP.check("no-es-una-url")


def test_lab_target_never_accepts_external():
    """Los 12 vectores no tienen escape: R-04 no admite autorizacion."""
    TP.check_lab_target("http://localhost:5000")
    with pytest.raises(TargetNotAllowed):
        TP.check_lab_target("https://example.com")


def test_attacker_refuses_external_target():
    from attacks.cms_attacker import CMSAttacker
    CMSAttacker("http://localhost:5000")          # no lanza
    with pytest.raises(TargetNotAllowed):
        CMSAttacker("https://example.com")


def test_recon_and_fuzzer_refuse_external_without_authorization():
    from attacks.chains import run_all_chains
    from attacks.fuzzer import run_fuzzer
    from attacks.recon import run_recon
    for fn in (run_recon, run_fuzzer, run_all_chains):
        with pytest.raises(TargetNotAllowed):
            fn("https://example.com")


def test_cli_target_requires_flag_for_external():
    assert TP.cli_target(["prog"]) == "http://localhost:5000"
    assert TP.cli_target(["prog", "http://localhost:8000"]) == \
        "http://localhost:8000"
    with pytest.raises(TargetNotAllowed):
        TP.cli_target(["prog", "https://example.com"])
    assert TP.cli_target(["prog", "https://example.com", "--authorized"]) == \
        "https://example.com"


# ---------------------------------------------------------------
# Normalizacion de loopback
# ---------------------------------------------------------------
@pytest.mark.parametrize("raw,expected", [
    ("http://localhost:5000", "http://127.0.0.1:5000"),
    ("http://localhost:8000/admin?x=1", "http://127.0.0.1:8000/admin?x=1"),
    ("http://LOCALHOST:5000", "http://127.0.0.1:5000"),
    ("http://localhost", "http://127.0.0.1"),
    # lo que no es localhost se devuelve intacto
    ("http://127.0.0.1:5000", "http://127.0.0.1:5000"),
    ("https://example.com/x", "https://example.com/x"),
    ("http://target.lab:8080", "http://target.lab:8080"),
    ("", ""),
])
def test_normalize_rewrites_only_localhost(raw, expected):
    """localhost -> 127.0.0.1: en Windows el primero resuelve a ::1 y
    agrega ~2 s por peticion contra un target que bindea IPv4."""
    assert TP.normalize(raw) == expected


def test_normalize_keeps_target_local_for_the_policy():
    assert TP.is_local(TP.normalize("http://localhost:5000"))
    TP.check_lab_target(TP.normalize("http://localhost:5000"))


def test_attacker_normalizes_its_base_url():
    from attacks.cms_attacker import CMSAttacker
    assert CMSAttacker("http://localhost:5000").base_url == \
        "http://127.0.0.1:5000"


def test_dashboard_and_reset_avoid_localhost():
    """Los destinos por defecto no deben pagar el coste de ::1."""
    from pathlib import Path

    from lab.reset import _TARGET_URLS
    assert all("localhost" not in u for u in _TARGET_URLS.values())

    app = (Path(__file__).resolve().parent.parent / "dashboard" / "app.py"
           ).read_text(encoding="utf-8")
    assert '"CMS (5000)": "http://127.0.0.1:5000"' in app
    assert '"Tienda Kirby (8000)": "http://127.0.0.1:8000"' in app


# ---------------------------------------------------------------
# RNF-02 en el arranque de los objetivos
# ---------------------------------------------------------------
# Los dos targets bindeaban `0.0.0.0`, que es TODAS las interfaces: en
# una red compartida cualquiera alcanzaba una aplicacion con doce fallas
# puestas a proposito, una de ellas ejecucion de comandos, y con
# `debug=True` ademas quedaba servida la cadena que el propio proyecto
# documenta (path traversal -> SECRET_KEY -> cookie forjada -> /admin).
# Contradecia la regla dura "no desplegar el sistema fuera de
# localhost", que hasta ahora solo se aplicaba en el motor.
def test_los_targets_bindean_solo_a_localhost():
    """Ningun objetivo del laboratorio escucha fuera de la maquina."""
    from lab import snapshots

    for target in ("cms", "kirby"):
        ruta = snapshots.resolve_target_path(target)
        if not ruta.exists():
            continue
        src = ruta.read_text(encoding="utf-8")
        assert "0.0.0.0" not in src, (
            f"{target}: {ruta.name} bindea 0.0.0.0. El laboratorio es "
            f"deliberadamente vulnerable y no debe escuchar fuera de "
            f"esta maquina (RNF-02).")
        # Y el snapshot tambien: restore() lo repone tal cual, asi que
        # un .pristine con 0.0.0.0 devuelve el problema al primer reset.
        pristine = ruta.with_suffix(".py.pristine")
        if pristine.exists():
            assert "0.0.0.0" not in pristine.read_text(encoding="utf-8"), (
                f"{target}: el snapshot .pristine bindea 0.0.0.0, asi que "
                f"restore() reintroduce el problema.")


def test_cambiar_el_puerto_no_depende_del_host():
    """`force_port` sustituye el PUERTO, sin mirar a que interfaz bindea.

    Cinco pruebas de extremo a extremo se SALTARON en silencio al
    cambiar el bind a 127.0.0.1, porque hacian el reemplazo con el host
    incrustado en el texto buscado. Se saltaron con `pytest.skip`, que
    no rompe la suite: la salida decia "11 passed" y se veia verde.
    """
    from lab.procutil import force_port

    for host in ("0.0.0.0", "127.0.0.1", "localhost", "::1"):
        src = f"app.run(host='{host}', port=5000, debug=True)"
        salida = force_port(src, 5000, 5051)
        assert "port=5051" in salida, f"no sustituyo el puerto con host={host}"
        assert host in salida, f"force_port no debe tocar el host ({host})"
