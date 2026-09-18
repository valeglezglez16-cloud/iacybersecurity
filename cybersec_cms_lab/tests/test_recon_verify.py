"""Corroboracion de los hallazgos del recon, sin red.

"EXPOSICION CRITICA: /web.config" es la afirmacion mas fuerte que hace
el informe. Descansaba en una sola peticion. Aqui se fija que ahora
exige reproducirse y superar un control negativo.

El control, para una ruta, es una RUTA ALEATORIA a la que se aplica el
MISMO criterio: si el cuerpo de algo que no existe tambien pasa la
firma de `.env`, el servidor devuelve ese contenido para todo.
"""
from attacks.recon_verify import (
    evidence_for,
    reportable,
    verify_exposure,
    verify_findings,
    verify_leak,
)
from attacks.verify import CONFIRMED, INCONCLUSIVE, PROBABLE, REFUTED

WEBCONFIG = ('<?xml version="1.0"?>\n<configuration>\n'
             '  <connectionStrings><add name="db" '
             'connectionString="Server=10.0.0.5;Password=secreto"/>'
             '</connectionStrings>\n</configuration>')
ENV = "DB_HOST=10.0.0.5\nDB_PASSWORD=sup3rs3cr3t0\n"
SPA = "<!DOCTYPE html><html><body><h1>Tienda</h1></body></html>"


class _R:
    def __init__(self, text="", status=200):
        self.text = text
        self.status_code = status
        self.headers = {}


def _solo(ruta_real, cuerpo):
    """Servidor que sirve `cuerpo` SOLO en `ruta_real`."""
    def fetch(ruta):
        return _R(cuerpo) if ruta == ruta_real else _R(SPA, 404)
    return fetch


# ---------------------------------------------------------------
# Exposicion: reproducibilidad + control negativo
# ---------------------------------------------------------------
def test_exposicion_real_se_confirma():
    v = verify_exposure(_solo("web.config", WEBCONFIG), "web.config")
    assert v.status == CONFIRMED
    assert v.payload_hits == 3 and v.control_hits == 0
    assert v.reportable is True


def test_servidor_que_sirve_el_mismo_cuerpo_a_todo_se_refuta():
    """El falso positivo que el control existe para cazar: si una ruta
    ALEATORIA tambien devuelve el XML, no hay exposicion, hay un
    servidor que responde lo mismo siempre."""
    v = verify_exposure(lambda ruta: _R(WEBCONFIG), "web.config")
    assert v.status == REFUTED
    assert v.reportable is False
    assert "control benigno tambien dispara" in v.reasons[0]


def test_exposicion_que_no_se_reproduce_se_refuta():
    """Un 200 que no se repite es un balanceador respondiendo raro."""
    # El 200 inicial que motivo el hallazgo ya no se repite.
    v = verify_exposure(lambda ruta: _R(SPA, 404), "web.config")
    assert v.status == REFUTED
    assert "no reprodujo" in v.reasons[0]


def test_exposicion_intermitente_queda_como_probable():
    llamadas = {"n": 0}

    def fetch(ruta):
        if ruta != ".env":
            return _R(SPA, 404)
        llamadas["n"] += 1
        return _R(ENV) if llamadas["n"] == 1 else _R(SPA, 404)

    v = verify_exposure(fetch, ".env")
    assert v.status == PROBABLE
    assert v.reportable is True          # se reporta, pero marcado


def test_status_distinto_de_200_no_confirma():
    v = verify_exposure(lambda r: _R(ENV, 403), ".env")
    assert v.status == REFUTED


def test_html_en_la_ruta_no_confirma():
    """La pagina de la aplicacion servida en /.env no es un .env."""
    v = verify_exposure(_solo(".env", SPA), ".env")
    assert v.status == REFUTED


def test_red_caida_es_inconcluyente():
    v = verify_exposure(lambda r: None, ".env")
    assert v.status == INCONCLUSIVE
    assert v.reportable is False


def test_respeta_las_repeticiones_pedidas():
    v = verify_exposure(_solo(".env", ENV), ".env", reps=5)
    assert v.payload_attempts == 5 and v.control_attempts == 5


# ---------------------------------------------------------------
# Evidencia
# ---------------------------------------------------------------
def test_evidencia_se_ancla_en_la_firma():
    """En un web.config lo interesante puede estar a mitad del archivo:
    cortar los primeros caracteres mostraria solo la cabecera XML."""
    ev = evidence_for("web.config", WEBCONFIG)
    assert "<configuration" in ev


def test_evidencia_respeta_el_limite():
    ev = evidence_for(".env", "A_KEY=" + "x" * 5000, chars=100)
    assert len(ev) <= 100


def test_evidencia_de_cuerpo_vacio():
    assert evidence_for(".env", "") == ""


def test_evidencia_sin_firma_toma_el_principio():
    ev = evidence_for("ruta-sin-firma", "contenido cualquiera aqui")
    assert ev.startswith("contenido")


# ---------------------------------------------------------------
# Fugas de informacion
# ---------------------------------------------------------------
def _detector(body):
    return "python-traceback" if "Traceback" in body else ""


def test_fuga_reproducible_se_confirma():
    v = verify_leak(lambda u: _R("Traceback (most recent call last):"),
                    "http://x/err", _detector)
    assert v.status == CONFIRMED


def test_fuga_que_no_se_repite_se_refuta():
    v = verify_leak(lambda u: _R("todo bien"), "http://x/err", _detector)
    assert v.status == REFUTED


def test_fuga_deja_constancia_de_que_no_hubo_control():
    """Para una fuga no existe 'valor benigno de la misma forma': se
    mide solo reproducibilidad y el veredicto lo dice."""
    v = verify_leak(lambda u: _R("Traceback (most recent call last):"),
                    "http://x/err", _detector)
    assert any("sin control negativo" in r for r in v.reasons)


# ---------------------------------------------------------------
# Pasada completa
# ---------------------------------------------------------------
def test_verify_findings_anota_veredicto_y_evidencia():
    sensitive = [{"path": "/.env", "status": 200}]
    leaks = [{"url": "http://x/err", "type": "python-traceback"}]

    resumen = verify_findings(
        _solo(".env", ENV),
        lambda u: _R("Traceback (most recent call last):"),
        sensitive, leaks, _detector, reps=3)

    assert resumen[CONFIRMED] == 2
    assert sensitive[0]["verdict"]["status"] == CONFIRMED
    assert "DB_PASSWORD" in sensitive[0]["evidence"]
    assert leaks[0]["verdict"]["status"] == CONFIRMED


def test_verify_findings_no_guarda_evidencia_de_lo_refutado():
    """No tiene sentido ensenar como prueba algo que se descarto."""
    sensitive = [{"path": "/.env", "status": 200}]
    verify_findings(lambda r: _R(ENV), lambda u: None,
                    sensitive, [], _detector, reps=3)
    assert sensitive[0]["verdict"]["status"] == REFUTED
    assert "evidence" not in sensitive[0]


def test_reportable_filtra_los_refutados():
    items = [
        {"path": "/a", "verdict": {"reportable": True}},
        {"path": "/b", "verdict": {"reportable": False}},
        {"path": "/c"},                      # sin verificar: pasa
    ]
    assert [i["path"] for i in reportable(items)] == ["/a", "/c"]


def test_reportable_sin_verificacion_devuelve_todo():
    items = [{"path": "/a"}, {"path": "/b"}]
    assert len(reportable(items)) == 2
