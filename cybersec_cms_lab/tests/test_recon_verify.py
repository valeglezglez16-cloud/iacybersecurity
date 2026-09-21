"""Corroboracion de los hallazgos del recon, sin red.

"EXPOSICION CRITICA: /web.config" es la afirmacion mas fuerte que hace
el informe. Descansaba en una sola peticion. Aqui se fija que ahora
exige reproducirse y superar un control negativo.

El control, para una ruta, es una RUTA ALEATORIA a la que se aplica el
MISMO criterio: si el cuerpo de algo que no existe tambien pasa la
firma de `.env`, el servidor devuelve ese contenido para todo.
"""
from attacks.recon_verify import (
    ReconProbes,
    evidence_for,
    reportable,
    verify_block,
    verify_checks,
    verify_cors_reflection,
    verify_exposure,
    verify_findings,
    verify_header_absence,
    verify_leak,
    verify_leak_with_baseline,
    verify_method,
    verify_panel,
    verify_trace,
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
    ]
    assert [i["path"] for i in reportable(items)] == ["/a"]


def test_sin_veredicto_no_se_reporta():
    """Un hallazgo sin corroborar NO entra al informe.

    Antes el filtro era optimista —"si no hay veredicto, pasa"— y por
    ahi entraba todo lo que no se habia llegado a comprobar. Contra el
    objetivo de control eso daban 7 hallazgos en un sitio que no tiene
    ninguno. Un hallazgo es una afirmacion: sin prueba, no sale.
    """
    items = [{"path": "/a"}, {"path": "/b"}]
    assert reportable(items) == []
    # El modo antiguo sigue disponible, pero hay que pedirlo a mano.
    assert len(reportable(items, require_verdict=False)) == 2


# ===============================================================
# El RESTO del informe: una afirmacion, un control negativo
# ===============================================================
# Medido contra el objetivo de control (que no tiene nada): el recon
# daba 7 hallazgos, los 7 falsos. Cada familia queda fijada aqui.


class _Resp:
    def __init__(self, text="", status=200, headers=None):
        self.text = text
        self.status_code = status
        self.headers = dict(headers or {})
        self.cookies = []


# --- Metodos HTTP -----------------------------------------------
def test_metodo_anunciado_en_allow_pero_rechazado_no_se_reporta():
    """El `Allow` de una respuesta 405 lista lo que el servidor esta
    RECHAZANDO. Apache e IIS lo anuncian de serie: cuatro hallazgos
    falsos por objetivo si se cree."""
    def send(metodo, cabeceras=None):
        return _Resp("Method Not Allowed", 405)
    assert verify_method(send, "PUT").status == REFUTED


def test_metodo_realmente_aceptado_se_confirma():
    def send(metodo, cabeceras=None):
        return _Resp("ok", 200 if metodo == "PUT" else 405)
    assert verify_method(send, "PUT").status == CONFIRMED


def test_servidor_que_acepta_cualquier_verbo_se_refuta():
    """Si tambien acepta un verbo inventado, no discrimina metodos."""
    def send(metodo, cabeceras=None):
        return _Resp("ok", 200)
    assert verify_method(send, "PUT").status == REFUTED


def test_trace_sin_eco_no_es_trace_habilitado():
    """Un 200 a TRACE no prueba nada; lo que prueba (y lo que lo hace
    explotable) es ver la cabecera propia reflejada."""
    def send(metodo, cabeceras=None):
        return _Resp("pagina normal", 200)
    assert verify_trace(send).status == REFUTED


def test_trace_con_eco_se_confirma():
    def send(metodo, cabeceras=None):
        eco = (cabeceras or {}).get("X-Recon-Echo", "")
        if metodo == "TRACE":
            return _Resp(f"TRACE / HTTP/1.1\nX-Recon-Echo: {eco}", 200)
        return _Resp("pagina normal", 200)
    assert verify_trace(send).status == CONFIRMED


# --- Cabeceras de seguridad -------------------------------------
def test_cabecera_ausente_no_se_afirma_sobre_una_pagina_de_bloqueo():
    """Auditar las cabeceras de un 403 de WAF es describir la pagina de
    otro: de ahi salen 'sin CSP', 'sin HSTS' y 'sin X-Frame-Options' de
    una sentada."""
    v = verify_header_absence(lambda: _Resp("bloqueado", 403), "content-security-policy")
    assert v.status == INCONCLUSIVE
    assert not v.reportable


def test_cabecera_ausente_en_la_pagina_real_se_confirma():
    def root():
        return _Resp("hola", 200, {"Server": "nginx", "Date": "hoy"})
    assert verify_header_absence(root, "content-security-policy").status == CONFIRMED


def test_respuesta_sin_cabeceras_no_permite_concluir():
    """Sin una sola cabecera que leer, el criterio no se puede
    contrastar consigo mismo."""
    v = verify_header_absence(lambda: _Resp("hola", 200, {}), "x-frame-options")
    assert v.status == INCONCLUSIVE


# --- Fugas de informacion ---------------------------------------
def _det(texto):
    return "python-traceback" if "Traceback (most recent" in texto else ""


AYUDA = ("<html><section id=ayuda><pre>Traceback (most recent call last)"
         "</pre></section></html>")


def test_fuga_que_esta_en_el_contenido_del_sitio_se_refuta():
    """Una pagina de ayuda que CITA un traceback hace que el patron
    aparezca en toda respuesta. La peticion no provoco nada."""
    v = verify_leak_with_baseline(lambda u: _Resp(AYUDA), "http://x/err",
                                  _det, "python-traceback",
                                  baseline=lambda: _Resp(AYUDA))
    assert v.status == REFUTED


def test_fuga_real_se_confirma_contra_una_pagina_base_limpia():
    v = verify_leak_with_baseline(lambda u: _Resp(AYUDA), "http://x/err",
                                  _det, "python-traceback",
                                  baseline=lambda: _Resp("<html>ok</html>"))
    assert v.status == CONFIRMED


# --- WAF ---------------------------------------------------------
def test_filtro_que_bloquea_cualquier_query_no_es_deteccion_de_waf():
    """Hay filtros que rechazan toda peticion con parametros, lleve o
    no payload. El control es la misma URL con un valor inofensivo."""
    v = verify_block(lambda u: _Resp("Forbidden", 403), "http://x/?q=<script>",
                     "http://x/?q=hola")
    assert v.status == REFUTED


def test_bloqueo_solo_ante_el_payload_se_confirma():
    def fetch(u):
        return _Resp("Forbidden", 403) if "script" in u else _Resp("ok", 200)
    v = verify_block(fetch, "http://x/?q=<script>", "http://x/?q=hola")
    assert v.status == CONFIRMED


# --- CORS --------------------------------------------------------
def test_cors_con_valor_fijo_no_es_reflexion():
    """Una politica CORS estatica es normal; reflejar cualquier origen
    no lo es. Reflejar UNO puede ser una lista blanca que coincide."""
    def fetch(origen):
        return _Resp("", 200, {"Access-Control-Allow-Origin":
                               "https://tienda-segura.test"})
    assert verify_cors_reflection(fetch).status == REFUTED


def test_cors_que_refleja_cualquier_origen_se_confirma():
    def fetch(origen):
        return _Resp("", 200, {"Access-Control-Allow-Origin": origen})
    assert verify_cors_reflection(fetch).status == CONFIRMED


# --- Paneles -----------------------------------------------------
LOGIN = '<form action="/login"><input type="password" name="pass"></form>'


def test_panel_no_se_afirma_si_la_pagina_de_error_tambien_lo_parece():
    """Basta un formulario de acceso en la cabecera del sitio para que,
    con catch-all, TODA ruta parezca un panel."""
    v = verify_panel(lambda p: _Resp(LOGIN), "admin", not_found_body=LOGIN)
    assert v.status == REFUTED


def test_panel_real_se_confirma():
    v = verify_panel(lambda p: _Resp(LOGIN), "admin",
                     not_found_body="<html>no existe</html>")
    assert v.status == CONFIRMED


# --- Despachador --------------------------------------------------
def test_lo_que_no_se_sabe_probar_queda_sin_concluir_y_no_se_reporta():
    """INCONCLUSIVE no es REFUTED, pero tampoco es reportable: antes
    que inventar una prueba, se deja constancia de que no se probo."""
    checks = [{"kind": "tipo-desconocido", "title": "X", "probe": {}}]
    resumen = verify_checks(checks, ReconProbes())
    assert checks[0]["verdict"]["status"] == INCONCLUSIVE
    assert reportable(checks) == []
    assert resumen[INCONCLUSIVE] == 1


def test_el_despachador_anota_el_veredicto_en_cada_afirmacion():
    checks = [
        {"kind": "method", "title": "PUT", "probe": {"method": "PUT"}},
        {"kind": "header-missing", "title": "Sin CSP",
         "probe": {"header": "content-security-policy"}},
    ]
    probes = ReconProbes(
        fetch_root=lambda: _Resp("hola", 200, {"Server": "nginx"}),
        send_method=lambda m, h=None: _Resp("", 405))
    verify_checks(checks, probes, reps=2)
    assert checks[0]["verdict"]["status"] == REFUTED      # 405: no aceptado
    assert checks[1]["verdict"]["status"] == CONFIRMED    # no hay CSP
    assert [c["title"] for c in reportable(checks)] == ["Sin CSP"]
