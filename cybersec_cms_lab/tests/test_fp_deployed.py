"""Falsos positivos que solo aparecen contra un objetivo desplegado.

Los cuatro de `test_fp_criteria.py` salieron de medir contra los targets
del lab. Estos tres salieron de correr el fuzzer con verificacion contra
el CMS vivo: 81 hallazgos, de los cuales 74 eran falsos. Todos tenian la
misma raiz — el criterio leia algo que NO era salida de la aplicacion
para el parametro inyectado.

Medido antes y despues:

    antes   81 hallazgos   (37 Command Injection + 37 XSS falsos)
    despues  6 hallazgos   (6 confirmados, 0 refutados)

Sin perder ninguna deteccion real: se comprobo a mano que /search?q y
/preview?template siguen dando XSS, y que /fetch?url era JSON con un
500, no un XSS.
"""
import html
from urllib.parse import quote, quote_plus

from attacks.fuzzer import _cmd_token_executed, _is_redirect, _parsed_as_html
from attacks.vectors.cmd import _echo_variants

TOKEN = "FUZZCMDTOK42"


class _Resp:
    def __init__(self, ctype=None, status=200):
        self.headers = {} if ctype is None else {"Content-Type": ctype}
        self.status_code = status


# ---------------------------------------------------------------
# 1. El eco vuelve URL-ENCODEADO
# ---------------------------------------------------------------
def test_eco_url_encodeado_no_es_ejecucion():
    """El caso real: Flask responde 308 y su cuerpo trae la URL pedida
    con el payload dentro, URL-encodeado. Borrar la forma cruda y la
    HTML-escapada no alcanzaba y el token del propio payload quedaba."""
    payload = f"127.0.0.1 ; echo {TOKEN}"
    cuerpo = (f'<p>You should be redirected automatically to the target '
              f'URL: <a href="/download/?q={quote_plus(payload)}">'
              f'/download/?q={quote_plus(payload)}</a>')
    assert _cmd_token_executed(cuerpo, payload) is False


def test_eco_percent_encodeado_tampoco():
    """Variante con %20 en vez de '+' (quote en lugar de quote_plus)."""
    payload = f"127.0.0.1 ; echo {TOKEN}"
    cuerpo = f'<a href="/x?q={quote(payload)}">link</a>'
    assert _cmd_token_executed(cuerpo, payload) is False


def test_eco_url_encodeado_dentro_de_html_escapado():
    payload = f"127.0.0.1 ; echo {TOKEN}"
    cuerpo = f"<p>{html.escape(quote_plus(payload))}</p>"
    assert _cmd_token_executed(cuerpo, payload) is False


def test_variantes_incluyen_las_dos_formas_url():
    payload = f"127.0.0.1 ; echo {TOKEN}"
    variantes = _echo_variants(payload)
    assert quote(payload) in variantes
    assert quote_plus(payload) in variantes


def test_ejecucion_real_sigue_detectandose_tras_el_endurecimiento():
    """El riesgo de anadir variantes es borrar de mas y perder el
    hallazgo. El token fuera del eco tiene que seguir contando."""
    payload = f"127.0.0.1 ; echo {TOKEN}"
    cuerpo = (f'<a href="/x?q={quote_plus(payload)}">link</a>'
              f"<pre>PING 127.0.0.1\n{TOKEN}</pre>")
    assert _cmd_token_executed(cuerpo, payload) is True


# ---------------------------------------------------------------
# 2. El cuerpo de un 3xx lo escribe el framework
# ---------------------------------------------------------------
def test_los_3xx_se_reconocen():
    for st in (301, 302, 303, 307, 308):
        assert _is_redirect(st) is True


def test_2xx_4xx_5xx_no_son_redirect():
    for st in (200, 204, 400, 403, 404, 500):
        assert _is_redirect(st) is False


def test_status_invalido_no_rompe():
    assert _is_redirect(0) is False
    assert _is_redirect(None) is False


# ---------------------------------------------------------------
# 3. XSS reflejado solo donde el navegador parsea HTML
# ---------------------------------------------------------------
def test_json_no_puede_ser_xss_reflejado():
    """El caso real: /api/users devolvia el marcador porque una peticion
    anterior registro un usuario con ese nombre. Ni era reflexion del
    parametro, ni un '<' dentro de un string JSON abre una etiqueta."""
    assert _parsed_as_html(_Resp("application/json")) is False


def test_javascript_y_texto_plano_tampoco():
    assert _parsed_as_html(_Resp("application/javascript")) is False
    assert _parsed_as_html(_Resp("text/plain; charset=utf-8")) is False
    assert _parsed_as_html(_Resp("text/csv")) is False
    assert _parsed_as_html(_Resp("image/png")) is False


def test_html_si_se_analiza():
    assert _parsed_as_html(_Resp("text/html; charset=utf-8")) is True
    assert _parsed_as_html(_Resp("application/xhtml+xml")) is True


def test_xml_se_analiza():
    """SVG y XML pueden llevar script: no se descartan."""
    assert _parsed_as_html(_Resp("image/svg+xml")) is True
    assert _parsed_as_html(_Resp("application/xml")) is True


def test_sin_content_type_se_asume_html():
    """Conservador a proposito: preferimos revisar un hallazgo de mas
    antes que perder uno real por una cabecera ausente."""
    assert _parsed_as_html(_Resp(None)) is True
    assert _parsed_as_html(_Resp("")) is True


def test_respuesta_sin_headers_no_rompe():
    class Roto:
        @property
        def headers(self):
            raise RuntimeError("sin cabeceras")

    assert _parsed_as_html(Roto()) is True
