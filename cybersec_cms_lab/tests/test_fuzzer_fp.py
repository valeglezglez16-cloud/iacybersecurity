"""Fuzzer: blindaje de los criterios de confirmacion.

El fuzzer es el unico modulo que corre contra objetivos arbitrarios
(con autorizacion explicita, ver lab/target_policy). Un criterio laxo
aqui no ensucia un reporte propio: acusa de vulnerable a un sitio
ajeno. Es el peor lugar del proyecto para un falso positivo.

Dos de estos tests fijan lecciones que YA se habian pagado en los 12
vectores y que el fuzzer habia reimplementado en su version laxa.
"""
import html

from attacks.fuzzer import (
    _CMDTOK,
    _boolean_divergence,
    _cmd_token_executed,
    _escapes_origin,
    _time_based_confirms,
)

BASE = "http://127.0.0.1:5000/buscar?q=1"


# ---------------------------------------------------------------
# Command injection: el eco vuelve HTML-escapado
# ---------------------------------------------------------------
def test_cmd_eco_html_escapado_no_es_ejecucion():
    """Leccion ya pagada en el vector cmd, que el fuzzer no aplicaba:
    el formulario re-pinta el payload con `&` -> `&amp;`, asi que
    borrar solo la forma cruda dejaba el token del propio payload."""
    payload = f"127.0.0.1 && echo {_CMDTOK}"
    pagina = f'<input value="{html.escape(payload)}">'
    assert _cmd_token_executed(pagina, payload) is False


def test_cmd_eco_crudo_tampoco_es_ejecucion():
    payload = f"127.0.0.1 ; echo {_CMDTOK}"
    assert _cmd_token_executed(f"<p>{payload}</p>", payload) is False


def test_cmd_ejecucion_real_si_se_detecta():
    """El token aparece FUERA del eco: eso solo lo produce el servidor."""
    payload = f"127.0.0.1 && echo {_CMDTOK}"
    pagina = (f'<input value="{html.escape(payload)}">'
              f"<pre>{_CMDTOK}</pre>")
    assert _cmd_token_executed(pagina, payload) is True


def test_cmd_pagina_sin_token():
    payload = f"127.0.0.1 ; echo {_CMDTOK}"
    assert _cmd_token_executed("<h1>Sin resultados</h1>", payload) is False


# ---------------------------------------------------------------
# Open redirect: host resuelto, no substring
# ---------------------------------------------------------------
def test_redirect_host_dentro_del_path_propio_no_escapa():
    """La otra leccion que el fuzzer tenia en version laxa:
    `"evil.example.com" in location` matchea aunque el host vaya dentro
    del path del propio sitio."""
    assert _escapes_origin(BASE, "/%5C/evil.example.com") == ""


def test_redirect_path_relativo_no_escapa():
    assert _escapes_origin(BASE, "/dashboard") == ""


def test_redirect_externo_real_si_escapa():
    assert _escapes_origin(BASE, "https://evil.example.com/x") == "evil.example.com"


def test_redirect_sin_location():
    assert _escapes_origin(BASE, "") == ""


# ---------------------------------------------------------------
# SQLi booleana: senal contra ruido de la pagina
# ---------------------------------------------------------------
def test_boolean_pagina_estable_con_divergencia_real():
    """Sin ruido: TRUE se parece al baseline y FALSE se desploma."""
    assert _boolean_divergence(len_true=5000, len_false=300,
                               len_base=5000, natural=0) is True


def test_boolean_ruido_natural_alto_no_dispara():
    """Una pagina que ya varia 800B entre peticiones (tokens CSRF,
    timestamps) no puede confirmar con una diferencia de ese orden."""
    assert _boolean_divergence(len_true=5000, len_false=4200,
                               len_base=5000, natural=800) is False


def test_boolean_diferencia_menor_al_minimo_no_dispara():
    """El suelo de 120B evita confirmar por diferencias triviales."""
    assert _boolean_divergence(len_true=5000, len_false=4950,
                               len_base=5000, natural=0) is False


def test_boolean_ambas_lejos_del_baseline_no_confirma():
    """Si NI TRUE se parece al baseline NI FALSE diverge de el, la
    pagina esta cambiando por otra razon, no por la inyeccion."""
    assert _boolean_divergence(len_true=9000, len_false=4650,
                               len_base=4600, natural=0) is False


def test_boolean_paginas_identicas_no_confirman():
    assert _boolean_divergence(len_true=5000, len_false=5000,
                               len_base=5000, natural=0) is False


# ---------------------------------------------------------------
# SQLi temporal: retardo real contra pico de red
# ---------------------------------------------------------------
def test_time_retardo_real_confirma():
    assert _time_based_confirms(base_median=0.05, injected_min=5.0) is True


def test_time_pico_de_red_no_confirma():
    """+1.5s sobre un baseline de 0.05s es un pico, no un retardo
    inducido: no supera el umbral absoluto de 2s."""
    assert _time_based_confirms(base_median=0.05, injected_min=1.5) is False


def test_time_sitio_lento_necesita_retardo_proporcional():
    """En un sitio que ya tarda 3s, +2.5s no alcanza: hace falta que
    supere tambien el factor 2.5x + 1s."""
    assert _time_based_confirms(base_median=3.0, injected_min=5.5) is False
    assert _time_based_confirms(base_median=3.0, injected_min=9.0) is True


def test_time_sin_diferencia_no_confirma():
    """Tras el parche la consulta es parametrizada: no hay retardo."""
    assert _time_based_confirms(base_median=0.05, injected_min=0.06) is False
