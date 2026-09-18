"""`_extract_json`: recorte del JSON que devuelve el modelo.

Esta funcion es la frontera entre la respuesta cruda del LLM y
`json.loads`. Si recorta mal, `analyze_vulnerability` cae al fallback
del catalogo EN SILENCIO: el parche igual sale, asi que nada falla de
forma visible y uno nunca se entera de que la IA si habia respondido
bien. Por eso se fija aqui, caso por caso.

El caso peliagudo es el propio dominio del proyecto: los fixes que pide
el analizador son codigo Python/Flask, o sea que el JSON trae llaves y
comillas escapadas DENTRO de los strings. Cerrar en la llave equivocada
parte el objeto justo en los parches mas largos.
"""
import json

import pytest

from ai_patcher.llm_analyzer import _extract_json


# ---------------------------------------------------------------
# Casos degenerados
# ---------------------------------------------------------------
def test_empty_string():
    assert _extract_json("") == ""


def test_none_like_empty():
    """El caller pasa `resp.choices[0].message.content`, que puede venir
    vacio si el modelo devuelve solo tool_calls."""
    assert _extract_json("   ") == ""


def test_text_without_any_brace():
    """Sin `{` no hay nada que recortar: se devuelve el texto pelado
    para que `json.loads` falle y el caller caiga al fallback."""
    assert _extract_json("  No puedo ayudarte con eso.  ") == (
        "No puedo ayudarte con eso.")


# ---------------------------------------------------------------
# Formatos que el modelo usa de verdad
# ---------------------------------------------------------------
def test_plain_object():
    src = '{"cvss": 9.8}'
    assert json.loads(_extract_json(src))["cvss"] == 9.8


def test_json_fence():
    src = '```json\n{"cvss": 9.8}\n```'
    assert json.loads(_extract_json(src))["cvss"] == 9.8


def test_bare_fence():
    """Fence sin etiqueta de lenguaje."""
    src = '```\n{"cvss": 7.5}\n```'
    assert json.loads(_extract_json(src))["cvss"] == 7.5


def test_intro_text_before_object():
    src = 'Claro, aqui esta el JSON:\n{"cvss": 6.1}'
    assert json.loads(_extract_json(src))["cvss"] == 6.1


def test_trailing_text_after_object():
    src = '{"cvss": 6.1}\n\nEspero que te sirva.'
    assert json.loads(_extract_json(src))["cvss"] == 6.1


def test_intro_and_trailing_text():
    src = 'Aqui va:\n{"cvss": 5.3}\nAvisame si necesitas otra cosa.'
    assert json.loads(_extract_json(src))["cvss"] == 5.3


# ---------------------------------------------------------------
# Balanceo de llaves
# ---------------------------------------------------------------
def test_nested_object_closes_at_outer_brace():
    src = '{"a": {"b": {"c": 1}}, "d": 2}'
    got = json.loads(_extract_json(src))
    assert got["a"]["b"]["c"] == 1 and got["d"] == 2


def test_stops_at_first_complete_object():
    """Si el modelo encadena dos objetos, se toma el primero entero."""
    src = '{"cvss": 9.8}\n{"cvss": 0.0}'
    assert json.loads(_extract_json(src))["cvss"] == 9.8


# ---------------------------------------------------------------
# Llaves y comillas DENTRO de strings: el caso del dominio
# ---------------------------------------------------------------
def test_unbalanced_brace_inside_string_does_not_close_early():
    """Un `{` suelto dentro de un string no debe abrir profundidad."""
    src = '{"fixed_code": "if x: pass  # abre aqui {", "cvss": 9.8}'
    got = json.loads(_extract_json(src))
    assert got["cvss"] == 9.8
    assert got["fixed_code"].endswith("{")


def test_closing_brace_inside_string_does_not_close_early():
    src = '{"fixed_code": "return }", "cvss": 7.5}'
    got = json.loads(_extract_json(src))
    assert got["cvss"] == 7.5
    assert got["fixed_code"] == "return }"


def test_escaped_quote_inside_string():
    """`\\\"` no cierra el string: si se creyera cerrado, las llaves
    posteriores del codigo se contarian como estructura del JSON."""
    src = r'{"fixed_code": "cur.execute(\"SELECT 1\")  {", "cvss": 9.8}'
    got = json.loads(_extract_json(src))
    assert got["cvss"] == 9.8
    assert 'SELECT 1' in got["fixed_code"]


def test_escaped_backslash_before_quote():
    r"""`\` es una barra literal, asi que la comilla que sigue SI cierra
    el string. Confundirlo desincroniza el resto del escaneo."""
    src = r'{"fixed_code": "path = \"C:\\tmp\\\\\"", "cvss": 5.0}'
    got = json.loads(_extract_json(src))
    assert got["cvss"] == 5.0


def test_realistic_fix_payload():
    """Un dossier completo como el que devuelve el modelo: fence, texto
    introductorio, codigo multilinea con llaves, comillas escapadas y
    varias claves despues del codigo."""
    fix = (
        "@app.route('/buscar')\n"
        "def buscar():\n"
        "    q = request.args.get('q', '')\n"
        "    cur.execute(\"SELECT * FROM post WHERE t LIKE ?\", (f'%{q}%',))\n"
        "    return render_template('r.html', rows=cur.fetchall())"
    )
    payload = {
        "vulnerability_name": "SQL Injection",
        "cvss_score": 9.8,
        "fixed_code": fix,
        "explanation": "Consulta parametrizada; el {placeholder} ya no interpola.",
    }
    src = "Aqui tienes el analisis:\n```json\n" + json.dumps(payload) + "\n```\nSaludos."
    got = json.loads(_extract_json(src))
    assert got["cvss_score"] == 9.8
    assert got["fixed_code"] == fix
    assert "{placeholder}" in got["explanation"]


# ---------------------------------------------------------------
# Truncado: el modelo se quedo sin tokens
# ---------------------------------------------------------------
def test_unterminated_object_returns_remainder():
    """Sin cierre no hay objeto balanceado; se devuelve lo que hay para
    que `json.loads` reviente y el caller use el fallback."""
    src = 'Aqui va: {"cvss": 9.8, "fixed_code": "def f():'
    out = _extract_json(src)
    assert out.startswith('{"cvss"')
    with pytest.raises(json.JSONDecodeError):
        json.loads(out)
