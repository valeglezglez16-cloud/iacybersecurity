"""Integridad de subrecursos: lo que se reporta y, sobre todo, lo que no.

El criterio viene de dos fuentes que discrepan, y casi todas estas
pruebas fijan el lado de la discrepancia:

· Mozilla HTTP Observatory excluye los recursos del MISMO dominio
  registrable — son tuyos.
· nuclei marca cualquier `src` con `//`, incluidos los propios con URL
  absoluta, y por eso su template se clasifica `severity: info`.

Se sigue a Mozilla. Un sitio que sirve su propio javascript desde su
propio subdominio esta bien configurado, y marcarlo es el falso
positivo que este proyecto lleva cinco lecciones evitando.
"""
from __future__ import annotations

import pytest

from attacks.subrecursos import (
    dominio_registrable,
    es_html,
    integridad_valida,
    mismo_dueno,
    recursos_de,
    sri_findings,
    tipos_de_hallazgo,
)

BASE = "https://tienda.ejemplo.com/"
SHA = ("sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4"
       "JwY8wC")


def _kinds(html, base=BASE, ct="text/html; charset=utf-8"):
    return [f["kind"] for f in sri_findings(html, base, ct)]


# --------------------------------------------------- lo que NO se marca

def test_recurso_del_mismo_dominio_registrable_no_se_marca():
    """La guarda de Mozilla, y el motivo de todo el modulo.

    `cdn.ejemplo.com` sirviendo el javascript de `tienda.ejemplo.com`
    es la arquitectura NORMAL de cualquier sitio con assets separados.
    """
    html = ('<script src="https://cdn.ejemplo.com/app.js"></script>'
            '<script src="https://tienda.ejemplo.com/otro.js"></script>')
    assert _kinds(html) == []


def test_url_relativa_no_se_marca():
    html = ('<script src="/static/app.js"></script>'
            '<script src="app.js"></script>')
    assert _kinds(html) == []


def test_data_uri_no_se_marca():
    """No se descarga de ningun sitio, asi que no hay tercero."""
    html = '<script src="data:text/javascript,void(0)"></script>'
    assert _kinds(html) == []


def test_script_en_linea_no_se_marca():
    html = '<script>alert(1)</script>'
    assert _kinds(html) == []


def test_link_que_no_es_hoja_de_estilo_no_se_marca():
    """Un favicon de un CDN no ejecuta nada."""
    html = '<link rel="icon" href="https://cdn.otro.com/favicon.ico">'
    assert _kinds(html) == []


def test_respuesta_que_no_es_html_no_se_marca():
    """Misma guarda que `_parsed_as_html` del fuzzer."""
    html = '<script src="https://cdn.otro.com/a.js"></script>'
    assert sri_findings(html, BASE, "application/json") == []


def test_integridad_valida_no_se_marca():
    html = (f'<script src="https://cdn.otro.com/a.js" '
            f'integrity="{SHA}" crossorigin="anonymous"></script>')
    assert _kinds(html) == []


def test_varios_tokens_de_integridad_basta_uno_valido():
    """Es legal declarar varios digests; el navegador usa el que sabe."""
    html = (f'<script src="https://cdn.otro.com/a.js" '
            f'integrity="sha512-xx {SHA}"></script>')
    assert _kinds(html) == []


def test_recurso_http_en_pagina_http_no_se_marca_dos_veces():
    """«Un hecho, un hallazgo».

    Si la pagina ya va por HTTP, el hallazgo que toca es `no-https`.
    Reprocharle ademas el subrecurso es contar lo mismo dos veces, que
    es la regla que `https_findings` ya documenta.
    """
    html = '<script src="http://cdn.otro.com/a.js"></script>'
    kinds = _kinds(html, base="http://tienda.ejemplo.com/")
    assert "subrecurso-http" not in kinds


def test_protocolo_relativo_del_mismo_dueno_en_https_no_se_marca():
    """Aqui se diverge de Mozilla A PROPOSITO, y se dice por que.

    `//tienda.ejemplo.com/a.js` en una pagina HTTPS carga por HTTPS
    desde el propio sitio. Mozilla lo marca igual; marcarlo aqui seria
    reprochar una configuracion correcta.
    """
    html = '<script src="//cdn.ejemplo.com/app.js"></script>'
    assert _kinds(html) == []


# ------------------------------------------------------ lo que SI marca

def test_script_de_tercero_sin_integridad():
    html = '<script src="https://cdn.otro.com/a.js"></script>'
    assert _kinds(html) == ["sri-ausente"]


def test_hoja_de_estilo_de_tercero_sin_integridad():
    """nuclei si cubre `<link rel=stylesheet>` y Mozilla no.

    Una hoja de estilo ajena puede exfiltrar lo que el usuario teclea
    con selectores de atributo, asi que cuenta.
    """
    html = ('<link rel="stylesheet" '
            'href="https://cdn.otro.com/estilo.css">')
    assert _kinds(html) == ["sri-ausente"]


def test_integridad_mal_formada_se_marca_aparte():
    """La cuarta vez que aparece el patron: esta puesto y no protege.

    Despues de `max-age=0`, la CSP en modo informe y los prefijos de
    cookie. El navegador IGNORA un `integrity` que no sea un digest
    valido, asi que quien lo escribio se cree cubierto y no lo esta.
    """
    html = ('<script src="https://cdn.otro.com/a.js" '
            'integrity="md5-abc123"></script>')
    assert _kinds(html) == ["sri-invalida"]


def test_integridad_vacia_cuenta_como_ausente():
    html = ('<script src="https://cdn.otro.com/a.js" '
            'integrity=""></script>')
    assert _kinds(html) == ["sri-ausente"]


def test_subrecurso_http_en_pagina_https():
    html = '<script src="http://cdn.otro.com/a.js"></script>'
    hallazgos = sri_findings(html, BASE, "text/html")
    assert [h["kind"] for h in hallazgos] == ["subrecurso-http"]
    assert hallazgos[0]["severity"] == "HIGH"


def test_protocolo_relativo_de_tercero_si_se_marca():
    html = '<script src="//cdn.otro.com/a.js"></script>'
    assert _kinds(html) == ["sri-ausente"]


# -------------------------------------------------------------- piezas

@pytest.mark.parametrize("valor, esperado", [
    (SHA, True),
    ("sha256-" + "A" * 43 + "=", True),
    ("sha512-" + "B" * 86 + "==", True),
    ("md5-abc", False),
    ("sha1-abc", False),
    ("abc", False),
    ("", False),
    (None, False),
    ("sha384-tiene espacios y basura", False),
])
def test_integridad_valida(valor, esperado):
    assert integridad_valida(valor) is esperado


@pytest.mark.parametrize("host, reg", [
    ("cdn.ejemplo.com", "ejemplo.com"),
    ("ejemplo.com", "ejemplo.com"),
    ("a.b.c.ejemplo.com", "ejemplo.com"),
    ("localhost", "localhost"),
    ("", ""),
])
def test_dominio_registrable(host, reg):
    assert dominio_registrable(host) == reg


def test_el_limite_del_dominio_registrable_esta_declarado():
    """Con sufijos de varias etiquetas se pierde el hallazgo, y se dice.

    `a.co.uk` y `b.co.uk` son de DUENOS DISTINTOS y aqui se toman por
    el mismo. Es un falso NEGATIVO elegido a conciencia: la alternativa
    era una lista de sufijos publicos a medias, o una dependencia con
    dos caminos segun este instalada — que es el fallo que costo caro
    en el fix de XSS almacenado.
    """
    assert mismo_dueno("a.co.uk", "b.co.uk") is True

    import attacks.subrecursos as mod
    assert "LIMITE DECLARADO" in (mod.__doc__ or ""), (
        "se quito del docstring la declaracion de este limite; un "
        "falso negativo conocido y no escrito es peor que uno "
        "desconocido")


def test_es_html_sin_cabecera_asume_html():
    """Conservador: mejor mirar de mas que perder un hallazgo real."""
    assert es_html("") is True
    assert es_html("text/html") is True
    assert es_html("application/json") is False


def test_recursos_de_lee_comillas_simples_y_sin_comillas():
    html = ("<script src='https://cdn.otro.com/a.js'></script>"
            "<script src=https://cdn.otro.com/b.js></script>")
    assert len(recursos_de(html)) == 2


# --------------------------------------------------------- estructural

def test_todo_kind_emitido_esta_publicado():
    """`tipos_de_hallazgo()` tiene que cubrir lo que el modulo emite.

    El arnes lo usa para exigir que cada criterio tenga su trampa. Si
    un `kind` nuevo no aparece aqui, sube el TN sin que nadie mida la
    deteccion — ya paso con 13 criterios de 32 en el recon de dominio.
    """
    import inspect
    import re as _re

    fuente = inspect.getsource(sri_findings)
    emitidos = set(_re.findall(r'"kind":\s*"([a-z-]+)"', fuente))
    publicados = set(tipos_de_hallazgo())

    assert emitidos <= publicados, (
        f"emite {sorted(emitidos - publicados)} y no lo publica")
    assert publicados <= emitidos, (
        f"publica {sorted(publicados - emitidos)} y no lo emite")
