# -*- coding: utf-8 -*-
"""El objetivo que dice el tablero tiene que ser el objetivo que se ataca.

El fallo que esto vigila era MUDO, que es lo que lo hacia caro: el radio
de la barra lateral se marcaba en "Tienda Kirby (8000)", la cabecera
seguia diciendo 5000 y los doce vectores iban al CMS. Nadie se entera
mirando la pantalla; solo leyendo el log con atencion.

La causa: el campo "Endpoint personalizado" se declaraba con `key` Y con
`value=ss.cms_url`. Streamlit aplica `value=` SOLO la primera vez que
dibuja un widget con `key`; a partir de ahi devuelve lo que tiene
guardado. Asi que ese campo devolvia para siempre la URL con la que se
sembro y, unas lineas mas abajo del radio, volvia a asignar `cms_url`
con ella. El radio asignaba primero y el campo pisaba despues.

Que el expander estuviera CERRADO no salvaba nada: un `st.expander`
construye su contenido aunque este oculto (lo dice CLAUDE.md), asi que
el widget se declaraba igual en cada rerun.

Esto se prueba con el tablero de verdad (`AppTest`), no con un remedo:
el fallo vivia justo en la interaccion entre dos widgets de Streamlit,
asi que una prueba que no ejecute Streamlit no lo habria visto.

Medido por mutacion, y la primera medicion estuvo MAL: revertir solo el
`text_input` deja las cinco pruebas en verde, porque el `on_change` del
radio resiembra `custom_url` y tapa el pisoteo. El fallo necesita los
DOS bloques en su version vieja —radio sin `key` asignando en cada
rerun, y campo manual con `key` Y `value=`— y entonces fallan 3 de 5,
la primera con 5000 donde se pidio 8000. Una mutacion a medias que no
rompe nada no prueba que la prueba sirva: prueba que la mutacion fue
incompleta.
"""
from __future__ import annotations

from pathlib import Path

import pytest

st_testing = pytest.importorskip("streamlit.testing.v1")
AppTest = st_testing.AppTest

APP = Path(__file__).resolve().parent.parent / "dashboard" / "app.py"

CMS = "http://127.0.0.1:5000"
KIRBY = "http://127.0.0.1:8000"


def _tablero():
    """Arranca el tablero sin red ni API: solo interesa el selector."""
    at = AppTest.from_file(str(APP), default_timeout=90)
    at.session_state["api_key"] = ""        # "" = sin clave, a proposito
    return at.run()


def _radio(at):
    return at.sidebar.radio[0]


def test_arranca_en_la_tienda():
    """La tienda es el objetivo por omision: es contra lo que se demuestra.

    Esta prueba empezo exigiendo lo contrario, porque el tablero arrancaba
    en el CMS. Al cambiar el valor por omision, fallo — que es justo lo
    que tenia que hacer: un cambio de comportamiento con una prueba que
    lo fija delante.
    """
    at = _tablero()
    assert at.session_state["cms_url"] == KIRBY


def test_elegir_el_cms_cambia_el_objetivo_de_verdad():
    at = _tablero()
    assert at.session_state["cms_url"] == KIRBY

    _radio(at).set_value("CMS (5000)").run()
    assert at.session_state["cms_url"] == CMS, (
        "el radio dice CMS y el objetivo sigue siendo la tienda: "
        "los ataques irian al puerto equivocado sin avisar")


def test_el_objetivo_sobrevive_a_un_rerun():
    """El sintoma real: cambiaba, y al siguiente rerun volvia solo.

    Un rerun ocurre con CUALQUIER interaccion, incluido el boton que
    lanza el ciclo. Si el objetivo se revierte ahi, la corrida entera
    mide el target equivocado.

    Se cambia al CMS, que es el objetivo que NO es el de omision. Poner
    el que ya esta puesto no cambia nada, no dispara el `on_change` y la
    prueba pasaria sin ejercer el fallo: seria un guardia que no guarda.
    """
    at = _tablero()
    _radio(at).set_value("CMS (5000)").run()
    assert at.session_state["cms_url"] == CMS

    at.run()                                 # rerun sin tocar nada
    assert at.session_state["cms_url"] == CMS, (
        "el objetivo se revirtio solo en el siguiente rerun")

    at.run()
    assert at.session_state["cms_url"] == CMS


def test_se_puede_ir_y_volver():
    at = _tablero()
    _radio(at).set_value("CMS (5000)").run()
    assert at.session_state["cms_url"] == CMS
    _radio(at).set_value("Tienda Kirby (8000)").run()
    assert at.session_state["cms_url"] == KIRBY
    at.run()
    assert at.session_state["cms_url"] == KIRBY


def test_el_endpoint_personalizado_sigue_mandando_cuando_se_escribe():
    """La correccion no puede costar la funcion del campo manual.

    Arreglar el pisoteo desactivando el endpoint personalizado habria
    cambiado un fallo mudo por una perdida de funcionalidad.
    """
    at = _tablero()
    campo = next(t for t in at.sidebar.text_input if t.key == "custom_url")
    campo.set_value("http://127.0.0.1:9999").run()
    assert at.session_state["cms_url"] == "http://127.0.0.1:9999"


def test_el_radio_resiembra_el_campo_manual():
    """Tras elegir en el radio, el campo manual muestra ESE objetivo.

    Si no, el campo seguiria enseñando la URL vieja y el siguiente que
    lo editara (o cualquier codigo que lo leyera) trabajaria con un
    valor que ya no es el objetivo.
    """
    at = _tablero()
    _radio(at).set_value("Tienda Kirby (8000)").run()
    assert at.session_state["custom_url"] == KIRBY
