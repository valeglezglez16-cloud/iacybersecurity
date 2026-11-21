"""Helpers de render del dashboard.

Son funciones puras que devuelven HTML como string, asi que se prueban
sin levantar Streamlit. Importa fijarlas por dos razones concretas del
proyecto:

  · Los nombres de clase (`card`, `sev`, `led`, `term-box`...) los
    inyecta este Python como texto y los consume `theme.css`. Si alguien
    renombra una clase en el CSS, nada falla: la UI se rompe en
    silencio. Aqui queda el contrato.
  · Todo lo que se pinta con `unsafe_allow_html` tiene que escapar la
    entrada. Un nombre de vulnerabilidad o una URL vienen del objetivo
    auditado, que en el modo Avanzado puede ser un sitio ajeno.
"""
import pytest

from dashboard.components import (
    cvss_band,
    cvss_dial,
    esc,
    led,
    posture_color,
    posture_ring,
    section_label,
    severity_badge,
    severity_icon,
    tab_header,
)
from dashboard.tabs.advanced import _verdict_line
from dashboard.tabs.recon import _finding_card, _normalizar_entrada


# ---------------------------------------------------------------
# Escapado: la entrada puede venir del objetivo auditado
# ---------------------------------------------------------------
def test_esc_neutraliza_markup():
    assert esc("<script>alert(1)</script>") == (
        "&lt;script&gt;alert(1)&lt;/script&gt;")


def test_esc_escapa_el_ampersand_primero():
    """Si '&' se escapara al final, '&lt;' se convertiria en
    '&amp;lt;' y el texto saldria roto."""
    assert esc("<a & b>") == "&lt;a &amp; b&gt;"


def test_esc_tolera_none():
    assert esc(None) == ""
    assert esc("") == ""


def test_tab_header_escapa_titulo_y_crumb():
    html = tab_header("<b>c</b>", "<img src=x onerror=1>", "<i>lead</i>")
    assert "<img src=x" not in html
    assert "&lt;img src=x" in html
    assert "<b>c</b>" not in html


def test_section_label_escapa():
    assert "<script>" not in section_label("<script>x</script>")


# ---------------------------------------------------------------
# Contrato con theme.css: nombres de clase
# ---------------------------------------------------------------
def test_severity_badge_usa_las_clases_del_tema():
    html = severity_badge("CRITICAL")
    assert "class='sev sev-CRITICAL'" in html


def test_led_usa_las_clases_del_tema():
    on = led("CMS", True, "127.0.0.1:5000")
    off = led("CMS", False)
    assert "class='led on'" in on and "online" in on
    assert "class='led off'" in off and "offline" in off
    assert "127.0.0.1:5000" in on


def test_posture_ring_usa_la_clase_del_tema():
    html = posture_ring(72.0)
    assert "class='posture-ring'" in html
    assert "class='ring-value'" in html


# ---------------------------------------------------------------
# CVSS: bandas y dial
# ---------------------------------------------------------------
@pytest.mark.parametrize("score,band", [
    (10.0, "Critica"), (9.0, "Critica"),
    (8.9, "Alta"), (7.0, "Alta"),
    (6.9, "Media"), (4.0, "Media"),
    (3.9, "Baja"), (0.1, "Baja"),
    (0.0, "Ninguna"),
])
def test_cvss_band_por_umbral(score, band):
    assert cvss_band(score) == band


def test_cvss_dial_ancho_proporcional():
    assert "width:98%" in cvss_dial(9.8)
    assert "width:0%" in cvss_dial(0.0)
    assert "width:100%" in cvss_dial(10.0)


def test_cvss_dial_clampa_fuera_de_rango():
    """Un CVSS invalido no debe pintar una barra de 200% de ancho."""
    assert "width:100%" in cvss_dial(42.0)
    assert "width:0%" in cvss_dial(-3.0)


def test_cvss_dial_muestra_la_banda():
    assert "Critica" in cvss_dial(9.8)


# ---------------------------------------------------------------
# Iconos y colores
# ---------------------------------------------------------------
def test_severity_icon_cubre_las_cuatro_severidades():
    """Las cuatro del catalogo (ver CLAUDE.md), nada de emojis."""
    iconos = {sev: severity_icon(sev)
              for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    assert len(set(iconos.values())) == 4
    assert all(i.startswith("[") and i.endswith("]")
               for i in iconos.values())


def test_severity_icon_desconocida_no_rompe():
    assert severity_icon("RARA") == "[ ]"
    assert severity_icon("") == "[ ]"


def test_posture_color_empeora_al_bajar_el_score():
    colores = [posture_color(s) for s in (90, 70, 50, 20)]
    assert len(set(colores)) == 4          # una banda por tramo


def test_posture_color_en_los_umbrales():
    assert posture_color(80) == posture_color(95)
    assert posture_color(79) != posture_color(80)


# ---------------------------------------------------------------
# Linea de veredicto (pestana Avanzado)
# ---------------------------------------------------------------
def test_verdict_line_vacia_si_no_se_verifico():
    assert _verdict_line({"vuln": "X"}) == ""
    assert _verdict_line({"vuln": "X", "verdict": None}) == ""


def test_verdict_line_confirmado_en_verde():
    html = _verdict_line({"verdict": {
        "status": "CONFIRMED", "payload_hits": 3, "payload_attempts": 3,
        "control_hits": 0, "control_attempts": 3}})
    assert "CONFIRMED" in html
    assert "var(--success)" in html
    assert "3/3" in html


def test_verdict_line_probable_en_ambar():
    html = _verdict_line({"verdict": {
        "status": "PROBABLE", "payload_hits": 2, "payload_attempts": 3,
        "control_hits": 0, "control_attempts": 3}})
    assert "var(--warning)" in html


def test_verdict_line_muestra_el_control():
    """El conteo del control es lo que justifica el veredicto: tiene que
    estar a la vista, no escondido en el JSON."""
    html = _verdict_line({"verdict": {
        "status": "CONFIRMED", "payload_hits": 3, "payload_attempts": 3,
        "control_hits": 0, "control_attempts": 3}})
    assert "control 0/3" in html


# ---------------------------------------------------------------
# Tarjeta de hallazgo de dominio (pestana Recon)
# ---------------------------------------------------------------
def test_finding_card_escapa_lo_que_viene_del_objetivo():
    """El nombre de un subdominio y el contenido de un TXT los escribe
    el dominio auditado, no el laboratorio."""
    html = _finding_card({
        "severity": "HIGH", "target": "<img src=x onerror=1>.ajeno.com",
        "title": "SPF con '+all'", "detail": "<script>alert(1)</script>"})
    assert "<img src=x" not in html
    assert "<script>" not in html
    assert "&lt;script&gt;" in html


def test_finding_card_marca_la_severidad():
    assert "chip danger" in _finding_card({"severity": "CRITICAL"})
    assert "chip warning" in _finding_card({"severity": "MEDIUM"})


def test_dominio_pelado_se_completa_a_https():
    """El recon externo empieza por el nombre del dominio, no por una
    URL: exigir el esquema solo obliga a escribirlo."""
    assert _normalizar_entrada("ejemplo.com") == "https://ejemplo.com"
    assert _normalizar_entrada("ejemplo.com/ruta") == "https://ejemplo.com/ruta"


def test_objetivo_local_se_completa_a_http():
    assert _normalizar_entrada("localhost:5000") == "http://localhost:5000"
    assert _normalizar_entrada("127.0.0.1:8000") == "http://127.0.0.1:8000"


def test_url_completa_se_respeta():
    assert _normalizar_entrada("http://target.lab/") == "http://target.lab"


# ---------------------------------------------------------------
# Lo tecnico no se traduce
# ---------------------------------------------------------------
def test_tech_marca_para_no_traducir_y_escapa():
    """El traductor del navegador no distingue prosa de datos: en una
    corrida real convirtio `/login` en `/iniciar sesion` y el nombre de
    la cabecera `content-security-policy` en su traduccion. Un informe
    vale por ser evidencia reproducible, y una ruta traducida no se
    puede pegar en un `curl` ni buscar en un log.

    Se ponen las DOS marcas porque no todos los traductores honran lo
    mismo: el atributo estandar y la clase que respeta Google."""
    from dashboard.components import tech

    out = tech("/login")
    assert 'translate="no"' in out
    assert "notranslate" in out
    assert "/login" in out
    # Y sigue escapando: la ruta viene del objetivo auditado.
    assert "<script>" not in tech("/<script>")
    assert "&lt;script&gt;" in tech("/<script>")
    assert tech(None).endswith("</span>")
