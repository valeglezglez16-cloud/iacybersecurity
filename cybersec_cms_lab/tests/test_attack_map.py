"""Trazabilidad al marco adversario: que no se invente nada.

Este modulo es el que sostiene el anexo de la tesis, asi que sus
riesgos no son de rendimiento sino de honestidad. Tres cosas se fijan
aqui:

  · que ningun identificador este inventado (todo ATT&CK que se cita
    existe en la tabla, y esa tabla se leyo de la fuente);
  · que los huecos se declaren en vez de rellenarse: CSRF no tiene
    tecnica ATT&CK, CWE-639 y CWE-1336 no publican CAPEC;
  · que la cobertura se mida con criterio ESTRICTO, porque una tabla
    donde todo sale cubierto no mide nada.
"""
import re

import pytest

from lab import attack_map
from lab.catalog import VULNERABILITIES

_TID = re.compile(r"^T\d{4}(\.\d{3})?$")
_CAPEC = re.compile(r"^CAPEC-\d+\b")
_MITIGACION = re.compile(r"^M\d{4}\b")


# ---------------------------------------------------------------
# Nada inventado
# ---------------------------------------------------------------
def test_todo_vector_del_catalogo_tiene_entrada():
    for v in VULNERABILITIES:
        assert attack_map.for_vuln(v.key) is not None, v.key


def test_toda_tecnica_citada_existe_en_la_tabla():
    """Si una clave cita T9999, el anexo saldria con un identificador
    que no existe. Aqui se cae antes."""
    for origen in (attack_map.VULN_MAP, attack_map.FINDING_MAP):
        for clave, m in origen.items():
            for tid in m.techniques:
                assert tid in attack_map.TECHNIQUES, f"{clave} -> {tid}"


def test_los_identificadores_tienen_la_forma_del_estandar():
    for tid, tec in attack_map.TECHNIQUES.items():
        assert _TID.match(tid), tid
        assert tec.tid == tid
        assert tec.name and tec.tactic and tec.tactic_id
        for mit in tec.mitigations:
            assert _MITIGACION.match(mit), f"{tid}: {mit}"


def test_los_capec_tienen_la_forma_del_estandar():
    for origen in (attack_map.VULN_MAP, attack_map.FINDING_MAP):
        for clave, m in origen.items():
            for c in m.capec:
                assert _CAPEC.match(c), f"{clave}: {c}"


def test_la_url_de_una_subtecnica_apunta_a_su_ficha():
    assert attack_map.technique("T1595.003").url.endswith(
        "/techniques/T1595/003/")
    assert attack_map.technique("T1190").url.endswith("/techniques/T1190/")


def test_solo_se_citan_contramedidas_d3fend_verificadas():
    """El catalogo D3FEND tiene 267 tecnicas: poner un identificador
    de memoria es justo lo que este modulo prohibe."""
    permitidas = {attack_map.D3_ITF, attack_map.D3_MFA, attack_map.D3_MA}
    for origen in (attack_map.VULN_MAP, attack_map.FINDING_MAP):
        for clave, m in origen.items():
            for d in m.d3fend:
                assert d in permitidas, f"{clave}: {d}"


# ---------------------------------------------------------------
# Los huecos se declaran
# ---------------------------------------------------------------
def test_csrf_no_tiene_tecnica_attack_y_lo_dice():
    """ATT&CK describe al adversario sobre la infraestructura, no al
    navegador de la victima abusado por un tercero."""
    m = attack_map.for_vuln("csrf")
    assert m.techniques == ()
    assert m.nota and "ATT&CK" in m.nota
    assert any("CAPEC-62" in c for c in m.capec)


@pytest.mark.parametrize("clave", ["idor", "ssti"])
def test_los_vectores_sin_capec_publicado_lo_declaran(clave):
    m = attack_map.for_vuln(clave)
    assert m.capec == ()
    assert m.nota, clave


def test_toda_entrada_sin_mapeo_completo_explica_por_que():
    """Una celda vacia sin motivo es indistinguible de un olvido."""
    for clave, m in attack_map.VULN_MAP.items():
        if not m.techniques or not m.capec:
            assert m.nota, f"{clave} tiene huecos sin explicar"


# ---------------------------------------------------------------
# La cobertura se mide con criterio estricto
# ---------------------------------------------------------------
def test_la_cobertura_solo_cuenta_el_modulo_de_recon():
    """Que un VECTOR reproduzca una tecnica no significa que el recon
    sepa descubrirla. Contarlo asi inflaba la cifra al 100 %."""
    estricta = attack_map.covered_techniques(solo_recon=True)
    total = attack_map.covered_techniques()
    assert set(estricta) < set(total)
    assert "T1505.003" in total and "T1505.003" not in estricta


def test_la_lista_de_aplicables_incluye_lo_que_no_se_cubre():
    """Si solo se listaran las cubiertas, el porcentaje siempre seria
    del 100 % y no mediria nada."""
    cob = attack_map.coverage()
    assert cob["no_cubiertas"], "nadie cubre el 100 % de ATT&CK"
    assert cob["porcentaje"] < 100


def test_las_parciales_no_cuentan_como_completas():
    cob = attack_map.coverage()
    for t in cob["parciales"]:
        assert t not in cob["cubiertas"]
        assert attack_map.PARCIALES[t], t


def test_lo_fuera_de_alcance_lleva_su_motivo():
    for tid, motivo in attack_map.FUERA_DE_ALCANCE.items():
        assert _TID.match(tid), tid
        assert len(motivo) > 20, tid


# ---------------------------------------------------------------
# El anexo une, no duplica
# ---------------------------------------------------------------
def test_la_trazabilidad_toma_severidad_y_cwe_del_catalogo():
    filas = {f["clave"]: f for f in attack_map.traceability_rows()}
    for v in VULNERABILITIES:
        assert filas[v.key]["severidad"] == v.severity
        assert filas[v.key]["cwe"] == v.cwe
        assert filas[v.key]["owasp"] == v.owasp


def test_el_anexo_en_markdown_lleva_las_doce_filas_y_los_huecos():
    md = attack_map.to_markdown()
    for v in VULNERABILITIES:
        assert v.name in md, v.key
    assert "Huecos del marco" in md
    assert "Cobertura de Reconnaissance" in md


def test_el_csv_tiene_una_fila_por_vector():
    filas = attack_map.to_csv().strip().splitlines()
    assert len(filas) == len(VULNERABILITIES) + 1


def test_los_alias_de_hallazgo_resuelven_al_mismo_mapeo():
    """Los tipos de una misma familia comparten mapeo: repetirlo por
    cada variante seria otra fuente que desincronizar."""
    assert attack_map.for_finding("spf-permissive") is \
        attack_map.for_finding("spf-missing")
    assert attack_map.for_finding("tls-untrusted") is \
        attack_map.for_finding("tls-expired")
    assert attack_map.for_finding("no-existe-este-tipo") is None


# ---------------------------------------------------------------
# Quien usa esto: se cita, no se implementa
# ---------------------------------------------------------------
_ACTOR = re.compile(r"^[GS]\d{4}$")


def test_los_identificadores_de_adversario_tienen_la_forma_del_estandar():
    for tid, actores in attack_map.ADVERSARIOS.items():
        assert tid in attack_map.TECHNIQUES, tid
        assert actores, tid
        for a in actores:
            assert _ACTOR.match(a.aid), f"{tid}: {a.aid}"
            assert a.nombre and a.nota, a.aid


def test_la_url_distingue_grupo_de_software():
    """Un G#### vive en /groups/ y un S#### en /software/: cruzarlos
    da un enlace roto en el anexo, que es justo donde se revisa."""
    for actores in attack_map.ADVERSARIOS.values():
        for a in actores:
            carpeta = "/groups/" if a.aid.startswith("G") else "/software/"
            assert carpeta in a.url, a.aid
            assert a.url.endswith(f"/{a.aid}/")
            assert a.es_grupo == a.aid.startswith("G")


def test_solo_se_citan_adversarios_de_tecnicas_que_el_lab_reproduce():
    """Citar un grupo de una tecnica que el laboratorio no toca seria
    decorar el anexo con nombres que no vienen a cuento."""
    reproducidas = set(attack_map.covered_techniques())
    for tid in attack_map.ADVERSARIOS:
        assert tid in reproducidas, tid


def test_adversarios_de_vuln_no_repite_y_resuelve_por_tecnica():
    de_sql = attack_map.adversarios_de_vuln("sql")
    ids = [a.aid for a in de_sql]
    assert ids and len(ids) == len(set(ids))
    assert "S0225" in ids           # sqlmap, via T1190
    assert attack_map.adversarios_de_vuln("csrf") == []   # sin tecnica


def test_ningun_adversario_citado_se_implementa_en_el_codigo():
    """La linea que no se cruza: esto es marco teorico. Si algun dia
    aparece un modulo que emule a G0007 o empaquete a S0225, este test
    lo detiene antes de que llegue a la tesis."""
    from pathlib import Path

    raiz = Path(__file__).resolve().parent.parent
    ids = {a.aid for ac in attack_map.ADVERSARIOS.values() for a in ac}
    permitidos = {raiz / "lab" / "attack_map.py"}
    for py in list((raiz / "attacks").rglob("*.py")) + \
            list((raiz / "lab").rglob("*.py")):
        if py in permitidos or py.name.startswith("test_"):
            continue
        texto = py.read_text(encoding="utf-8", errors="ignore")
        for aid in ids:
            assert aid not in texto, f"{py.name} menciona {aid}"
