"""Intervalos de confianza: que el 100 % lleve su margen.

`lab.stats` es puro, asi que se prueba sin red. Los valores de
referencia son los publicados para cada metodo; ademas se comprueba la
PROPIEDAD que define a Clopper-Pearson (la cola en cada limite vale
alfa/2), que no depende de haber copiado bien una tabla.
"""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from lab import stats
from lab.validation import (
    ScenarioResult,
    TargetRun,
    ValidationReport,
    export_markdown,
)


# ---------------------------------------------------------------
# Clopper-Pearson
# ---------------------------------------------------------------
def test_cp_valor_de_referencia_7_de_10():
    bajo, alto = stats.clopper_pearson(7, 10)
    assert bajo == pytest.approx(0.3475, abs=5e-4)
    assert alto == pytest.approx(0.9333, abs=5e-4)


def test_cp_todo_aciertos_tiene_forma_cerrada():
    """Con k = n el limite inferior es (alfa/2)**(1/n)."""
    for n in (1, 5, 24, 72):
        bajo, alto = stats.clopper_pearson(n, n)
        assert alto == 1.0
        assert bajo == pytest.approx(0.025 ** (1.0 / n), abs=1e-9)


def test_cp_cero_aciertos_es_el_espejo():
    for n in (1, 5, 24, 72):
        bajo, alto = stats.clopper_pearson(0, n)
        assert bajo == 0.0
        assert alto == pytest.approx(1.0 - 0.025 ** (1.0 / n), abs=1e-9)


@pytest.mark.parametrize("k,n", [(1, 12), (3, 24), (11, 12), (20, 24),
                                 (36, 72)])
def test_cp_cumple_la_propiedad_que_lo_define(k, n):
    """En cada limite, la cola binomial vale alfa/2."""
    bajo, alto = stats.clopper_pearson(k, n)
    assert stats._cola_superior(k, n, bajo) == pytest.approx(0.025, abs=1e-6)
    assert stats._cola_inferior(k, n, alto) == pytest.approx(0.025, abs=1e-6)


def test_el_100_por_ciento_de_24_no_es_el_de_72():
    """La leccion entera del modulo, en una prueba.

    Contar las tres repeticiones como ensayos independientes sube el
    limite inferior de 85,8 % a 95,0 % sin haber medido nada nuevo.
    """
    bajo_24, _ = stats.clopper_pearson(24, 24)
    bajo_72, _ = stats.clopper_pearson(72, 72)
    assert round(100 * bajo_24, 1) == 85.8
    assert round(100 * bajo_72, 1) == 95.0
    assert bajo_24 < bajo_72


def test_sin_datos_el_intervalo_es_el_trivial():
    assert stats.clopper_pearson(0, 0) == (0.0, 1.0)
    assert stats.wilson(0, 0) == (0.0, 1.0)


@pytest.mark.parametrize("k,n", [(-1, 5), (6, 5), (0, -1)])
def test_proporcion_imposible_se_rechaza(k, n):
    with pytest.raises(ValueError):
        stats.clopper_pearson(k, n)


# ---------------------------------------------------------------
# Wilson y cota de cero
# ---------------------------------------------------------------
def test_wilson_valor_de_referencia_7_de_10():
    bajo, alto = stats.wilson(7, 10)
    assert bajo == pytest.approx(0.3968, abs=5e-4)
    assert alto == pytest.approx(0.8922, abs=5e-4)


def test_wilson_es_mas_estrecho_que_el_exacto():
    """Clopper-Pearson es conservador: contiene al de Wilson aqui."""
    for k, n in [(7, 10), (20, 24), (3, 24)]:
        cb, ca = stats.clopper_pearson(k, n)
        wb, wa = stats.wilson(k, n)
        assert cb <= wb and wa <= ca


def test_wilson_nivel_desconocido_no_se_inventa():
    with pytest.raises(ValueError):
        stats.wilson(5, 10, nivel=0.8)


def test_cota_de_cero_es_la_regla_del_tres_exacta():
    assert stats.cota_superior_cero(24) == pytest.approx(
        1 - 0.05 ** (1 / 24), abs=1e-12)
    # La regla del tres (3/n) es su aproximacion para n grande.
    assert stats.cota_superior_cero(300) == pytest.approx(3 / 300, rel=0.01)
    assert stats.cota_superior_cero(0) == 1.0


def test_texto_de_una_proporcion():
    assert stats.proporcion(24, 24).texto() == (
        "100.0 % (IC 95 %: 85.8 a 100.0 %; 24 de 24)")
    assert stats.proporcion(0, 0).texto() == "sin datos"


# ---------------------------------------------------------------
# Conteo por caso
# ---------------------------------------------------------------
def _s(target, key, antes=True, aplicado=True, mitigado=True):
    return SimpleNamespace(target=target, key=key, explotable_antes=antes,
                           parche_aplicado=aplicado,
                           mitigado_despues=mitigado)


def _ciclo(reps=3, targets=("cms", "kirby"), keys=None):
    keys = keys or [f"v{i}" for i in range(12)]
    return [_s(t, k) for t in targets for k in keys for _ in range(reps)]


def test_la_unidad_es_el_caso_no_la_repeticion():
    ic = stats.intervalos_del_ciclo(_ciclo(reps=3))
    assert ic["casos"] == 24                 # no 72
    assert ic["repeticiones_por_caso"] == [3]
    assert ic["deteccion"]["aciertos"] == 24
    assert ic["deteccion"]["ic_bajo"] == 85.8
    assert ic["mitigacion"]["ic_bajo"] == 85.8
    assert ic["falsas_alarmas"]["aciertos"] == 0
    assert ic["falsas_alarmas"]["ic_alto"] == 14.2
    assert ic["falsas_alarmas_cota_superior_unilateral"] == 11.7


def test_un_fallo_en_una_repeticion_tumba_el_caso():
    """Conteo conservador: 2 de 3 no es un caso detectado."""
    scen = _ciclo(reps=3)
    scen[0].explotable_antes = False
    ic = stats.intervalos_del_ciclo(scen)
    assert ic["deteccion"]["aciertos"] == 23
    assert ic["deteccion"]["total"] == 24


def test_falsa_alarma_en_una_repeticion_cuenta_y_quita_la_cota():
    scen = _ciclo(reps=3)
    scen[5].mitigado_despues = False
    ic = stats.intervalos_del_ciclo(scen)
    assert ic["falsas_alarmas"]["aciertos"] == 1
    assert ic["mitigacion"]["aciertos"] == 23
    # La cota "de cero" solo se afirma cuando de verdad hubo cero.
    assert ic["falsas_alarmas_cota_superior_unilateral"] is None


def test_la_mitigacion_se_mide_sobre_los_casos_con_parche():
    scen = _ciclo(reps=2)
    for s in scen:
        if s.target == "kirby" and s.key == "v0":
            s.parche_aplicado = False
            s.mitigado_despues = False
    ic = stats.intervalos_del_ciclo(scen)
    assert ic["mitigacion"]["total"] == 23
    assert ic["mitigacion"]["aciertos"] == 23
    assert ic["falsas_alarmas"]["aciertos"] == 0


def test_acepta_diccionarios_igual_que_objetos():
    scen = [dict(target="cms", key="sql", explotable_antes=True,
                 parche_aplicado=True, mitigado_despues=True)]
    ic = stats.intervalos_del_ciclo(scen)
    assert ic["casos"] == 1 and ic["deteccion"]["aciertos"] == 1


def test_markdown_sin_casos_no_revienta():
    assert "Sin casos" in stats.format_intervalos_markdown({})


# ---------------------------------------------------------------
# Integracion con el arnes
# ---------------------------------------------------------------
def _reporte(reps=3):
    runs = []
    for target in ("cms", "kirby"):
        for rep in range(1, reps + 1):
            scen = [ScenarioResult(
                target=target, key=k, name=k, severity="HIGH",
                owasp="A03:2021", cwe="CWE-89", rep=rep,
                explotable_antes=True, parche_aplicado=True,
                mitigado_despues=True, origen_parche="catalogo")
                for k in ("sql", "path", "cmd")]
            runs.append(TargetRun(target=target, rep=rep, ok=True,
                                  funcional_ok=True, scenarios=scen))
    return ValidationReport(timestamp="t", reps=reps,
                            targets=["cms", "kirby"], runs=runs)


def test_el_reporte_expone_los_intervalos():
    rep = _reporte(reps=3)
    ic = rep.intervalos()
    assert ic["casos"] == 6                  # 2 objetivos x 3 vectores
    assert rep.to_dict()["intervalos"] == ic


def test_el_markdown_trae_la_tabla_12_y_la_advertencia():
    md = export_markdown(_reporte(reps=3))
    assert "Tabla 12. Intervalos de confianza" in md
    assert "Clopper-Pearson" in md
    assert "Cero observadas no es tasa cero" in md
    # Las tablas de siempre siguen ahi: el anadido no desplaza nada.
    for titulo in ("Tabla 9", "Tabla 10", "Tabla 11",
                   "Matriz de confusion del detector"):
        assert titulo in md


def test_reporte_vacio_no_inventa_intervalos():
    vacio = ValidationReport(timestamp="t", reps=1, targets=["cms"], runs=[])
    assert vacio.intervalos() == {}
    assert "Sin casos" in export_markdown(vacio)
