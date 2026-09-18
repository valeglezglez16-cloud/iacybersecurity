"""Dispersion entre corridas: la evidencia de que la media se repite.

`indicators()` agrega TODOS los escenarios de TODAS las repeticiones en
un unico promedio. Con eso el Capitulo IV solo puede afirmar "tasa de
deteccion 100 %", sin poder responder si ese 100 % salio de tres
corridas identicas o de un detector ruidoso que promedio bien de
casualidad. Estos tests fijan la aritmetica de la serie por corrida y
de su resumen estadistico.
"""
import json

import pytest

from lab.metrics import dispersion
from lab.validation import export_markdown
from tests.test_validation import _report, _run, _scen


# ---------------------------------------------------------------
# El helper puro
# ---------------------------------------------------------------
def test_serie_constante_no_tiene_varianza():
    d = dispersion([100.0, 100.0, 100.0])
    assert d.n == 3
    assert d.mean == 100.0
    assert d.stdev == 0.0
    assert d.cv == 0.0
    assert d.estable is True


def test_serie_variable_reporta_sigma_y_rango():
    d = dispersion([90.0, 95.0, 100.0])
    assert d.mean == 95.0
    assert d.stdev == 5.0          # desviacion MUESTRAL (n-1)
    assert (d.minimum, d.maximum) == (90.0, 100.0)
    assert d.cv == pytest.approx(5.26, abs=0.01)
    assert d.estable is False


def test_una_sola_observacion_no_evidencia_estabilidad():
    """stdev muestral no existe con n=1. Se reporta 0.0, pero `estable`
    queda en False: una corrida unica no prueba que el valor se repita."""
    d = dispersion([100.0])
    assert d.n == 1
    assert d.stdev == 0.0
    assert d.estable is False


def test_serie_vacia():
    d = dispersion([])
    assert d.n == 0 and d.mean == 0.0 and d.estable is False


def test_cv_no_divide_por_cero():
    d = dispersion([0.0, 0.0])
    assert d.cv == 0.0


# ---------------------------------------------------------------
# La serie por corrida
# ---------------------------------------------------------------
def test_per_run_indicators_una_fila_por_corrida():
    rep = _report([
        _run([_scen("sql", rep=1), _scen("xss", rep=1)], rep=1),
        _run([_scen("sql", rep=2), _scen("xss", rep=2)], rep=2),
    ], reps=2)
    filas = rep.per_run_indicators()
    assert len(filas) == 2
    assert [f["rep"] for f in filas] == [1, 2]
    assert all(f["tasa_deteccion"] == 100.0 for f in filas)


def test_per_run_ignora_corridas_fallidas():
    rep = _report([
        _run([_scen("sql")], rep=1),
        _run([], rep=2, ok=False),
    ], reps=2)
    assert len(rep.per_run_indicators()) == 1


def test_dispersion_detecta_corrida_disidente():
    """Dos corridas perfectas y una que no mitigo: la media sola lo
    diluye, sigma lo delata."""
    rep = _report([
        _run([_scen("sql", rep=1), _scen("xss", rep=1)], rep=1),
        _run([_scen("sql", rep=2), _scen("xss", rep=2)], rep=2),
        _run([_scen("sql", rep=3),
              _scen("xss", rep=3, mitigado=False)], rep=3),
    ], reps=3)

    disp = rep.dispersion()
    assert disp["tasa_deteccion"].estable is True       # 100/100/100
    mit = disp["tasa_mitigacion"]
    assert mit.stdev > 0                                # 100/100/50
    assert mit.minimum == 50.0 and mit.maximum == 100.0
    assert mit.estable is False


def test_dispersion_tiempos_en_ms():
    rep = _report([
        _run([_scen("sql", rep=1, ms_ataque=1000)], rep=1),
        _run([_scen("sql", rep=2, ms_ataque=2000)], rep=2),
    ], reps=2)
    d = rep.dispersion()["ms_ataque_medio"]
    assert d.mean == 1500.0
    assert d.stdev == pytest.approx(707.11, abs=0.01)


def test_preservacion_funcional_por_corrida():
    rep = _report([
        _run([_scen("sql", rep=1)], rep=1, funcional=True),
        _run([_scen("sql", rep=2)], rep=2, funcional=False),
    ], reps=2)
    d = rep.dispersion()["preservacion_funcional"]
    assert d.minimum == 0.0 and d.maximum == 100.0


# ---------------------------------------------------------------
# Salida
# ---------------------------------------------------------------
def test_markdown_incluye_tabla_11_con_filas():
    rep = _report([
        _run([_scen("sql", rep=1)], rep=1),
        _run([_scen("sql", rep=2)], rep=2),
    ], reps=2)
    md = export_markdown(rep)
    assert "Tabla 11. Dispersion entre corridas" in md
    assert "| Indicador | n | Media | Desv. tipica | Min | Max | CV |" in md
    assert "| tasa_deteccion |" in md
    assert "<<dispersion>>" not in md      # el marcador se resolvio


def test_markdown_sin_corridas_validas_no_rompe():
    rep = _report([_run([], rep=1, ok=False)], reps=1)
    md = export_markdown(rep)
    assert "Sin corridas validas para calcular dispersion" in md
    assert "<<dispersion>>" not in md


def test_to_dict_expone_dispersion_y_serie():
    rep = _report([
        _run([_scen("sql", rep=1)], rep=1),
        _run([_scen("sql", rep=2)], rep=2),
    ], reps=2)
    d = rep.to_dict()
    assert "dispersion" in d and "por_corrida" in d
    assert d["dispersion"]["tasa_deteccion"]["estable"] is True
    assert len(d["por_corrida"]) == 2
    json.dumps(d)          # el reporte se exporta a JSON: debe serializar
