"""La bateria de flujos, medida contra un objetivo con trampas.

Contra los objetivos del laboratorio los quince flujos pasan. Eso no
prueba que la bateria detecte nada: prueba que no estorba. Aqui se le
pone delante una aplicacion sana y catorce variantes que rompen UNA
funcion legitima cada una, y se exige la matriz completa:

- contra la sana, ningun flujo falla (un fallo aqui es un falso
  positivo de la bateria);
- contra cada variante, falla el flujo que la vigila (si no, es un
  falso negativo) y no falla ninguno fuera del arrastre declarado (si
  no, la bateria no sabe decir QUE se rompio).

No es `slow`: la aplicacion corre en un hilo del propio proceso, sin
subprocesos ni archivos, y solo escucha en 127.0.0.1.
"""
from __future__ import annotations

import pytest

from lab import functional as F
from tests.fixtures.flujos_target import MODOS, servir


@pytest.fixture(scope="module")
def linea_base():
    """Los quince flujos contra la aplicacion sana, una sola vez."""
    with servir("sano") as base:
        return F.run_flows(base)


def test_cada_flujo_tiene_su_trampa_y_cada_trampa_su_flujo():
    """Un flujo sin variante que lo tumbe no esta medido."""
    vigilados = {flujos[0] for flujos in MODOS.values() if flujos}
    # `inicio` es disponibilidad pura: lo que lo tumba es que el
    # objetivo no levante, y eso ya lo cubre `health_check`.
    assert vigilados == set(F.nombres()) - {"inicio"}
    for flujos in MODOS.values():
        for flujo in flujos:
            assert flujo in F.nombres(), flujo


def test_contra_el_objetivo_sano_no_falla_ningun_flujo(linea_base):
    fallidos = [(r.nombre, r.detalle) for r in linea_base if not r.ok]
    assert fallidos == [], f"falsos positivos de la bateria: {fallidos}"
    assert len(linea_base) == len(F.FLUJOS)


@pytest.mark.parametrize("modo", sorted(m for m, f in MODOS.items() if f))
def test_cada_rotura_tumba_lo_suyo_y_nada_mas(modo, linea_base):
    esperados = MODOS[modo]
    with servir(modo) as base:
        despues = F.run_flows(base)
    caidos = F.regresiones(linea_base, despues)
    assert esperados[0] in caidos, (
        f"modo {modo}: no cayo {esperados[0]!r}, que es quien lo vigila")
    assert sorted(caidos) == sorted(esperados), (
        f"modo {modo}: cayeron {caidos}, se esperaba {list(esperados)}")


def test_el_resumen_contra_una_rotura_real(linea_base):
    with servir("saludo-roto") as base:
        despues = F.run_flows(base)
    r = F.resumen(linea_base, despues)
    assert r["ok_antes"] == len(F.FLUJOS)
    assert r["conservados"] == len(F.FLUJOS) - 1
    assert r["regresiones"] == ["vista-previa-nombre"]
    assert r["detalle"]["vista-previa-nombre"]["parche"] == "ssti"


def test_reset_datos_contra_un_objetivo_vivo():
    with servir("sano") as base:
        assert F.reset_datos(base) is True
