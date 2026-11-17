# -*- coding: utf-8 -*-
"""Secuencia de capturas para el video demostrativo.

Recorre el ciclo completo en el tablero y guarda una captura por toma del
guion. Se ejecuta por tramos para poder revisar cada pantalla antes de
seguir, en vez de un script a ciegas.

Uso:
    python secuencia.py 1     tienda, tablero y ataques
    python secuencia.py 2     analisis con IA
    python secuencia.py 3     parches y verificacion
    python secuencia.py 4     validacion y tienda despues
"""
from __future__ import annotations

import json
import sys
import time

from capturar import (Navegador, TABLERO, TIENDA, HAY_TEXTO,
                      clic, pestana, quieto)


def seccion(nav: Navegador, nombre: str) -> None:
    """Las cuatro secciones de primer nivel del tablero (control
    segmentado, no pestanas)."""
    clic(nav, nombre, espera=3)


def tramo1(nav: Navegador) -> None:
    print("  TRAMO 1 · la tienda y los doce ataques")
    nav.ir(TIENDA, 4)
    nav.captura("01_tienda_funcionando")

    nav.ir(f"{TIENDA}/register", 3)
    nav.captura("02_tienda_registro")

    nav.ir(TABLERO, 10)
    nav.esperar(HAY_TEXTO % json.dumps("IACYBERSECURITY"), 90, "tablero")
    # Objetivo: la tienda, que es la del guion
    clic(nav, "Tienda Kirby", espera=4)
    nav.captura("03_tablero_inicio")

    seccion(nav, "Operacion")
    pestana(nav, "Ataques")
    nav.captura("04_ataques_antes")

    print("    lanzando los doce ataques…")
    clic(nav, "Ejecutar todos", espera=3)
    quieto(nav, 300)
    nav.captura("05_ataques_resultado")


def tramo2(nav: Navegador) -> None:
    print("  TRAMO 2 · el analisis con IA")
    nav.ir(TABLERO, 10)
    nav.esperar(HAY_TEXTO % json.dumps("IACYBERSECURITY"), 90, "tablero")
    seccion(nav, "Operacion")
    pestana(nav, "Analisis IA")
    nav.captura("06_analisis_antes")
    print("    analizando (puede tardar varios minutos)…")
    clic(nav, "Analizar", espera=3)
    quieto(nav, 900)
    nav.captura("07_analisis_dossiers")


def tramo3(nav: Navegador) -> None:
    print("  TRAMO 3 · parches y verificacion")
    nav.ir(TABLERO, 10)
    nav.esperar(HAY_TEXTO % json.dumps("IACYBERSECURITY"), 90, "tablero")
    seccion(nav, "Operacion")
    pestana(nav, "Parches")
    nav.captura("08_parches_antes")
    print("    aplicando…")
    clic(nav, "Aplicar", espera=3)
    quieto(nav, 600)
    nav.captura("09_parches_aplicados")
    print("    verificando…")
    clic(nav, "Verificar", espera=3)
    quieto(nav, 600)
    nav.captura("10_verificacion")


def tramo4(nav: Navegador) -> None:
    print("  TRAMO 4 · validacion y la tienda despues")
    nav.ir(TABLERO, 10)
    nav.esperar(HAY_TEXTO % json.dumps("IACYBERSECURITY"), 90, "tablero")
    seccion(nav, "Analisis")
    pestana(nav, "Posture")
    nav.captura("11_postura")
    pestana(nav, "Reporte")
    nav.captura("12_reporte")
    nav.ir(TIENDA, 4)
    nav.captura("13_tienda_despues")


TRAMOS = {"1": tramo1, "2": tramo2, "3": tramo3, "4": tramo4}

if __name__ == "__main__":
    cual = sys.argv[1] if len(sys.argv) > 1 else "1"
    if cual not in TRAMOS:
        raise SystemExit(f"tramo desconocido: {cual}. Hay {sorted(TRAMOS)}")
    nav = Navegador()
    t0 = time.time()
    try:
        TRAMOS[cual](nav)
    finally:
        nav.cerrar()
    print(f"  tramo {cual} en {time.time() - t0:.0f}s")
