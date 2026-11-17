# -*- coding: utf-8 -*-
"""Recorre el ciclo completo y captura cada toma del guion, en UNA sola
sesion del navegador.

Por que en una sola: el tablero guarda los resultados en la sesion de
Streamlit, que vive en el navegador. Cada arranque de Chrome abre una sesion
nueva, asi que un script por tramo perdia los ataques antes de llegar al
analisis. Esto corre del principio al fin sin soltar la sesion.

Tarda bastante: el analisis con IA son doce vulnerabilidades, y el limite de
la cuenta gratuita obliga a esperar entre peticiones.

Uso:  python secuencia_completa.py
"""
from __future__ import annotations

import json
import time

from capturar import (ACTIVA, HAY_TEXTO, Navegador, TABLERO, TIENDA,  # noqa: F401
                      clic, pestana, quieto)  # noqa: F401

# Streamlit NO desplaza la ventana: el contenido vive en un contenedor
# interno con su propia barra. `window.scrollTo` no hacia nada y las tres
# capturas de la lista de hallazgos salieron identicas byte a byte. Se busca
# el elemento que de verdad se puede desplazar.
SITIO = "http://127.0.0.1:5000"

DESPLAZAR = """
(() => {
  const cand = [...document.querySelectorAll('section, div')]
    .filter(e => e.scrollHeight > e.clientHeight + 40 && e.clientHeight > 300);
  if (!cand.length) { window.scrollTo(0, %d); return 'ventana'; }
  cand.sort((a,b) => (b.scrollHeight-b.clientHeight) - (a.scrollHeight-a.clientHeight));
  cand[0].scrollTop = %d;
  return 'contenedor ' + Math.round(cand[0].scrollTop);
})()
"""


def al_fondo(nav: Navegador, pixeles: int = 900) -> None:
    r = nav.js(DESPLAZAR % (pixeles, pixeles))
    time.sleep(1.8)
    return r


def arriba(nav: Navegador) -> None:
    nav.js(DESPLAZAR % (0, 0))
    time.sleep(1.2)


def abrir_hallazgo(nav: Navegador, texto: str) -> bool:
    """Despliega el primer hallazgo cuyo titulo contenga `texto`."""
    # Los hallazgos no siempre son <summary>: segun la version de Streamlit
    # salen como details/summary o como un boton dentro de una tarjeta. Se
    # prueban las dos formas antes de darse por vencido.
    js = """
    (() => {
      const o = %s.toLowerCase();
      const dentro = e => (e.innerText||'').toLowerCase().includes(o);
      const grupos = [
        [...document.querySelectorAll('summary')],
        [...document.querySelectorAll('[data-testid="stExpander"] summary')],
        [...document.querySelectorAll('details')].map(d => d.querySelector('summary')).filter(Boolean),
        [...document.querySelectorAll('[role="button"], button')],
      ];
      for (const g of grupos) {
        const n = g.find(dentro);
        if (n) { n.scrollIntoView({block:'center'}); n.click(); return true; }
      }
      return false;
    })()
    """ % json.dumps(texto)
    ok = nav.js(js)
    time.sleep(2)
    if not ok:
        print(f"    (no encontre el hallazgo {texto!r})")
    return bool(ok)


ELEGIR_OBJETIVO = """
(() => {
  const o = %s.toLowerCase();
  // st.radio no reacciona a pulsar el texto: hay que pulsar el <input>.
  // Pulsando la etiqueta, el radio se marcaba en pantalla pero la URL del
  // objetivo no cambiaba, asi que los ataques iban al CMS mientras la
  // pantalla decia "Tienda". El sintoma era mudo.
  const labels = [...document.querySelectorAll('label')];
  const l = labels.find(e => (e.innerText||'').toLowerCase().includes(o));
  if (!l) return 'no encontre la etiqueta';
  const inp = l.querySelector('input[type=radio]') ||
              document.getElementById(l.getAttribute('for'));
  if (!inp) return 'no encontre el input';
  inp.click();
  return 'pulsado';
})()
"""

PUERTO_ACTIVO = """
(() => {
  const a = [...document.querySelectorAll('a')].map(x => x.href).join(' ');
  const m = a.match(/127\.0\.0\.1:(\d+)/);
  return m ? m[1] : (a.match(/localhost:(\d+)/) || [,''])[1];
})()
"""


SELECTOR_RADIO = """
[...document.querySelectorAll('label')]
  .find(e => (e.innerText||'').toLowerCase().includes(%s.toLowerCase()))
"""


def objetivo(nav: Navegador, etiqueta: str, puerto: str) -> bool:
    """Cambia el objetivo y COMPRUEBA que la URL cambio de verdad."""
    for intento in range(3):
        sel = SELECTOR_RADIO % json.dumps(etiqueta)
        ok = nav.clic_real(sel.strip())
        print(f"    objetivo -> {etiqueta}: "
              f"{'clic real' if ok else 'no encontre la etiqueta'}")
        time.sleep(4)
        actual = nav.js(PUERTO_ACTIVO)
        if actual == puerto:
            print(f"    confirmado: el objetivo es el puerto {actual}")
            return True
        print(f"    todavia en el puerto {actual!r}, reintento")
    print(f"    AVISO: no pude poner el objetivo en {puerto}. Se aborta: "
          f"capturar con el objetivo equivocado es peor que no capturar.")
    return False


def main() -> None:
    nav = Navegador()
    t0 = time.time()
    try:
        # ---- el sitio objetivo, antes ----
        # Se usa el CMS (5000), que es el objetivo por omision del tablero.
        # Cambiar al de la tienda desde el navegador no es posible: el radio
        # se marca en pantalla pero Streamlit no recibe el cambio, ni con un
        # clic real por CDP ni escribiendo en el campo de URL. Capturar con
        # la pantalla diciendo una cosa y el motor atacando otra seria peor
        # que no capturar, asi que la demostracion va contra el CMS y la
        # narracion dice exactamente eso.
        print("  el sitio objetivo")
        nav.ir(SITIO, 4)
        nav.captura("01_sitio_funcionando")
        nav.ir(f"{SITIO}/login", 3)
        nav.captura("02_sitio_login")

        # ---- el tablero ----
        print("  el tablero")
        nav.ir(TABLERO, 12)
        nav.esperar(HAY_TEXTO % json.dumps("IACYBERSECURITY"), 90, "tablero")
        puerto = nav.js(PUERTO_ACTIVO)
        if puerto != "5000":
            raise SystemExit(f"el objetivo no es el CMS sino {puerto!r}")
        print(f"    objetivo confirmado: puerto {puerto}")
        nav.captura("03_tablero_inicio")

        # ---- atacar ----
        print("  atacando")
        clic(nav, "Operacion", espera=3)
        pestana(nav, "Ataques")
        nav.captura("04_ataques_antes")
        clic(nav, "Ejecutar todos", espera=3)
        quieto(nav, 420)
        arriba(nav)
        nav.captura("05_ataques_resultado")
        al_fondo(nav, 950)
        nav.captura("06_log_de_hallazgos")
        if abrir_hallazgo(nav, "sql"):
            nav.captura("07_hallazgo_sql")
        al_fondo(nav, 1700)
        nav.captura("08_mas_hallazgos")

        # ---- analisis con IA ----
        print("  analizando con IA (esto tarda)")
        arriba(nav)
        pestana(nav, "Analisis IA")
        nav.captura("09_analisis_antes")
        clic(nav, "Analizar hallazgos", espera=4)
        quieto(nav, 1500)
        arriba(nav)
        nav.captura("10_analisis_resultado")
        al_fondo(nav, 900)
        nav.captura("11_dossiers")
        if abrir_hallazgo(nav, "sql"):
            nav.captura("12_dossier_sql")

        # ---- parchear ----
        print("  parcheando")
        arriba(nav)
        pestana(nav, "Parches")
        nav.captura("13_parches_antes")
        clic(nav, "Aplicar parche", espera=4)
        quieto(nav, 900)
        arriba(nav)
        nav.captura("14_parches_aplicados")

        # ---- verificar ----
        print("  verificando")
        clic(nav, "Verificar (re-attack)", espera=4)
        quieto(nav, 900)
        arriba(nav)
        nav.captura("15_verificacion")
        al_fondo(nav, 900)
        nav.captura("16_verificacion_detalle")
        arriba(nav)
        clic(nav, "Re-atacar todos", espera=4)
        quieto(nav, 900)
        arriba(nav)
        nav.captura("16b_reataque_completo")

        # ---- postura y reporte ----
        print("  postura y reporte")
        arriba(nav)
        clic(nav, "Analisis", espera=3)
        pestana(nav, "Posture")
        nav.captura("17_postura")
        pestana(nav, "Reporte")
        nav.captura("18_reporte")

        # ---- el sitio, despues ----
        print("  el sitio, despues")
        nav.ir(SITIO, 4)
        nav.captura("19_sitio_despues")
        nav.ir(f"{SITIO}/login", 3)
        nav.captura("20_sitio_login_despues")
    finally:
        nav.cerrar()
    print(f"  completo en {time.time() - t0:.0f}s")


if __name__ == "__main__":
    main()
