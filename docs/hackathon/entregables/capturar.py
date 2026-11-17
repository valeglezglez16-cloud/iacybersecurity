# -*- coding: utf-8 -*-
"""Arnes de captura para el video demostrativo.

Conduce un Chrome en modo headless por CDP y guarda capturas a 1920x1080.

Por que no se usa el panel del navegador del asistente: escala a 800 px de
ancho y un video en 1080p a partir de eso se ve borroso. CDP permite fijar las
medidas del dispositivo y capturar a resolucion completa.

Por que no se usa Selenium: hace falta un driver instalado y aqui no se puede
dar por hecho. CDP habla directo con el Chrome que ya esta en el equipo.

Uso:
    python capturar.py --probar      una sola captura, para comprobar
    python capturar.py               la secuencia completa
"""
from __future__ import annotations

import base64
import json
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

import requests
import websocket

AQUI = Path(__file__).parent
SALIDA = AQUI / "capturas_video"
ANCHO, ALTO = 1920, 1080

CHROMES = [
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
]
TABLERO = "http://127.0.0.1:8501"
TIENDA = "http://127.0.0.1:8000"


def _puerto_libre() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Navegador:
    """Chrome headless manejado por CDP."""

    def __init__(self) -> None:
        exe = next((c for c in CHROMES if Path(c).exists()), None)
        if not exe:
            raise SystemExit("no se encontro Chrome ni Edge")
        self.puerto = _puerto_libre()
        self.perfil = AQUI / "_perfil_captura"
        self.proc = subprocess.Popen(
            [exe, "--headless=new", "--disable-gpu", "--hide-scrollbars",
             f"--remote-debugging-port={self.puerto}",
             f"--user-data-dir={self.perfil}",
             f"--window-size={ANCHO},{ALTO}", "about:blank"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.ws = None
        self._id = 0
        self._conectar()

    def _reconectar(self) -> None:
        """Vuelve a engancharse a la pestana que ya estaba abierta, sin
        recargarla: recargar perderia la sesion de Streamlit."""
        try:
            if self.ws:
                self.ws.close()
        except Exception:
            pass
        pestanas = requests.get(
            f"http://127.0.0.1:{self.puerto}/json", timeout=5).json()
        pagina = next(p for p in pestanas if p["type"] == "page")
        self.ws = websocket.create_connection(
            pagina["webSocketDebuggerUrl"], timeout=300)
        self._id += 1000
        for m in ("Page.enable", "Runtime.enable"):
            self._id += 1
            self.ws.send(json.dumps({"id": self._id, "method": m,
                                     "params": {}}))
            while True:
                msg = json.loads(self.ws.recv())
                if msg.get("id") == self._id:
                    break

    def _conectar(self, espera: float = 30) -> None:
        fin = time.time() + espera
        while time.time() < fin:
            try:
                pestanas = requests.get(
                    f"http://127.0.0.1:{self.puerto}/json", timeout=2).json()
                pagina = next(p for p in pestanas if p["type"] == "page")
                self.ws = websocket.create_connection(
                    pagina["webSocketDebuggerUrl"], timeout=300)
                self.cmd("Page.enable")
                self.cmd("Runtime.enable")
                self.cmd("Emulation.setDeviceMetricsOverride",
                         width=ANCHO, height=ALTO, deviceScaleFactor=1,
                         mobile=False)
                return
            except Exception:
                time.sleep(0.5)
        raise SystemExit("no se pudo hablar con Chrome por CDP")

    def cmd(self, metodo: str, **params):
        """Manda una orden a Chrome, reconectando si el socket se cae.

        Durante el analisis con IA, que son varios minutos, la conexion se
        abortaba (WinError 10053) y la corrida entera se perdia a mitad.
        Reconectar a la MISMA pestana conserva la sesion de Streamlit, que
        vive en la pagina: lo que se pierde es el socket, no el estado.
        """
        for intento in range(3):
            try:
                self._id += 1
                self.ws.send(json.dumps({"id": self._id, "method": metodo,
                                         "params": params}))
                while True:
                    msg = json.loads(self.ws.recv())
                    if msg.get("id") == self._id:
                        if "error" in msg:
                            raise RuntimeError(f"{metodo}: {msg['error']}")
                        return msg.get("result", {})
            except RuntimeError:
                raise
            except Exception as e:
                if intento == 2:
                    raise
                print(f"    (se cayo el socket: {type(e).__name__}; reconecto)")
                time.sleep(2)
                self._reconectar()

    def ir(self, url: str, espera: float = 3) -> None:
        self.cmd("Page.navigate", url=url)
        time.sleep(espera)

    def js(self, expresion: str):
        r = self.cmd("Runtime.evaluate", expression=expresion,
                     returnByValue=True, awaitPromise=True)
        return r.get("result", {}).get("value")

    def esperar(self, expresion_js: str, segundos: float = 120,
                etiqueta: str = "") -> bool:
        """Espera a que una expresion JS devuelva verdadero. Devuelve si lo
        logro; el llamador decide si eso es un fallo."""
        fin = time.time() + segundos
        while time.time() < fin:
            try:
                if self.js(expresion_js):
                    return True
            except Exception:
                pass
            time.sleep(1)
        if etiqueta:
            print(f"    (agoto la espera: {etiqueta})")
        return False

    def caja(self, js_selector: str):
        """Devuelve el centro en pixeles del primer elemento que cumpla el
        selector JS dado, o None."""
        r = self.js("""
        (() => {
          const n = %s;
          if (!n) return null;
          n.scrollIntoView({block:'center'});
          const b = n.getBoundingClientRect();
          if (!b.width || !b.height) return null;
          return {x: b.left + b.width/2, y: b.top + b.height/2};
        })()
        """ % js_selector)
        return r

    def clic_real(self, js_selector: str) -> bool:
        """Clic de raton de VERDAD, por CDP.

        Un `.click()` desde JavaScript no siempre llega a React: el radio del
        objetivo se marcaba en pantalla y Streamlit no se enteraba, asi que
        los ataques iban al objetivo equivocado sin que nada lo dijera. Un
        evento de raton por CDP es indistinguible del de una persona.
        """
        c = self.caja(js_selector)
        if not c:
            return False
        for tipo in ("mousePressed", "mouseReleased"):
            self.cmd("Input.dispatchMouseEvent", type=tipo,
                     x=c["x"], y=c["y"], button="left", clickCount=1)
            time.sleep(0.05)
        return True

    def captura(self, nombre: str) -> Path:
        SALIDA.mkdir(exist_ok=True)
        r = self.cmd("Page.captureScreenshot", format="png",
                     captureBeyondViewport=False)
        ruta = SALIDA / f"{nombre}.png"
        ruta.write_bytes(base64.b64decode(r["data"]))
        kb = ruta.stat().st_size / 1024
        print(f"    {ruta.name:44s} {kb:6.0f} KB")
        return ruta

    def cerrar(self) -> None:
        try:
            if self.ws:
                self.ws.close()
        finally:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
            shutil.rmtree(self.perfil, ignore_errors=True)


# --------------------------------------------------------------------------
# Ayudas para manejar Streamlit, que no pone identificadores estables.
# --------------------------------------------------------------------------
CLIC_POR_TEXTO = """
(() => {
  const objetivo = %s.trim().toLowerCase();
  const limpio = e => (e.innerText || '').trim().toLowerCase();
  // El orden importa. Buscar "Ataques" por coincidencia parcial encontraba
  // primero la metrica "ATAQUES" de la barra lateral, que no es pulsable:
  // el clic no hacia nada y la pestana se quedaba donde estaba.
  // Por eso: primero pestanas con texto EXACTO, luego botones exactos, y
  // solo al final coincidencia parcial.
  const intentos = [
    [...document.querySelectorAll('[role="tab"]')].filter(e => limpio(e) === objetivo),
    [...document.querySelectorAll('button, [role="radio"]')].filter(e => limpio(e) === objetivo),
    [...document.querySelectorAll('[role="tab"], button, [role="radio"], label')]
      .filter(e => limpio(e).includes(objetivo)),
  ];
  for (const grupo of intentos) {
    if (grupo.length) {
      const n = grupo[0];
      n.scrollIntoView({block:'center'});
      n.click();
      return true;
    }
  }
  return false;
})()
"""

ACTIVA = """
(() => {
  const objetivo = %s.trim().toLowerCase();
  const sel = [...document.querySelectorAll('[role="tab"][aria-selected="true"]')];
  return sel.some(e => (e.innerText||'').trim().toLowerCase() === objetivo);
})()
"""

HAY_TEXTO = """
(() => (document.body.innerText || '').toLowerCase()
         .includes(%s.toLowerCase()))()
"""

CORRIENDO = """
(() => document.querySelectorAll('[data-testid="stSpinner"]').length > 0
     || (document.body.innerText||'').includes('RUNNING'))()
"""


def clic(nav: Navegador, texto: str, espera: float = 2) -> bool:
    ok = nav.js(CLIC_POR_TEXTO % json.dumps(texto))
    if ok:
        time.sleep(espera)
    else:
        print(f"    (no encontre que pulsar: {texto!r})")
    return bool(ok)


def pestana(nav: Navegador, texto: str, espera: float = 3) -> bool:
    """Pulsa una pestana y COMPRUEBA que quedo activa. Un clic que no
    cambia de pestana es silencioso: la captura sale de la pantalla
    equivocada y no hay forma de notarlo salvo mirandola."""
    clic(nav, texto, espera)
    if nav.js(ACTIVA % json.dumps(texto)):
        return True
    time.sleep(2)
    clic(nav, texto, espera)
    if nav.js(ACTIVA % json.dumps(texto)):
        return True
    print(f"    AVISO: la pestana {texto!r} no quedo activa")
    return False


def quieto(nav: Navegador, segundos: float = 180) -> None:
    """Espera a que Streamlit deje de trabajar."""
    time.sleep(2)
    nav.esperar(f"!({CORRIENDO.strip()})", segundos, "que termine de correr")
    time.sleep(2)


if __name__ == "__main__":
    nav = Navegador()
    try:
        if "--probar" in sys.argv:
            print("  prueba de una captura")
            nav.ir(TIENDA, 4)
            nav.captura("00_prueba_tienda")
            nav.ir(TABLERO, 8)
            nav.esperar(HAY_TEXTO % json.dumps("IACYBERSECURITY"), 60,
                        "que cargue el tablero")
            nav.captura("00_prueba_tablero")
            print("  listo: revisa docs/hackathon/entregables/capturas_video/")
        else:
            print("  (la secuencia completa se define en secuencia.py)")
    finally:
        nav.cerrar()
