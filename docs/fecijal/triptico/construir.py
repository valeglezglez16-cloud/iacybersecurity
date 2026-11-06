# -*- coding: utf-8 -*-
"""Llena la plantilla oficial de triptico de FECIJAL (ingenierias) con el
contenido de contenido.py, inserta las figuras y exporta el PDF.

Por que sobre la plantilla y no sobre un HTML propio: la plantilla fija las
medidas (90 x 130 cm, tres cuerpos de 30 cm), el orden de las secciones y la
paleta. Reconstruirlas a mano seria arriesgarse a no coincidir con lo que
pidio el taller del 6 de noviembre.

Dos cosas que el checklist obliga y que aqui se cumplen por construccion:
  - tipografia Calibri (una de las cuatro permitidas);
  - texto oscuro sobre fondo claro. La plantilla trae el cuerpo en gris claro
    (#8A94A2), que es justo lo que el checklist prohibe; se sustituye por el
    azul oscuro del titulo.

El tamano de letra de la plantilla (18 pt de cuerpo) tampoco sirve: sobre un
lienzo de 90 cm impreso a tamano real, 18 pt mide 6 mm y no se lee a dos
metros. Se sube a los valores de CUERPO_PT y siguientes.

Uso:  python construir.py            (construye y exporta PDF)
      python construir.py --medir    (ademas reporta desbordes por seccion)
"""
from __future__ import annotations

import sys
import copy
from pathlib import Path

from pptx import Presentation
from pptx.util import Cm, Pt, Emu
from pptx.dml.color import RGBColor
from pptx.enum.text import MSO_AUTO_SIZE, PP_ALIGN

sys.path.insert(0, str(Path(__file__).parent))
import contenido as C  # noqa: E402

AQUI = Path(__file__).parent
# Copia local de "Plantilla Tríptico - Ingeniería.pptx" (taller del 6 de
# noviembre de 2026). Se guarda aqui con nombre ASCII por dos motivos: el
# original vive en Descargas y el proyecto no deberia depender de esa carpeta,
# y Windows almacena ese nombre con acento combinante (NFD), de modo que un
# literal normal (NFC) no lo encuentra.
PLANTILLA = AQUI / "plantilla_fecijal_ingenierias.pptx"
FIGURAS = AQUI.parent / "figuras"
SALIDA = AQUI / "triptico_IACYBERSECURITY.pptx"
PDF = AQUI / "triptico_IACYBERSECURITY.pdf"

NAVY = RGBColor(0x1F, 0x38, 0x64)
TEAL = RGBColor(0x0E, 0x7C, 0x7B)
AMBER = RGBColor(0xE0, 0x9F, 0x3E)

FUENTE = "Calibri"
TITULO_PT, LEMA_PT, CRED_PT = 86, 30, 18
ENCABEZADO_PT = 38
CUERPO_PT = 26
REFS_PT = 18
PIE_PT = 16

# margenes internos de la caja gris de cada seccion, en cm
PAD_X, PAD_SUP, PAD_INF = 0.9, 0.5, 0.8
ESPACIO_PARRAFO = 9      # pt despues de cada parrafo
ANCHO_FIG_CM = 26.0      # debe coincidir con ANCHO_CM de figuras.py

# Horquilla del cuerpo. Un tamano por seccion rellena mejor cada caja, pero
# si la horquilla es ancha el triptico se ve desparejo de un panel a otro.
# Entre 26 y 30 pt la diferencia no se nota y ningun bloque baja de lo que se
# lee a dos metros. Las referencias van aparte y mas pequenas, que es la
# convencion tipografica de una bibliografia.
CUERPO_MIN, CUERPO_MAX = 26, 30
REFS_MIN, REFS_MAX = 19, 23


# --------------------------------------------------------------------------
# escritura de parrafos segun las marcas de contenido.py
# --------------------------------------------------------------------------
def _escribir(tf, texto: str, pt: int, color=NAVY) -> None:
    tf.word_wrap = True
    tf.auto_size = MSO_AUTO_SIZE.NONE
    tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0

    lineas = [l for l in texto.split("\n")]
    primero = True
    for linea in lineas:
        p = tf.paragraphs[0] if primero else tf.add_paragraph()
        primero = False
        p.space_after = Pt(ESPACIO_PARRAFO)
        p.line_spacing = 1.08

        if linea.strip() == "~":                       # separador en blanco
            p.space_after = Pt(0)
            r = p.add_run(); r.text = " "
            r.font.size = Pt(max(8, pt // 3)); r.font.name = FUENTE
            continue

        marca, resto = linea[:1], linea[1:]
        sangria = None
        prefijo = ""

        if linea.startswith(">>"):                     # entradilla en negrita
            resto = linea[2:]
            corte = resto.find(". ")
            if corte > 0:
                r = p.add_run(); r.text = resto[:corte + 1] + " "
                r.font.bold = True; r.font.color.rgb = TEAL
                r.font.size = Pt(pt); r.font.name = FUENTE
                resto = resto[corte + 2:]
            cuerpo = resto
        elif marca == "*":                             # vineta
            prefijo, cuerpo, sangria = "•  ", resto, 0.75
        elif marca.isdigit():                          # lista numerada
            prefijo, cuerpo, sangria = f"{marca}.  ", resto, 0.95
        elif marca == ".":                             # bibliografia
            prefijo, cuerpo, sangria = "", resto, 0.9
            p.space_after = Pt(max(5, ESPACIO_PARRAFO - 3))
        else:
            cuerpo = linea

        if sangria is not None:                        # sangria francesa
            pPr = p._p.get_or_add_pPr()
            pPr.set("marL", str(int(Cm(sangria))))
            pPr.set("indent", str(-int(Cm(sangria))))
        if prefijo:
            r = p.add_run(); r.text = prefijo
            r.font.bold = True; r.font.color.rgb = TEAL
            r.font.size = Pt(pt); r.font.name = FUENTE
        r = p.add_run(); r.text = cuerpo
        r.font.size = Pt(pt); r.font.name = FUENTE
        r.font.color.rgb = color


def _caja(slide, modelo, left, top, width, height, nombre):
    """Clona un cuadro de texto de la plantilla para heredar su formato."""
    nuevo = copy.deepcopy(modelo._element)
    modelo._element.addnext(nuevo)
    sh = [s for s in slide.shapes if s._element is nuevo][0]
    sh.name = nombre
    sh.left, sh.top, sh.width, sh.height = left, top, width, height
    sh.text_frame.clear()
    return sh


# --------------------------------------------------------------------------
def construir(tamanos: dict | None = None) -> dict:
    tamanos = tamanos or {}
    pr = Presentation(str(PLANTILLA))
    slide = pr.slides[0]
    formas = list(slide.shapes)

    # ---- encabezado -------------------------------------------------------
    cab = formas[0]
    tf = cab.text_frame
    tf.clear(); tf.word_wrap = True
    tf.auto_size = MSO_AUTO_SIZE.NONE
    cab.left, cab.top, cab.width, cab.height = Cm(1), Cm(0.6), Cm(88), Cm(6.1)
    for i, (txt, size, col, bold) in enumerate([
            (C.TITULO, TITULO_PT, NAVY, True),
            (C.LEMA, LEMA_PT, TEAL, False),
            (C.CREDITOS.replace("\n", "  ·  "), CRED_PT, NAVY, False)]):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = PP_ALIGN.CENTER
        p.line_spacing = 0.95 if i == 0 else 1.05
        p.space_after = Pt(6 if i == 0 else 3)
        r = p.add_run(); r.text = txt
        r.font.size = Pt(size); r.font.name = FUENTE
        r.font.bold = bold; r.font.color.rgb = col

    # ---- localizar cada seccion: encabezado, cuerpo y caja contenedora ----
    titulos = {}
    for i, sh in enumerate(formas):
        if not sh.has_text_frame:
            continue
        t = sh.text_frame.text.strip()
        if t and t == t.upper() and t in C.SECCIONES or t in (
                "METODOLOGÍA", "RESULTADOS"):
            titulos[t] = (i, sh, formas[i + 1], formas[i - 1])

    faltan = set(C.SECCIONES) - set(titulos) - {"METODOLOGÍA_1", "METODOLOGÍA_2"}
    if faltan:
        raise SystemExit(f"secciones de la plantilla no localizadas: {faltan}")

    medidas = {}
    for nombre, (i, enc, cuerpo, rect) in titulos.items():
        # encabezado de seccion
        etf = enc.text_frame
        etf.clear(); etf.word_wrap = True
        etf.auto_size = MSO_AUTO_SIZE.NONE
        enc.left = rect.left + Cm(PAD_X)
        enc.top = rect.top + Cm(PAD_SUP)
        enc.width = rect.width - Cm(2 * PAD_X)
        enc.height = Cm(1.9)
        p = etf.paragraphs[0]
        r = p.add_run(); r.text = nombre
        r.font.size = Pt(ENCABEZADO_PT); r.font.bold = True
        r.font.name = FUENTE; r.font.color.rgb = TEAL

        # geometria util de la caja
        x = rect.left + Cm(PAD_X)
        ancho = rect.width - Cm(2 * PAD_X)
        y = enc.top + enc.height + Cm(0.45)
        fondo = rect.top + rect.height - Cm(PAD_INF)

        fig = {"METODOLOGÍA": "fig1", "RESULTADOS": "fig2"}.get(nombre)
        if fig:
            archivo, aspecto, pie = C.FIGURAS[fig]
            w = Cm(ANCHO_FIG_CM)
            h = Emu(int(w / aspecto))
            cx = rect.left + (rect.width - w) // 2
            slide.shapes.add_picture(str(FIGURAS / archivo), cx, y, w, h).name = fig
            y += h + Cm(0.25)
            cap = _caja(slide, cuerpo, x, y, ancho, Cm(1.3), f"pie_{fig}")
            _escribir(cap.text_frame, pie, PIE_PT, RGBColor(0x55, 0x5E, 0x6B))
            cap.text_frame.paragraphs[0].alignment = PP_ALIGN.CENTER
            y += Cm(1.45)

        clave = "METODOLOGÍA_2" if nombre == "METODOLOGÍA" else nombre
        pt = tamanos.get(
            nombre,
            REFS_PT if nombre == "REFERENCIAS BIBLIOGRÁFICAS" else CUERPO_PT)
        cuerpo.left, cuerpo.top, cuerpo.width = x, y, ancho
        cuerpo.height = fondo - y
        cuerpo.name = f"cuerpo_{nombre}"
        cuerpo.text_frame.clear()
        _escribir(cuerpo.text_frame, C.SECCIONES[clave], pt)
        medidas[nombre] = (Emu(cuerpo.height).cm, clave, pt)

    pr.save(str(SALIDA))
    return medidas


# --------------------------------------------------------------------------
def exportar_y_medir(medir: bool) -> None:
    """Abre en PowerPoint para exportar el PDF y, de paso, medir el texto
    de verdad: BoundHeight es la altura que ocupa YA compuesto, no una
    estimacion mia."""
    import win32com.client as win32
    app = win32.Dispatch("PowerPoint.Application")
    pres = app.Presentations.Open(str(SALIDA), WithWindow=False)
    try:
        if medir:
            print(f"{'seccion':30s} {'texto':>8s} {'caja':>8s}  estado")
            for sh in pres.Slides(1).Shapes:
                if not sh.Name.startswith("cuerpo_"):
                    continue
                alto = sh.TextFrame2.TextRange.BoundHeight / 28.3465  # pt -> cm
                caja = sh.Height / 28.3465
                estado = "ok" if alto <= caja else f"DESBORDA {alto - caja:+.1f} cm"
                print(f"{sh.Name[7:]:30s} {alto:7.1f}cm {caja:7.1f}cm  {estado}")
            cab = pres.Slides(1).Shapes(1)
            print(f"\nencabezado: {cab.TextFrame2.TextRange.BoundHeight/28.3465:.1f} cm "
                  f"de {cab.Height/28.3465:.1f} cm (la regla ambar esta a 7.0 cm)")
        pres.SaveAs(str(PDF), 32)   # 32 = ppSaveAsPDF
    finally:
        pres.Close()


def _medir(app, ruta) -> dict:
    """Devuelve {seccion: (alto_texto_cm, alto_caja_cm)} tal y como lo compone
    PowerPoint. No es una estimacion: BoundHeight es la altura real del texto
    ya maquetado."""
    pres = app.Presentations.Open(str(ruta), WithWindow=False)
    try:
        return {sh.Name[7:]: (sh.TextFrame2.TextRange.BoundHeight / 28.3465,
                              sh.Height / 28.3465)
                for sh in pres.Slides(1).Shapes if sh.Name.startswith("cuerpo_")}
    finally:
        pres.Close()


def _horquilla(sec: str) -> tuple[int, int]:
    return (REFS_MIN, REFS_MAX) if sec.startswith("REFERENCIAS") \
        else (CUERPO_MIN, CUERPO_MAX)


def ajustar(objetivo: float = 0.93, vueltas: int = 8) -> dict:
    """Sube el cuerpo de cada seccion hasta el mayor tamano que SIGA cabiendo.

    El checklist exige que el texto se lea a dos metros, asi que dejar media
    caja vacia es tirar legibilidad. Se busca por medicion y no por calculo,
    porque la altura no escala limpiamente con el tamano: depende de donde
    caiga cada corte de linea.

    Solo se da por bueno un tamano que se MIDIO cabiendo. La primera version
    terminaba aplicando el ultimo tamano propuesto, que es justo el que aun
    no se habia comprobado: salio un desborde de 2 mm en CONCLUSIONES.
    """
    import win32com.client as win32
    app = win32.Dispatch("PowerPoint.Application")
    prueba: dict[str, int] = {}
    cabe: dict[str, int] = {}                   # mayor tamano VERIFICADO
    probados: dict[str, set[int]] = {}          # evita oscilar n <-> n+1
    for vuelta in range(vueltas):
        construir(prueba)
        medido = _medir(app, SALIDA)
        cambios = 0
        for sec, (alto, caja) in medido.items():
            lo, hi = _horquilla(sec)
            actual = prueba.get(sec, lo)
            probados.setdefault(sec, set()).add(actual)
            if alto <= caja:
                cabe[sec] = max(cabe.get(sec, 0), actual)
                siguiente = actual + 1 if alto / caja < objetivo else actual
            else:
                siguiente = actual - 1
            siguiente = max(lo, min(hi, siguiente))
            if siguiente != actual and siguiente not in probados[sec]:
                prueba[sec] = siguiente
                cambios += 1
            else:
                prueba[sec] = actual
        print(f"  vuelta {vuelta + 1}: {cambios} ajustes")
        if not cambios:
            break

    final = {s: cabe.get(s, _horquilla(s)[0]) for s in prueba}
    construir(final)
    m = _medir(app, SALIDA)
    print(f"\n{'seccion':30s} {'pt':>3s} {'texto':>7s} {'caja':>7s}  ocupa")
    malas = []
    for sec, (alto, caja) in m.items():
        if alto > caja:
            malas.append(sec)
        print(f"{sec:30s} {final[sec]:3d} {alto:6.1f}cm {caja:6.1f}cm  "
              f"{alto / caja:4.0%}{'   DESBORDA' if alto > caja else ''}")
    if malas:
        raise SystemExit(f"\nsecciones que no caben ni en el minimo: {malas}. "
                         "Hay que recortar el texto en contenido.py.")
    return final


if __name__ == "__main__":
    if "--ajustar" in sys.argv:
        ajustar()
    else:
        construir()
    print(f"pptx -> {SALIDA}")
    exportar_y_medir("--medir" in sys.argv)
    print(f"pdf  -> {PDF}")
