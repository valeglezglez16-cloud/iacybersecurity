# -*- coding: utf-8 -*-
"""Comprueba el PDF del triptico contra el checklist del taller y lo
rasteriza para poder mirarlo.

Lo que se comprueba aqui es lo que se puede comprobar sobre el archivo:
medidas, una sola pagina, tipografias usadas, que no aparezca el nombre de
la institucion y que las figuras esten incrustadas. Lo que NO se puede
comprobar desde aqui, y por eso no se afirma, es si se lee a dos metros:
eso solo lo dice una prueba impresa.
"""
from __future__ import annotations

import sys
from pathlib import Path

import fitz

AQUI = Path(__file__).parent
PDF = AQUI / "triptico_IACYBERSECURITY.pdf"
PNG = AQUI / "triptico_vista.png"

PERMITIDAS = ("arial", "calibri", "tahoma", "times new roman")
# El checklist prohibe logotipos, marcas e imagenes de la institucion de
# procedencia. Se busca el nombre escrito, que es lo unico que un PDF deja
# comprobar automaticamente.
PROHIBIDAS = ("ceti", "río santiago", "rio santiago", "colomos")

MM = 72 / 25.4


def main() -> int:
    doc = fitz.open(PDF)
    fallos: list[str] = []
    pg = doc[0]
    ancho, alto = pg.rect.width / MM, pg.rect.height / MM

    print(f"paginas        : {doc.page_count}")
    print(f"medidas        : {ancho:.0f} x {alto:.0f} mm")
    if doc.page_count != 1:
        fallos.append(f"son {doc.page_count} paginas, debe ser 1")
    if not (abs(ancho - 900) < 2 and abs(alto - 1300) < 2):
        fallos.append(f"medidas {ancho:.0f}x{alto:.0f} mm, deben ser 900x1300")

    fuentes = sorted({f[3].split("+")[-1] for f in pg.get_fonts(full=True)})
    print(f"tipografias    : {', '.join(fuentes)}")
    for f in fuentes:
        if not any(p in f.lower() for p in PERMITIDAS):
            fallos.append(f"tipografia no permitida: {f}")

    texto = pg.get_text().lower()
    for mal in PROHIBIDAS:
        if mal in texto:
            fallos.append(f"aparece el nombre de la institucion: «{mal}»")
    print(f"institucion    : {'no aparece' if not any(m in texto for m in PROHIBIDAS) else 'APARECE'}")

    # PowerPoint trocea las imagenes grandes al exportar a PDF, asi que el
    # conteo de objetos no coincide con el de figuras. Lo que importa es que
    # haya mapa de bits y que cada figura tenga su pie.
    imagenes = pg.get_images(full=True)
    print(f"objetos de imagen: {len(imagenes)}  (PowerPoint trocea; son 2 figuras)")
    if len(imagenes) < 2:
        fallos.append(f"solo hay {len(imagenes)} objetos de imagen")
    for n in ("Figura 1.", "Figura 2.", "Fuente: elaboración propia"):
        if n not in pg.get_text():
            fallos.append(f"falta el pie o la acreditacion: «{n}»")

    # Secciones obligatorias para un proyecto de ingenierias.
    t = pg.get_text()
    for sec in ("INTRODUCCIÓN", "ANTECEDENTES", "META DE INGENIERÍA",
                "JUSTIFICACIÓN", "OBJETIVOS", "METODOLOGÍA",
                "CREATIVIDAD E INNOVACIÓN", "RESULTADOS", "CONCLUSIONES",
                "REFERENCIAS BIBLIOGRÁFICAS"):
        if sec not in t:
            fallos.append(f"falta la seccion {sec}")
    if "HIPÓTESIS" in t:
        fallos.append("aparece HIPÓTESIS: en ingenierias va META DE INGENIERÍA")
    print(f"secciones      : 10 de 10" if not any("falta la seccion" in f for f in fallos)
          else "secciones      : FALTAN")

    pg.get_pixmap(dpi=96).save(PNG)
    print(f"vista          : {PNG.name}")

    print()
    if fallos:
        for f in fallos:
            print(f"  FALLA  {f}")
        return 1
    print("  todo lo comprobable sobre el archivo, en regla.")
    print("  Queda la prueba impresa en carta: el checklist la pide y es lo")
    print("  unico que dice de verdad si se lee a dos metros.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
