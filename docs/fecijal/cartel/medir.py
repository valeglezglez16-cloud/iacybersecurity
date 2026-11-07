# -*- coding: utf-8 -*-
"""Mide hasta donde baja cada uno de los tres cuerpos del triptico y avisa
si el contenido choca con el pie.

Dos fallos que tuvo este medidor y conviene no repetir:
  - Descartaba el texto por debajo del pie, que es justo el que se sale:
    un desborde se leia como "cabe de sobra".
  - Buscaba el pie por el texto "Folio JAL-SI-2500" y se quedaba con la
    PRIMERA aparicion, que es el chip del encabezado. Media contra el
    encabezado y daba disparates.
El pie se localiza ahora por su aparicion mas baja y se excluye del
contenido, que es lo unico que se quiere medir.
"""
import sys
import fitz

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
PDF = "cartel_cientifico_IACYBERSECURITY_JAL-SI-2500.pdf"
pg = fitz.open(PDF)[0]
W = pg.rect.width

marcas = pg.search_for("Folio JAL-SI-2500")
if not marcas:
    sys.exit("no se encontro el pie")
PIE = max(r.y0 for r in marcas)          # borde superior del texto del pie

bordes = [(0, W / 3), (W / 3, 2 * W / 3), (2 * W / 3, W)]
topes, choca = [0.0, 0.0, 0.0], [[], [], []]
for b in pg.get_text("dict")["blocks"]:
    for l in b.get("lines", []):
        for s in l["spans"]:
            t = s["text"].strip()
            if not t or s["bbox"][1] >= PIE - 2:   # el pie no es contenido
                continue
            cx = (s["bbox"][0] + s["bbox"][2]) / 2
            for i, (a, z) in enumerate(bordes):
                if not (a <= cx < z):
                    continue
                topes[i] = max(topes[i], s["bbox"][3])
                if s["bbox"][3] > PIE:
                    choca[i].append(t[:42])

print(f"{'cuerpo':8s} {'termina':>9s} {'al pie':>8s}  estado")
for i, t in enumerate(topes, 1):
    hueco = (PIE - t) / 72 * 25.4
    est = "ok" if not choca[i - 1] else f"CHOCA CON EL PIE ({len(choca[i-1])})"
    print(f"  {i:<6d} {t/72*25.4:7.0f}mm {hueco:6.0f}mm  {est}")
    for x in choca[i - 1][:3]:
        print(f"           se sale: {x!r}")
sys.exit(1 if any(choca) else 0)
