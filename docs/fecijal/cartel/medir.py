# -*- coding: utf-8 -*-
"""Mide cuanto baja el contenido de cada uno de los tres cuerpos del
triptico, para repartir el tamano de letra con una cifra y no a ojo."""
import sys
import fitz

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
PDF = "cartel_cientifico_IACYBERSECURITY_JAL-SI-2500.pdf"
pg = fitz.open(PDF)[0]
W, H = pg.rect.width, pg.rect.height
# el pie empieza donde esta su regla; se mide hasta ahi
PIE = H - 0.047 * H
bordes = [(0, W / 3), (W / 3, 2 * W / 3), (2 * W / 3, W)]
topes = [0, 0, 0]
arranque = [H, H, H]
for b in pg.get_text("dict")["blocks"]:
    for l in b.get("lines", []):
        for s in l["spans"]:
            if not s["text"].strip():
                continue
            cx = (s["bbox"][0] + s["bbox"][2]) / 2
            for i, (a, z) in enumerate(bordes):
                if a <= cx < z and s["bbox"][3] < PIE:
                    topes[i] = max(topes[i], s["bbox"][3])
                    arranque[i] = min(arranque[i], s["bbox"][1])
print(f"{'cuerpo':8s} {'empieza':>9s} {'termina':>9s} {'sobra':>8s}")
inicio = min(arranque)
for i, t in enumerate(topes, 1):
    sobra = (PIE - t) / 72 * 25.4
    util = (PIE - inicio) / 72 * 25.4
    print(f"  {i:<6d} {arranque[i-1]/72*25.4:7.0f}mm {t/72*25.4:7.0f}mm "
          f"{sobra:6.0f}mm  ({sobra/util:4.0%} del alto útil)")
