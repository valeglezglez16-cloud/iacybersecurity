# -*- coding: utf-8 -*-
"""Lista los tamanos de letra del cartel y a que distancia se lee cada uno.

El checklist pide que se lea "con facilidad a 2 metros". La regla que se
usa aqui: distancia comoda en metros ~ altura de la x en mm x 0.45. Es una
aproximacion de las que se manejan en senaletica, no una medicion: lo
unico que decide de verdad es una prueba impresa. Sirve para comparar
unos bloques con otros y para no dejar nada muy por debajo del resto.
"""
import collections
import sys
import fitz

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
MINIMO = 18.0   # nada de contenido por debajo; los pies de figura, aparte
pg = fitz.open("cartel_cientifico_IACYBERSECURITY_JAL-SI-2500.pdf")[0]

c, ej = collections.Counter(), {}
for b in pg.get_text("dict")["blocks"]:
    for l in b.get("lines", []):
        for s in l["spans"]:
            t = s["text"].strip()
            if not t:
                continue
            p = round(s["size"], 1)
            c[p] += len(t)
            ej.setdefault(p, t[:38])

print(f"{'pt':>6s} {'x':>7s} {'se lee a':>9s} {'car':>6s}  ejemplo")
bajos = []
for p in sorted(c):
    if c[p] < 20:
        continue
    x = p * 0.49 * 25.4 / 72
    aviso = ""
    if p < MINIMO and "Figura" not in ej[p] and "Deng" not in ej[p]:
        aviso = "  <-- por debajo del minimo"
        bajos.append((p, ej[p]))
    print(f"{p:6.1f} {x:6.1f}mm {x*0.45:8.1f}m {c[p]:6d}  {ej[p]!r}{aviso}")
print()
print(f"  minimo fijado para el contenido: {MINIMO} pt "
      f"(~{MINIMO*0.49*25.4/72*0.45:.1f} m)")
print("  todo el contenido lo cumple" if not bajos
      else f"  {len(bajos)} bloques por debajo")
