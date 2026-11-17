# -*- coding: utf-8 -*-
"""Comprueba sobre el PDF del plan que no queda ninguna mencion a la
institucion de procedencia, que es lo que FECIJAL pidio quitar.

Se mira el PDF y no el .docx porque el PDF es el que se sube: si la
exportacion fallara o se exportara un archivo viejo, revisar el .docx no
lo detectaria. Se miran tambien los metadatos, que no se leen en pantalla
pero viajan dentro del archivo.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

import fitz

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

PDF = Path(__file__).parent / "ANEXO2_protocolo_IACYBERSECURITY.pdf"
PROHIBIDO = re.compile(
    r"CETI|Centro de Enseñanza Técnica Industrial|Río Santiago|Colomos",
    re.I)

doc = fitz.open(PDF)
fallos = []

print(f"archivo  : {PDF.name}")
print(f"paginas  : {doc.page_count}")
print(f"peso     : {PDF.stat().st_size / 1024 / 1024:.2f} MB")

for n, pagina in enumerate(doc, 1):
    for linea in pagina.get_text().splitlines():
        if PROHIBIDO.search(linea):
            fallos.append(f"pagina {n}: {linea.strip()[:90]}")

meta = {k: v for k, v in doc.metadata.items() if v}
sucios = {k: v for k, v in meta.items() if PROHIBIDO.search(str(v))}
print(f"metadatos: {', '.join(f'{k}={v}' for k, v in meta.items()) or 'vacios'}")
for k, v in sucios.items():
    fallos.append(f"metadato {k}: {v}")

# Lo que SI debe seguir estando, para no haber borrado de mas.
faltan = [q for q in ("JAL-SI-2500", "IACYBERSECURITY",
                      "Israel Valeriano González González",
                      "Haziel González Casas",
                      "Pedro Ulises Martínez Rangel")
          if q not in "".join(p.get_text() for p in doc)]

print()
if fallos:
    print("  QUEDAN MENCIONES A LA INSTITUCIÓN:")
    for f in fallos:
        print("   ", f)
if faltan:
    print("  SE BORRÓ DE MÁS, falta:", ", ".join(faltan))
if not fallos and not faltan:
    print("  sin menciones a la institución")
    print("  siguen el folio, el nombre del proyecto, los dos participantes")
    print("  y el asesor")
sys.exit(1 if (fallos or faltan) else 0)
