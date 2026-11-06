# -*- coding: utf-8 -*-
"""Markdown -> HTML con estilo de impresion -> PDF, para los documentos de
la entrega de FECIJAL.

Por que no se reutiliza `docs/fecijal/a_pdf.py`: aquel compone el expediente
academico en Georgia a 11 pt, que es lo correcto para un protocolo. Estos
dos documentos acompanan al TRIPTICO y se leen de pie, con el cuaderno en la
mano, asi que comparten su lenguaje visual: Calibri, el azul y el verde
azulado de la plantilla del taller, y tablas que se leen de un vistazo.

Uso:  python a_pdf.py                 # convierte los .md de esta carpeta
      python a_pdf.py GUIA_BITACORA.md
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import markdown

AQUI = Path(__file__).parent

NAVEGADORES = [
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
]

ESTILO = """
@page { size: letter; margin: 18mm 16mm 16mm; }
* { box-sizing: border-box; }
:root {
  --navy:#1F3864; --teal:#0E7C7B; --amber:#E09F3E;
  --tinta:#1b2534; --suave:#5A6370; --linea:#C4CCD6; --fondo:#F4F6F8;
}
body {
  font-family: Calibri, 'Segoe UI', Arial, sans-serif;
  font-size: 10.5pt; line-height: 1.5; color: var(--tinta);
  margin: 0; padding: 0;
}

/* Portadilla: el titulo del documento y de que proyecto es. */
h1 {
  font-size: 23pt; line-height: 1.15; color: var(--navy);
  margin: 0 0 2mm; letter-spacing: -.2pt;
}
h1 + p.sub {
  font-size: 12pt; color: var(--teal); font-weight: 600;
  margin: 0 0 1mm;
}
p.meta {
  font-size: 9.5pt; color: var(--suave); margin: 0 0 6mm;
  padding-bottom: 4mm; border-bottom: 2.4pt solid var(--amber);
}

h2 {
  font-size: 13.5pt; color: var(--navy); margin: 8mm 0 2.5mm;
  padding-bottom: 1.2mm; border-bottom: 1px solid var(--linea);
  page-break-after: avoid;
}
h3 {
  font-size: 11pt; color: var(--teal); margin: 5mm 0 1.5mm;
  page-break-after: avoid;
}
p, li { orphans: 3; widows: 3; margin: 0 0 2.6mm; }
ul, ol { margin: 0 0 3mm; padding-left: 6mm; }
li { margin-bottom: 1.2mm; }
strong { color: var(--navy); }

/* Un bloque gris claro, nunca oscuro: el mismo criterio de contraste que
   exige el checklist del triptico. */
blockquote {
  margin: 3mm 0; padding: 3mm 4mm; background: var(--fondo);
  border-left: 2.4pt solid var(--teal); page-break-inside: avoid;
  font-size: 10pt;
}
blockquote p:last-child { margin-bottom: 0; }

table {
  border-collapse: collapse; width: 100%; margin: 3mm 0 5mm;
  font-size: 9.5pt; page-break-inside: avoid;
}
th, td {
  border: 1px solid var(--linea); padding: 1.6mm 2.2mm;
  text-align: left; vertical-align: top;
}
th { background: var(--navy); color: #fff; font-weight: 600; }
tbody tr:nth-child(even) { background: var(--fondo); }

hr { border: none; border-top: 1px solid var(--linea); margin: 7mm 0; }
code { font-family: Consolas, monospace; font-size: 9.5pt;
       background: var(--fondo); padding: .2mm 1mm; }

/* Ficha de entrada de bitacora: lo que se copia a mano en el cuaderno. */
.entrada {
  border: 1px solid var(--linea); border-left: 3pt solid var(--teal);
  padding: 3mm 4mm 2mm; margin: 0 0 4mm; page-break-inside: avoid;
}
.entrada h3 { margin-top: 0; }

.pb { page-break-before: always; }
.nota { font-size: 9pt; color: var(--suave); }
"""

PLANTILLA = """<!doctype html><html lang="es"><head><meta charset="utf-8">
<title>{titulo}</title><style>{estilo}</style></head><body>
{cuerpo}
</body></html>"""


def convertir(md: Path, pdf: bool = True) -> Path:
    cuerpo = markdown.markdown(
        md.read_text(encoding="utf-8"),
        extensions=["tables", "attr_list", "md_in_html", "sane_lists",
                    "nl2br"],
    )
    html = AQUI / (md.stem + ".html")
    html.write_text(
        PLANTILLA.format(titulo=md.stem, estilo=ESTILO, cuerpo=cuerpo),
        encoding="utf-8",
    )
    if not pdf:
        return html
    salida = AQUI / (md.stem + ".pdf")
    for navegador in NAVEGADORES:
        if not Path(navegador).exists():
            continue
        subprocess.run(
            [navegador, "--headless=new", "--disable-gpu",
             "--no-pdf-header-footer", f"--print-to-pdf={salida}",
             html.as_uri()],
            check=True, capture_output=True, timeout=120,
        )
        return salida
    raise SystemExit("no se encontro Chrome ni Edge para imprimir el PDF")


if __name__ == "__main__":
    objetivos = [Path(a) for a in sys.argv[1:] if not a.startswith("-")]
    for md in objetivos or sorted(AQUI.glob("*.md")):
        ruta = md if md.is_absolute() else AQUI / md
        salida = convertir(ruta)
        kb = salida.stat().st_size / 1024
        print(f"{ruta.name:38s} -> {salida.name}  ({kb:.0f} KB)")
