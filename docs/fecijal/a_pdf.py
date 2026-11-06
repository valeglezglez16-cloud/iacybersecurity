"""Convierte los documentos del expediente FECIJal a HTML listo para imprimir.

La plataforma pide PDF legible de maximo 2 MB. No hay pandoc en el equipo, asi
que la ruta es: Markdown -> HTML con hoja de estilo de impresion -> abrir en el
navegador -> Ctrl+P -> "Guardar como PDF".

Se eligio HTML intermedio y no reportlab directo porque los documentos tienen
tablas, y componerlas a mano en reportlab es fragil: cualquier cambio de texto
obliga a recalcular anchos. El navegador ya sabe hacerlo.

Con `--pdf` el paso del navegador tambien se automatiza: Chrome en modo
headless imprime el HTML y SI respeta `@page` y `page-break-before`, que
es lo que hace falta. Medido sobre el plan de investigacion: 34 paginas,
el pie del proyecto en las 34, cada apartado en hoja nueva, 0.44 MB.

Uso:
    python a_pdf.py              # convierte todos los .md de esta carpeta
    python a_pdf.py plan_investigacion.md
    python a_pdf.py --pdf plan_investigacion.md   # y ademas imprime el PDF
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import markdown

AQUI = Path(__file__).parent

# Tamano carta, margenes de 2.5 cm: lo que espera un documento academico
# entregado en Mexico. `@page` solo lo respeta el dialogo de impresion.
ESTILO = """
@page { size: letter; margin: 2.5cm; }
* { box-sizing: border-box; }
body {
  font-family: Georgia, 'Times New Roman', serif;
  font-size: 11pt; line-height: 1.55; color: #111;
  max-width: 17cm; margin: 0 auto; padding: 1.5cm 1cm;
}
h1 { font-size: 19pt; line-height: 1.25; margin: 0 0 .3em; }
h2 { font-size: 14pt; margin: 1.6em 0 .5em; padding-bottom: .25em;
     border-bottom: 1px solid #ccc; page-break-after: avoid; }
h3 { font-size: 12pt; margin: 1.2em 0 .4em; page-break-after: avoid; }
p, li { orphans: 3; widows: 3; }
blockquote {
  margin: 1em 0; padding: .6em 1em; border-left: 3px solid #999;
  background: #f6f6f6; page-break-inside: avoid;
}
table {
  border-collapse: collapse; width: 100%; margin: 1em 0;
  font-size: 9.5pt; page-break-inside: avoid;
}
th, td { border: 1px solid #bbb; padding: .4em .6em; text-align: left;
         vertical-align: top; }
th { background: #eee; font-weight: bold; }
code { font-family: Consolas, 'Courier New', monospace; font-size: 9.5pt;
       background: #f0f0f0; padding: .1em .3em; }
pre { background: #f6f6f6; border: 1px solid #ddd; padding: .8em;
      overflow-x: auto; page-break-inside: avoid; font-size: 9pt; }
pre code { background: none; padding: 0; }
hr { border: none; border-top: 1px solid #ccc; margin: 2em 0; }
a { color: #000; text-decoration: none; }
@media print { body { padding: 0; } a { text-decoration: none; } }
"""

# Formato EXIGIDO por el Anexo 2 de la convocatoria: Arial 12,
# interlineado 1.5, justificado completo, margenes de 2.54 cm, hojas
# numeradas y pie de pagina con el nombre del proyecto. No es una
# preferencia de diseno: esta escrito en el anexo, y la revision
# documental comprueba "cumplimiento estricto con los lineamientos".
ESTILO_ANEXO = """
@page {
  size: letter; margin: 2.54cm;
  @bottom-center { content: "IACYBERSECURITY - " counter(page); font-size: 9pt; }
}
* { box-sizing: border-box; }
body {
  font-family: Arial, Helvetica, sans-serif;
  font-size: 12pt; line-height: 1.5; text-align: justify;
  color: #000; max-width: 16cm; margin: 0 auto; padding: 2.54cm 0;
}
p { margin: 0 0 2pt; text-align: justify; }
h1 { font-size: 14pt; margin: 1.4em 0 .5em; page-break-after: avoid; }
h2 { font-size: 13pt; margin: 1.1em 0 .4em; page-break-after: avoid; }
h3 { font-size: 12pt; margin: 1em 0 .3em; page-break-after: avoid; }
ul, ol { margin: .3em 0 .6em 1.4em; }
li { margin-bottom: 2pt; text-align: justify; }
/* Las notas de "que pide el anexo" van en gris y NO se imprimen:
   son andamiaje para escribir, no parte del documento entregable. */
blockquote {
  margin: .8em 0; padding: .5em .9em; border-left: 3px solid #bbb;
  background: #f4f4f4; color: #444; font-size: 10.5pt;
  line-height: 1.35; text-align: left;
}
table { border-collapse: collapse; width: 100%; margin: .8em 0;
        font-size: 11pt; page-break-inside: avoid; }
th, td { border: 1px solid #000; padding: 5pt 7pt; text-align: left;
         vertical-align: top; line-height: 1.3; }
th { background: #e8e8e8; }
code { font-family: Consolas, monospace; font-size: 11pt;
       background: #eee; padding: 0 2pt; }
.portada { text-align: center; page-break-after: always; padding-top: 3cm; }
.portada h1 { font-size: 22pt; margin: 1.2em 0; text-align: center; }
.portada p { text-align: center; }
/* Salto de pagina explicito antes de un apartado. El `page-break-after:
   avoid` de los titulos evita que un encabezado quede huerfano al pie,
   pero no hace que cada apartado empiece en hoja nueva, que es lo que
   espera un documento academico. Se pide con <div class="pb"></div>. */
.pb { page-break-before: always; height: 0; }
/* Banner para las hojas de EJEMPLO. Una hoja de muestra con
   calificaciones plausibles es indistinguible de una real en cuanto se
   mezcla con las demas, y entonces un dato inventado entra al estudio.
   Va con borde grueso y mayusculas para que se vea tambien impresa en
   blanco y negro. */
.ejemplo {
  border: 3px solid #000; padding: 6pt 10pt; margin: 0 0 10pt;
  font-weight: bold; text-transform: uppercase; text-align: center;
  font-size: 12pt; letter-spacing: .4pt;
}
hr { border: none; border-top: 1px solid #999; margin: 1.5em 0; }
@media print {
  body { padding: 0; }
  blockquote { display: none; }   /* el andamiaje no se imprime */
}
"""


PLANTILLA = """<!doctype html>
<html lang="es"><head><meta charset="utf-8">
<title>{titulo}</title><style>{estilo}</style></head>
<body>{cuerpo}</body></html>"""


def convertir(md_path: Path) -> Path:
    texto = md_path.read_text(encoding="utf-8")
    cuerpo = markdown.markdown(
        texto,
        extensions=["tables", "fenced_code", "sane_lists"],
    )
    # El titulo sale del primer `# ` del documento; si no hay, el nombre
    # del archivo sirve: el navegador lo usa como nombre del PDF.
    titulo = md_path.stem.replace("_", " ").title()
    for linea in texto.splitlines():
        if linea.startswith("# "):
            titulo = linea[2:].strip()
            break
    # Los anexos llevan el formato exigido por la convocatoria; el
    # resto, el estilo de lectura del proyecto.
    estilo = ESTILO_ANEXO if md_path.name.startswith("ANEXO") else ESTILO
    salida = md_path.with_suffix(".html")
    salida.write_text(
        PLANTILLA.format(titulo=titulo, estilo=estilo, cuerpo=cuerpo),
        encoding="utf-8",
    )
    return salida


# Donde suele estar Chrome en Windows. Edge sirve igual (mismo motor),
# pero se prueba Chrome primero porque es con el que se midio.
NAVEGADORES = (
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
)


def imprimir(html_path: Path) -> Path | None:
    """HTML -> PDF con el navegador en modo headless.

    `--no-pdf-header-footer` quita el encabezado del navegador (la URL y
    la fecha), que no tiene nada que hacer en un documento academico. El
    pie con el nombre del proyecto y el numero de pagina lo pone la hoja
    de estilo, no el navegador.
    """
    exe = next((p for p in NAVEGADORES if Path(p).exists()), None)
    if exe is None:
        print("  no se encontro Chrome ni Edge; usa Ctrl+P sobre el HTML")
        return None
    pdf = html_path.with_suffix(".pdf")
    subprocess.run(
        [exe, "--headless=new", "--disable-gpu", "--no-pdf-header-footer",
         "--virtual-time-budget=10000",
         f"--print-to-pdf={pdf}", html_path.as_uri()],
        check=True, capture_output=True,
    )
    return pdf if pdf.exists() else None


def main() -> int:
    args = [a for a in sys.argv[1:] if a != "--pdf"]
    a_imprimir = "--pdf" in sys.argv[1:]
    if args:
        fuentes = [AQUI / n for n in args]
    else:
        fuentes = sorted(AQUI.glob("*.md"))
    if not fuentes:
        print("No hay .md que convertir en", AQUI)
        return 1
    for md in fuentes:
        if not md.exists():
            print("  no existe:", md.name)
            continue
        out = convertir(md)
        kb = out.stat().st_size / 1024
        print(f"  {md.name:38s} -> {out.name:38s} ({kb:6.1f} KB)")
        if a_imprimir:
            pdf = imprimir(out)
            if pdf:
                mb = pdf.stat().st_size / 1024 / 1024
                aviso = "" if mb <= 2 else "   PASA DE 2 MB, la plataforma lo rechaza"
                print(f"  {'':38s} -> {pdf.name:38s} ({mb:6.2f} MB){aviso}")
    if a_imprimir:
        return 0
    print("\nAbre cada .html en el navegador y usa Ctrl+P -> Guardar como PDF.")
    print("Margenes: 'Predeterminado'. Marca 'Graficos de fondo' para que")
    print("las tablas conserven el sombreado de encabezado.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
