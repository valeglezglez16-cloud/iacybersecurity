"""Sustituye el Núm. de ID y la fecha en los dos anexos, de un golpe.

Uso:
    python completar.py "FECIJAL-2026-1234" "3 de octubre de 2026"

Deja los .md listos y regenera los .html para imprimir a PDF.
"""
import pathlib
import subprocess
import sys

if len(sys.argv) != 3:
    print(__doc__)
    raise SystemExit(1)

id_proyecto, fecha = sys.argv[1], sys.argv[2]
aqui = pathlib.Path(__file__).parent

for nombre in ("ANEXO2_protocolo.md", "ANEXO3_declaratoria_IA.md"):
    p = aqui / nombre
    t = p.read_text(encoding="utf-8")
    antes = t
    t = t.replace("{{ID}}", id_proyecto).replace("{{FECHA}}", fecha)
    p.write_text(t, encoding="utf-8")
    print(f"  {nombre}: {'actualizado' if t != antes else 'sin marcadores'}")

subprocess.run([sys.executable, str(aqui / "a_pdf.py"),
                "ANEXO2_protocolo.md", "ANEXO3_declaratoria_IA.md"],
               cwd=aqui)
