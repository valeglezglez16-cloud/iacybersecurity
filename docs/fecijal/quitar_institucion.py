# -*- coding: utf-8 -*-
"""Quita del plan de investigacion toda mencion a la institucion de
procedencia.

FECIJAL lo pidio por correo el 10 de noviembre de 2026: "la mayoria de los
planes de investigacion subidos tienen su institucion de procedencia, favor
de eliminarlo del plan". En el tablero de revision, nuestro folio
(JAL-SI-2500) aparece con el cartel en "Si, bien" y el protocolo en
"Eliminar su institucion del plan".

Donde aparecia, y que se hace con cada una:
  - Portada: la etiqueta "Institucion:" y su valor. Se borran las dos; dejar
    la etiqueta sola se veria como un campo sin llenar.
  - Seccion 9, proyeccion de la ampliacion: nombraba el plantel y la
    institucion al describir las fases. Se sustituyen por "la institucion",
    que dice lo mismo sin identificarla.
  - Anexo D, consentimiento informado: identificaba a los responsables como
    estudiantes de esa institucion. Pasa a "estudiantes de educacion media
    superior", que es el dato que de verdad importa en un consentimiento.
  - Metadatos del archivo (autor, empresa, ultima modificacion): no se ven
    al leer, pero viajan dentro del .docx y del PDF.

No se toca "una computadora del plantel" del anexo D: "plantel" a secas no
identifica a nadie y la frase describe donde ocurre la tarea, que el
participante necesita saber.
"""
from __future__ import annotations

import re
import shutil
import sys
from pathlib import Path

import docx

AQUI = Path(__file__).parent
MAESTRO = AQUI / "ANEXO2_protocolo_IACYBERSECURITY.docx"
RESPALDO = AQUI / "ANEXO2_protocolo_IACYBERSECURITY_con_institucion.docx"

# Lo que no puede quedar en ninguna parte del documento.
PROHIBIDO = re.compile(
    r"CETI|Centro de Enseñanza Técnica Industrial|Río Santiago|Colomos",
    re.I)

# (texto a buscar, con que se sustituye)
SUSTITUCIONES = [
    ("un grupo de Desarrollo de Software del plantel Río Santiago",
     "un grupo de Desarrollo de Software de la institución"),
    ("los demás grupos y planteles del CETI",
     "los demás grupos y planteles de la institución"),
    ("estudiantes del Centro de Enseñanza Técnica Industrial, "
     "Plantel Río Santiago",
     "estudiantes de educación media superior"),
]

# Parrafos de la portada que se eliminan enteros, por su texto exacto.
BORRAR = [
    "Institución:",
    "Centro de Enseñanza Técnica Industrial, Plantel Río Santiago",
]


def _reescribir(p, nuevo: str) -> None:
    """Pone el texto en el primer run y vacia el resto, para no perder el
    formato del parrafo."""
    for i, r in enumerate(p.runs):
        r.text = nuevo if i == 0 else ""


def main() -> int:
    if not MAESTRO.exists():
        print(f"no esta el maestro: {MAESTRO}")
        return 1
    if not RESPALDO.exists():
        shutil.copy2(MAESTRO, RESPALDO)
        print(f"respaldo -> {RESPALDO.name}")

    d = docx.Document(str(MAESTRO))
    cambios, borrados = 0, 0

    for p in list(d.paragraphs):
        texto = p.text.strip()
        if texto in BORRAR:
            p._element.getparent().remove(p._element)
            borrados += 1
            continue
        nuevo = p.text
        for a, b in SUSTITUCIONES:
            nuevo = nuevo.replace(a, b)
        if nuevo != p.text:
            _reescribir(p, nuevo)
            cambios += 1

    # Metadatos: no se leen, pero viajan dentro del archivo.
    props = d.core_properties
    props.author = "Israel Valeriano González González"
    props.last_modified_by = "Israel Valeriano González González"
    props.company = ""
    props.title = "IACYBERSECURITY — Plan de investigación"

    d.save(str(MAESTRO))

    # Comprobacion: releer el archivo guardado, no el objeto en memoria.
    d2 = docx.Document(str(MAESTRO))
    restos = [p.text.strip()[:90] for p in d2.paragraphs if PROHIBIDO.search(p.text)]
    for tb in d2.tables:
        for fila in tb.rows:
            for c in fila.cells:
                if PROHIBIDO.search(c.text):
                    restos.append("[tabla] " + c.text.strip()[:90])
    for s in d2.sections:
        for parte in (s.header, s.footer):
            for p in parte.paragraphs:
                if PROHIBIDO.search(p.text):
                    restos.append("[encabezado/pie] " + p.text.strip()[:90])

    print(f"  parrafos borrados   : {borrados}")
    print(f"  parrafos reescritos : {cambios}")
    if restos:
        print("  QUEDAN MENCIONES:")
        for r in restos:
            print("   ", r)
        return 1
    print("  no queda ninguna mencion a la institución")
    return 0


if __name__ == "__main__":
    sys.exit(main())
