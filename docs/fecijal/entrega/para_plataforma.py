# -*- coding: utf-8 -*-
"""Parte el protocolo corregido en los bloques que pide la plataforma de
FECIJAL, uno por archivo, listos para pegar.

Por que hace falta. El PDF que la plataforma tiene publicado
(`protocolo2500.pdf`) no es nuestro documento tal cual: es la plataforma la
que compone su propia portada y sus propias paginas A4 a partir del texto
que se escribio en cada campo del formulario. Se nota en que las tablas
aparecen aplastadas a lineas con barras: eso es texto pegado en un campo,
no una tabla de Word.

De modo que subir el .docx no sirve: hay que volver a pegar, campo por
campo. Esto genera esos campos.

La correspondencia es un desfase de uno. Nuestro documento tiene un resumen
al principio que la plataforma no pide; de ahi en adelante las diez
secciones coinciden una a una y en el mismo orden.

Uso:  python para_plataforma.py
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

import docx
from docx.table import Table
from docx.text.paragraph import Paragraph

AQUI = Path(__file__).parent
MAESTRO = AQUI.parent / "ANEXO2_protocolo_IACYBERSECURITY.docx"
SALIDA = AQUI / "plataforma"

# nuestra seccion -> (numero en la plataforma, nombre del archivo)
MAPA = {
    1:  (None, "00_resumen_(la_plataforma_no_lo_pide)"),
    2:  (1,  "01_introduccion"),
    3:  (2,  "02_antecedentes"),
    4:  (3,  "03_meta_de_ingenieria"),
    5:  (4,  "04_justificacion"),
    6:  (5,  "05_objetivos"),
    7:  (6,  "06_diseno_y_metodologia"),
    8:  (7,  "07_ejecucion_y_construccion"),
    9:  (8,  "08_resultados"),
    10: (9,  "09_conclusiones"),
    11: (10, "10_referencias_bibliograficas"),
}


def _bloques(doc):
    """Recorre parrafos y tablas en el ORDEN del documento. Iterar
    `doc.paragraphs` y `doc.tables` por separado los desordena, y en este
    documento las tablas van intercaladas con el texto que las presenta."""
    cuerpo = doc.element.body
    for hijo in cuerpo.iterchildren():
        if hijo.tag.endswith("}p"):
            yield Paragraph(hijo, doc)
        elif hijo.tag.endswith("}tbl"):
            yield Table(hijo, doc)


def _tabla_a_texto(tb: Table) -> str:
    """La plataforma guarda texto plano: sus propias tablas salen impresas
    como lineas con barras. Se entrega ya en ese formato para que lo que se
    pegue sea lo que se va a ver."""
    filas = []
    for fila in tb.rows:
        # Celdas combinadas: python-docx devuelve el MISMO objeto repetido.
        # Hay que compararlas por identidad, no por texto: deduplicar por
        # texto se come columnas legitimas, y en este documento se comio el
        # segundo 0 de «Falsos positivos | 0 | 0» y el segundo 100 % de la
        # fila de preservacion funcional. Un dato que desaparece sin avisar
        # es peor que un formato feo.
        visto, limpio = set(), []
        for c in fila.cells:
            clave = id(c._tc)
            if clave in visto:
                continue
            visto.add(clave)
            limpio.append(c.text.strip().replace("\n", " "))
        filas.append(" | ".join(limpio))
    return "\n".join(filas)


def main() -> int:
    if not MAESTRO.exists():
        print(f"no esta el maestro: {MAESTRO}")
        return 1
    doc = docx.Document(str(MAESTRO))
    SALIDA.mkdir(exist_ok=True)

    actual, piezas = None, {}
    for b in _bloques(doc):
        if isinstance(b, Paragraph):
            txt = b.text.strip()
            if b.style.name == "Heading 1":
                m = re.match(r"^(\d{1,2})\.\s+(.+)$", txt)
                if m and int(m.group(1)) in MAPA:
                    actual = int(m.group(1))
                    piezas[actual] = []
                    continue
            if actual is None or not txt:
                continue
            # Los subtitulos se marcan con mayusculas al pegarlos: en un
            # campo de texto plano no hay negritas que los distingan.
            if b.style.name.startswith("Heading"):
                piezas[actual].append(f"\n{txt.upper()}\n")
            else:
                piezas[actual].append(txt)
        elif actual is not None:
            piezas[actual].append("\n" + _tabla_a_texto(b) + "\n")

    faltan = set(MAPA) - set(piezas)
    if faltan:
        print(f"no se encontraron las secciones {sorted(faltan)}")
        return 1

    print(f"{'archivo':46s} {'caracteres':>11s}  {'palabras':>9s}")
    for nuestra, (plat, nombre) in MAPA.items():
        texto = "\n\n".join(piezas[nuestra]).strip() + "\n"
        texto = re.sub(r"\n{4,}", "\n\n\n", texto)
        ruta = SALIDA / f"{nombre}.txt"
        ruta.write_text(texto, encoding="utf-8")
        marca = f"-> campo {plat}" if plat else "   (no se pega)"
        print(f"{ruta.name:46s} {len(texto):11d}  {len(texto.split()):9d}  {marca}")

    # Guardia: lo que no debe viajar a la plataforma.
    todo = "\n".join((SALIDA / f"{n}.txt").read_text(encoding="utf-8")
                     for _, n in MAPA.values())
    sucio = []
    for pat, que in ((r"\[\s*PENDIENTE", "marcador [ PENDIENTE ]"),
                     (r"IACIBERSECURITY", "el nombre mal escrito"),
                     (r"\[\s*por confirmar", "nota [ por confirmar ]"),
                     (r"tus palabras", "instruccion de borrador")):
        n = len(re.findall(pat, todo, re.I))
        if n:
            sucio.append(f"{que}: {n}")
    print()
    if sucio:
        print("  REVISAR antes de pegar: " + "; ".join(sucio))
        return 1
    print("  Limpio: sin marcadores de borrador ni el nombre mal escrito.")
    print("  (Es justo lo que SI tiene el PDF publicado hoy en la plataforma.)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
