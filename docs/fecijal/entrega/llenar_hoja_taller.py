# -*- coding: utf-8 -*-
"""Llena el formato de «Hoja de Trabajo — Método Científico y Tríptico» que
repartio el taller del 6 de noviembre.

Existe ademas HOJA_TRABAJO_metodo_cientifico.pdf, que es el mismo contenido
mejor compuesto. Este se genera por si hay que entregar el formato exacto del
taller: las respuestas son las mismas, pero quien las pidio reconoce su hoja.

El original usa lineas de guiones bajos como espacio para escribir. Se
sustituye cada una por su respuesta, en el orden en que aparecen las
preguntas, y en la tabla de paneles se marcan las casillas.
"""
from __future__ import annotations

import glob
import shutil
import sys
from pathlib import Path

import docx
from docx.shared import Pt, RGBColor

AQUI = Path(__file__).parent
SALIDA = AQUI / "HOJA_TRABAJO_formato_taller.docx"

NAVY = RGBColor(0x1F, 0x38, 0x64)

# Las dos lineas de cabecera llevan su etiqueta delante de los guiones, asi
# que no son «huecos» y se tratan aparte.
CABECERA = {
    "Nombre(s) del equipo": "Israel Valeriano González González  ·  "
                            "Haziel González Casas",
    "Título del proyecto": "IACYBERSECURITY — un escáner que ataca, corrige "
                           "y comprueba, y mide sus propios errores",
}

# Las respuestas a los huecos sueltos, en el orden en que aparecen.
RESPUESTAS = [
    # 1. Observación
    "Las herramientas que auditan páginas web entregan hallazgos reales y "
    "falsos mezclados, y ninguna vuelve a atacar para comprobar que la "
    "corrección sirvió.",
    # 2. Problema / pregunta
    "¿Puede una herramienta reportar solo lo que demuestra, corregirlo con "
    "inteligencia artificial y comprobar que la corrección funciona sin "
    "romper la aplicación?",
    # 3. Meta de ingeniería
    "Meta de ingeniería: recorrer el ciclo completo —atacar, corroborar, "
    "corregir y verificar— sobre aplicaciones web propias, reportando solo "
    "lo que se puede sostener con evidencia. Criterios fijados antes de "
    "medir: detección ≥ 80 %, falsos positivos = 0, mitigación ≥ 80 %, "
    "funcionalidad 100 %, detección < 5 s, análisis < 20 s, costo $0.",
    # 4. Experimentación / metodología
    "Dos aplicaciones web propias con doce vulnerabilidades sembradas a "
    "propósito, de verdad conocida. 72 escenarios = 2 objetivos × 12 "
    "vectores × 3 repeticiones. Fase A sobre el objetivo vulnerable, se "
    "aplican los doce parches, fase B sobre el corregido más una batería "
    "funcional de cinco puntos.",
    # 5. Análisis de datos / resultados
    "Matriz de confusión del ciclo y las tres tasas frente a su umbral. "
    "Obtenido: VP 72 · FP 0 · FN 0 · VN 72; detección, mitigación y "
    "preservación funcional al 100 %; 0.67 s por vector. El análisis con IA "
    "tardó de 24.7 a 40.7 s y no cumplió el umbral de 20 s.",
    # 6. Conclusiones
    "El ciclo cerrado funciona y no rompe la aplicación. El cero de falsos "
    "positivos se sostiene porque hay verdad conocida con qué medirlo, y es "
    "el resultado de corregir 255 falsos positivos propios. El control "
    "negativo sirve a cualquier detector que deba decidir si algo pertenece "
    "a una categoría.",
    # 3. Un dato que respalda (dos lineas)
    "Cero falsos positivos sobre 72 escenarios de verdad conocida, junto a "
    "una detección del 100 %.",
    "Se muestra con la matriz de confusión (figura 2 del tríptico), que pone "
    "las cuatro casillas a la vista.",
]

# En que panel va de verdad cada seccion, segun la estructura de INGENIERIAS
# del taller. La tabla del formato esta impresa con el reparto de ciencias:
# pone «Objetivos» en el panel 1 y la hipotesis en el 2, y en ingenierias es
# al reves —los objetivos pasan al 2 y la meta sube al 1—. Por eso no se
# palomea la tabla entera: se marca lo que coincide y lo que no, se corrige.
PANEL_REAL = {
    "Introducción": 1,
    "Antecedentes": 1,
    "Pregunta / Problema": 1,          # va dentro de la introducción
    "Justificación": 1,
    "Hipótesis / Meta de ingeniería": 1,
    "Objetivos": 2,
    "Metodología": 2,
    "Creatividad e innovación": 2,
    "Resultados": 3,
    "Conclusiones": 3,
    "Referencias bibliográficas": 3,
}


def _es_hueco(texto: str) -> bool:
    t = texto.strip()
    return len(t) >= 10 and set(t) <= {"_"}


def main() -> int:
    origen = [p for p in glob.glob(str(Path.home() / "Downloads" / "Hoja de Trabajo*.docx"))]
    if not origen:
        print("no se encontro el formato del taller en Descargas")
        return 1
    shutil.copy2(origen[0], SALIDA)
    d = docx.Document(str(SALIDA))

    cabecera = 0
    for p in d.paragraphs:
        for etiqueta, valor in CABECERA.items():
            if p.text.strip().startswith(etiqueta) and "_" in p.text:
                for i, r in enumerate(p.runs):
                    r.text = (f"{etiqueta}: {valor}" if i == 0 else "")
                    if i == 0:
                        r.font.color.rgb = NAVY
                        r.font.size = Pt(10.5)
                cabecera += 1
                break

    puestas = 0
    for p in d.paragraphs:
        if not _es_hueco(p.text):
            continue
        if puestas >= len(RESPUESTAS):
            # Los huecos sobrantes (los de continuacion) se dejan vacios en
            # vez de con guiones: un renglon de guiones debajo de una
            # respuesta ya escrita parece que falta algo por contestar.
            for r in p.runs:
                r.text = ""
            continue
        for i, r in enumerate(p.runs):
            r.text = RESPUESTAS[puestas] if i == 0 else ""
            r.font.color.rgb = NAVY
            r.font.size = Pt(10.5)
            r.font.bold = False
        puestas += 1

    # Cabecera: tipo de proyecto
    for p in d.paragraphs:
        if "Tipo de proyecto" in p.text and "☐" in p.text:
            for r in p.runs:
                r.text = r.text.replace("☐ Ingenierías", "☑ Ingenierías")

    # Tabla de paneles
    corregidas = 0
    for tb in d.tables:
        for fila in tb.rows:
            for col, celda in enumerate(fila.cells, start=1):
                for p in celda.paragraphs:
                    etiqueta = p.text.replace("☐", "").strip()
                    real = PANEL_REAL.get(etiqueta)
                    if real is None:
                        continue
                    if real == col:
                        for r in p.runs:
                            r.text = r.text.replace("☐", "☑")
                    else:
                        for r in p.runs:
                            r.text = r.text.replace("☐", "→")
                        extra = p.add_run(f"  (va al panel {real})")
                        extra.font.size = Pt(8)
                        extra.font.color.rgb = NAVY
                        extra.italic = True
                        corregidas += 1
    print(f"  tabla de paneles: {corregidas} secciones cambian de panel "
          f"respecto al reparto impreso (es lo que distingue a ingenierías)")

    d.save(str(SALIDA))
    print(f"{SALIDA.name}: {cabecera}/{len(CABECERA)} de cabecera y "
          f"{puestas}/{len(RESPUESTAS)} respuestas colocadas")
    return 0 if (puestas == len(RESPUESTAS) and cabecera == len(CABECERA)) else 1


if __name__ == "__main__":
    sys.exit(main())
