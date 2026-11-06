# Entrega FECIJAL 2026

Qué está listo, qué falta y quién lo hace
{: .sub}

IACYBERSECURITY · Ingenierías · Sistemas informáticos · Folio JAL-SI-2500 · 6 de noviembre de 2026
{: .meta}

## Lo que el taller pide

> Una presentación completa son **tres cosas**: el tríptico, la bitácora y la exposición oral. Falta una y hay observación.

## Estado

| # | Entregable | Estado | Archivo |
|---|---|---|---|
| 1 | **Tríptico** 130 × 90 cm | Listo para imprenta | `triptico/triptico_IACYBERSECURITY.pdf` |
| 2 | **Bitácora** (cuaderno a mano) | Guía lista — **falta escribirla** | `entrega/GUIA_BITACORA.pdf` |
| 3 | **Exposición oral** | Guion listo de antes | `GUION_AUDIO.md`, `defensa.md` |
| 4 | **Plan de investigación** | Listo — **falta subirlo** | `ANEXO2_protocolo_IACYBERSECURITY.docx` |
| 5 | Hoja de trabajo del método | Llena, en dos versiones | `entrega/HOJA_TRABAJO_metodo_cientifico.pdf` y `…_formato_taller.docx` |
| 6 | Instrumentos E1 y E2 | Listos para imprimir | `ANEXO_E1_…`, `ANEXO_E2_…` |

*`bitacora.md`, de la carpeta de arriba, es una narración anterior que solo llega al 22 de septiembre. La guía de esta carpeta la sustituye.*
{: .nota}

## Fechas

| Cuándo | Qué |
|---|---|
| **antes del 10 de noviembre** | Subir el plan de investigación a la carpeta de FECIJAL |
| **11 de noviembre** | Entregar el tríptico |
| 9 al 16 de noviembre | Aplicar E1 (3 especialistas) y E2 (5 usuarios sin formación técnica) |
| 17 de noviembre | Adenda con los resultados de E1 y E2 |

## Lo que falta, en orden

1. **Imprimir una prueba del tríptico en tamaño carta** y que otra persona lo revise. Es el último punto del checklist y lo único que dice de verdad si se lee a dos metros. Si algo no se lee, se cambia una línea en `triptico/contenido.py` y se vuelve a generar.
2. **Escribir la bitácora a mano**, con pluma, una entrada por sesión, firmada y fechada. Las dieciséis entradas ya están redactadas en la guía; solo hay que copiarlas y pegar la evidencia.
3. **Subir el plan de investigación** antes del 10 de noviembre.
4. **Aplicar E1 y E2.** Esto no lo puede hacer nadie más: hacen falta tres especialistas y cinco personas sin formación técnica.

## Dos decisiones pendientes

**Código QR en el tríptico.** Hoy no lleva. Depende de si el repositorio se hace público; si se decide que sí, se añade y se vuelve a generar.

**El cartel de 90 × 120 cm** (`cartel_cientifico.pdf`) quedó superado por el tríptico: era el formato equivocado para FECIJAL. Sigue en la carpeta por si sirve para el hackathon. Dilo y lo quito.

## Cómo volver a generar cualquier cosa

```
cd docs/fecijal/triptico
python figuras.py                      # las dos figuras
python construir.py --ajustar --medir  # el tríptico
python verificar.py                    # comprobarlo contra el checklist

cd ../entrega
python a_pdf.py                        # esta hoja, la guía y la hoja de trabajo
```

El texto del tríptico vive en `triptico/contenido.py` y en ningún otro sitio. **No editar el `.pptx` a mano:** deja los dos archivos diciendo cosas distintas.
