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
| 1 | **Cartel científico** (= el tríptico) | Listo para subir | `PARA_ENVIAR/2_Cartel_cientifico_…pdf` |
| 2 | **Bitácora** (cuaderno a mano) | Guía lista — **falta escribirla** | `entrega/GUIA_BITACORA.pdf` |
| 3 | **Exposición oral** | Guion listo de antes | `GUION_AUDIO.md`, `defensa.md` |
| 4 | **Plan de investigación** | Corregido, listo para subir | `PARA_ENVIAR/1_Plan_de_investigacion_…pdf` |
| 5 | Hoja de trabajo del método | Llena, en dos versiones | `entrega/HOJA_TRABAJO_metodo_cientifico.pdf` y `…_formato_taller.docx` |
| 6 | **Anexo 3 — Declaratoria de uso de IA** | Corregido — **falta firmarlo** | `PARA_ENVIAR/3_Anexo3_…pdf` |
| 7 | Instrumentos E1 y E2 | Listos para imprimir | `ANEXO_E1_…`, `ANEXO_E2_…` |

*`bitacora.md`, de la carpeta de arriba, es una narración anterior que solo llega al 22 de septiembre. La guía de esta carpeta la sustituye.*
{: .nota}

## Fechas

| Cuándo | Qué |
|---|---|
| **9 de noviembre** | Subir el plan. El calendario dice 10 y la convocatoria dice 9: vale la fecha corta |
| **11 de noviembre** | Entregar el tríptico |
| 9 al 16 de noviembre | Aplicar E1 (3 especialistas) y E2 (5 usuarios sin formación técnica) |
| 17 de noviembre | Adenda con los resultados de E1 y E2 |

## Lo que falta, en orden

1. **Imprimir una prueba del tríptico en tamaño carta** y que otra persona lo revise. Es el último punto del checklist y lo único que dice de verdad si se lee a dos metros. Si algo no se lee, se cambia una línea en `triptico/contenido.py` y se vuelve a generar.
2. **Escribir la bitácora a mano**, con pluma, una entrada por sesión, firmada y fechada. Las dieciséis entradas ya están redactadas en la guía; solo hay que copiarlas y pegar la evidencia.
3. **Subir los dos PDF a la carpeta de SharePoint**: el plan el 10 y el cartel el 11. Están listos en `PARA_ENVIAR/`, con su instructivo. Importa porque lo que la plataforma tiene publicado hoy es anterior a las correcciones y **lleva un marcador de borrador visible** en su página 8: «[ PENDIENTE — 2 o 3 renglones, con tus palabras ]».
4. **Imprimir, fechar y firmar el Anexo 3** (declaratoria de uso de IA) y escanearlo. La convocatoria lo exige en su punto 6.2 aunque el correo no lo mencione. Lleva firma del líder y del asesor.
5. **Aplicar E1 y E2.** Esto no lo puede hacer nadie más: hacen falta tres especialistas y cinco personas sin formación técnica.

## El «cartel científico» y el tríptico son el mismo documento

No falta ningún formato. La convocatoria dice en su punto 7.4 que «cada proyecto será presentado a través de un **tríptico**»; el calendario llama **«elaboración del cartel»** al taller del 6 de noviembre, que es justo el que repartió el *Checklist Tríptico* y la *Plantilla Tríptico – Ingeniería*; y el correo pide subir el **«cartel científico»**. Tres nombres, un objeto. No hay un cartelón aparte.

## Para la imprenta

Comprobado sobre el archivo que se sube: **1.23 MB**, una página de **900 × 1300 mm**, Calibri y Calibri Bold **incrustadas** —no se sustituyen en el equipo de la imprenta—, figuras a **200 y 235 puntos por pulgada** y el texto en vectorial, no rasterizado.

Tres cosas que hay que preguntarles, porque no están ni en la convocatoria ni en el checklist: si quieren PDF o el editable, si hay peso máximo, y si la impresión lleva **margen de corte**. El diseño no lo lleva porque la plantilla del taller no lo pide.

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
