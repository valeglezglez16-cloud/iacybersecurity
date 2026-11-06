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
| 1 | **Cartel científico** (= el tríptico) | **Subido** el 6/11 | `PARA_ENVIAR/2_Cartel_cientifico_…pdf` |
| 2 | **Bitácora** (cuaderno a mano) | **Lo único que falta** | `entrega/GUIA_BITACORA.pdf` |
| 3 | **Exposición oral** | Guion listo de antes | `GUION_AUDIO.md`, `defensa.md` |
| 4 | **Plan de investigación** | **Subido** el 6/11 | `PARA_ENVIAR/1_Plan_de_investigacion_…pdf` |
| 5 | Hoja de trabajo del método | Llena, en dos versiones | `entrega/HOJA_TRABAJO_metodo_cientifico.pdf` y `…_formato_taller.docx` |
| 6 | **Anexo 3 — Declaratoria de uso de IA** | **Entregado en el registro**, firmado por los dos | — |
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

## Lo que falta

1. **Escribir la bitácora a mano**, con pluma, una entrada por sesión, firmada y fechada. Las dieciséis entradas ya están redactadas en la guía; solo hay que copiarlas y pegar la evidencia. **Es lo único que no está hecho.**
2. **Ensayar la exposición** con el tríptico impreso delante. El guion está de antes.

La prueba impresa en carta ya no hace falta: FECIJAL imprime el cartel y el mismo día avisa si el archivo tiene algún problema de calidad, con margen para corregirlo.

**E1 y E2 quedan sin aplicar**, y eso no deja ningún hueco: tanto el tríptico como el plan de investigación ya dicen que la evaluación «está diseñada y pendiente de aplicar». Si un evaluador pregunta, esa es la respuesta y está por escrito.

## El «cartel científico» y el tríptico son el mismo documento

No falta ningún formato. La convocatoria dice en su punto 7.4 que «cada proyecto será presentado a través de un **tríptico**»; el calendario llama **«elaboración del cartel»** al taller del 6 de noviembre, que es justo el que repartió el *Checklist Tríptico* y la *Plantilla Tríptico – Ingeniería*; y el correo pide subir el **«cartel científico»**. Tres nombres, un objeto. No hay un cartelón aparte.

## Para la imprenta

Comprobado sobre el archivo que se sube: **1.23 MB**, una página de **900 × 1300 mm**, Calibri y Calibri Bold **incrustadas** —no se sustituyen en el equipo de la imprenta—, figuras a **200 y 235 puntos por pulgada** y el texto en vectorial, no rasterizado.

Tres cosas que hay que preguntarles, porque no están ni en la convocatoria ni en el checklist: si quieren PDF o el editable, si hay peso máximo, y si la impresión lleva **margen de corte**. El diseño no lo lleva porque la plantilla del taller no lo pide.

## Lo que ya quedó

Los dos documentos están en la carpeta de SharePoint desde el 6 de noviembre, cinco días antes de la fecha del cartel y tres antes de la del plan. El Anexo 3 se entregó firmado por los dos participantes en la documentación del registro.

En la carpeta quedan dos copias del plan con nombres distintos porque la antigua no se pudo borrar con el permiso de invitado. Es el mismo documento —los dos pesan 1.08 MB—, así que no afecta: la buena es la que empieza por `1_`.

## Una corrección mía

Marqué como error que el registro dijera **«Tipo de proyecto: Tecnológico»**. **No lo es.** La convocatoria convoca a «proyectos científicos o tecnológicos» y tiene dos modalidades, Ciencias (Anexo 1) e Ingenierías (Anexo 2); el registro se hizo con el Anexo 2, así que «Tecnológico» es la palabra de la plataforma para esa misma vía. No hay nada que corregir ahí.

Lo que sí queda tal cual es el nombre del líder escrito en minúsculas y con una letra de más. Es cosmético y el folio identifica el proyecto, así que no vale la pena mover nada por eso.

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
