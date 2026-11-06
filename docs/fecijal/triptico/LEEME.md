# Tríptico — IACYBERSECURITY

FECIJAL 2026 · Ingenierías · Sistemas informáticos · Folio JAL-SI-2500

## Qué hay aquí

| Archivo | Qué es |
|---|---|
| `contenido.py` | **El texto. Fuente única.** Si hay que cambiar una frase, se cambia aquí. |
| `construir.py` | Llena la plantilla oficial, coloca las figuras y exporta el PDF. |
| `figuras.py` | Dibuja las dos figuras al tamaño impreso. |
| `verificar.py` | Comprueba el PDF contra el checklist y lo rasteriza para mirarlo. |
| `plantilla_fecijal_ingenierias.pptx` | Copia de la plantilla del taller del 6/11/2026, sin tocar. |
| `triptico_IACYBERSECURITY.pptx` | El tríptico, editable. |
| `triptico_IACYBERSECURITY.pdf` | El tríptico para imprenta. |
| `../figuras/fig1_ciclo.png` | Figura 1 — el ciclo de cuatro pasos. |
| `../figuras/fig2_resultados.png` | Figura 2 — matriz de confusión y criterios. |

**El contenido no se edita en el `.pptx`.** Se edita en `contenido.py` y se
vuelve a generar. Editar el `.pptx` directamente deja los dos archivos
diciendo cosas distintas, que es la deriva que ya costó cara entre los
formularios y los anexos.

```bash
python construir.py --ajustar --medir
```

`--ajustar` busca, para cada sección, el mayor tamaño de letra que **sigue
cabiendo**, midiendo con PowerPoint en vez de estimarlo: la altura del texto
no escala limpio con el tamaño porque depende de dónde caiga cada corte de
línea. `--medir` imprime la tabla de ocupación y avisa de cualquier desborde.

## Lo que exige el checklist, y dónde se cumple

| Punto del checklist | Cómo se cumple |
|---|---|
| 130 × 90 cm, tres cuerpos de 30 cm | Es la medida de la plantilla; no se tocó. |
| Arial, Calibri, Tahoma o Times | Calibri en todo el tríptico. |
| Se lee a 2 m | La plantilla traía 18 pt de cuerpo, que a tamaño real mide 6 mm. `--ajustar` lo sube al máximo que cabe en cada caja. |
| Buen contraste, sin fuentes claras | La plantilla traía el cuerpo en gris claro (`#8A94A2`), justo lo prohibido. Se sustituyó por el azul oscuro del título (`#1F3864`) sobre fondo claro. |
| Problema, justificación y objetivos | Panel 1 y panel 2. |
| Meta de ingeniería (no hipótesis) | Panel 1, con sus seis criterios de éxito. |
| Metodología clara | Panel 2, con la figura 1. |
| Resultados destacados con números | Panel 3, con la figura 2. |
| Imágenes etiquetadas y con fuente | Las dos llevan «Figura N … Fuente: elaboración propia». |
| Sin logotipos ni marcas de la institución | **No aparece el nombre del plantel.** El folio identifica el proyecto. |
| Sin reconocimientos ni autopromoción | No hay ninguno. |

## Decisiones que conviene saber defender

**No aparece el plantel.** El checklist prohíbe «logotipos, marcas ni imágenes
de la institución de procedencia». El nombre escrito se puede leer como marca,
así que se omitió. Los nombres de los autores y del asesor sí van: no están
entre lo prohibido. La institución sí se anota en la bitácora, que la pide.

**La figura 2 no pinta los ceros en ámbar.** Un FP de 0 y un FN de 0 son el
mejor resultado posible; el ámbar es el color de aviso y ahí no hay nada que
avisar. Van en gris neutro y los aciertos en verde azulado.

**RESULTADOS no repite las cifras gruesas.** Las dice la figura que tiene justo
encima. El texto se quedó con lo que la figura no puede mostrar.

**El criterio incumplido va en el tríptico.** El análisis con IA tardó de 24.7 a
40.7 s frente al umbral de 20 s, y se dice. Un criterio que solo se informa
cuando se cumple deja de ser un criterio.

## Dos cosas que costaron una vuelta y conviene no repetir

**El tamaño de letra de una figura no se puede elegir sin saber a qué tamaño
se va a imprimir.** Las figuras se dibujaron primero a 14 pulgadas de ancho y
se colocaron a 26 cm: todo quedó escalado al 0.6 y la letra interior bajó a
2.5 mm, ilegible incluso de cerca. Ahora `figuras.py` declara el lienzo en
pulgadas **al tamaño final**, así que un punto de matplotlib es un punto sobre
el cartón. `ANCHO_CM` de `figuras.py` y `ANCHO_FIG_CM` de `construir.py` tienen
que coincidir.

**El bucle de ajuste solo da por bueno un tamaño que midió cabiendo.** La
primera versión terminaba aplicando el último tamaño *propuesto*, que es
justo el que todavía no se había comprobado: CONCLUSIONES salió desbordada
2 mm. Ahora guarda el mayor tamaño verificado y, si una sección no cabe ni en
el mínimo de la horquilla, **aborta** en vez de exportar un PDF con texto
fuera de su caja. Pasó con RESULTADOS y por eso ese bloque está recortado.

## Lo que falta

- **Código QR.** Depende de si el repositorio se hace público. Hoy no está.
- **Imprimir una prueba en tamaño carta** y que otra persona la revise, como
  pide el último punto del checklist.
- **E1 y E2.** La evaluación con especialistas y con usuarios sin formación
  técnica está diseñada y el tríptico la declara pendiente de aplicar.
