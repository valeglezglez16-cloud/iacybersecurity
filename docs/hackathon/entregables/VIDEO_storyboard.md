# Storyboard del video

Qué imagen, qué se oye y cuántos segundos
{: .sub}

IACYBERSECURITY · Hackathon Jalisco 2026 · Entregable **VIDEO** · 3 min 50 s
{: .meta}

## Cómo montarlo

Sirve cualquier editor gratuito: **Canva**, **CapCut** o **Clipchamp**. El
procedimiento es el mismo en los tres:

1. Crear un proyecto en **1920 × 1080**.
2. Arrastrar las imágenes de `capturas_video/` en el orden de la tabla.
3. Poner a cada una la duración de la columna «segundos».
4. Generar la voz de cada toma con el texto de `VIDEO_narracion.md` y
   colocarla debajo de su imagen.
5. Ajustar: si la voz dura más que la imagen, alargar la imagen — **nunca
   acelerar la voz**.

**Transiciones:** un fundido de medio segundo entre tomas. Nada más. Las
transiciones llamativas distraen de lo que se está demostrando.

## La tabla

| # | Segundos | Imagen | Qué se oye (resumen) |
|---|---|---|---|
| 1 | 0:00 – 0:12 | `01_sitio_funcionando.png` | Un sitio con cuentas de usuario. Es nuestro |
| 2 | 0:12 – 0:25 | `02_sitio_login.png` | 106 816 negocios conectados en Jalisco, 94 % micro |
| 3 | 0:25 – 0:40 | `03_tablero_inicio.png` | El panel. Todo corre en el equipo del usuario |
| 4 | 0:40 – 0:50 | `04_ataques_antes.png` | Doce ataques del OWASP Top 10, reales |
| 5 | 0:50 – 1:05 | `05_ataques_resultado.png` | Lo que encontró |
| 6 | 1:05 – 1:25 | `05_ataques_resultado.png` *(ampliada en el hallazgo SQL)* | Aquí están los correos y las contraseñas |
| 7 | 1:25 – 2:00 | `05_ataques_resultado.png` *(ampliada en un descartado)* | **El control negativo.** 255 falsos positivos propios corregidos |
| 8 | 2:00 – 2:35 | `11_dossiers.png` | La IA explica y propone, pero no decide |
| 9 | 2:35 – 2:55 | `14_parches_aplicados.png` | Guarda respaldo y valida antes de aplicar |
| 10 | 2:55 – 3:20 | `15_verificacion.png` | **Vuelve a atacar.** Las doce cerradas, 5 de 5 puntos vivos |
| 11 | 3:20 – 3:35 | `19_sitio_despues.png` | El sitio sigue funcionando |
| 12 | 3:35 – 3:50 | `17_postura.png` | Las cifras, y el criterio que no se cumplió |

## Los dos momentos que hay que ampliar

Las tomas **6** y **7** usan la misma captura, ampliada sobre dos zonas
distintas. En el editor se hace con *zoom* o recortando la imagen:

- **Toma 6:** el hallazgo de **inyección SQL**, donde se ven los correos y las
  contraseñas que salieron. Es la imagen que convence.
- **Toma 7:** un hallazgo marcado como **descartado por el control negativo**.
  Es la idea que distingue al proyecto, y hay que verla, no solo oírla.

Si en la captura no se distingue bien alguno de los dos, pídeme la captura
ampliada de esa zona: se vuelve a tomar enfocada.

## Lo que este video tiene que dejar probado

El kit pide «demostración de tu software funcionando» y «resultados
observables». Estos son los seis momentos que lo demuestran:

1. El software corriendo, no diapositivas de él — tomas 3 a 5.
2. Un ataque real **y su efecto** — toma 6.
3. El control negativo **descartando** algo — toma 7.
4. La corrección aplicándose, con respaldo — toma 9.
5. El **reataque** — toma 10.
6. La aplicación **sigue viva** después — toma 11.

Si al montarlo alguno de los seis no se ve con claridad, el video no cumple,
por bien que suene la voz.

## Por qué el objetivo es el CMS y no la tienda

El laboratorio tiene dos objetivos: un gestor de contenidos en el puerto 5000
y una tienda en el 8000. Las capturas son del **primero**.

**Corregido el 17/11/2026.** Aquí decía que el objetivo no se podía cambiar
desde un navegador automatizado, y que Streamlit «no recibía» el clic. Era
falso, y la explicación verdadera es peor: había un **bug en el tablero**. El
campo «Endpoint personalizado» se declaraba con `key` y con `value=`, y
Streamlit solo aplica `value=` la primera vez que dibuja un widget con `key`;
a partir de ahí ese campo devolvía siempre la URL con la que se sembró y
pisaba la del radio unas líneas más abajo. Daba igual que el expander
estuviera cerrado: un `st.expander` construye su contenido aunque esté oculto.

O sea que **le pasaba también a quien usara el ratón**, no solo a la
automatización: elegir «Tienda Kirby» marcaba el radio y los doce vectores
seguían yendo al CMS, sin que nada lo dijera. Está arreglado y fijado en
`tests/test_selector_objetivo.py`, medido por mutación: con el código viejo
fallan 3 de esas 5 pruebas.

Las capturas de este video se tomaron con el bug presente, así que **son del
CMS**, y la narración dice «un sitio web con cuentas de usuario», que es lo que
se ve. Si se regraban hoy, ya se puede usar la tienda.

El CMS sirve igual para la demostración: tiene cuentas de usuario, inicio de
sesión, panel de administración, carga de archivos y comentarios, y las mismas
doce vulnerabilidades. La narración dice «un sitio web con cuentas de usuario»,
que es lo que se ve.

**Si graban el video en vivo**, ahí sí pueden pulsar el selector con el ratón y
usar la tienda, que es más vistosa. En ese caso, cambien la narración de la
toma 1 para que vuelva a decir «tienda en línea».

## Dos avisos

**Las capturas son de una corrida real**, tomada el día que se generaron. Las
cifras que se vean en pantalla son las de esa corrida. Si la narración dice un
número y la pantalla dice otro, manda la pantalla: hay que corregir la voz.

**Con imágenes fijas se cumple, pero una grabación de pantalla demuestra
mejor.** Si antes de la entrega hay media hora, graben la pasada completa con
el guion de rodaje: lo que se ve moverse convence más que lo que se ve quieto.
