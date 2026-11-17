# Video demostrativo — guion de rodaje

IACYBERSECURITY · 4 minutos · se publica en YouTube
{: .sub}

Hackathon Jalisco Internacional 2026 · Reto 03, Industria 4.0 · Entregable **VIDEO**
{: .meta}

> **Esto no es el video: es lo que hay que grabar.** El kit pide «demostración
> de tu software funcionando», publicada en YouTube. Nadie puede grabarlo por
> ustedes — hace falta una persona hablando mientras el sistema corre. Lo que
> sigue deja el trabajo en mecánico: qué se ve, qué se dice y cuánto dura cada
> parte.

## Antes de grabar

### La máquina

- [ ] Resolución de pantalla en **1920 × 1080**. No grabar en 4K reescalado.
- [ ] Navegador en pantalla completa, **sin pestañas personales a la vista**,
      sin marcadores, sin notificaciones.
- [ ] Cerrar todo lo demás: correo, mensajería, actualizaciones.
- [ ] `python start.py --clean` y después `python start.py`. Arrancar **en
      limpio**: si quedan datos de una corrida anterior, el paso 6 reporta una
      vulnerabilidad abierta que en realidad está cerrada.
- [ ] Comprobar que la clave de Groq está puesta, o decidir grabar sin ella y
      decirlo en el video.
- [ ] Hacer **una pasada completa en seco**, sin grabar. Mide el tiempo real de
      su máquina y evita sorpresas.

### Lo que se graba

- Grabación de pantalla con audio de micrófono. OBS Studio sirve y es gratuito.
- **No** hace falta cámara ni cara.
- Voz en vivo o narración después. En vivo es más natural; si se traba, grabe la
  pantalla primero y la voz encima.

### Dos cosas que no se deben hacer

1. **No acelerar el video** en los momentos en que el sistema trabaja. Si tarda
   40 segundos, se dice «esto tarda unos cuarenta segundos» y se corta. Acelerar
   sin avisar parece que se oculta algo.
2. **No apuntar a un sitio real.** Ni como ejemplo, ni «de pasada». Los
   objetivos de prueba son nuestros y eso se dice en voz alta.

## El guion

Tiempos aproximados. Ajústenlos a su ritmo; lo que importa es el orden.

### 0:00 – 0:25 · Qué problema hay

**Se ve:** la tienda de prueba, `127.0.0.1:8000`, funcionando. Navegar un poco:
el catálogo, el formulario de registro.

**Se dice:**

> «Esto es una tienda en línea. Guarda los correos, las contraseñas y los
> pedidos de sus clientes. Es nuestra: la escribimos para esta demostración, y
> todos sus datos son inventados.
>
> En Jalisco hay 106 816 negocios que ya usan internet para su operación, según
> los Censos Económicos de 2024. El 94 % son microempresas. Ninguno tiene cómo
> comprobar que esa conexión no es una puerta abierta.»

### 0:25 – 0:50 · Enseñar la puerta abierta

**Se ve:** el tablero, **Operación → Ataques**. Pulsar «Ejecutar todos».
Mientras corre, mostrar la lista de las doce pruebas.

**Se dice:**

> «El sistema lanza doce ataques reales del OWASP Top 10. No son simulados: son
> peticiones HTTP de verdad contra nuestra tienda.»

**Se ve:** al terminar, abrir el hallazgo de inyección SQL y mostrar los correos
y contraseñas que salieron.

**Se dice:**

> «Aquí están los correos y las contraseñas de los clientes. Así de fácil se
> pueden salir.»

### 0:50 – 1:30 · Lo que nos distingue

**Se ve:** la pestaña de hallazgos, señalando uno marcado como **refutado**.

**Se dice:**

> «Esta es la parte que no hace ninguna otra herramienta.
>
> Cada hallazgo se repite con un valor inofensivo en el mismo campo. Si el
> criterio también se activa sin ataque, el hallazgo se descarta: no medía lo
> que decía medir. Es el control de un experimento, aplicado a un criterio de
> software.
>
> Gracias a eso corregimos 255 falsos positivos de nuestra propia herramienta
> durante el desarrollo. El buscador de rutas daba 94; ahora da cero.»

### 1:30 – 2:10 · La IA explica y propone

**Se ve:** **Operación → Análisis IA**, pulsar «Analizar». Abrir el dossier de
una vulnerabilidad: la explicación en español, la categoría OWASP, el CVSS, el
código vulnerable y el corregido lado a lado.

**Se dice:**

> «La inteligencia artificial explica en español qué pasó y propone el parche.
> Pero no decide: nunca cambia un veredicto. Verificar es observar el efecto en
> el objetivo, y el modelo no toca el objetivo.
>
> Si su parche no pasa las validaciones, entra el del catálogo local, y el
> informe dice cuál de los dos se aplicó.»

### 2:10 – 2:40 · Aplicar

**Se ve:** **Operación → Parches**, «Aplicar». Señalar el aviso del respaldo.

**Se dice:**

> «Antes de escribir nada, guarda una copia del archivo original. Y no aplica un
> parche que no compile, que pierda una función o cuyo respaldo no coincida.»

### 2:40 – 3:20 · Volver a atacar, que es el punto

**Se ve:** **«Verificar»**. Se limpian los datos, se repiten los doce ataques.
Mostrar el resultado: 0 de 12 siguen explotables, los cinco puntos funcionales
responden.

**Se dice:**

> «Y aquí está lo que ninguna herramienta hace: volver a atacar.
>
> Las doce quedaron cerradas. Y los cinco puntos de la prueba funcional siguen
> respondiendo: cerrar la falla no costó el servicio. Eso también se mide,
> porque mitigar rompiendo la aplicación no es mitigar.»

**Se ve:** volver a la tienda en el navegador y recargarla. Sigue funcionando.
Repetir el ataque de inyección SQL: ya no salen los correos.

### 3:20 – 3:50 · Las cifras

**Se ve:** **Análisis → Validación**, con la matriz de confusión a la vista.

**Se dice:**

> «Sobre 72 escenarios —dos objetivos, doce vectores, tres repeticiones—:
> detección 100 %, mitigación verificada 100 %, funcionalidad preservada 100 %
> y **cero falsos positivos**.
>
> Un criterio no se cumplió: el análisis con inteligencia artificial tarda de
> 24.7 a 40.7 segundos frente a un umbral de 20. La causa está medida: es el
> límite de la cuenta gratuita, no el cómputo. La detección, que no llama al
> modelo, tarda 0.67 segundos. Lo decimos porque el umbral lo fijamos antes de
> medir.»

### 3:50 – 4:00 · Cierre

**Se ve:** el tablero completo, o la pantalla de inicio.

**Se dice:**

> «Todo esto corre en una computadora común, sin servidor, sin cuenta, sin
> privilegios de administrador y con costo cero. Para los negocios de Tonalá que
> ya están conectados y no pueden pagar una auditoría.»

## Al subirlo a YouTube

- **Visibilidad:** «No listado» o «Público». **Nunca privado** — el jurado tiene
  que poder abrirlo con el enlace.
- **Título:** `IACYBERSECURITY — Hackathon Jalisco 2026 — Reto 03 Industria 4.0`
- **Descripción:** una línea de qué es, el folio del equipo, y la nota de que
  los objetivos atacados son propios y sus datos ficticios.
- Pegar el enlace en la carpeta **VIDEO** de la entrega.

## Lo que el video tiene que dejar probado

Es la lista con la que conviene revisarlo antes de subirlo:

- [ ] Se ve el software **funcionando**, no diapositivas.
- [ ] Se ve un ataque real y su efecto.
- [ ] Se ve el **control negativo** descartando un hallazgo.
- [ ] Se ve la corrección aplicarse **y el respaldo**.
- [ ] Se ve el **reataque** y que la aplicación sigue viva.
- [ ] Se dice **en voz alta** que los objetivos son propios.
- [ ] Se dice el criterio que **no** se cumplió.
- [ ] Dura 4 minutos o menos.
