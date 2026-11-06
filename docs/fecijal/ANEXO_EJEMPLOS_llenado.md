<div class="portada">
  <p>IACYBERSECURITY · FECIJAL 2026 · JAL-SI-2500</p>
  <h1>Hojas de ejemplo</h1>
  <p><strong>Cómo se llenan los instrumentos</strong></p>
  <p>Centro de Enseñanza Técnica Industrial, Plantel Río Santiago<br>
     Israel Valeriano González González · Haziel González Casas<br>
     Asesor: Pedro Ulises Martínez Rangel</p>
  <p><strong>Ninguna respuesta de este documento es real.</strong><br>
     Sirve para enseñar qué clase de respuesta es útil.<br>
     No imprimir junto con los formularios en blanco.</p>
</div>

<div class="pb"></div>

# Para qué sirven estas hojas

Son dos ejemplos resueltos: una hoja de calificación de especialista y una guía de observación. Se muestran al participante **antes** de empezar, para que vea el nivel de detalle que se espera, y luego se guardan aparte.

**Por qué los ejemplos están llenos de críticas.** Un ejemplo con puros cuatros y un 100 de calificación no enseñaría a responder: enseñaría a estar de acuerdo. La persona tiende a contestar parecido a lo que vio. Por eso en estos ejemplos hay un desacuerdo con un veredicto, un parche calificado con 2, un paso que el usuario no logró y una calificación de 72 y no de 95. Lo que buscamos son defectos; el ejemplo tiene que pedirlos.

**Regla al usarlas.** Estas dos hojas llevan el folio «EJEMPLO». Si alguna aparece en el montón de respuestas reales, se descarta: no se captura ni entra en la adenda.

<div class="pb"></div>

<div class="ejemplo">Ejemplo · no es una respuesta real · no capturar</div>

# E1, hoja 3. Hallazgos 1 a 6

Folio: `EJEMPLO`

| N.º | Hallazgo | ¿Coincide? | Explicación | Parche | OWASP/CVSS |
|---|---|---|---|---|---|
| 1 | SQL Injection — Login Bypass (crítica) | **Sí ☒** No ☐ | 1☐ 2☐ 3☐ **4☒** | 1☐ 2☐ 3☐ **4☒** | 1☐ 2☐ 3☐ **4☒** |
| 2 | XSS Almacenado (alta) | **Sí ☒** No ☐ | 1☐ 2☐ **3☒** 4☐ | 1☐ 2☐ **3☒** 4☐ | 1☐ 2☐ 3☐ **4☒** |
| 3 | XSS Reflejado (media) | **Sí ☒** No ☐ | 1☐ 2☐ **3☒** 4☐ | 1☐ 2☐ 3☐ **4☒** | 1☐ 2☐ **3☒** 4☐ |
| 4 | File Upload RCE (crítica) | **Sí ☒** No ☐ | 1☐ 2☐ 3☐ **4☒** | 1☐ 2☐ **3☒** 4☐ | 1☐ 2☐ 3☐ **4☒** |
| 5 | IDOR — Acceso no autorizado (alta) | Sí ☐ **No ☒** | 1☐ **2☒** 3☐ 4☐ | 1☐ **2☒** 3☐ 4☐ | 1☐ 2☐ **3☒** 4☐ |
| 6 | Path Traversal (alta) | **Sí ☒** No ☐ | 1☐ 2☐ **3☒** 4☐ | 1☐ **2☒** 3☐ 4☐ | 1☐ 2☐ 3☐ **4☒** |

**Observaciones de los hallazgos 1 a 6.** Anote el número del hallazgo antes de cada comentario.

`1. El mejor de los doce: la evidencia muestra la consulta concatenada y el`

`payload que entra, y el parche usa consulta parametrizada.`

`2. El parche escapa la entrada, pero no dice nada de los comentarios ya`

`guardados en crudo. En un sitio con datos previos la falla sigue viva para`

`esos registros, y eso debería advertirse.`

`5. No coincido con el veredicto. La evidencia muestra que el endpoint`

`devuelve el registro de otro usuario, pero no que la sesión fuera de un`

`usuario distinto. Falta la prueba de que el recurso era ajeno.`

`6. El parche corrige, pero bloquea rutas legítimas con punto en el nombre:`

`probé "reporte.final.pdf" y lo rechaza.`

<div class="pb"></div>

<div class="ejemplo">Ejemplo · no es una respuesta real · no capturar</div>

# E2, hoja 2. Guía de observación

Folio: `EJEMPLO`   Fecha: `12/11/2026`   Hora de inicio: `16:10`

| Paso de la tarea | Sin ayuda | Con ayuda | No lo logró |
|---|---|---|---|
| 1. Ejecutar un ataque desde el panel | **☒** | ☐ | ☐ |
| 2. Encontrar la explicación del hallazgo | ☐ | **☒** | ☐ |
| 3. Aplicar el parche | **☒** | ☐ | ☐ |
| 4. Repetir el ataque y leer el resultado | ☐ | ☐ | **☒** |

**Qué dijo o dónde se atoró, por paso:**

`1. Encontró el botón solo. Dijo: "ah, es como darle escanear".`

`2. Se tardó 1:40. Buscó la explicación en la pestaña Ataques y no en Análisis`

`IA. Dijo: "pensé que salía donde mismo". Le señalé la pestaña.`

`3. Lo hizo solo, pero preguntó dos veces si se iba a descomponer algo.`

`4. Repitió el ataque, vio en pantalla la palabra "mitigado" y preguntó:`

`"¿y eso es bueno o malo?". No supo interpretar el resultado.`

**Momentos en que dudó, aunque haya seguido:**

`Antes de aplicar el parche se quedó con el cursor encima del botón unos`

`segundos. Dijo: "no sé si le puedo mover, no vaya a ser que lo rompa".`

`Nada en la pantalla le dijo que había respaldo automático.`

**Palabras de la pantalla que no entendió:**

`"vector", "payload", "endpoint" y "mitigado". De "parche" dijo que se la`

`imaginaba pero no estaba segura.`

Hora de término: `16:33`   Duración total: `23 minutos`

<div class="pb"></div>

<div class="ejemplo">Ejemplo · no es una respuesta real · no capturar</div>

# E2, hoja 3. La pregunta de la calificación

Folio: `EJEMPLO`

Esta es la última pregunta de la hoja 3 y es la que se va a reportar. Así se ve una respuesta que sirve.

**Si tuviera que ponerle una calificación de 0 a 100 al sistema, ¿cuál sería y por qué?**

Calificación: `72` de 100

Por qué:

`Le pongo 72 porque sí hace lo que promete y eso se ve: le di a atacar, salió`

`una lista de problemas, le di a arreglar y volvió a revisar solo. Esa parte`

`me pareció clara y hasta me dio confianza.`

`Lo que le baja puntos son dos cosas. Una, que no entendí varias palabras:`

`"vector", "payload", "mitigado". Al final sí entendí qué había pasado, pero`

`porque pregunté, no porque la pantalla me lo dijera.`

`La otra es que al momento de darle a arreglar me dio miedo. No sabía si`

`podía dejar la página peor. Si hubiera dicho en grande que guarda una copia`

`antes, le habría puesto más.`

## Por qué esta respuesta sirve y un «90, está muy bien» no

Da un número **y** dice qué lo sube y qué lo baja, con hechos concretos: las palabras que no entendió y el momento exacto en que dudó. De ahí salen dos cambios al sistema. De un «90, está muy bien» no sale ninguno.

Si la persona contesta con una sola frase, vale la pena repreguntar una vez: **«¿y qué fue lo que le quitó los puntos que faltaron para 100?»**
