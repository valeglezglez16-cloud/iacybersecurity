<div class="portada">
  <p>IACYBERSECURITY · FECIJAL 2026 · JAL-SI-2500</p>
  <h1>Estudio E1</h1>
  <p><strong>Revisión por especialistas</strong></p>
  <p>Instrumentos para imprimir</p>
  <p>Centro de Enseñanza Técnica Industrial, Plantel Río Santiago<br>
     Israel Valeriano González González · Haziel González Casas<br>
     Asesor: Pedro Ulises Martínez Rangel</p>
  <p><strong>Imprimir 3 juegos</strong>, uno por especialista.</p>
</div>

<div class="pb"></div>

# Hoja 1. Consentimiento informado

**Proyecto:** IACYBERSECURITY. Un sistema que detecta vulnerabilidades en aplicaciones web, propone una corrección con inteligencia artificial y vuelve a atacar para comprobar que quedó cerrada.

**Responsables:** Israel Valeriano González González y Haziel González Casas, estudiantes del Centro de Enseñanza Técnica Industrial, Plantel Río Santiago. Asesor: Pedro Ulises Martínez Rangel.

Se le invita a participar como especialista en la evaluación de este sistema. Su participación consiste en revisar doce hallazgos de seguridad que el sistema reportó —cada uno con su explicación y su corrección— y calificarlos con la rúbrica que acompaña esta hoja. Toma entre 30 y 45 minutos.

**Qué datos se registran.** Su calificación y sus comentarios, identificados con un folio. Su nombre aparece solo en esta hoja, que se guarda por separado y no se relaciona con sus respuestas. En el reporte se le identificará como «Especialista 1», «2» o «3».

**Para qué se usan.** Para corregir defectos del sistema y para reportar los resultados en la Feria Estatal de Ciencias e Ingenierías del Estado de Jalisco 2026. Ningún resultado permitirá identificarle.

**Sus derechos.** La participación es voluntaria y no se remunera. Puede retirarse en cualquier momento sin dar explicaciones, y puede pedir que se eliminen sus respuestas.

He leído la información anterior y acepto participar.

Nombre: `______________________________________________`

Cargo o experiencia en el área: `________________________________`

Firma: `______________________________________________`

Fecha: `____________________`   Folio asignado: `__________`

<div class="pb"></div>

# Hoja 2. Instrucciones y escala

**Qué va a revisar.** En el panel del sistema, pestaña *Análisis IA*, aparecen los doce hallazgos. De cada uno puede ver el veredicto, la explicación en español, el código vulnerable, el parche propuesto, la categoría OWASP y la puntuación CVSS.

**Qué le pedimos.** Para cada hallazgo, marque si coincide con el veredicto y califique los tres aspectos con la escala de abajo. **Si no coincide con algo, lo más valioso para nosotros es el renglón de observaciones.** Un desacuerdo bien explicado nos sirve más que una calificación alta.

**No hay respuesta correcta esperada.** Este estudio existe para encontrar defectos, no para confirmar que el sistema está bien.

| Nivel | Veredicto | Explicación | Parche | OWASP y CVSS |
|---|---|---|---|---|
| **1** Deficiente | Incorrecto | Confusa o errónea | No corrige o rompe la aplicación | Errónea |
| **2** Suficiente | Correcto, sin evidencia clara | Correcta pero técnica | Corrige con efectos secundarios | Parcialmente correcta |
| **3** Bueno | Correcto, con evidencia | Clara para un estudiante | Corrige sin efectos secundarios | Correcta |
| **4** Excelente | Correcto, con evidencia reproducible | Clara y con la causa en el código | Corrige y sigue la práctica de OWASP | Correcta y justificada |

<div class="pb"></div>

# Hoja 3. Hallazgos 1 a 6

Folio: `__________`

| N.º | Hallazgo | ¿Coincide? | Explicación | Parche | OWASP/CVSS |
|---|---|---|---|---|---|
| 1 | SQL Injection — Login Bypass (crítica) | Sí ☐ No ☐ | 1☐ 2☐ 3☐ 4☐ | 1☐ 2☐ 3☐ 4☐ | 1☐ 2☐ 3☐ 4☐ |
| 2 | XSS Almacenado (alta) | Sí ☐ No ☐ | 1☐ 2☐ 3☐ 4☐ | 1☐ 2☐ 3☐ 4☐ | 1☐ 2☐ 3☐ 4☐ |
| 3 | XSS Reflejado (media) | Sí ☐ No ☐ | 1☐ 2☐ 3☐ 4☐ | 1☐ 2☐ 3☐ 4☐ | 1☐ 2☐ 3☐ 4☐ |
| 4 | File Upload RCE (crítica) | Sí ☐ No ☐ | 1☐ 2☐ 3☐ 4☐ | 1☐ 2☐ 3☐ 4☐ | 1☐ 2☐ 3☐ 4☐ |
| 5 | IDOR — Acceso no autorizado (alta) | Sí ☐ No ☐ | 1☐ 2☐ 3☐ 4☐ | 1☐ 2☐ 3☐ 4☐ | 1☐ 2☐ 3☐ 4☐ |
| 6 | Path Traversal (alta) | Sí ☐ No ☐ | 1☐ 2☐ 3☐ 4☐ | 1☐ 2☐ 3☐ 4☐ | 1☐ 2☐ 3☐ 4☐ |

**Observaciones de los hallazgos 1 a 6.** Anote el número del hallazgo antes de cada comentario.

`_________________________________________________________________________________`

`_________________________________________________________________________________`

`_________________________________________________________________________________`

`_________________________________________________________________________________`

`_________________________________________________________________________________`

`_________________________________________________________________________________`

`_________________________________________________________________________________`

`_________________________________________________________________________________`

<div class="pb"></div>

# Hoja 4. Hallazgos 7 a 12

Folio: `__________`

| N.º | Hallazgo | ¿Coincide? | Explicación | Parche | OWASP/CVSS |
|---|---|---|---|---|---|
| 7 | Command Injection (crítica) | Sí ☐ No ☐ | 1☐ 2☐ 3☐ 4☐ | 1☐ 2☐ 3☐ 4☐ | 1☐ 2☐ 3☐ 4☐ |
| 8 | Information Disclosure (crítica) | Sí ☐ No ☐ | 1☐ 2☐ 3☐ 4☐ | 1☐ 2☐ 3☐ 4☐ | 1☐ 2☐ 3☐ 4☐ |
| 9 | SSRF (crítica) | Sí ☐ No ☐ | 1☐ 2☐ 3☐ 4☐ | 1☐ 2☐ 3☐ 4☐ | 1☐ 2☐ 3☐ 4☐ |
| 10 | SSTI (crítica) | Sí ☐ No ☐ | 1☐ 2☐ 3☐ 4☐ | 1☐ 2☐ 3☐ 4☐ | 1☐ 2☐ 3☐ 4☐ |
| 11 | Open Redirect (media) | Sí ☐ No ☐ | 1☐ 2☐ 3☐ 4☐ | 1☐ 2☐ 3☐ 4☐ | 1☐ 2☐ 3☐ 4☐ |
| 12 | CSRF (alta) | Sí ☐ No ☐ | 1☐ 2☐ 3☐ 4☐ | 1☐ 2☐ 3☐ 4☐ | 1☐ 2☐ 3☐ 4☐ |

**Observaciones de los hallazgos 7 a 12.** Anote el número del hallazgo antes de cada comentario.

`_________________________________________________________________________________`

`_________________________________________________________________________________`

`_________________________________________________________________________________`

`_________________________________________________________________________________`

`_________________________________________________________________________________`

`_________________________________________________________________________________`

`_________________________________________________________________________________`

`_________________________________________________________________________________`

<div class="pb"></div>

# Hoja 5. Preguntas finales

Folio: `__________`

**a) ¿Hay algún hallazgo que usted reportaría y el sistema no reportó?**

`_________________________________________________________________________________`

`_________________________________________________________________________________`

`_________________________________________________________________________________`

**b) ¿Confiaría en aplicar alguno de estos parches sin revisarlo antes? ¿Cuál y por qué?**

`_________________________________________________________________________________`

`_________________________________________________________________________________`

`_________________________________________________________________________________`

**c) ¿Qué le falta al sistema para que lo usara alguien que audita de verdad?**

`_________________________________________________________________________________`

`_________________________________________________________________________________`

`_________________________________________________________________________________`

**d) ¿Alguna otra observación?**

`_________________________________________________________________________________`

`_________________________________________________________________________________`

`_________________________________________________________________________________`

Tiempo que tomó la revisión: `________ minutos`
