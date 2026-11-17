<!-- Portada en HTML: Python-Markdown no convierte Markdown dentro de un bloque HTML. -->
<div class="portada">
  <p>Feria Estatal de Ciencias e Ingenierías del Estado de Jalisco 2026</p>
  <h1>IACYBERSECURITY</h1>
  <p><strong>Número de FIPI:</strong> JAL-SI-2500</p>
  <p><strong>Tipo de proyecto:</strong> Ingenierías<br>
     <strong>Categoría:</strong> Educación media superior<br>
     <strong>Área de conocimiento:</strong> Sistemas informáticos</p>
  <p><strong>Institución:</strong><br>
     Centro de Enseñanza Técnica Industrial, Plantel Río Santiago</p>
  <p><strong>Participantes:</strong><br>
     Israel Valeriano González González<br>
     Haziel González Casas</p>
  <p><strong>Asesor:</strong><br>
     Pedro Ulises Martínez Rangel</p>
  <p>Noviembre de 2026</p>
</div>

<div class="pb"></div>

# 1. Resumen del proyecto

Las herramientas de auditoría web automatizada reportan hallazgos falsos mezclados con los reales y no comprueban que la corrección cierre la vulnerabilidad. IACYBERSECURITY es un sistema que ejecuta ataques reales por HTTP contra aplicaciones propias vulnerables, corrobora cada hallazgo con un control negativo antes de reportarlo, propone un parche con un modelo de lenguaje y vuelve a atacar para verificar el cierre. Su desempeño se mide con matrices de confusión sobre objetivos de verdad conocida.

Sobre 72 escenarios (dos aplicaciones, doce vulnerabilidades y tres repeticiones), el sistema logró 100 % de detección, 100 % de mitigación tras el parche, 100 % de funcionalidad preservada y cero falsos positivos sobre el objetivo corregido. El tiempo medio de detección fue de 0.67 s. El análisis con inteligencia artificial tardó entre 24.7 y 40.7 s, por encima del límite de 20 s fijado, debido al límite de tokens por minuto de la cuenta gratuita. Entre 79 % y 99 % de las correcciones las generó el modelo; el resto las cubrió un catálogo local.

El costo de desarrollo fue cero, pues se usaron herramientas libres. El proyecto aporta además un criterio para decidir qué reportar, aplicable a cualquier detector.

# 2. Introducción

La formación en desarrollo de software suele priorizar la funcionalidad sobre la seguridad, y deja a los estudiantes sin herramientas prácticas para identificar y corregir vulnerabilidades comunes en aplicaciones web. Fallas como la inyección SQL, el *Cross-Site Scripting* (XSS) y la ejecución remota de comandos siguen entre las más reportadas en el OWASP Top 10.

Este proyecto aborda esa carencia con un sistema automatizado que emula las técnicas de un atacante y utiliza inteligencia artificial para proponer correcciones. Su propósito es ofrecer a los estudiantes una plataforma donde ejecutar ataques reales en un entorno controlado, observar el análisis de la inteligencia artificial y aplicar parches verificables.

El desarrollo tecnológico es un producto: una herramienta que se instala y se ejecuta en el equipo de quien la usa. Se entrega el sistema completo —los objetivos vulnerables, el motor de ataque, los módulos de reconocimiento, el panel de control y los arneses de medición—, se instalan sus dependencias y se lanza localmente.

No es un servicio, porque no existe infraestructura a la que el usuario se conecte: no hay servidor, cuenta ni suscripción, y los datos no salen del equipo. La única conexión externa es la llamada al modelo de lenguaje, que es prescindible: sin conexión, el sistema se degrada de forma controlada y continúa con el catálogo local de correcciones (RNF-03).

Tampoco es un proceso, aunque el ciclo que implementa —detectar, corroborar, corregir y verificar— sea la aportación metodológica de este trabajo. Un método descrito no audita por sí mismo; lo que se entrega es el software que lo ejecuta y lo mide.

# 3. Antecedentes

El desarrollo de IACYBERSECURITY confluye en dos líneas: la automatización de pruebas de penetración con herramientas y agentes, y el uso de modelos de lenguaje para detectar y reparar código vulnerable.

**Herramientas consolidadas.** OWASP ZAP y Burp Suite interceptan el tráfico entre navegador y servidor, recorren la aplicación y lanzan cargas contra cada punto de entrada. Son herramientas de uso común en auditorías web, pero tienen dos limitaciones para el contexto educativo: no explican la causa del hallazgo dentro del código fuente, y no generan parches.

**Pruebas de penetración con modelos de lenguaje.** Deng et al. (2024) muestran que los modelos de lenguaje resuelven bien subtareas concretas de una prueba de penetración —usar herramientas, interpretar su salida, proponer el siguiente paso—, pero tienen dificultad para mantener el contexto completo del escenario; PentestGPT divide el trabajo en tres módulos para atenuar ese problema. Su aporte a este proyecto es validar la separación entre un motor de ataques determinista y el módulo de inteligencia artificial: el modelo analiza y repara un hallazgo acotado, no decide la estrategia global.

Happe y Cito (2023) exploran el uso de modelos como GPT-3.5 como compañeros de práctica para especialistas, en dos casos: planeación de alto nivel y búsqueda de vulnerabilidades de bajo nivel dentro de una máquina virtual, con un ciclo de retroalimentación cerrado. Reportan resultados iniciales prometedores y discuten la ética de estos sistemas; en línea con esa discusión, este proyecto confina el objetivo a un servidor local propio. Xu et al. (2024) presentan AutoAttacker, un sistema guiado por modelos de lenguaje para ataques posteriores a una intrusión, y sostienen que puede ayudar a los equipos defensivos a detectar comportamientos de ataque nuevos. Para este proyecto, la implicación es mantener un catálogo cerrado de ataques predefinidos, en lugar de generar acciones ofensivas libremente.

**Modelos de lenguaje para corregir vulnerabilidades.** Pearce et al. (2023) examinan si los modelos para código pueden corregir fallos de seguridad sin entrenamiento adicional, y evalúan cada corrección con pruebas funcionales y de seguridad. Fu et al. (2023) estudian ChatGPT en detección, clasificación y reparación de vulnerabilidades, y encuentran un desempeño limitado frente a modelos diseñados para ese fin. Una revisión sistemática de Zhou et al. (2025) reporta que las herramientas de análisis estático detectan pocas vulnerabilidades con pocos falsos positivos, mientras que los modelos de lenguaje detectan más, pero con más falsos positivos. Estos resultados justifican dos decisiones de diseño: validar cada corrección antes de aplicarla, y medir los falsos positivos además de la detección.

**Síntesis.** Las herramientas consolidadas detectan vulnerabilidades, pero no explican su causa dentro del código ni generan parches. Los trabajos sobre modelos de lenguaje muestran que estos resuelven bien subtareas de una prueba de penetración, aunque tienen dificultades para mantener el contexto completo (Deng et al., 2024); que pueden usarse como compañeros de práctica, con resultados iniciales prometedores (Happe y Cito, 2023); y que examinan si pueden corregir fallos de seguridad (Pearce et al., 2023), con desempeño limitado frente a modelos especializados en detección y reparación (Fu et al., 2023). En la búsqueda bibliográfica realizada para este plan no se encontró un trabajo que integre, en una sola herramienta de bajo costo, el objetivo vulnerable, el motor de ataque, la explicación en español y la verificación del parche. IACYBERSECURITY se ubica en esa intersección, con un ciclo cerrado —reconocer, atacar, detectar, corregir y verificar— y con recursos gratuitos.

**Búsqueda de patentes.** La búsqueda se realizó el 30 de septiembre de 2026 en Google Patents, Justia Patents y USPTO. Queda pendiente la consulta a IMPI, Espacenet y WIPO Patentscope. Las patentes localizadas se agrupan en dos líneas. La primera reduce falsos positivos sobre resultados de escaneo ya producidos (US 11,803,646; US 11,568,057; US 2022/0100868 A1). La segunda genera o aplica parches (US 8,037,529; US 2009/0144827 A1; US 10,372,915 B2; US 2025/0021663 A1). US 2004/0078384 A1 señala desde 2004 que los falsos positivos hacen prácticamente imposible determinar el nivel real de seguridad de una red. Estas observaciones provienen de los resúmenes de las fichas, no de sus reivindicaciones completas.

# 4. Definición de la meta de ingeniería

**Problema técnico.** Las herramientas de auditoría automatizada presentan tres limitaciones. Primera: escanean sin comprobar; una modificación automática sobre un punto mal identificado puede causar más daño que la vulnerabilidad original. Segunda: no distinguen lo real de lo falso; quien recibe el informe debe reproducir cada hallazgo a mano. Tercera: no reatacan; que una vulnerabilidad esté cerrada es una afirmación de quien aplicó la corrección, no una medición sobre el objetivo. Además, ninguna publica su propia tasa de error, porque calcularla exige un objetivo de verdad conocida.

**Criterios de solución.**

| Criterio | Umbral | Resultado medido |
|---|---|---|
| Tasa de detección sobre objetivos vulnerables | ≥ 80 % | 100 % (72 de 72) |
| Tasa de mitigación tras la corrección | ≥ 80 % | 100 % (72 de 72) |
| Falsos positivos sobre objetivo corregido | 0 | 0 |
| Preservación funcional tras el parche | 100 % | 100 % |
| Tiempo medio de detección por vector (RNF-05) | < 5 s | 0.67 s |
| Tiempo medio de análisis y corrección (RNF-05) | < 20 s | 24.7 a 40.7 s (no cumplido) |
| Reproducibilidad de las tasas entre corridas | CV < 5 % | 0 % en las tasas |

El cero de falsos positivos se exige junto con un mínimo de detección porque cada criterio, por separado, puede cumplirse sin servir de nada: un detector que no reporta nada tiene cero falsos positivos, y uno que reporta todo tiene detección máxima con un informe inservible.

**Restricciones de la solución.**

| Restricción | Descripción |
|---|---|
| RNF-02 | Rechaza cualquier objetivo que no sea el servidor local |
| RNF-03 | Se degrada de forma controlada ante la ausencia de conexión |
| RNF-08 | Se ejecuta sin privilegios administrativos, en Windows y GNU/Linux |
| RNF-09 | Ningún parche se aplica sin respaldo verificable previo |
| — | Opera exclusivamente con herramientas gratuitas o de código abierto |

# 5. Justificación

La brecha entre el conocimiento teórico y la práctica en seguridad web es grande. Los estudiantes que interactúan con sistemas vulnerables y reciben retroalimentación inmediata pueden interiorizar prácticas de programación segura de forma más efectiva. La inteligencia artificial en el ciclo de corrección puede acelerar ese aprendizaje al explicar cada falla y proponer el código corregido. Además, el sistema es útil para quien no puede pagar una auditoría: comercios pequeños y desarrolladores independientes.

**Aportación metodológica.** La aportación principal no es la herramienta, sino el criterio con que decide qué reportar. El control negativo —repetir la prueba con un valor inofensivo y descartar el hallazgo si el criterio también se activa— es el control de un experimento aplicado a un criterio de software. Responde a una pregunta que sirve a cualquier detector: ¿el criterio se activó por lo que afirma medir, o se activa con cualquier cosa?

**Pertinencia formativa.** Cada vulnerabilidad se explica paso a paso: se muestra el código vulnerable, el código corregido y la razón del cambio.

**Derechos digitales y marco normativo.** El sistema demuestra la fuga de datos personales (correos y contraseñas), por lo que estos datos deben tratarse con cuidado. El marco aplicable depende del caso de uso:

- **Protección de datos personales.** La Ley Federal de Protección de Datos Personales en Posesión de los Particulares, publicada en el Diario Oficial de la Federación el 20 de marzo de 2025 y vigente desde el día siguiente, rige a las empresas privadas. Derogó la ley de 2010 y trasladó la autoridad de aplicación del INAI a la Secretaría Anticorrupción y Buen Gobierno. La Ley de Protección de Datos Personales en Posesión de Sujetos Obligados del Estado de Jalisco y sus Municipios (Decreto 26420/LXI/17) aplica a dependencias públicas.
- **Consecuencia de diseño.** Los datos del laboratorio son ficticios. El formulario de registro de la tienda advierte de no escribir una contraseña real, porque la contraseña se almacena sin cifrar a propósito para hacer demostrable la fuga. Esa advertencia tiene una prueba automatizada que la vigila.
- **Legalidad del ataque.** El acceso no autorizado a sistemas informáticos es delito en México (Código Penal Federal, Título Noveno, Capítulo II, artículos 211 bis 1 y siguientes). Por eso el motor rechaza todo objetivo que no sea local, sin excepción para los doce vectores. Los módulos de reconocimiento y auditoría genérica pueden apuntar a un objetivo externo solo si quien los invoca declara contar con autorización, y esa condición se exige en el motor, no únicamente en la interfaz.
- **Uso responsable de la inteligencia artificial.** El proyecto se alinea con la Recomendación sobre la ética de la inteligencia artificial de la UNESCO (2021) y con los Principios de la OCDE sobre IA (2019): supervisión humana (cada parche puede revisarse y tiene respaldo reversible), transparencia (el informe indica si la corrección la generó el modelo o el catálogo local) y no maleficencia (el catálogo de ataques es cerrado; el modelo no genera acciones ofensivas nuevas).
- **Límite declarado.** No se realiza evaluación de impacto en la privacidad ni cifrado de datos, porque los datos son ficticios. Ambas cosas serían requisitos previos para operar sobre datos reales.

# 6. Objetivos

**Objetivo general.** Desarrollar un sistema automatizado que integre pruebas de penetración e inteligencia artificial para detectar y reparar vulnerabilidades en aplicaciones web construidas con Python y Flask, con fines de aprendizaje, capaz de ejecutar ataques controlados sobre un objetivo propio, explicar cada hallazgo en español y proponer parches verificables.

**Objetivos específicos.**

1. Diseñar e implementar un gestor de contenidos (CMS) con vulnerabilidades intencionales que sirva como banco de pruebas, con registro, inicio de sesión, publicación de páginas, carga de archivos y comentarios.
2. Construir un motor de ataques automatizados capaz de ejecutar pruebas reales de las doce vulnerabilidades del catálogo: inyección SQL, XSS reflejado y almacenado, ejecución remota de código por carga de archivos, referencia directa insegura a objetos, recorrido de rutas, inyección de comandos, divulgación de información, falsificación de petición del lado del servidor, inyección de plantillas, redirección abierta y falsificación de petición entre sitios.
3. Integrar la interfaz de programación de inteligencia artificial del servicio Groq, con el modelo `gpt-oss-120b` como primera preferencia, para generar explicaciones, categoría OWASP, puntuación CVSS y parches en formato estructurado.
4. Desarrollar un tablero con Streamlit para ejecutar los ataques, visualizar los análisis y aplicar los parches con respaldo automático del archivo original.
5. Registrar en una base de datos, para cada incidencia, el tipo de ataque, la carga útil, la corrección y el sello de tiempo.
6. Validar la efectividad del sistema comparando el estado del código y la respuesta del objetivo antes y después de aplicar los parches.

# 7. Diseño y metodología

**Tipo de investigación.** El trabajo tiene un enfoque mixto con predominio del desarrollo tecnológico, de alcance experimental y estudio de caso. Es experimental porque cada prueba tiene un resultado objetivo —la vulnerabilidad se explota o no, se mitiga o no— y compara el estado del objetivo antes y después de cada intervención. Es estudio de caso porque documenta el proceso completo de diseño, construcción y validación de un prototipo.

**Variables.**

| Tipo | Variable |
|---|---|
| Independiente | Aplicación o no del parche generado por el sistema |
| Dependiente | Explotabilidad de la vulnerabilidad (cumplimiento del criterio de éxito del ataque) |
| Dependiente | Preservación de la funcionalidad (resultado de la batería funcional) |
| Dependiente | Tiempo de respuesta del ciclo, en segundos |
| De control | Versión del objetivo, carga útil, modelo de lenguaje y temperatura |

**Componentes del sistema.**

| Componente | Función |
|---|---|
| Objetivos vulnerables | Dos aplicaciones web con doce vulnerabilidades documentadas del OWASP Top 10 |
| Catálogo | Fuente única de nombre, severidad, CVSS, OWASP, CWE, *endpoint* y corrección |
| Motor de ataque | Un vector por vulnerabilidad, con verificación de la evidencia |
| Reconocimiento | Rutas, cabeceras, métodos, criptografía TLS, DNS, subdominios y correo |
| Verificación | Control negativo, reproducibilidad y veredicto por hallazgo |
| Explotabilidad | Demuestra el hallazgo obteniendo un dato que la carga útil no contenía |
| Remediación | Propone la corrección, respalda, valida la sintaxis y aplica |
| Detección | Doce reglas Sigma, cada una con la fuente de registro que necesita |
| Trazabilidad | Correspondencia con CWE, CAPEC, MITRE ATT&CK y D3FEND |
| Arneses de medición | Calculan las matrices de confusión del propio sistema |
| Panel de control | Interfaz de operación y consulta de informes |

**Materiales y recursos.**

| Capa | Tecnología |
|---|---|
| Lenguaje | Python 3.13 |
| Objetivos vulnerables | Flask y SQLite |
| Motor de ataque y reconocimiento | Requests, dnspython, cryptography, BeautifulSoup |
| Modelo de lenguaje | `gpt-oss-120b` y modelos de respaldo, vía la interfaz de Groq |
| Interfaz | Streamlit |
| Pruebas | pytest: 982 pruebas unitarias y 18 de extremo a extremo |

**Recursos materiales.** Un equipo de cómputo personal con sistema operativo Windows y 8 GB de memoria; conexión a internet doméstica; y, cuando se requiera para pruebas con estudiantes, el aula de cómputo del plantel.

**Recursos financieros.** El proyecto no requirió inversión monetaria. Todas las herramientas son gratuitas o de código abierto, y la cuenta del modelo de lenguaje es la gratuita.

**Metodología de desarrollo.** Se aplicó una metodología ágil tipo Scrum, adaptada al tamaño del equipo, con ciclos de dos semanas. Al inicio de cada ciclo se seleccionaban los pendientes derivados de los requerimientos; al cierre se revisaba el avance con el asesor. Esta forma de trabajo fue adecuada porque el equipo es pequeño y trabaja en el mismo espacio, y porque el comportamiento del modelo de lenguaje solo puede conocerse experimentando con él.

# 8. Ejecución y construcción

**Procedimiento de prueba.** Para cada escenario se siguió un procedimiento de siete etapas:

1. Restauración del objetivo a su estado vulnerable inicial.
2. Verificación de que el objetivo responde con normalidad.
3. Ejecución del ataque y registro del resultado.
4. Solicitud del análisis al módulo de inteligencia artificial y registro de la respuesta.
5. Aplicación del parche, con respaldo previo.
6. Ejecución de la batería funcional para comprobar que la aplicación conserva su comportamiento.
7. Reejecución del mismo ataque para determinar la mitigación.

Entre la etapa 5 y la 7 se borran los datos que dejó el ataque, sin tocar el código. Se midió la razón: el parche de XSS almacenado sanea la entrada, de modo que el comentario guardado en el ataque sigue visible y el ataque parece exitoso aunque el parche esté aplicado. Sin esa limpieza, la verificación producía un falso «sigue abierta» en uno de cada doce escenarios.

Cada escenario se repitió tres veces, para contrastar el carácter no determinista del modelo de lenguaje.

**Instrumentos de recolección.** La tabla de auditoría de la base de datos registra cada incidencia con su sello de tiempo. Los arneses de pruebas ejecutan el catálogo en secuencia y producen una matriz de resultados. Una guía de observación para las sesiones con estudiantes está prevista y todavía no se ha aplicado.

**Condiciones de prueba.**

| Escenario | Qué mide |
|---|---|
| Objetivos propios (gestor de contenidos y tienda) | El ciclo completo, con verdad conocida |
| Objetivo de control, en modo limpio y expuesto | Falsos positivos y falsos negativos del reconocimiento de rutas |
| Cuatro zonas DNS inyectadas (limpia, expuesta, rota, caduca) | Reconocimiento de dominio, sin tráfico de red |
| OWASP PyGoat, aplicación de autoría independiente | Comportamiento frente a código que el equipo no escribió |

**Habilidades de ingeniería obtenidas.** Al inicio del proyecto, los autores creían que vulnerar un sistema era algo reservado a especialistas. El primer ataque contra el gestor de contenidos, una inyección SQL en el campo de contraseña, mostró que no lo es. Desde entonces, la primera pregunta al programar es de dónde viene cada dato y quién lo escribió: se usan consultas parametrizadas, se escapa lo que se envía a la pantalla y se validan las entradas.

El caso más difícil fue distinguir si dos respuestas del servidor corresponden a la misma página de error. El método de una herramienta conocida, basado en *simhash* con un umbral de 3 sobre 64 bits, no funcionó: dos páginas de error idénticas salvo por la ruta dieron una distancia de 8. Se midió en lugar de releer el código, y la explicación fue que *simhash* está diseñado para documentos extensos. La solución fue normalizar el texto variable y comparar con similitud de Jaccard. De ahí se aprendió que un umbral válido en una herramienta puede no serlo en otro contexto.

| Habilidad | Evidencia en el repositorio |
|---|---|
| Código legible y mantenible | 179 módulos; el catálogo como fuente única |
| Pruebas rigurosas | 982 pruebas unitarias y 18 de extremo a extremo, incluidas las que aplican los parches y comprueban que los ataques dejan de funcionar |
| Medir en lugar de suponer | Tres arneses ejecutables que reproducen las matrices reportadas |
| Lectura de normas técnicas | RFC 7208, 7484, 7505, 8446, 8460 y 8461; guía WSTG de OWASP |
| Control de versiones | 67 revisiones fechadas, cada una con su motivo |
| Depuración de fallas de causa desconocida | El caso de *simhash* y un fallo intermitente que se resolvió construyendo la condición en lugar de esperar a que reapareciera |
| Reconocer errores propios | 255 falsos positivos identificados en el sistema, con su causa y su medición |

# 9. Resultados

**Tabla 1. Ciclo completo: 72 escenarios (2 objetivos × 12 vectores × 3 repeticiones).** Corrida del 2 de noviembre de 2026, con las correcciones del catálogo.

| Indicador | Meta | Resultado | ¿Cumple? |
|---|---|---|---|
| Tasa de detección | ≥ 80 % | 100 % (72 de 72) | Sí |
| Tasa de mitigación tras el parche | ≥ 80 % | 100 % (72 de 72) | Sí |
| Preservación funcional | 100 % | 100 % | Sí |
| Falsos positivos sobre objetivo corregido | 0 | 0 | Sí |
| Tiempo medio de detección | < 5 s | 0.67 s (máximo 6.61 s) | Sí |
| Tiempo medio de verificación del cierre | — | 0.10 s (máximo 0.44 s) | — |

El ataque termina cuando una carga útil confirma la vulnerabilidad; la verificación debe agotar todas las cargas del vector para afirmar que ninguna funciona. Por eso se reportan por separado.

**Tabla 2. Dispersión entre corridas.** Cada indicador se calculó por corrida (objetivo × repetición).

| Indicador | Media | Desviación típica | CV |
|---|---|---|---|
| Tasa de detección | 100.00 % | 0.00 % | 0.00 % |
| Tasa de mitigación | 100.00 % | 0.00 % | 0.00 % |
| Preservación funcional | 100.00 % | 0.00 % | 0.00 % |
| Tiempo medio de ataque | 668 ms | 35 ms | 5.21 % |
| Tiempo medio de verificación | 99 ms | 23 ms | 22.66 % |

El criterio de CV < 5 % se fijó para las tasas, y las cuatro lo cumplen. El tiempo de verificación supera el 5 % con un valor absoluto de décimas de segundo; se reporta sin omitirlo.

**Tabla 3. Origen de las correcciones y tiempo de análisis, por corrida con clave de API.**

| Corrida | Escenarios | Generadas por el modelo | Del catálogo local | Tiempo medio de análisis |
|---|---|---|---|---|
| 28 de septiembre de 2026 | 72 | 98.6 % | 1.4 % | 24.74 s |
| 30 de septiembre de 2026 (a) | 72 | 81.9 % | 18.1 % | 27.86 s |
| 30 de septiembre de 2026 (b) | 72 | 79.2 % | 20.8 % | 40.73 s |
| 6 de octubre de 2026 | 60 | 93.3 % | 6.7 % | 26.71 s |

El camino del modelo no es determinista: el origen de las correcciones varía entre 79 % y 99 % según la corrida. Por eso las cifras de los criterios de solución se miden con las correcciones del catálogo, que son reproducibles.

El criterio de 20 s no se cumplió en ninguna de las cuatro corridas. La causa está identificada: el modelo se consume con una cuenta gratuita que limita los tokens por minuto, y el sistema espera antes de cada petición para no excederlo. Esa espera domina el tiempo medido; la detección, que no llama al modelo, tardó 0.67 s. Se redujo además el consumo de tokens al enviar solo el bloque vulnerable: de 6 190 a 365 tokens, un 94 % menos.

Cuando una corrección del modelo no supera las validaciones, el sistema aplica la del catálogo. Se midieron dos casos: una corrección con marcadores de MySQL contra un objetivo SQLite, que compila pero falla en ejecución, y una corrección que cerraba su vector dejando un *endpoint* sin servicio. Por eso el sistema compara la salud de los *endpoints* antes y después del parche.

**Tabla 4. Matrices de confusión.**

| Escenario | VP | FP | FN | VN | Precisión | Sensibilidad |
|---|---|---|---|---|---|---|
| Ciclo completo | 72 | 0 | 0 | 72 | 1.000 | 1.000 |
| Reconocimiento de rutas | 41 | 0 | 0 | 143 | 1.000 | 1.000 |
| Análisis de dominio | 48 | 0 | 0 | 506 | 1.000 | 1.000 |

El objetivo de control del reconocimiento de rutas se construyó como el peor caso: responde 200 a cualquier ruta y reúne las trampas que producen falsos positivos contra sitios reales. Las matrices incluyen también objetivos con los casos que deben detectarse, porque un detector que no reportara nada obtendría cero falsos positivos.

**Tabla 5. Medición contra código de autoría independiente (OWASP PyGoat).**

| Indicador | Resultado |
|---|---|
| Páginas / parámetros / peticiones | 60 / 2 760 / 11 125 |
| Hallazgos | 3 |
| Confirmados por control negativo | 2 |
| Refutados | 1 |
| Falsos positivos | 0 |

Los dos confirmados corresponden a laboratorios de XSS que PyGoat documenta como vulnerables. El recall no está medido: PyGoat expone más laboratorios de los que se encontraron.

**Tabla 6. Falsos positivos corregidos durante el desarrollo.**

| Módulo | Antes | Después | Eliminados |
|---|---|---|---|
| Descubrimiento de rutas | 94 | 0 | 94 |
| Auditoría genérica | 81 | 6 | 75 |
| Subdominios | 82 | 3 | 79 |
| Reconocimiento externo | 7 | 0 | 7 |
| **Total** | | | **255** |

Estos falsos positivos se eliminaron con cambios en el criterio, y cada uno dejó una prueba automatizada que impide que el criterio vuelva a relajarse.

**Tabla 7. Guardas verificadas por mutación.** Se relajó cada criterio en memoria y se volvió a ejecutar el arnés.

| Criterio | Al relajarlo |
|---|---|
| Integridad de subrecursos: solo recursos de terceros | FP 0 → 3 |
| CSP con `'unsafe-inline'` junto a un *nonce*, que el navegador ignora | FP 0 → 2 |
| *Clickjacking* afirmado por el efecto (`frame-ancestors`), no por la cabecera | FP 0 → 1 |
| TLS 1.3, sin intercambio de claves en el nombre del cifrado | FP 0 → 2 |
| MTA-STS y TLS-RPT: exigir el marcador de la política | FP 0 → 2 |
| Mapas de código: el paquete debe declararlo y el cuerpo cumplir su firma | FN 0 → 4 |
| Criterios nuevos del reconocimiento, apagados en conjunto | FN 0 → 12 |

Los criterios cuya relajación produce falsos negativos son los más delicados, porque un falso negativo no aparece en ningún informe. Una guarda que no se pudo medir se declara como tal: la de no reportar la ausencia de prefijo en cookies se justifica por la norma, no por una medición.

**Tabla 8. Alcance del desarrollo.**

| Indicador | Valor |
|---|---|
| Líneas de código Python | 34 618 |
| Módulos (incluidas las pruebas) | 179 |
| Pruebas automatizadas | 982 unitarias y 18 de extremo a extremo |
| Revisiones con control de versiones | 67 |
| Periodo de desarrollo | 29 de mayo – 4 de noviembre de 2026 |
| Cobertura de MITRE ATT&CK | 9 de 11 técnicas aplicables (81.8 %) |
| Reglas de detección Sigma | 12: seis sobre el registro de acceso y seis que exigen instrumentar la aplicación |

**Interpretación.** Un falso positivo es una afirmación sin respaldo: altera las cifras del informe y hace que el resto de los hallazgos pierdan valor. Para evitarlo, el sistema intenta explotar cada hallazgo antes de reportarlo y exige obtener del objetivo un dato que la carga útil no contenía. Un hallazgo que no supera esa comprobación no entra al informe. El cero se midió sobre escenarios de verdad conocida construidos para el proyecto; es una medición, no una garantía para cualquier sistema.

**Comparación con herramientas consolidadas.** ZAP y Burp tienen una cobertura mucho mayor: cientos de clases de vulnerabilidad, rastreo con JavaScript y gestión de sesiones. IACYBERSECURITY cubre doce vectores sobre endpoints concretos, sigue solo enlaces HTML y requiere una sesión ya autenticada. Su aporte es lo que ocurre con cada hallazgo después de encontrarlo: se corrobora, se corrige y se vuelve a atacar para verificar el cierre. Las herramientas consolidadas no generan la corrección, así que no pueden verificar el cierre de un cambio que no realizaron.

# 10. Conclusiones

**Impacto.** El sistema beneficia a las organizaciones que operan un sitio web sin medios para auditarlo, como comercios en línea y pequeñas empresas que procesan pagos o datos de clientes. Les permite comprobar que los ataques más frecuentes no funcionan sobre su sitio y corregirlos cuando sí funcionan. También sirve a quien desarrolla software sin tener con qué revisar su propio código, y, por la vía metodológica, a cualquiera que necesite saber si su detector mide lo que afirma medir.

**Aprendizaje obtenido.**

- **No confiar en los números propios sin evidencia.** Las tres matrices de confusión dan precisión y sensibilidad de 1.000. Aun así, no detectaban cinco defectos del sistema que aparecieron al medir contra una aplicación de autoría independiente. Un arnés construido sobre objetivos propios mide lo que esos objetivos tienen.
- **Una matriz no detecta lo que sustituye por un valor inyectado.** Una biblioteca de criptografía faltaba en el archivo de dependencias, y las matrices seguían dando cero errores con y sin ella, porque las zonas de control entregan la clave ya resuelta.
- **El modelo de lenguaje no verifica; revisa.** No puede confirmar que una vulnerabilidad es explotable, porque eso exige observar el efecto en el objetivo. Sí detectó en una corrida real una afirmación sin evidencia. Por eso su resultado se etiqueta como sospechoso y nunca modifica un veredicto.

**Limitaciones.**

- La sensibilidad contra código ajeno no está medida: PyGoat expone más laboratorios de los que se encontraron.
- El recorrido no ejecuta JavaScript, así que la superficie accesible solo mediante navegación dinámica queda sin auditar.
- El sistema no inicia sesión por sí mismo; requiere una sesión ya autenticada.
- El tiempo de análisis depende de la cuota del servicio del modelo y debe medirse de nuevo con otra configuración.
- El camino del modelo no es determinista: entre tres y siete de sus doce correcciones no superan las validaciones según la corrida.
- La comparación de dominios registrables usa las dos últimas etiquetas, de modo que con sufijos públicos de varias etiquetas (como `co.uk` o `com.mx`) puede perderse un hallazgo.
- No hay pruebas con usuarios sin formación técnica ni evaluación con especialistas en ciberseguridad.
- No se realiza evaluación de impacto en la privacidad, porque los datos son ficticios.
- Queda pendiente la consulta a IMPI, Espacenet y WIPO Patentscope.

# 11. Referencias bibliográficas

Cámara de Diputados del H. Congreso de la Unión. (s. f.). *Código Penal Federal*. Título Noveno, Capítulo II: Acceso ilícito a sistemas y equipos de informática (arts. 211 bis 1 y siguientes). México.

Congreso del Estado de Jalisco. (2017). *Ley de Protección de Datos Personales en Posesión de Sujetos Obligados del Estado de Jalisco y sus Municipios* (Decreto 26420/LXI/17). Periódico Oficial «El Estado de Jalisco».

Deng, G., Liu, Y., Mayoral-Vilches, V., Liu, P., Li, Y., Xu, Y., Zhang, T., Liu, Y., Pinzger, M., & Rass, S. (2024). PentestGPT: Evaluating and harnessing large language models for automated penetration testing. En *33rd USENIX Security Symposium (USENIX Security 24)* (pp. 847–864). USENIX Association. https://www.usenix.org/conference/usenixsecurity24/presentation/deng

FIRST.org. (2019). *Common Vulnerability Scoring System version 3.1: Specification document*. https://www.first.org/cvss/v3-1/specification-document

Fu, M., Tantithamthavorn, C., Nguyen, V., & Le, T. (2023). ChatGPT for vulnerability detection, classification, and repair: How far are we? En *2023 30th Asia-Pacific Software Engineering Conference (APSEC)*. IEEE. https://doi.org/10.1109/APSEC60848.2023.00085

Happe, A., & Cito, J. (2023). Getting pwn'd by AI: Penetration testing with large language models. En *Proceedings of the 31st ACM Joint European Software Engineering Conference and Symposium on the Foundations of Software Engineering (ESEC/FSE '23)* (pp. 2082–2086). ACM. https://doi.org/10.1145/3611643.3613083

Ley Federal de Protección de Datos Personales en Posesión de los Particulares. (2025). *Diario Oficial de la Federación*, 20 de marzo de 2025.

MITRE Corporation. (2026). *ATT&CK Enterprise Matrix*. https://attack.mitre.org/

MITRE Corporation. (2026). *Common Attack Pattern Enumeration and Classification (CAPEC)*. https://capec.mitre.org/

MITRE Corporation. (2026). *Common Weakness Enumeration (CWE)*. https://cwe.mitre.org/

MITRE Corporation. (2026). *D3FEND: A knowledge graph of cybersecurity countermeasures*. https://d3fend.mitre.org/

OECD. (2019). *Recommendation of the Council on Artificial Intelligence* (OECD/LEGAL/0449).

OWASP Foundation. (2021). *OWASP Top 10 — 2021*. https://owasp.org/Top10/

OWASP Foundation. (2020). *Web Security Testing Guide* (v4.2). https://owasp.org/www-project-web-security-testing-guide/

OWASP. (s. f.). *PyGoat* [Software]. Aplicación web vulnerable en Django.

Organización de las Naciones Unidas para la Educación, la Ciencia y la Cultura. (2021). *Recomendación sobre la ética de la inteligencia artificial*.

Pearce, H., Tan, B., Ahmad, B., Karri, R., & Dolan-Gavitt, B. (2023). Examining zero-shot vulnerability repair with large language models. En *2023 IEEE Symposium on Security and Privacy (SP)* (pp. 2339–2356). IEEE. https://doi.org/10.1109/SP46215.2023.10179420

SigmaHQ. (2026). *Sigma: Generic signature format for SIEM systems* [Software]. GitHub. https://github.com/SigmaHQ/sigma

Xu, J., Stokes, J. W., McDonald, G., Bai, X., Marshall, D., Wang, S., Swaminathan, A., & Li, Z. (2024). *AutoAttacker: A large language model guided system to implement automatic cyber-attacks* [Preprint]. arXiv. https://arxiv.org/abs/2403.01038

Zhou, X., Cao, S., Sun, X., & Lo, D. (2025). Large language model for vulnerability detection and repair: Literature review and the road ahead. *ACM Transactions on Software Engineering and Methodology, 34*(5), Art. 145, 1–31. https://doi.org/10.1145/3708522
