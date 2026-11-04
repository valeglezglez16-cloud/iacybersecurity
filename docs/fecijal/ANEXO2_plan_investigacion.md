<!-- La portada va en HTML y no en Markdown a proposito: Python-Markdown
     no procesa el contenido de un bloque HTML de nivel de bloque, asi que
     un `# titulo` escrito dentro de este div saldria con la almohadilla
     literal. Comprobado en el HTML generado. -->
<div class="portada">
  <p>Feria Mexicana de Ciencias e Ingenierías</p>
  <h1>IACYBERSECURITY</h1>
  <p><strong>Plan de investigación actualizado</strong></p>
  <p>Número de FIPI: JAL-SI-2500</p>
  <p>Tipo de proyecto: Tecnológico<br>
     Nivel educativo: Educación media superior (preparatoria)<br>
     Área: Ingeniería y Tecnología</p>
  <p><strong>Institución</strong><br>
     Centro de Enseñanza Técnica Industrial, Plantel Río Santiago</p>
  <p><strong>Participantes</strong><br>
     Israel Valeriano González González<br>
     Haziel González Casas</p>
  <p><strong>Asesor</strong><br>
     Pedro Ulises Martínez Rangel</p>
  <p>Guadalajara, Jalisco · Noviembre de 2026</p>
</div>

# 1. Introducción

El crecimiento de las aplicaciones web ha traído consigo un aumento en los ciberataques dirigidos a explotar fallos en el código y en la configuración de los servidores. Vulnerabilidades como la inyección SQL (SQLi) y el *Cross-Site Scripting* (XSS) encabezan las listas de riesgos más comunes, según el OWASP Top 10. Sin embargo, muchos equipos de desarrollo, en particular en empresas pequeñas, no cuentan con los recursos para realizar auditorías de seguridad periódicas, lo que los deja en una situación de vulnerabilidad constante.

Este trabajo aborda dicha problemática mediante el diseño de un sistema automatizado que emula las técnicas de un atacante y, a su vez, utiliza inteligencia artificial para proponer soluciones concretas. La motivación principal surge de la necesidad de democratizar el acceso a herramientas de seguridad, así como de explorar el potencial de los modelos de lenguaje de gran escala en tareas de corrección de código.

El objetivo general del proyecto es desarrollar un prototipo funcional capaz de detectar vulnerabilidades web comunes, generar explicaciones detalladas de cada una y proponer parches automáticos verificables. El alcance comprende doce vectores de ataque correspondientes al OWASP Top 10 y la validación de las correcciones en un entorno controlado de verdad conocida. Las limitaciones incluyen la dependencia de una conexión a internet para el uso de la interfaz de programación del modelo de lenguaje y el enfoque exclusivo en aplicaciones desarrolladas en Python con Flask.

El documento se organiza en diez apartados: antecedentes y estado del arte; definición de la meta de ingeniería, con los criterios y restricciones de la solución; justificación, incluyendo el marco de derechos digitales que acota el sistema; objetivos; diseño y metodología; ejecución y construcción; resultados medidos; conclusiones; y referencias.

<div class="pb"></div>

# 2. Antecedentes

Para el desarrollo de IACYBERSECURITY se analizaron las investigaciones y desarrollos recientes en dos vertientes que confluyen en el proyecto: la automatización de las pruebas de penetración mediante herramientas y agentes autónomos, y el uso de modelos de lenguaje de gran escala para la detección y reparación automática de código vulnerable.

## 2.1 Herramientas consolidadas de análisis de seguridad web

**OWASP ZAP y Burp Suite.** Escáneres automatizados que operan como proxy de interceptación: interceptan el tráfico entre el navegador y el servidor, recorren la aplicación de forma automática y lanzan cargas útiles contra cada punto de entrada detectado. Su efectividad en el descubrimiento de fallos comunes está ampliamente documentada.

Presentan dos limitaciones para el contexto educativo: no ofrecen componente formativo —reportan el hallazgo sin explicar su causa dentro del código fuente— y no generan parches, de modo que la corrección queda íntegramente a cargo del desarrollador.

## 2.2 Automatización de pruebas de penetración con modelos de lenguaje

**Deng et al. (2024) — PentestGPT.** Marco modular que emplea modelos de lenguaje para conducir pruebas de penetración de forma semiautónoma. Los modelos resuelven con solvencia subtareas concretas —seleccionar el comando adecuado, interpretar la salida de una herramienta, redactar una carga útil— pero pierden el hilo del objetivo global en pruebas prolongadas; dividir el trabajo en módulos de razonamiento, generación y análisis mejoró el desempeño.

*Contribución a este proyecto:* valida la separación entre el motor de ataques determinista y el módulo de inteligencia artificial. El modelo no decide la estrategia global; analiza y repara un hallazgo acotado.

**Happe y Cito (2023).** Estudian los modelos de lenguaje como asistentes en pruebas de penetración, en dos niveles: estrategias de alto nivel y ejecución de tareas de bajo nivel. El modelo encadenó pasos de escalamiento de privilegios de forma autónoma, pero evidenció riesgos: ejecución de comandos destructivos y acciones fuera del alcance autorizado.

*Contribución a este proyecto:* justifica dos decisiones de diseño —el confinamiento del objetivo a un servidor local propio y la restricción del papel del modelo a generar texto y código, nunca a ejecutar comandos.

**Xu et al. (2024) — AutoAttacker.** Sistema guiado por modelos de lenguaje para ataques automáticos posteriores a la intrusión. Los modelos más capaces completaron de forma autónoma una proporción considerable de las tareas propuestas, lo que confirma la viabilidad técnica al tiempo que alerta sobre su potencial de uso indebido.

*Contribución a este proyecto:* fundamenta la arquitectura por módulos y refuerza la necesidad de un catálogo cerrado de ataques predefinidos en lugar de la generación libre de acciones ofensivas.

## 2.3 Síntesis del estado del arte

Las tres piezas que integra este proyecto están validadas de forma independiente. Las herramientas consolidadas confirman que el escaneo automatizado es técnicamente sólido; Deng et al., Happe y Cito, y Xu et al. confirman que los modelos de lenguaje participan efectivamente en tareas de seguridad ofensiva cuando se les acota con una arquitectura modular; y los trabajos sobre reparación automática confirman que corregir código vulnerable produce resultados medibles.

Existe, sin embargo, una brecha en la intersección de las tres líneas. Ninguno de los trabajos revisados integra, dentro de una sola herramienta de bajo costo, el objetivo vulnerable, el motor de ataque, el análisis explicativo en español y la aplicación verificable del parche, orientados a quien está aprendiendo y no a un auditor profesional. Las herramientas industriales detectan pero no enseñan ni reparan; los agentes autónomos atacan pero requieren infraestructura avanzada; los modelos de reparación corrigen pero operan sobre conjuntos de datos, desligados de un ataque real y observable; y los entornos vulnerables educativos plantean el reto pero dejan al estudiante sin retroalimentación técnica.

IACYBERSECURITY se posiciona en esa intersección, articulando los avances validados en un ciclo cerrado —reconocer, atacar, detectar, reparar y verificar— con la restricción explícita de operar con recursos gratuitos sobre el equipo del que ya dispone el estudiante.

## 2.4 Búsqueda en bases de patentes

**Método.** La búsqueda se realizó el 30 de septiembre de 2026 en Google Patents, Justia Patents y USPTO, con los términos *automated vulnerability scanning*, *false positive reduction security*, *automated patch generation* y *automated remediation vulnerability*. Queda pendiente la consulta a IMPI, Espacenet y WIPO Patentscope.

**Resultados.** Se localizaron patentes agrupables en dos líneas.

*Reducción de falsos positivos.* US 11,803,646 (2023) procesa resultados de escaneo para marcar falsos positivos y triar hallazgos; US 11,568,057 (2023) reduce falsos positivos y duplicados en resultados de escaneo; US 2022/0100868 A1 (2022) combina juicios de triaje SAST y DAST para proponer acciones de remediación. Las tres operan sobre resultados ya producidos por el escaneo.

*Generación automática de parches.* US 8,037,529 (2011) deriva parches reduciendo las tasas de falsos positivos y negativos; US 2009/0144827 A1 genera parches de datos de forma dinámica; US 10,372,915 B2 (2019) empareja la vulnerabilidad con un parche conocido y lo aplica; US 2025/0021663 A1 optimiza la generación y distribución de parches. Existe además una familia de patentes equivalentes en Japón, China y Corea (JP 2005038428 A, CN 1577272 A, KR 101231410 B1) sobre detección y parcheo de archivos vulnerables en red.

**Antecedente relevante.** US 2004/0078384 A1 plantea desde 2004 que los falsos positivos hacen «prácticamente imposible» determinar el nivel real de seguridad de una red, lo que sitúa el problema abordado por este proyecto como reconocido desde hace dos décadas en la propia literatura de patentes.

**Alcance de esta revisión.** Las observaciones anteriores provienen de los resúmenes de las fichas consultadas, no de sus reivindicaciones completas. Una patente puede cubrir en sus *claims* elementos que su resumen no menciona, por lo que toda afirmación sobre lo que las patentes localizadas no cubren se limita al alcance de los resúmenes revisados.

<div class="pb"></div>

# 3. Definición de la meta de ingeniería

## 3.1 Problema técnico

Las herramientas de auditoría automatizada presentan tres limitaciones técnicas.

**Primera: escanean sin comprobar.** El enfoque habitual consiste en recorrer el código o la aplicación completa buscando patrones de vulnerabilidad. En un entorno de producción real el volumen de código es inmenso y, aunque la herramienta localice un fallo verdadero, una modificación automática sobre un punto mal identificado puede causar un daño mayor que la vulnerabilidad original. El riesgo no está en detectar: está en intervenir sobre un diagnóstico no comprobado.

**Segunda: no distinguen lo real de lo falso.** Los informes entregan hallazgos ciertos y falsos mezclados, sin un criterio que los separe. Quien recibe el informe no puede actuar sobre ningún renglón sin reproducirlo primero a mano, de modo que la verificación no se resuelve: se traslada a quien menos herramientas tiene para hacerla.

**Tercera: no reatacan.** El ciclo termina en el informe. A partir de ahí, que la vulnerabilidad esté cerrada es una afirmación de quien aplicó la corrección, no una medición sobre el objetivo. Nadie vuelve a lanzar el mismo ataque contra el sistema ya modificado para comprobar si sigue funcionando.

A lo anterior se añade que ninguna publica su propia tasa de error. Calcularla exige un objetivo de verdad conocida —saber de antemano qué vulnerabilidades tiene y, sobre todo, cuáles no tiene— y los sistemas de terceros que estas herramientas auditan no ofrecen ese dato.

## 3.2 Criterios de solución

| Criterio | Umbral |
|---|---|
| Tasa de detección sobre objetivos vulnerables | ≥ 80 % |
| Tasa de mitigación tras aplicar la corrección | ≥ 80 % |
| Falsos positivos sobre objetivo corregido | 0 |
| Preservación funcional tras el parche | 100 % |
| Tiempo medio de detección por vector (RNF-05) | < 5 s |
| Tiempo medio de análisis y corrección (RNF-05) | < 20 s |
| Reproducibilidad de las tasas entre corridas | CV < 5 % |

**Por qué el cero de falsos positivos va acompañado de un mínimo de detección.** Los dos criterios se exigen juntos porque cada uno, por separado, se puede satisfacer sin servir de nada. Un detector que no reportara nunca ningún hallazgo obtendría cero falsos positivos y una puntuación perfecta en el primer criterio, siendo completamente inútil. Y un detector que reportara todo obtendría detección máxima entregando un informe en el que nada se puede distinguir.

Por eso el criterio es doble y por eso ambos se miden sobre el mismo objetivo en dos estados: vulnerable, donde todo lo que no se detecte es un falso negativo, y corregido, donde todo lo que se detecte es un falso positivo. Medir uno solo de los dos estados premia a un detector ciego o a un detector ruidoso, según cuál se elija.

## 3.3 Restricciones de la solución

| Restricción | Descripción |
|---|---|
| RNF-02 | Rechaza cualquier objetivo que no sea el servidor local, impidiendo su uso contra sistemas de terceros |
| RNF-03 | Se degrada de forma controlada ante la ausencia de conexión a internet |
| RNF-08 | Se ejecuta sin privilegios administrativos, en Windows y GNU/Linux |
| RNF-09 | Ningún parche se aplica sin respaldo verificable previo |
| — | Opera exclusivamente con herramientas gratuitas o de código abierto |

<div class="pb"></div>

# 4. Justificación

La necesidad de reducir la brecha entre el conocimiento teórico y la práctica en seguridad web es imperativa. Los estudiantes que interactúan con sistemas vulnerables y reciben retroalimentación inmediata pueden internalizar buenas prácticas de programación segura de manera más efectiva. La integración de inteligencia artificial en el ciclo de corrección representa una innovación que puede acelerar el aprendizaje al proporcionar explicaciones claras y código corregido. El software automatiza el ciclo de detección, ataque controlado y autorreparación de vulnerabilidades web para reducir el riesgo de brechas de seguridad en aplicaciones hospedadas localmente.

## 4.1 Utilidad metodológica

La aportación principal del proyecto no es la herramienta, sino el criterio con que decide qué reportar. El control negativo —repetir la misma prueba con un valor inofensivo y descartar el hallazgo si el criterio también se activa— no tiene nada de específico de la seguridad informática: es el control de un experimento aplicado a un criterio de software. Responde siempre a la misma pregunta: ¿el criterio se activó por lo que afirma medir, o se activa con cualquier cosa? Ese razonamiento es trasladable a cualquier sistema que deba decidir si lo que observa pertenece a una categoría, con independencia del dominio.

Lo mismo ocurre con la construcción de objetivos de verdad conocida. Todo detector se enfrenta al mismo obstáculo: el mundo real no viene etiquetado, de modo que no hay con qué calcular la tasa de error. Construir el objetivo junto con el detector resuelve ese obstáculo, con dos condiciones igualmente generales: hacen falta los dos modos —el que contiene lo que se busca y el que no—, porque midiendo solo sobre el limpio un detector que no reportara nada obtendría una puntuación perfecta siendo inútil; y el modo limpio debe construirse como el peor caso, no como uno cómodo.

## 4.2 Pertinencia formativa

El sistema incorpora una explicación paso a paso de cada vulnerabilidad: muestra el código vulnerable, el código corregido y la razón del cambio. Esa función orienta el proyecto a quien está aprendiendo, y no únicamente a un auditor profesional.

## 4.3 Derechos digitales y marco normativo

Una herramienta que lanza ataques reales y lee datos personales no es neutral respecto de los derechos de las personas. El proyecto se acota por tres marcos, y la acotación está implementada en el código, no solo declarada en este documento.

**Protección de datos personales.** El sistema demuestra la fuga de información personal —correos y contraseñas— porque es la vulnerabilidad que mejor se entiende viéndola. Eso obliga a tratar esos datos como lo que son. En México el marco aplicable a una empresa privada, que es el destinatario del proyecto, es la **Ley Federal de Protección de Datos Personales en Posesión de los Particulares** publicada en el Diario Oficial de la Federación el 20 de marzo de 2025 y vigente desde el día siguiente, que derogó la ley de 2010 y trasladó la autoridad de aplicación del extinto INAI a la Secretaría Anticorrupción y Buen Gobierno, conservando los derechos de acceso, rectificación, cancelación y oposición. La legislación estatal —la **Ley de Protección de Datos Personales en Posesión de Sujetos Obligados del Estado de Jalisco y sus Municipios** (Decreto 26420/LXI/17)— obliga a los sujetos obligados del ámbito estatal y municipal, de modo que sería la norma aplicable si el sistema se empleara en una dependencia pública, no en el comercio que es su caso de uso principal. La distinción importa: el deber de seguridad existe en ambos casos, pero la autoridad y el procedimiento no son los mismos.

Consecuencia de diseño: los datos personales que el laboratorio expone son **ficticios y generados para la demostración**. El formulario de alta de la tienda advierte de forma expresa, y en lugar visible, que no debe escribirse una contraseña real, porque la contraseña se almacena sin cifrar a propósito y se proyecta en pantalla durante la demostración. Esa advertencia tiene una prueba automatizada que la vigila, porque es parte de la funcionalidad y no un adorno.

**Legalidad del ataque.** El acceso no autorizado a sistemas informáticos es delito en México: el Código Penal Federal lo tipifica en el Título Noveno, Capítulo II, «Acceso ilícito a sistemas y equipos de informática» (artículos 211 bis 1 a 211 bis 7). Por eso la restricción RNF-02 no es una recomendación de uso: el motor **rechaza** todo objetivo que no sea el servidor local y los doce vectores no admiten excepción alguna. Los módulos de reconocimiento y auditoría genérica sí pueden apuntar a un objetivo externo, pero exigen que quien los invoca declare contar con autorización, y la autorización se pide en el motor, no solo en la interfaz, para que no pueda eludirse llamando al código directamente. Esta decisión está tomada sobre el antecedente de Happe y Cito (2023), que documentaron acciones fuera del alcance autorizado cuando se deja decidir al modelo.

**Uso responsable de la inteligencia artificial.** El proyecto se alinea con la Recomendación sobre la Ética de la Inteligencia Artificial de la UNESCO (2021) y los Principios de la OCDE sobre IA (2019) en tres puntos concretos y comprobables: *supervisión humana*, porque todo parche puede revisarse y aplicarse individualmente y existe respaldo previo reversible (RNF-09); *transparencia*, porque el informe indica siempre si la corrección la generó el modelo o el catálogo local de respaldo, y el modelo no puede modificar ni eliminar un hallazgo, únicamente anotarlo; y *no maleficencia*, porque el catálogo de ataques es cerrado y predefinido, de manera que el modelo no genera acciones ofensivas nuevas. La elección de un catálogo cerrado en lugar de generación libre proviene directamente de la advertencia de Xu et al. (2024) sobre el potencial de uso indebido.

**Lo que este marco no cubre.** El sistema no realiza evaluación de impacto en la privacidad ni cifra los datos del laboratorio, porque esos datos son ficticios por construcción. Si el prototipo se llevara a producción sobre datos reales, ambas cosas serían requisitos previos, y es una limitación declarada y no resuelta en esta etapa.

<div class="pb"></div>

# 5. Objetivos

## 5.1 Objetivo general

Desarrollar un sistema automatizado que integre pruebas de penetración e inteligencia artificial para la detección y reparación de vulnerabilidades en aplicaciones web construidas con Python y Flask, con fines de aprendizaje práctico, capaz de ejecutar ataques controlados sobre un objetivo propio, generar explicaciones técnicas en español y proponer parches funcionales verificables.

## 5.2 Objetivos específicos

1. Diseñar e implementar un sistema gestor de contenidos (CMS) con vulnerabilidades intencionales que sirva como banco de pruebas controlado, con registro, inicio de sesión, publicación de páginas, carga de archivos y comentarios.

2. Construir un motor de ataques automatizados en Python capaz de ejecutar pruebas de seguridad reales de las doce vulnerabilidades del catálogo —inyección SQL, XSS reflejado, XSS almacenado, ejecución remota de código por carga de archivos, referencia directa insegura a objetos, recorrido de rutas, inyección de comandos, divulgación de información, falsificación de petición del lado del servidor, inyección de plantillas del lado del servidor, redirección abierta y falsificación de petición en sitios cruzados— sobre los objetivos de prueba.

3. Integrar una interfaz de programación de inteligencia artificial, a través del servicio Groq, para analizar el código vulnerable y generar explicaciones, categoría OWASP, puntuación CVSS y parches automáticos en formato estructurado. El sistema no depende de un modelo único: recorre una lista de preferencia encabezada por `gpt-oss-120b` y desciende al siguiente disponible cuando la cuota diaria del primero se agota.

4. Desarrollar un tablero interactivo con Streamlit que permita ejecutar los ataques, visualizar los análisis y aplicar los parches con respaldo automático del archivo original.

5. Implementar un mecanismo de persistencia que registre para cada incidencia el tipo de ataque, la carga útil, el código de reparación y el sello de tiempo, garantizando la trazabilidad.

6. Validar la efectividad del sistema mediante pruebas que comparen el estado del código y la respuesta del objetivo antes y después de aplicar los parches.

<div class="pb"></div>

# 6. Diseño y metodología

## 6.1 Tipo de investigación

El trabajo adopta un enfoque mixto con predominio del desarrollo tecnológico, de alcance experimental y con estudio de caso. Es experimental porque somete al prototipo a pruebas controladas cuyo resultado se mide de forma objetiva —la vulnerabilidad se explota o no se explota, se mitiga o no se mitiga— y compara sistemáticamente el estado del objetivo antes y después de cada intervención. Es estudio de caso porque documenta el proceso completo de diseño, construcción y validación de un prototipo único.

## 6.2 Variables

| Tipo | Variable |
|---|---|
| Independiente | La aplicación o no del parche generado por el sistema |
| Dependiente | Explotabilidad de la vulnerabilidad (cumplimiento del criterio de éxito del ataque) |
| Dependiente | Preservación de la funcionalidad (resultado de la batería funcional) |
| Dependiente | Tiempo de respuesta del ciclo, en segundos |
| De control | Versión del objetivo, carga útil, modelo de lenguaje y temperatura |

## 6.3 Componentes del sistema

| Componente | Función |
|---|---|
| Objetivos vulnerables | Dos aplicaciones web con 12 vulnerabilidades documentadas del OWASP Top 10 |
| Catálogo | Fuente única: nombre, severidad, CVSS, OWASP, CWE, *endpoint* y corrección |
| Motor de ataque | Un vector por vulnerabilidad, con invariante de evidencia |
| Reconocimiento | Rutas, cabeceras, métodos, criptografía TLS, DNS, subdominios, correo |
| Auditoría genérica | Exploración e inyección sobre objetivos autorizados |
| Verificación | Control negativo, reproducibilidad y veredicto por hallazgo |
| Explotabilidad | Demuestra el hallazgo obteniendo un dato que el ataque no contenía |
| Remediación | Propone la corrección, respalda, valida sintaxis y aplica |
| Detección | 12 reglas Sigma, cada una declarando su fuente de registro |
| Trazabilidad | Correspondencia con CWE, CAPEC, MITRE ATT&CK y D3FEND |
| Arneses de medición | Calculan las matrices de confusión del propio sistema |
| Panel de control | Interfaz de operación y consulta de informes |

## 6.4 Materiales y recursos

| Capa | Tecnología |
|---|---|
| Lenguaje | Python 3.13 |
| Objetivos vulnerables | Flask + SQLite |
| Motor de ataque y reconocimiento | Requests, dnspython, cryptography, BeautifulSoup |
| Modelo de lenguaje | `gpt-oss-120b` y modelos de respaldo, vía la interfaz de Groq |
| Interfaz | Streamlit |
| Pruebas | pytest — 988 pruebas automatizadas |

**Recursos materiales.** Dos equipos de cómputo personales de 64 bits, 8 GB de memoria, sistema operativo Windows; conexión a internet doméstica; y el aula de cómputo del plantel para las sesiones de prueba.

**Recursos financieros.** El proyecto no requirió inversión monetaria directa, lo que constituye en sí mismo uno de sus resultados, dado que la justificación económica es parte del planteamiento.

## 6.5 Metodología de desarrollo

Se aplicó una metodología ágil de tipo Scrum adaptada al tamaño del equipo, con ciclos de trabajo de dos semanas. Al inicio de cada ciclo se seleccionaban los elementos de la lista de pendientes derivados de los requerimientos funcionales; al cierre se realizaba una revisión con el asesor y se ajustaba la lista.

Resultó adecuada por dos razones: el equipo es pequeño y trabaja en el mismo espacio, lo que hace innecesarios los mecanismos formales de coordinación; y la naturaleza exploratoria del componente de inteligencia artificial obligaba a revisar las decisiones de diseño con frecuencia, dado que el comportamiento del modelo solo puede conocerse experimentando con él.

<div class="pb"></div>

# 7. Ejecución y construcción

## 7.1 Procedimiento de prueba

Para cada escenario del catálogo se siguió un procedimiento idéntico de siete etapas:

1. Restauración del objetivo a su estado vulnerable inicial.
2. Verificación de que el objetivo responde correctamente en operación normal.
3. Ejecución del ataque y registro del resultado previo.
4. Solicitud del análisis al módulo de inteligencia artificial y registro de la respuesta.
5. Aplicación del parche con respaldo previo.
6. Ejecución de la batería funcional para comprobar que la aplicación conserva su comportamiento.
7. Reejecución del mismo ataque para determinar la mitigación.

Cada escenario se repitió en tres ocasiones independientes, con el fin de contrastar el no determinismo del modelo de lenguaje.

Entre la etapa 5 y la etapa 7 se borran los datos acumulados por el ataque, sin tocar el código. La razón se midió: el parche de XSS almacenado sanea la **entrada**, de modo que el comentario que la etapa 3 guardó en crudo se sigue sirviendo y el ataque acierta aunque el parche esté correctamente aplicado. Verificar sin limpiar produce un falso «sigue abierta» en aproximadamente uno de cada doce escenarios.

## 7.2 Instrumentos de recolección de datos

Tres instrumentos: la tabla de auditoría de la base de datos, que registra automáticamente cada incidencia con su sello de tiempo; un conjunto de arneses de pruebas automatizadas que ejecutan las vulnerabilidades del catálogo en secuencia y producen una matriz de resultados; y una guía de observación aplicada durante las sesiones de uso con estudiantes.

## 7.3 Condiciones de prueba

| Escenario | Qué mide |
|---|---|
| Objetivos del laboratorio (CMS y tienda) | El ciclo completo, con verdad conocida |
| Objetivo de control en dos modos (limpio / expuesto) | Falsos positivos y falsos negativos del reconocimiento de rutas |
| Cuatro zonas DNS inyectadas (limpia, expuesta, rota, caduca) | Reconocimiento de dominio, sin tráfico de red |
| OWASP PyGoat — aplicación de autoría independiente | Comportamiento contra código que no escribimos |

## 7.4 Habilidades de ingeniería obtenidas

**Lo que creía al empezar.** Partía de la idea de que vulnerar un sistema era algo muy complicado, reservado a especialistas. Esa idea se sostenía en dos cosas: la imagen que dan las películas —alguien tecleando a gran velocidad frente a una pantalla indescifrable— y, sobre todo, la propia formación: en clase se enseña a construir, nunca a romper. El objetivo siempre es que el programa funcione, y quien lo prueba es el mismo que lo escribió, así que nunca se ve el otro lado. Lo que no se ve parece difícil.

**El momento en que cambió.** Al probar el primer ataque contra mi propio gestor de contenidos, escribí una inyección SQL elemental en el campo de la contraseña y entré sin credenciales, al primer intento. La reacción inmediata fue de incredulidad: doce caracteres en un formulario que yo mismo había escrito la semana anterior y que daba por correcto. No fue un descuido puntual, sino la forma normal en que sé programar, y así de accesible resultó romperla.

**Cómo cambió mi forma de programar.** Hoy, cada vez que escribo algo que recibe datos, la primera pregunta que me hago es de dónde viene ese dato y quién lo escribió. Antes daba por hecho que en un campo «usuario» vendría un usuario. En la práctica eso significa consultas parametrizadas en lugar de concatenación, escapar lo que se envía a la pantalla, validar la entrada con una expresión regular en vez de confiar en ella, y no incorporar datos del usuario a una ruta de archivo sin depurarlos.

Lo que no esperaba es que esa misma pregunta —quién escribió ese dato— resultara ser la que después permitió resolver los falsos positivos. Sirve en los dos sentidos: al programar, para no confiar en lo que entra; al auditar, para no concluir a partir de lo que sale.

**La parte que más me costó.** Conseguir que el sistema distinguiera si dos respuestas del servidor correspondían a la misma página de error o a páginas distintas. Sin esa distinción el descubrimiento de rutas no tiene valor: si no se puede separar la página de «no encontrado» de una página real, cualquier ruta parece existir.

feroxbuster, una herramienta ampliamente utilizada, resuelve este problema con *simhash* y un umbral de distancia de 3 sobre 64 bits. Lo implementé tal cual y no funcionó, y no falló de forma evidente: producía resultados aparentemente razonables hasta que se revisaban uno por uno. Al estar empleando el criterio de una herramienta que sí funciona, asumí que el error era mío y dediqué un tiempo considerable a releer mi propio código buscando un fallo que no estaba ahí.

**Cómo lo resolví.** Dejé de buscar el error y medí. Tomé dos páginas de error idénticas salvo por la ruta solicitada —que por lógica deberían arrojar una distancia próxima a cero— y el resultado fue 8, casi el triple del umbral. Con ese dato la explicación apareció sola: *simhash* está diseñado para documentos extensos, donde una modificación pequeña altera pocos bits del resumen. Una página de error no es un documento extenso, y la ruta solicitada constituye una fracción significativa de su contenido, de modo que cambiarla altera muchos bits. No era un error de implementación: era un umbral correcto para un contexto distinto.

Lo sustituí por dos pasos: normalizar primero el texto variable —la ruta probada, los números largos, los valores hexadecimales— y comparar después mediante similitud de Jaccard, que es estable ante cualquier longitud de documento. De ahí aprendí que un umbral publicado por una herramienta reconocida es válido para su contexto, no para todos; y que cuando algo no funciona y no se sabe por qué, medir el caso concreto da la respuesta antes que volver a leer el código.

**Habilidades obtenidas, con evidencia verificable en el repositorio.**

| Habilidad | Evidencia |
|---|---|
| Escribir código legible y mantenible | 179 módulos; el catálogo como fuente única, de modo que agregar una vulnerabilidad se hace en un solo lugar |
| Probar el propio código con rigor | 988 pruebas automatizadas, incluidas las que levantan el objetivo, le aplican los 12 parches y comprueban que los ataques ya no funcionan |
| Medir en lugar de suponer | Tres arneses ejecutables por línea de órdenes que reproducen las matrices reportadas |
| Leer documentación normativa en inglés | RFC 7208, 7465, 7484, 7505, 8446, 8460, 8461 y 8996; guía WSTG de OWASP; fichas de MITRE ATT&CK, CAPEC y D3FEND |
| Usar control de versiones con disciplina | 65 revisiones fechadas, cada una con su motivo; la bitácora se derivó del historial |
| Depurar un fallo de causa desconocida | El caso de *simhash*; el de una recursión que mantenía toda la suite en verde con la batería completa inoperante; y el de un fallo intermitente que se resolvió construyendo la condición en lugar de esperar a que reapareciera |
| Diseñar en módulos independientes | Motor, reconocimiento, verificación, remediación y panel separados; los módulos añadidos no alteran el ciclo de los 12 vectores |
| Reconocer un resultado propio erróneo | 255 falsos positivos identificados en mi propio sistema, con su causa y su medición antes y después |

<div class="pb"></div>

# 8. Resultados

Los informes de respaldo de cada tabla están en la carpeta `reports/`, con marca de tiempo y reproducibles por línea de órdenes.

## 8.1 Ciclo completo con las correcciones deterministas

**Tabla 1.** Ciclo completo — 72 escenarios (2 objetivos × 12 vectores × 3 repeticiones). Corrida del 2 de noviembre de 2026, con las correcciones del catálogo.

| Indicador | Meta | Resultado | ¿Cumple? |
|---|---|---|---|
| Tasa de detección | ≥ 80 % | 100.0 % (72 de 72) | Sí |
| Tasa de mitigación tras el parche | ≥ 80 % | 100.0 % (72 de 72) | Sí |
| Preservación funcional | 100 % | 100.0 % | Sí |
| Falsos positivos sobre objetivo corregido | 0 | 0 | Sí |
| Tiempo medio de detección (RNF-05) | < 5 s | 0.67 s (máx. 6.61 s) | Sí |
| Tiempo medio de verificación del cierre | — | 0.10 s (máx. 0.44 s) | — |

El ataque termina en cuanto una carga útil confirma la vulnerabilidad; la verificación posterior debe agotar todas las cargas útiles del vector para poder afirmar que ninguna funciona. Por eso se reportan por separado: probar un negativo cuesta más que encontrar un positivo, y el umbral de cinco segundos del RNF-05 se fijó para la detección.

**Tabla 2.** Dispersión entre corridas. Cada indicador recalculado por corrida individual (objetivo × repetición) y resumido con su coeficiente de variación. La Tabla 1 dice cuánto; esta dice si ese cuánto se repite.

| Indicador | n | Media | Desv. típica | Mín. | Máx. | CV |
|---|---|---|---|---|---|---|
| Tasa de detección | 6 | 100.00 % | 0.00 % | 100.00 % | 100.00 % | 0.00 % |
| Tasa de aplicación del parche | 6 | 100.00 % | 0.00 % | 100.00 % | 100.00 % | 0.00 % |
| Tasa de mitigación | 6 | 100.00 % | 0.00 % | 100.00 % | 100.00 % | 0.00 % |
| Preservación funcional | 6 | 100.00 % | 0.00 % | 100.00 % | 100.00 % | 0.00 % |
| Tiempo medio de ataque | 6 | 668.28 ms | 34.84 ms | 633.90 ms | 702.40 ms | 5.21 % |
| Tiempo medio de verificación | 6 | 99.40 ms | 22.52 ms | 78.40 ms | 130.20 ms | 22.66 % |

El criterio de CV < 5 % se fijó para las **tasas**, y las cuatro lo cumplen con CV de 0.00 %. Los tiempos se reportan en la misma tabla aunque el criterio no los cubra, y el de verificación lo excede con 22.66 %: es el indicador con menos valor absoluto —décimas de segundo— y por tanto el más sensible a la carga momentánea del equipo. Se deja a la vista en lugar de omitirlo porque un criterio que solo se informa cuando se cumple deja de ser un criterio.

## 8.2 Camino de la inteligencia artificial

El indicador de origen de las correcciones y el tiempo de análisis solo pueden medirse con clave de interfaz de programación activa. Cuatro corridas la tuvieron.

**Tabla 3.** Origen de las correcciones y tiempo de análisis, por corrida.

| Corrida | Escenarios | Correcciones del modelo | Del catálogo de respaldo | Tiempo medio de análisis |
|---|---|---|---|---|
| 28 de septiembre de 2026 | 72 | 98.6 % | 1.4 % | 24.74 s |
| 30 de septiembre de 2026 (a) | 72 | 81.9 % | 18.1 % | 27.86 s |
| 30 de septiembre de 2026 (b) | 72 | 79.2 % | 20.8 % | 40.73 s |
| 6 de octubre de 2026 | 60 | 93.3 % | 6.7 % | 26.71 s |
| **Rango** | **276** | **79.2 – 98.6 %** | **1.4 – 20.8 %** | **24.74 – 40.73 s** |

**Corrección respecto de la versión anterior de este documento.** La versión previa reportaba un único valor, 98.6 %, que corresponde a la primera de las cuatro corridas y es el más favorable de los cuatro. Esa cifra está medida y el informe que la respalda existe, pero presentarla sola describe mal el fenómeno: el camino del modelo **no es determinista** y la variación entre corridas es de casi veinte puntos. Lo correcto es el rango, y por eso se sustituye. Esta es también la razón por la que las cifras del apartado 8.1 —las que sostienen los criterios de solución— se miden con las correcciones del catálogo, que sí son deterministas y reproducibles.

**El criterio de los 20 segundos no se cumple en ninguna de las cuatro corridas.** La causa está identificada y es externa al diseño: el modelo de lenguaje se consume a través de una cuenta gratuita con límite de tokens por minuto, y el sistema espera deliberadamente antes de cada petición para no excederlo. Esa espera, y no el cómputo, es la que domina el tiempo medido. La prueba es que el tiempo de detección, que no realiza llamadas externas, fue de 0.67 segundos frente a un umbral de 5, en la misma corrida y el mismo equipo.

Ya se aplicó una optimización con efecto medido: enviar al modelo únicamente el bloque vulnerable en lugar del archivo completo redujo el consumo de 6 190 a 365 tokens, un **94 %** menos. Lo que resta depende de la cuota contratada, no del diseño.

**Rescate cuando la corrección del modelo no pasa las validaciones.** Un parche puede compilar y aun así romper la aplicación. Se midieron dos casos reales: una corrección devuelta con marcadores de consulta de MySQL (`%s`) contra un objetivo que usa SQLite (`?`), que supera la validación sintáctica y falla en ejecución; y una corrección que cerraba su vector dejando un *endpoint* sin servicio. Por eso el sistema fotografía la salud de los *endpoints* antes de parchear y la compara después; si hubo regresión y la corrección provenía del modelo, entra la del catálogo. El informe indica siempre cuál se aplicó, porque «la inteligencia artificial lo arregló» y «la inteligencia artificial lo intentó y entró el catálogo» no son lo mismo.

## 8.3 Matrices de confusión

**Tabla 4.** Las tres matrices del sistema, cada una sobre su propio objetivo de verdad conocida.

| Escenario | VP | FP | FN | VN | Precisión | Sensibilidad |
|---|---|---|---|---|---|---|
| Ciclo completo (laboratorio) | 72 | 0 | 0 | 72 | 1.000 | 1.000 |
| Reconocimiento de rutas | 41 | 0 | 0 | 143 | 1.000 | 1.000 |
| Análisis de dominio | 48 | 0 | 0 | 506 | 1.000 | 1.000 |

El objetivo de control del reconocimiento de rutas está construido como el peor caso: una aplicación de página única con ruta general que responde HTTP 200 a cualquier ruta, repite la ruta pedida en el cuerpo y menciona «admin», «configuración» y «API_KEY». Reúne además las trampas que producen falsos positivos contra un dominio real: anuncia PUT, DELETE y TRACE en la cabecera `Allow` y los responde con 405, publica un banner con CVE conocidos, tiene un formulario de acceso en la cabecera, cita un rastreo de error en su página de ayuda y responde 403 a cualquier petición con parámetros.

Las cuatro zonas DNS del análisis de dominio cubren los cuatro estados en que puede encontrarse una configuración: bien configurada (y con comodín, que es lo que convierte a un escáner sin calibrar en una máquina de falsos positivos), ausente, **publicada y no funcional**, y caducada por el paso del tiempo. El tercer estado es el más frecuente en un dominio real y es peor que la ausencia, porque quien publicó el registro se cree protegido.

## 8.4 Medición contra código de autoría independiente

**Tabla 5.** OWASP PyGoat, aplicación de terceros levantada en local.

| Indicador | Resultado |
|---|---|
| Páginas / parámetros / peticiones | 60 / 2 760 / 11 125 |
| Hallazgos | 3 |
| Confirmados por control negativo | 2 |
| Refutados | 1 |
| Falsos positivos | 0 |

Los dos confirmados son laboratorios de XSS que el propio PyGoat documenta como vulnerables: dos verdaderos positivos y cero falsos positivos sobre código que no escribimos.

## 8.5 Falsos positivos corregidos durante el desarrollo

**Tabla 6.** Falsos positivos localizados en el propio sistema, con su cifra antes y después.

| Módulo | Antes | Después | Eliminados |
|---|---|---|---|
| Descubrimiento de rutas | 94 | 0 | 94 |
| Auditoría genérica | 81 | 6 | 75 |
| Subdominios | 82 | 3 | 79 |
| Reconocimiento externo | 7 | 0 | 7 |
| **Total** | | | **255** |

**Tabla 7.** Guardas verificadas por mutación: se relajó cada criterio en memoria y se volvió a correr el arnés, para comprobar que la guarda sirve de algo. Es la contraparte de la tabla anterior: allí se cuentan los falsos positivos que se encontraron; aquí, los que la guarda impide que vuelvan.

| Guarda | Al relajarla |
|---|---|
| Integridad de subrecursos: solo terceros, no el dominio propio | FP 0 → 3 |
| CSP nivel 3: `'unsafe-inline'` junto a un *nonce* lo ignora el navegador | FP 0 → 2 |
| *Clickjacking* afirmado por el efecto (`frame-ancestors`), no por la cabecera | FP 0 → 1 |
| TLS 1.3 no lleva el intercambio de claves en el nombre; umbral por tipo de clave | FP 0 → 2 |
| MTA-STS y TLS-RPT: exigir el marcador, no que el nombre conteste | FP 0 → 2 |
| RDAP: el nombre devuelto debe coincidir con el consultado | FP 0 → 2 |
| Rutas declaradas en `robots.txt` y `sitemap.xml`, probadas y no solo listadas | FN 0 → 1 |
| Mapas de código: el paquete debe declararlo, y el cuerpo cumplir su firma | FN 0 → 4 |
| HSTS medido sobre HTTPS, donde la cabecera es válida | FN 0 → 2 |
| Criterios de calidad de cabeceras, apagados en conjunto | FN 0 → 12 |

Las guardas cuya mutación produce falsos **negativos** son las que más interesan: un falso negativo no aparece en ningún informe, de modo que nadie lo ve. En este sistema el efecto es sistemático y tiene explicación de arquitectura: cada hallazgo exige veredicto para entrar al informe y cada criterio tiene su control negativo, de modo que un criterio relajado deja de discriminar, su propio control se activa, y el hallazgo queda refutado antes de llegar al informe. Relajar un criterio cuesta sensibilidad, no precisión.

**Una guarda que no se pudo medir, y se dice.** La decisión de no reportar la *ausencia* de prefijo en una cookie no mueve la matriz al relajarla, porque ese tipo de hallazgo no tiene rama de corroboración y la regla de exigir veredicto lo descarta antes. Está justificada por la norma y por la práctica —es endurecimiento, no un defecto—, **no por una medición**, y mezclar las dos cosas sería precisamente lo que este trabajo evita.

## 8.6 Alcance del desarrollo

**Tabla 8.** Magnitud del sistema construido, al 3 de noviembre de 2026.

| Indicador | Valor |
|---|---|
| Líneas de código Python | 34 618 |
| Módulos | 179 |
| Pruebas automatizadas | 988, en 53 archivos (970 unitarias y 18 de extremo a extremo) |
| Revisiones con control de versiones | 65 |
| Periodo de desarrollo | 29 de mayo – 3 de noviembre de 2026 |
| Cobertura de MITRE ATT&CK | 9 de 11 técnicas aplicables (81.8 %) |
| Reglas de detección Sigma | 12, una por vector: 6 operan sobre el registro de acceso y 6 declaran que exigen instrumentar la aplicación |

La cobertura de ATT&CK se calcula con criterio estricto: cuenta solo lo que ejerce el módulo de reconocimiento, porque que un vector del catálogo reproduzca una técnica no significa que el reconocimiento sepa descubrirla. Las parciales no suman. La lista de técnicas aplicables incluye a propósito las dos que no se cubren.

Las reglas de detección declaran su fuente de registro porque el registro de acceso del servidor web no guarda el cuerpo de la petición. Una regla que afirmara detectar ahí un ataque enviado por POST estaría mintiendo. Se comprobó contra el registro real del CMS bajo ataque, y de ahí salió la corrección: dos reglas miraban únicamente la ruta y se activaban con visitas legítimas al mismo *endpoint*, 16 y 2 veces en una sola corrida.

## 8.7 Interpretación

**Sobre los falsos positivos.** Un falso positivo es una afirmación sin respaldo: altera las cifras del informe y hace que el resto de los hallazgos pierdan valor, porque quien lo recibe no puede distinguir cuáles son ciertos. Para resolverlo, el sistema incorpora un módulo que —antes de reportar— intenta explotar la vulnerabilidad y exige obtener del objetivo un dato que el propio ataque no contenía. Un hallazgo que no supera esa comprobación no entra al informe.

El principio es ese y es todo el módulo: **la prueba tiene que ser algo que la carga útil no contenga**. Enviar el testigo `ABC123` y verlo volver es reflexión, que la hace cualquier formulario; enviar `{{7*191}}` y recibir `1337` es ejecución, porque ese número no viajaba en la petición. La comprobación de que las pruebas no se autocumplen corre al cargar el módulo, no en una prueba aparte, y rechazó la primera prueba de inyección SQL que se escribió, porque el resultado del cálculo iba dentro de la propia carga útil.

El efecto práctico es un cambio en quién realiza la verificación. Antes, el informe trasladaba ese trabajo a su destinatario, que debía reproducir cada hallazgo a mano. Ahora cada hallazgo llega con su control negativo, su reproducibilidad y su veredicto, y puede priorizarse y corregirse directamente.

Conviene precisar el alcance: el cero se midió sobre escenarios de verdad conocida construidos para el proyecto. Es una medición, no una garantía aplicable a cualquier sistema. Y **no demostrado no es no explotable**: no existe demostración automática para XSS ni para redirección abierta, de modo que el sistema publica la lista de tipos que sabe demostrar, para que el informe no insinúe que comprobó y falló allí donde simplemente no puede comprobar.

**Sobre los 255 falsos positivos corregidos.** Se reportan porque constituyen un resultado, no un defecto del trabajo. Son la evidencia directa de que el problema que el proyecto aborda existe —medido en código propio, con su causa identificada y su cifra antes y después— y son lo que da significado al cero final: un cero sin historia no permite distinguir entre una medición rigurosa y un escenario cómodo. Además, cada uno de ellos dejó una prueba automatizada que impide que el criterio correspondiente vuelva a relajarse.

## 8.8 Comparación documentada con lo existente

El paso que distingue al sistema es la verificación del cierre, y no por ser el más complejo, sino porque es el único cuyo resultado no depende de un criterio propio: se relanza el mismo ataque sobre el objetivo ya modificado y o funciona o no funciona. Además es el único que no puede darse sin haber dado los tres anteriores. ZAP y Burp pueden volver a escanear, pero no generaron la corrección, de modo que no pueden verificar el cierre de un cambio que no realizaron.

**Sobre la intervención humana.** El sistema puede ejecutar el ciclo completo de forma automática, pero está diseñado para que cada parche pueda revisarse y aplicarse individualmente. En un entorno de producción, por bien construido que esté el mecanismo de sustitución de código, la práctica correcta es que una persona revise el cambio antes de aplicarlo. A ello se suma el respaldo automático previo a cada modificación (RNF-09), que permite revertir cualquier intervención.

**En qué son superiores las herramientas consolidadas.** La comparación debe reconocer sus ventajas.

| Aspecto | ZAP / Burp | IACYBERSECURITY |
|---|---|---|
| Cobertura | Cientos de clases de vulnerabilidad sobre decenas de tecnologías | 12 vectores sobre *endpoints* concretos |
| Recorrido | El rastreador ejecuta JavaScript | Solo sigue enlaces `<a href>` |
| Autenticación | Gestionan sesiones y flujos de acceso | Requiere una sesión ya autenticada |
| Protocolos | WebSocket, GraphQL, HTTP/2, interfaces con esquema | HTTP con formularios y parámetros |
| Escala | Diseñadas para sitios extensos | 11 125 peticiones para auditar 60 páginas |
| Madurez | Años de uso en producción, comunidad y extensiones | Prototipo medido por su autor |

<div class="pb"></div>

# 9. Conclusiones

## 9.1 A quién beneficia

A las organizaciones que operan un sitio web y no disponen de medios para auditarlo: comercios con tienda en línea, despachos y pequeñas empresas que procesan pagos o datos de clientes. Para ellas, la alternativa actual es un informe automatizado que no pueden interpretar, o ninguna auditoría. El sistema permite comprobar que los ataques más frecuentes no funcionan sobre su sitio, y corregirlos cuando sí funcionan.

Beneficia también a quien desarrolla software por su cuenta y no tiene con qué revisar su propio código antes de publicarlo; y, por la vía metodológica, a cualquiera que construya un detector —del tipo que sea— y necesite saber si está midiendo lo que afirma medir.

Y beneficia, por la vía de los derechos digitales, a las personas cuyos datos custodian esas organizaciones. El deber de seguridad que la ley impone al responsable del tratamiento no se cumple con una declaración de buenas intenciones; exige comprobar que los ataques conocidos no funcionan. Este sistema pone esa comprobación al alcance de quien hoy no puede pagarla.

## 9.2 Aprendizaje obtenido

**El principal: no confiar en los números propios sin evidencia que los respalde.** Las tres matrices de confusión del proyecto arrojan precisión y sensibilidad de 1.000, y no están infladas: los datos son reales, los arneses son reproducibles y el objetivo de control está construido como el peor caso. Y aun así no detectaban **cinco defectos del sistema** —ocho al seguir el hilo de los tres primeros—, que aparecieron en la primera medición contra una aplicación de autoría independiente. Uno de ellos gastaba once mil peticiones en auditar una sola página.

El error no estaba en cómo se midió, sino en contra qué. Un arnés construido sobre objetivos propios mide lo que esos objetivos tienen, y esos objetivos se escribieron —sin advertirlo— tal como la herramienta esperaba encontrarlos. De ahí se desprende que un resultado perfecto debe generar desconfianza antes que satisfacción: tres escenarios con idéntica puntuación máxima eran señal de que los tres se parecían demasiado entre sí.

Ese mismo aprendizaje reapareció en una forma que no esperaba: **una matriz no puede detectar lo que sustituye por un valor inyectado**. Una biblioteca de criptografía usada para leer el certificado faltaba en el archivo de dependencias, y las tres matrices seguían dando cero falsos positivos y cero falsos negativos con y sin ella, porque las zonas de control inyectan el tipo y el tamaño de la clave ya resueltos. Se mide el criterio, no el lector que en la realidad lo alimenta.

**El segundo tiene que ver con el propio proceso de trabajo.** Es posible involucrarse mucho con un proyecto; lo que ese involucramiento no debe implicar es defender la idea original cuando los datos piden cambiarla. Buena parte de lo que hoy funciona es resultado de haber modificado decisiones que en su momento parecían correctas: el umbral de similitud, el conteo de subdominios, el orden entre corroboración y barrido, el alcance del objetivo de control. Y, en esta versión del documento, la forma de reportar el camino del modelo: la cifra única se sustituyó por el rango de cuatro corridas porque describe mejor un proceso que no es determinista.

**El tercero es sobre el papel del modelo de lenguaje.** Se le encargó verificar que los hallazgos fueran explotables y no puede hacerlo, porque verificar es observar el efecto en el objetivo y el modelo no toca el objetivo: lee un texto y opina. Lo que sí hace bien es revisar. En su primera corrida real marcó un hallazgo por falta de evidencia y tenía razón: la afirmación llegaba al informe con el campo de evidencia vacío. Por eso su etiqueta es «sospechoso» y no «refutado», y por eso solo puede anotar: si pudiera ascender un hallazgo introduciría falsos positivos, y si pudiera borrarlo introduciría falsos negativos. Por construcción no puede mover la matriz, y eso es el punto.

## 9.3 Limitaciones declaradas

- La tasa de sensibilidad contra código ajeno sigue sin medirse. Contra PyGoat se obtuvieron 2 hallazgos confirmados y 0 falsos positivos, pero la aplicación expone más laboratorios de los que se encontraron, y uno de los hallazgos quedó refutado sin determinar si se trata de un falso negativo. Para una cifra de sensibilidad hace falta el inventario de lo que PyGoat expone por HTTP.
- El recorrido no ejecuta JavaScript, por lo que la superficie accesible únicamente mediante navegación dinámica queda sin auditar.
- El sistema no inicia sesión por sí mismo: requiere que se le proporcione una sesión ya autenticada.
- El tiempo de análisis depende de la cuota del servicio de modelo empleado y debe volver a medirse con otra configuración.
- El camino de la inteligencia artificial no es determinista: entre 3 y 7 de sus 12 correcciones no superan las validaciones según la corrida. Por eso las cifras que sostienen los criterios de solución se miden con las correcciones del catálogo.
- Los criterios de TLS que exigen sondear suite por suite quedaron fuera de alcance de forma deliberada.
- La comparación de dominio registrable usa las dos últimas etiquetas, de modo que con sufijos públicos de varias etiquetas (`co.uk`, `com.mx`) dos dominios de dueños distintos se toman por el mismo y el hallazgo se pierde. Es un falso negativo elegido a conciencia: la alternativa era una lista de sufijos incompleta o una dependencia con dos comportamientos según estuviera instalada.
- No se realiza evaluación de impacto en la privacidad ni cifrado de los datos del laboratorio, porque son ficticios por construcción. Ambas cosas serían requisitos previos para operar sobre datos reales.
- Queda pendiente la consulta a IMPI, Espacenet y WIPO Patentscope.

<div class="pb"></div>

# 10. Referencias bibliográficas

## Artículos arbitrados

Deng, G., Liu, Y., Mayoral-Vilches, V., Liu, P., Li, Y., Xu, Y., Zhang, T., Liu, Y., Pinzger, M., & Rass, S. (2024). PentestGPT: Evaluating and harnessing large language models for automated penetration testing. En *Proceedings of the 33rd USENIX Security Symposium*. USENIX Association.

Happe, A., & Cito, J. (2023). Getting pwn'd by AI: Penetration testing with large language models. En *Proceedings of the 31st ACM Joint European Software Engineering Conference and Symposium on the Foundations of Software Engineering (ESEC/FSE '23)* (pp. 2082–2086). ACM. https://doi.org/10.1145/3611643.3613083

Xu, J., Stokes, J. W., McDonald, G., Bai, X., Marshall, D., Wang, S., Swaminathan, A., & Li, Z. (2024). *AutoAttacker: A large language model guided system to implement automatic cyber-attacks* [Preprint]. arXiv.

## Marco normativo mexicano

Cámara de Diputados del H. Congreso de la Unión. *Código Penal Federal*, Título Noveno, Capítulo II: Acceso ilícito a sistemas y equipos de informática (artículos 211 bis 1 a 211 bis 7). México.

Congreso del Estado de Jalisco. (2017). *Ley de Protección de Datos Personales en Posesión de Sujetos Obligados del Estado de Jalisco y sus Municipios* (Decreto 26420/LXI/17). Periódico Oficial «El Estado de Jalisco», 26 de julio de 2017.

*Ley Federal de Protección de Datos Personales en Posesión de los Particulares*. Diario Oficial de la Federación, 20 de marzo de 2025 (en vigor desde el 21 de marzo de 2025).

## Marcos de referencia y normas

FIRST.org. (2019). *Common Vulnerability Scoring System version 3.1: Specification document*. https://www.first.org/cvss/v3-1/specification-document

MITRE Corporation. (2026). *ATT&CK Enterprise Matrix*. https://attack.mitre.org/

MITRE Corporation. (2026). *Common Attack Pattern Enumeration and Classification (CAPEC)*. https://capec.mitre.org/

MITRE Corporation. (2026). *Common Weakness Enumeration (CWE)*. https://cwe.mitre.org/

MITRE Corporation. (2026). *D3FEND: A knowledge graph of cybersecurity countermeasures*. https://d3fend.mitre.org/

Organización para la Cooperación y el Desarrollo Económicos. (2019). *Recommendation of the Council on Artificial Intelligence* (OECD/LEGAL/0449).

Organización de las Naciones Unidas para la Educación, la Ciencia y la Cultura. (2021). *Recomendación sobre la ética de la inteligencia artificial*. UNESCO.

OWASP Foundation. (2020). *Web Security Testing Guide* (v4.2). https://owasp.org/www-project-web-security-testing-guide/

OWASP Foundation. (2021). *OWASP Top 10 — 2021: The ten most critical web application security risks*. https://owasp.org/Top10/

SigmaHQ. (2026). *Sigma: Generic signature format for SIEM systems* [Software]. GitHub. https://github.com/SigmaHQ/sigma

World Wide Web Consortium. (2026). *Content Security Policy Level 3*. https://www.w3.org/TR/CSP3/

## Especificaciones técnicas (IETF)

Blanchet, M. (2015). *Finding the authoritative Registration Data Access Protocol (RDAP) service* (RFC 7484). Internet Engineering Task Force. https://doi.org/10.17487/RFC7484

Eastlake, D., & Panitz, A. (1999). *Reserved top level DNS names* (RFC 2606). Internet Engineering Task Force. https://doi.org/10.17487/RFC2606

Kitterman, S. (2014). *Sender Policy Framework (SPF) for authorizing use of domains in email, version 1* (RFC 7208). Internet Engineering Task Force. https://doi.org/10.17487/RFC7208

Levine, J., & Delany, M. (2014). *A "Null MX" no service resource record for domains that accept no mail* (RFC 7505). Internet Engineering Task Force. https://doi.org/10.17487/RFC7505

Margolis, D., Brotman, A., Ramakrishnan, B., Jones, J., & Risher, M. (2018). *SMTP TLS reporting* (RFC 8460). Internet Engineering Task Force. https://doi.org/10.17487/RFC8460

Margolis, D., Risher, M., Ramakrishnan, B., Brotman, A., & Jones, J. (2018). *SMTP MTA Strict Transport Security (MTA-STS)* (RFC 8461). Internet Engineering Task Force. https://doi.org/10.17487/RFC8461

Moriarty, K., & Farrell, S. (2021). *Deprecating TLS 1.0 and TLS 1.1* (RFC 8996). Internet Engineering Task Force. https://doi.org/10.17487/RFC8996

Popov, A. (2015). *Prohibiting RC4 cipher suites* (RFC 7465). Internet Engineering Task Force. https://doi.org/10.17487/RFC7465

Rescorla, E. (2018). *The Transport Layer Security (TLS) protocol version 1.3* (RFC 8446). Internet Engineering Task Force. https://doi.org/10.17487/RFC8446

## Herramientas cuyos criterios se estudiaron

Diquet, A. (2026). *SSLyze: Fast and powerful SSL/TLS scanning library* [Software]. GitHub. https://github.com/nabla-c0d3/sslyze

Hoikkala, J. (2026). *ffuf: Fast web fuzzer written in Go* [Software]. GitHub. https://github.com/ffuf/ffuf

Mozilla. (2026). *HTTP Observatory* [Software]. GitHub. https://github.com/mozilla/http-observatory

Overflow, E. (2026). *Can I take over XYZ? A list of services and how to claim (sub)domains with dangling DNS records* [Software]. GitHub. https://github.com/EdOverflow/can-i-take-over-xyz

ProjectDiscovery. (2026). *Nuclei: Fast and customisable vulnerability scanner based on simple YAML based DSL* [Software]. GitHub. https://github.com/projectdiscovery/nuclei

Risher, B. (2026). *feroxbuster: A fast, simple, recursive content discovery tool* [Software]. GitHub. https://github.com/epi052/feroxbuster

Wetter, D. (2026). *testssl.sh: Testing TLS/SSL encryption* [Software]. GitHub. https://github.com/drwetter/testssl.sh
