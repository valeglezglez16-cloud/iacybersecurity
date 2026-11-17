# IACIBERSECURITY — contenido para la plataforma, apartados 2 a 10

**Para qué es este archivo.** La plataforma numera distinto que el
Anexo 2 en Word: ahí son **9 apartados (2–10)** y el 10 es
Referencias, no el 11. Abajo va cada apartado con su texto listo para
pegar, en el orden exacto de las pestañas.

| Pestaña de la plataforma | Apartado del Anexo 2 | Estado |
|---|---|---|
| 2. Antecedentes | § 3 | Completo |
| 3. Definición de la meta de ingeniería | § 4 | Falta 1 nota de 2 renglones |
| 4. Justificación | § 5 | Completo |
| 5. Objetivos | § 6 | Completo |
| 6. Diseño y Metodología | § 7 | Completo — falta la Figura 2 |
| 7. Ejecución y construcción | § 8 | Falta el párrafo de condiciones |
| 8. Resultados | § 9 | Faltan los 2 cierres |
| 9. Conclusiones | § 10 | Faltan el impacto y la entrada |
| 10. Referencias bibliográficas | § 11 | Completo — faltan 2–3 arbitradas |

**Antes de pegar, tres cosas:**

1. Las tablas van en Markdown. El editor de la plataforma es de texto
   enriquecido: si pegas los `|` quedan como texto. Reconstruye cada
   tabla con el botón de tabla del editor, o pásala a lista si el
   editor no tiene tablas.
2. Los bloques marcados **[ PENDIENTE ]** los escribes tú. Dicen
   exactamente qué pide el anexo en ese punto y de qué va el párrafo.
   No los pegues: son instrucciones, no contenido.
3. Las cifras del apartado 8 se volvieron a medir hoy (06/10/2026).
   Si vuelves a tocar el código antes de enviar, re-mídelas: están
   abajo los comandos.

---
---

# 2. Antecedentes

Para el desarrollo de IACIBERSECURITY se analizaron las
investigaciones y desarrollos más recientes en dos vertientes que
confluyen en el proyecto: la automatización de las pruebas de
penetración mediante herramientas y agentes autónomos, y el uso de
modelos de lenguaje de gran escala para la detección y reparación
automática de código vulnerable.

## Herramientas consolidadas de análisis de seguridad web

**OWASP ZAP y Burp Suite.** Escáneres automatizados que operan como
proxy de interceptación: interceptan el tráfico entre el navegador y
el servidor, recorren la aplicación de forma automática y lanzan
cargas útiles contra cada punto de entrada detectado. Su efectividad
en el descubrimiento de fallos comunes está ampliamente documentada.

Presentan dos limitaciones para el contexto educativo: no ofrecen
componente formativo —reportan el hallazgo sin explicar su causa
dentro del código fuente— y no generan parches, de modo que la
corrección queda íntegramente a cargo del desarrollador.

## Automatización de pruebas de penetración con modelos de lenguaje

**Deng et al. (2024) — PentestGPT.** Marco modular que emplea modelos
de lenguaje para conducir pruebas de penetración de forma
semiautónoma. Los modelos resuelven con solvencia subtareas concretas
—seleccionar el comando adecuado, interpretar la salida de una
herramienta, redactar una carga útil— pero pierden el hilo del
objetivo global en pruebas prolongadas; dividir el trabajo en módulos
de razonamiento, generación y análisis mejoró el desempeño.

*Contribución a este proyecto:* valida la separación entre el motor de
ataques determinista y el módulo de inteligencia artificial. El modelo
no decide la estrategia global; analiza y repara un hallazgo acotado.

**Happe y Cito (2023).** Modelos de lenguaje como asistentes en
pruebas de penetración, en dos niveles: estrategias de alto nivel y
ejecución de tareas de bajo nivel. El modelo encadenó pasos de
escalamiento de privilegios de forma autónoma, pero evidenció riesgos:
ejecución de comandos destructivos y acciones fuera del alcance
autorizado.

*Contribución a este proyecto:* justifica dos decisiones de diseño —el
confinamiento del objetivo a un servidor local propio, y restringir el
papel del modelo a generar texto y código, nunca a ejecutar comandos.

**Xu et al. (2024) — AutoAttacker.** Sistema guiado por modelos de
lenguaje para ataques automáticos posteriores a la intrusión. Los
modelos más capaces completaron de forma autónoma una proporción
considerable de las tareas propuestas, lo que confirma la viabilidad
técnica al tiempo que alerta sobre su potencial de uso indebido.

*Contribución a este proyecto:* fundamenta la arquitectura por módulos
y refuerza la necesidad de un catálogo cerrado de ataques predefinidos
en lugar de generación libre de acciones ofensivas.

## Síntesis del estado del arte

Las tres piezas que integra este proyecto están validadas de forma
independiente. Las herramientas consolidadas confirman que el escaneo
automatizado es técnicamente sólido; Deng et al., Happe y Cito, y Xu
et al. confirman que los modelos de lenguaje participan efectivamente
en tareas de seguridad ofensiva cuando se les acota con una
arquitectura modular; y los trabajos sobre reparación automática
confirman que corregir código vulnerable produce resultados medibles.

Existe, sin embargo, una brecha en la intersección de las tres líneas.
Ninguno de los trabajos revisados integra, dentro de una sola
herramienta de bajo costo, el objetivo vulnerable, el motor de ataque,
el análisis explicativo en español y la aplicación verificable del
parche, orientados a quien está aprendiendo y no a un auditor
profesional. Las herramientas industriales detectan pero no enseñan ni
reparan; los agentes autónomos atacan pero requieren infraestructura
avanzada; los modelos de reparación corrigen pero operan sobre
conjuntos de datos, desligados de un ataque real y observable; y los
entornos vulnerables educativos plantean el reto pero dejan al
estudiante sin retroalimentación técnica.

IACIBERSECURITY se posiciona en esa intersección, articulando los
avances validados en un ciclo cerrado —reconocer, atacar, detectar,
reparar y verificar— con la restricción explícita de operar con
recursos gratuitos sobre el equipo del que ya dispone el estudiante.

## Búsqueda en bases de patentes

**Método.** La búsqueda se realizó el 30 de septiembre de 2026 en
Google Patents, Justia Patents y USPTO, con los términos *automated
vulnerability scanning*, *false positive reduction security*,
*automated patch generation* y *automated remediation vulnerability*.
Queda pendiente la consulta a IMPI, Espacenet y WIPO Patentscope.

**Resultados.** Se localizaron patentes agrupables en dos líneas:

*Reducción de falsos positivos.* US 11,803,646 (2023) procesa
resultados de escaneo para marcar falsos positivos y triar hallazgos;
US 11,568,057 (2023) reduce falsos positivos y duplicados en
resultados de escaneo; US 2022/0100868 A1 (2022) combina juicios de
triaje SAST y DAST para proponer acciones de remediación. Las tres
operan sobre resultados ya producidos por el escaneo.

*Generación automática de parches.* US 8,037,529 (2011) deriva parches
reduciendo las tasas de falsos positivos y negativos; US 2009/0144827
A1 genera parches de datos de forma dinámica; US 10,372,915 B2 (2019)
empareja la vulnerabilidad con un parche conocido y lo aplica;
US 2025/0021663 A1 optimiza la generación y distribución de parches.
Existe además una familia de patentes equivalentes en Japón, China y
Corea (JP 2005038428 A, CN 1577272 A, KR 101231410 B1) sobre detección
y parcheo de archivos vulnerables en red.

**Antecedente relevante.** US 2004/0078384 A1 plantea desde 2004 que
los falsos positivos hacen "prácticamente imposible" determinar el
nivel real de seguridad de una red, lo que sitúa el problema abordado
por este proyecto como reconocido desde hace dos décadas en la propia
literatura de patentes.

**Alcance de esta revisión.** Las observaciones anteriores provienen
de los resúmenes de las fichas consultadas, no de sus reivindicaciones
completas. Una patente puede cubrir en sus *claims* elementos que su
resumen no menciona, por lo que toda afirmación sobre lo que las
patentes localizadas no cubren se limita al alcance de los resúmenes
revisados.

---
---

# 3. Definición de la meta de ingeniería

## Problema técnico

Las herramientas de auditoría automatizada presentan tres limitaciones
técnicas.

**Primera: escanean sin comprobar.** El enfoque habitual consiste en
recorrer el código o la aplicación completa buscando patrones de
vulnerabilidad. En un entorno de producción real el volumen de código
es inmenso, y aunque la herramienta localice un fallo verdadero, una
modificación automática sobre un punto mal identificado puede causar
un daño mayor que la vulnerabilidad original. El riesgo no está en
detectar: está en intervenir sobre un diagnóstico no comprobado.

**Segunda: no distinguen lo real de lo falso.** Los informes entregan
hallazgos ciertos y falsos mezclados, sin un criterio que los separe.
Quien recibe el informe no puede actuar sobre ningún renglón sin
reproducirlo primero a mano, de modo que la verificación no se
resuelve: se traslada a quien menos herramientas tiene para hacerla.

**Tercera: no reatacan.** El ciclo termina en el informe. A partir de
ahí, que la vulnerabilidad esté cerrada es una afirmación de quien
aplicó la corrección, no una medición sobre el objetivo. Nadie vuelve
a lanzar el mismo ataque contra el sistema ya modificado para
comprobar si sigue funcionando.

A lo anterior se añade que ninguna publica su propia tasa de error.
Calcularla exige un objetivo de verdad conocida —saber de antemano qué
vulnerabilidades tiene y, sobre todo, cuáles no tiene— y los sistemas
de terceros que estas herramientas auditan no ofrecen ese dato.

## Criterios de solución

| Criterio | Umbral |
|---|---|
| Tasa de detección sobre objetivos vulnerables | ≥ 80 % |
| Tasa de mitigación tras aplicar la corrección | ≥ 80 % |
| Falsos positivos sobre objetivo corregido | 0 |
| Preservación funcional tras el parche | 100 % |
| Tiempo medio de detección por vector (RNF-05) | < 5 s |
| Tiempo medio de análisis y corrección (RNF-05) | < 20 s |
| Reproducibilidad de las tasas entre corridas | CV < 5 % |

> **[ PENDIENTE — 2 o 3 renglones, con tus palabras ]**
> Explica por qué exiges falsos positivos en cero **junto con** un
> mínimo de detección. La idea es tuya y es de las buenas: medir solo
> lo primero premiaría a un detector ciego, porque no reportando nada
> sacaría cero falsos positivos y una puntuación perfecta siendo
> inútil.

## Restricciones de la solución

| | Restricción |
|---|---|
| RNF-02 | Rechaza cualquier objetivo que no sea el servidor local, impidiendo su uso contra sistemas de terceros |
| RNF-03 | Se degrada de forma controlada ante la ausencia de conexión a internet |
| RNF-08 | Se ejecuta sin privilegios administrativos, en Windows y GNU/Linux |
| RNF-09 | Ningún parche se aplica sin respaldo verificable previo |
| — | Opera exclusivamente con herramientas gratuitas o de código abierto |

---
---

# 4. Justificación

La necesidad de reducir la brecha entre el conocimiento teórico y la
práctica en seguridad web es imperativa. Los estudiantes que
interactúan con sistemas vulnerables y reciben retroalimentación
inmediata de la IA pueden internalizar buenas prácticas de
programación segura de manera más efectiva.

La integración de inteligencia artificial en el ciclo de corrección
representa una innovación que puede acelerar el aprendizaje al
proporcionar explicaciones claras y código corregido automáticamente.
El software automatiza el ciclo de detección, ataque controlado y
autorreparación de vulnerabilidades web para reducir el riesgo de
brechas de seguridad en aplicaciones hospedadas localmente.

**Utilidad metodológica.** La aportación principal del proyecto no es
la herramienta, sino el criterio con que decide qué reportar. El
control negativo —repetir la misma prueba con un valor inofensivo y
descartar el hallazgo si el criterio también se activa— no tiene nada
de específico de la seguridad informática: es el control de un
experimento aplicado a un criterio de software. Responde siempre a la
misma pregunta: ¿el criterio se activó por lo que afirma medir, o se
activa con cualquier cosa?

Ese razonamiento es trasladable a cualquier sistema que deba decidir
si lo que observa pertenece a una categoría, con independencia del
dominio.

Lo mismo ocurre con la construcción de objetivos de verdad conocida.
Todo detector se enfrenta al mismo obstáculo: el mundo real no viene
etiquetado, de modo que no hay con qué calcular la tasa de error.
Construir el objetivo junto con el detector resuelve ese obstáculo,
con dos condiciones igualmente generales: hacen falta los dos modos
—el que contiene lo que se busca y el que no—, porque midiendo solo
sobre el limpio un detector que no reportara nada obtendría una
puntuación perfecta siendo inútil; y el modo limpio debe construirse
como el peor caso, no como uno cómodo.

**Pertinencia formativa.** El sistema incorpora además una explicación
paso a paso de cada vulnerabilidad: muestra el código vulnerable, el
código corregido y la razón del cambio. Esa función orienta el
proyecto a quien está aprendiendo, y no únicamente a un auditor
profesional.

---
---

# 5. Objetivos

## Objetivo general

Desarrollar un sistema automatizado que integre pruebas de penetración
e inteligencia artificial para la detección y reparación de
vulnerabilidades en aplicaciones web construidas con Python y Flask,
con fines de aprendizaje práctico, capaz de ejecutar ataques
controlados sobre un objetivo propio, generar explicaciones técnicas
en español y proponer parches funcionales verificables.

## Objetivos específicos

1. Diseñar e implementar un sistema gestor de contenidos (CMS) con
   vulnerabilidades intencionales que sirva como banco de pruebas
   controlado, con registro, inicio de sesión, publicación de páginas,
   carga de archivos y comentarios.
2. Construir un motor de ataques automatizados en Python capaz de
   ejecutar pruebas de seguridad reales de las doce vulnerabilidades
   del catálogo —inyección SQL, XSS reflejado y almacenado, ejecución
   remota de código por carga de archivos, referencia directa insegura
   a objetos, recorrido de rutas, inyección de comandos, divulgación
   de información, falsificación de petición del lado del servidor,
   inyección de plantillas, redirección abierta y falsificación de
   petición en sitios cruzados— sobre los objetivos de prueba.
3. Integrar una interfaz de programación de inteligencia artificial
   (Groq, modelo Llama 3.3) para analizar el código vulnerable y
   generar explicaciones, categoría OWASP, puntuación CVSS y parches
   automáticos en formato estructurado.
4. Desarrollar un tablero interactivo con Streamlit que permita
   ejecutar los ataques, visualizar los análisis y aplicar los parches
   con respaldo automático del archivo original.
5. Implementar un mecanismo de persistencia que registre para cada
   incidencia el tipo de ataque, la carga útil, el código de
   reparación y el sello de tiempo, garantizando la trazabilidad.
6. Validar la efectividad del sistema mediante pruebas que comparen el
   estado del código y la respuesta del objetivo antes y después de
   aplicar los parches.

---
---

# 6. Diseño y Metodología

## Tipo de investigación

El trabajo adopta un enfoque mixto con predominio del desarrollo
tecnológico, de alcance experimental y con estudio de caso. Es
experimental porque somete al prototipo a pruebas controladas cuyo
resultado se mide de forma objetiva —la vulnerabilidad se explota o no
se explota, se mitiga o no se mitiga— y compara sistemáticamente el
estado del objetivo antes y después de cada intervención. Es estudio
de caso porque documenta el proceso completo de diseño, construcción y
validación de un prototipo único.

## Variables

| Tipo | Variable |
|---|---|
| Independiente | La aplicación o no del parche generado por el sistema |
| Dependiente | Explotabilidad de la vulnerabilidad (cumplimiento del criterio de éxito del ataque) |
| Dependiente | Preservación de la funcionalidad (resultado de la batería funcional) |
| Dependiente | Tiempo de respuesta del ciclo, en segundos |
| De control | Versión del objetivo, carga útil, modelo de lenguaje y temperatura |

## Componentes del sistema

| Componente | Función |
|---|---|
| Objetivos vulnerables | Dos aplicaciones web con 12 vulnerabilidades documentadas del OWASP Top 10 |
| Catálogo | Fuente única: nombre, severidad, CVSS, OWASP, CWE, endpoint y corrección |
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

## Materiales y recursos

| Capa | Tecnología |
|---|---|
| Lenguaje | Python 3.13 |
| Objetivos vulnerables | Flask + SQLite |
| Motor de ataque y reconocimiento | Requests, dnspython, cryptography, BeautifulSoup |
| Modelo de lenguaje | Llama 3.3 / GPT-OSS, vía la API de Groq |
| Interfaz | Streamlit |
| Pruebas | pytest — 832 pruebas automatizadas |

**Recursos materiales.** Dos equipos de cómputo personales de 64 bits,
8 GB de memoria, sistema operativo Windows; conexión a internet
doméstica; y el aula de cómputo del plantel para las sesiones de
prueba.

**Recursos financieros.** El proyecto no requirió inversión monetaria
directa, lo que constituye en sí mismo uno de sus resultados, dado que
la justificación económica es parte del planteamiento.

## Metodología de desarrollo

Se aplicó una metodología ágil de tipo Scrum adaptada al tamaño del
equipo, con ciclos de trabajo de dos semanas. Al inicio de cada ciclo
se seleccionaban los elementos de la lista de pendientes derivados de
los requerimientos funcionales; al cierre se realizaba una revisión
con el asesor y se ajustaba la lista.

Resultó adecuada por dos razones: el equipo es pequeño y trabaja en el
mismo espacio, lo que hace innecesarios los mecanismos formales de
coordinación; y la naturaleza exploratoria del componente de
inteligencia artificial obligaba a revisar las decisiones de diseño
con frecuencia, dado que el comportamiento del modelo solo puede
conocerse experimentando con él.

*Figura 1. Diagrama del ciclo: detectar → corroborar → corregir →
verificar.*

> **[ PENDIENTE — Figura 2 ]**
> El apartado pide imágenes, fotografías, dibujos o diagramas. Sube
> una captura del panel de control —la pestaña de ataques, o la del
> informe de reconocimiento con hallazgos visibles— y ponle pie:
> *Figura 2. Panel de control durante una corrida.*

---
---

# 7. Ejecución y construcción

## Procedimiento de prueba

Para cada escenario del catálogo se siguió un procedimiento idéntico
de siete etapas:

1. Restauración del objetivo a su estado vulnerable inicial.
2. Verificación de que el objetivo responde correctamente en operación
   normal.
3. Ejecución del ataque y registro del resultado previo.
4. Solicitud del análisis al módulo de inteligencia artificial y
   registro de la respuesta.
5. Aplicación del parche con respaldo previo.
6. Ejecución de la batería funcional para comprobar que la aplicación
   conserva su comportamiento.
7. Reejecución del mismo ataque para determinar la mitigación.

Cada escenario se repitió en tres ocasiones independientes, con el fin
de contrastar el no determinismo del modelo de lenguaje.

## Instrumentos de recolección de datos

Tres instrumentos: la tabla de auditoría de la base de datos, que
registra automáticamente cada incidencia con su sello de tiempo; un
script de pruebas automatizadas que ejecuta las vulnerabilidades del
catálogo en secuencia y produce una matriz de resultados; y una guía
de observación aplicada durante las sesiones de uso con estudiantes.

## Condiciones de prueba

| Escenario | Qué mide |
|---|---|
| Objetivos del laboratorio (CMS y tienda) | El ciclo completo, con verdad conocida |
| Objetivo de control en dos modos (limpio / expuesto) | Falsos positivos y falsos negativos del reconocimiento |
| Cuatro zonas DNS inyectadas (limpia, expuesta, rota, caduca) | Reconocimiento de dominio, sin tráfico de red |
| OWASP PyGoat — aplicación de autoría independiente | Comportamiento contra código que no escribimos |

> **[ PENDIENTE — un párrafo, con tus palabras ]**
> El anexo pide "las diferentes condiciones en las cuales se probó el
> prototipo". La tabla las lista; falta que expliques **por qué hacen
> falta las cuatro**: cada una responde una pregunta que las otras no
> pueden. Las tres primeras miden contra objetivos propios; la de
> PyGoat es la única que mide contra código ajeno, y es la que
> destapó los seis defectos que las otras tres no veían.
>
> **Antes de escribirlo, corrige esto, que es lo más importante de
> todo el documento.** El modo limpio y el modo expuesto son **dos
> modos del mismo objetivo local** (`tests/fixtures/control_target.py`).
> **Ninguno de los dos sale a internet.** Si el texto dice que se
> atacan sitios externos reales, contradice tu propio RNF-02 —que
> presumes en el apartado 3— y abre la peor pregunta posible en la
> defensa.

## Habilidades de ingeniería obtenidas

**Lo que creía al empezar.** Partía de la idea de que vulnerar un
sistema era algo muy complicado, reservado a especialistas. Esa idea
se sostenía en dos cosas: la imagen que dan las películas —alguien
tecleando a gran velocidad frente a una pantalla indescifrable— y,
sobre todo, la propia formación: en clase se enseña a construir, nunca
a romper. El objetivo siempre es que el programa funcione, y quien lo
prueba es el mismo que lo escribió, así que nunca se ve el otro lado.
Lo que no se ve parece difícil.

**El momento en que cambió.** Al probar el primer ataque contra mi
propio gestor de contenidos, escribí una inyección SQL elemental en el
campo de la contraseña y entré sin credenciales, al primer intento. La
reacción inmediata fue de incredulidad: doce caracteres en un
formulario que yo mismo había escrito la semana anterior y que daba
por correcto. No fue un descuido puntual, sino la forma normal en que
sé programar, y así de accesible resultó romperla.

**Cómo cambió mi forma de programar.** Hoy, cada vez que escribo algo
que recibe datos, la primera pregunta que me hago es de dónde viene
ese dato y quién lo escribió. Antes daba por hecho que en un campo
"usuario" vendría un usuario. En la práctica eso significa consultas
parametrizadas en lugar de concatenación, escapar lo que se envía a la
pantalla, validar la entrada con una expresión regular en vez de
confiar en ella, y no incorporar datos del usuario a una ruta de
archivo sin depurarlos.

Lo que no esperaba es que esa misma pregunta —quién escribió ese dato—
resultara ser la que después permitió resolver los falsos positivos.
Sirve en los dos sentidos: al programar, para no confiar en lo que
entra; al auditar, para no concluir a partir de lo que sale.

**La parte que más me costó.** Conseguir que el sistema distinguiera
si dos respuestas del servidor correspondían a la misma página de
error o a páginas distintas. Sin esa distinción el descubrimiento de
rutas no tiene valor: si no se puede separar la página de "no
encontrado" de una página real, cualquier ruta parece existir.

feroxbuster, una herramienta ampliamente utilizada, resuelve este
problema con simhash y un umbral de distancia de 3 sobre 64 bits. Lo
implementé tal cual y no funcionó, y no falló de forma evidente:
producía resultados aparentemente razonables hasta que se revisaban
uno por uno. Al estar empleando el criterio de una herramienta que sí
funciona, asumí que el error era mío y dediqué un tiempo considerable
a releer mi propio código buscando un fallo que no estaba ahí.

**Cómo lo resolví.** Dejé de buscar el error y medí. Tomé dos páginas
de error idénticas salvo por la ruta solicitada —que por lógica
deberían arrojar una distancia próxima a cero— y el resultado fue 8,
casi el triple del umbral. Con ese dato la explicación apareció sola:
simhash está diseñado para documentos extensos, donde una modificación
pequeña altera pocos bits del resumen. Una página de error no es un
documento extenso, y la ruta solicitada constituye una fracción
significativa de su contenido, de modo que cambiarla altera muchos
bits. No era un error de implementación: era un umbral correcto para
un contexto distinto.

Lo sustituí por dos pasos: normalizar primero el texto variable —la
ruta probada, los números largos, los valores hexadecimales— y
comparar después mediante similitud de Jaccard, que es estable ante
cualquier longitud de documento.

De ahí aprendí que un umbral publicado por una herramienta reconocida
es válido para su contexto, no para todos; y que cuando algo no
funciona y no se sabe por qué, medir el caso concreto da la respuesta
antes que volver a leer el código.

**Habilidades obtenidas**, con evidencia verificable en el
repositorio:

| Habilidad | Evidencia |
|---|---|
| Escribir código legible y mantenible | 170 módulos; el catálogo como fuente única, de modo que agregar una vulnerabilidad se hace en un solo lugar |
| Probar el propio código con rigor | 832 pruebas automatizadas, incluidas las que levantan el objetivo, le aplican los 12 parches y comprueban que los ataques ya no funcionan |
| Medir en lugar de suponer | Tres arneses ejecutables por línea de órdenes que reproducen las matrices reportadas |
| Leer documentación normativa en inglés | RFC 7208, 7505, 8446, 8460 y 8461; guía WSTG de OWASP; fichas de MITRE ATT&CK, CAPEC y D3FEND |
| Usar control de versiones con disciplina | 42 revisiones fechadas, cada una con su motivo; la bitácora se derivó del historial |
| Depurar un fallo de causa desconocida | El caso de simhash, y el de una recursión que mantenía las 832 pruebas en verde con la batería completa inoperante |
| Diseñar en módulos independientes | Motor, reconocimiento, verificación, remediación y panel separados; los módulos añadidos no alteran el ciclo de los 12 vectores |
| Reconocer un resultado propio erróneo | 255 falsos positivos identificados en mi propio sistema, con su causa y su medición |

**Sobre los recursos empleados.** Todo el desarrollo se realizó sobre
un equipo portátil con procesador Intel i3 y herramientas gratuitas.
Eso forma parte del resultado: el trabajo no dependió de
infraestructura costosa, sino de método y constancia.

---
---

# 8. Resultados

**Tabla 1. Ciclo completo — 72 escenarios**
*(2 objetivos × 12 vectores × 3 repeticiones)*

| Indicador | Meta | Resultado | ¿Cumple? |
|---|---|---|---|
| Tasa de detección | ≥ 80 % | 100 % (72 de 72) | Sí |
| Tasa de mitigación tras el parche | ≥ 80 % | 100 % (72 de 72) | Sí |
| Preservación funcional | 100 % | 100 % | Sí |
| Falsos positivos sobre objetivo corregido | 0 | 0 | Sí |
| Tiempo medio de detección (RNF-05) | < 5 s | 0.65 s | Sí |
| Tiempo medio de análisis (RNF-05) | < 20 s | 24.74 s | **No** |

**Tabla 2. Matrices de confusión**

| Escenario | VP | FP | FN | VN | Precisión | Sensibilidad |
|---|---|---|---|---|---|---|
| Ciclo completo (laboratorio) | 72 | 0 | 0 | 72 | 1.000 | 1.000 |
| Reconocimiento de rutas | 22 | 0 | 0 | 129 | 1.000 | 1.000 |
| Análisis de dominio | 48 | 0 | 0 | 506 | 1.000 | 1.000 |

**Tabla 3. Origen de las correcciones aplicadas**

| Origen | Proporción |
|---|---|
| Generada por el modelo de lenguaje | 98.6 % (71 de 72) |
| Catálogo local de respaldo | 1.4 % |

**Tabla 4. Medición contra código de autoría independiente (OWASP PyGoat)**

| Indicador | Resultado |
|---|---|
| Páginas / parámetros / peticiones | 60 / 2 760 / 11 125 |
| Hallazgos | 3 |
| Confirmados por control negativo | 2 |
| Refutados | 1 |
| Falsos positivos | 0 |

**Tabla 5. Falsos positivos corregidos durante el desarrollo**

| Módulo | Antes | Después | Eliminados |
|---|---|---|---|
| Descubrimiento de rutas | 94 | 0 | 94 |
| Auditoría genérica | 81 | 6 | 75 |
| Subdominios | 82 | 3 | 79 |
| Reconocimiento externo | 7 | 0 | 7 |
| | | **Total** | **255** |

**Tabla 6. Alcance del desarrollo**

| Indicador | Valor |
|---|---|
| Líneas de código | 30 283 |
| Módulos | 170 |
| Pruebas automatizadas | 832 (en 46 archivos) |
| Revisiones con control de versiones | 42 |
| Periodo de desarrollo | 29 mayo – 22 septiembre 2026 |
| Cobertura MITRE ATT&CK | 9 de 11 técnicas aplicables (81.8 %) |

Los informes de respaldo de cada tabla están en la carpeta `reports/`,
con marca de tiempo y reproducibles por línea de órdenes.

## Interpretación

**Sobre los falsos positivos.** Un falso positivo es una afirmación
sin respaldo: altera las cifras del informe y hace que el resto de los
hallazgos pierdan valor, porque quien lo recibe no puede distinguir
cuáles son ciertos. Para resolverlo, el sistema incorpora un módulo
que —antes de reportar— intenta explotar la vulnerabilidad y exige
obtener del objetivo un dato que el propio ataque no contenía. Un
hallazgo que no supera esa comprobación no entra al informe.

El efecto práctico es un cambio en quién realiza la verificación.
Antes, el informe trasladaba ese trabajo a su destinatario, que debía
reproducir cada hallazgo a mano. Ahora cada hallazgo llega con su
control negativo, su reproducibilidad y su veredicto, y puede
priorizarse y corregirse directamente.

Conviene precisar el alcance: el cero se midió sobre escenarios de
verdad conocida construidos para el proyecto. Es una medición, no una
garantía aplicable a cualquier sistema.

**Sobre el tiempo de análisis.** El criterio de 20 segundos no se
cumplió: la medición arrojó 24.74 segundos. La causa está identificada
y es externa al diseño: el modelo de lenguaje se consume a través de
una cuenta gratuita con límite de tokens por minuto, y el sistema
espera deliberadamente antes de cada petición para no excederlo. Esa
espera, y no el cómputo, es la que domina el tiempo medido. La prueba
es que el tiempo de detección, que no realiza llamadas externas, fue
de 0.65 segundos frente a un umbral de 5, en la misma corrida y el
mismo equipo.

Ya se aplicó una optimización con efecto medido: enviar al modelo
únicamente el bloque vulnerable en lugar del archivo completo redujo
el consumo de 6 190 a 365 tokens, un 95 % menos. Lo que resta depende
de la cuota contratada, no del diseño.

Se reporta porque el umbral se fijó antes de medir. Un criterio que
solo se informa cuando se cumple deja de ser un criterio. Todo este
apartado se sostiene sobre cifras medidas por el propio autor en un
sistema construido por él; omitir la única que no se alcanzó restaría
credibilidad a las demás.

**Sobre los 255 falsos positivos corregidos.** Se reportan porque
constituyen un resultado, no un defecto del trabajo. Son la evidencia
directa de que el problema que el proyecto aborda existe —medido en
código propio, con su causa identificada y su cifra antes y después— y
son lo que da significado al cero final: un cero sin historia no
permite distinguir entre una medición rigurosa y un escenario cómodo.
Además, cada uno de ellos dejó una prueba automatizada que impide que
el criterio correspondiente vuelva a relajarse.

> **[ PENDIENTE — cierre de la interpretación, con tus palabras ]**
> Falta el párrafo que amarra las seis tablas: **qué demostraste y qué
> no**. Lo más defendible que puedes decir ahí es que el ciclo
> completo se cumple sobre objetivos de verdad conocida, que el único
> umbral incumplido tiene causa externa identificada, y que la
> medición contra código ajeno todavía no tiene cifra de recall.

## Comparación documentada con lo existente

**El paso que distingue al sistema** es la verificación del cierre, y
no por ser el más complejo, sino porque es el único cuyo resultado no
depende de un criterio propio: se relanza el mismo ataque sobre el
objetivo ya modificado y o funciona o no funciona. Además es el único
que no puede darse sin haber dado los tres anteriores. ZAP y Burp
pueden volver a escanear, pero no generaron la corrección, de modo que
no pueden verificar el cierre de un cambio que no realizaron.

**Sobre la intervención humana.** El sistema puede ejecutar el ciclo
completo de forma automática, pero está diseñado para que cada parche
pueda revisarse y aplicarse individualmente. En un entorno de
producción, por bien construido que esté el mecanismo de sustitución
de código, la práctica correcta es que una persona revise el cambio
antes de aplicarlo. A ello se suma el respaldo automático previo a
cada modificación (RNF-09), que permite revertir cualquier
intervención.

**En qué son superiores las herramientas consolidadas.** La
comparación debe reconocer sus ventajas:

| Aspecto | ZAP / Burp | IACIBERSECURITY |
|---|---|---|
| Cobertura | Cientos de clases de vulnerabilidad sobre decenas de tecnologías | 12 vectores sobre endpoints concretos |
| Recorrido | El rastreador ejecuta JavaScript | Solo sigue enlaces `<a href>` |
| Autenticación | Gestionan sesiones y flujos de acceso | Requiere una sesión ya autenticada |
| Protocolos | WebSocket, GraphQL, HTTP/2, APIs con esquema | HTTP con formularios y parámetros |
| Escala | Diseñadas para sitios extensos | 11 125 peticiones para auditar 60 páginas |
| Madurez | Años de uso en producción, comunidad y extensiones | Prototipo medido por su autor |

El proyecto no compite en cobertura ni pretende hacerlo. Lo que aporta
es lo que ocurre con cada hallazgo **después** de encontrarlo.

> **[ PENDIENTE — cierre de la comparación, con tus palabras ]**
> Dos o tres renglones diciendo **dónde te colocas** después de
> reconocer esas ventajas. Es la frase que el evaluador va a citar,
> así que tiene que ser tuya.

---
---

# 9. Conclusiones

## Impacto

> **[ PENDIENTE — primer párrafo, con tus palabras ]**
> El anexo pide declarar el área de impacto: ciencia, salud,
> sociedad, economía o ambiente. **Tienes que elegir una y
> justificarla**, y esa elección va también en el registro. Las dos
> que te encajan son **economía** (pymes que no pueden pagar una
> auditoría) y **sociedad** (datos de clientes expuestos). Elige la
> que vayas a defender y escribe por qué.

**A quién beneficia.** A las organizaciones que operan un sitio web y
no disponen de medios para auditarlo: comercios con tienda en línea,
despachos y pequeñas empresas que procesan pagos o datos de clientes.
Para ellas, la alternativa actual es un informe automatizado que no
pueden interpretar, o ninguna auditoría. El sistema permite comprobar
que los ataques más frecuentes no funcionan sobre su sitio, y
corregirlos cuando sí funcionan.

Beneficia también a quien desarrolla software por su cuenta y no tiene
con qué revisar su propio código antes de publicarlo; y, por la vía
metodológica, a cualquiera que construya un detector —del tipo que
sea— y necesite saber si está midiendo lo que afirma medir.

## Aprendizaje obtenido

**El principal: no confiar en los números propios sin evidencia que
los respalde.** Las tres matrices de confusión del proyecto arrojan
precisión y sensibilidad de 1.000, y no están infladas: los datos son
reales, los arneses son reproducibles y el objetivo de control está
construido como el peor caso. Y aun así no detectaban seis defectos
del sistema, que aparecieron en la primera medición contra una
aplicación de autoría independiente.

El error no estaba en cómo se midió, sino en contra qué. Un arnés
construido sobre objetivos propios mide lo que esos objetivos tienen,
y esos objetivos se escribieron —sin advertirlo— tal como la
herramienta esperaba encontrarlos. De ahí se desprende que un
resultado perfecto debe generar desconfianza antes que satisfacción:
tres escenarios con idéntica puntuación máxima eran señal de que los
tres se parecían demasiado entre sí.

**El segundo tiene que ver con el propio proceso de trabajo.** Es
posible involucrarse mucho con un proyecto; lo que ese involucramiento
no debe implicar es defender la idea original cuando los datos piden
cambiarla. Buena parte de lo que hoy funciona es resultado de haber
modificado decisiones que en su momento parecían correctas: el umbral
de similitud, el conteo de subdominios, el orden entre corroboración y
barrido, el alcance del objetivo de control.

## Trabajo pendiente

> **[ PENDIENTE — una o dos frases de entrada, con tus palabras ]**
> Di por qué publicas los límites en vez de omitirlos. Después va la
> lista tal cual.

- **La tasa de recall contra código ajeno sigue sin medirse.** Contra
  PyGoat se obtuvieron 2 hallazgos confirmados y 0 falsos positivos,
  pero la aplicación expone más laboratorios de los que se
  encontraron, y uno de los hallazgos quedó refutado sin determinar si
  se trata de un falso negativo.
- El recorrido no ejecuta JavaScript, por lo que la superficie
  accesible únicamente mediante navegación dinámica queda sin
  auditar.
- El sistema no inicia sesión por sí mismo: requiere que se le
  proporcione una sesión ya autenticada.
- El tiempo de análisis depende de la cuota del servicio de modelo
  empleado y debe volver a medirse con otra configuración.
- Los criterios de TLS que exigen sondear suite por suite quedaron
  fuera de alcance de forma deliberada.
- La consulta a IMPI, Espacenet y WIPO Patentscope.

---
---

# 10. Referencias bibliográficas

> La plataforma pide **al menos 5 fuentes actuales, pertinentes y en
> APA**. La lista de abajo cumple de sobra. Si el Anexo 2 exige además
> que **5 sean arbitradas**, ahí vas corto: tienes 2 confirmadas
> (Deng et al.; Happe y Cito). Xu et al. es **preprint de arXiv y no
> cuenta como arbitrada** salvo que localices su versión publicada en
> congreso o revista.

## Artículos arbitrados

Deng, G., Liu, Y., Mayoral-Vilches, V., Liu, P., Li, Y., Xu, Y.,
Zhang, T., Liu, Y., Pinzger, M., & Rass, S. (2024). PentestGPT:
Evaluating and harnessing large language models for automated
penetration testing. En *Proceedings of the 33rd USENIX Security
Symposium*. USENIX Association.

Happe, A., & Cito, J. (2023). Getting pwn'd by AI: Penetration testing
with large language models. En *Proceedings of the 31st ACM Joint
European Software Engineering Conference and Symposium on the
Foundations of Software Engineering (ESEC/FSE '23)* (pp. 2082–2086).
ACM. https://doi.org/10.1145/3611643.3613083

Xu, J., Stokes, J. W., McDonald, G., Bai, X., Marshall, D., Wang, S.,
Swaminathan, A., & Li, Z. (2024). *AutoAttacker: A large language
model guided system to implement automatic cyber-attacks* [Preprint].
arXiv.

## Marcos de referencia y normas

FIRST.org. (2019). *Common Vulnerability Scoring System version 3.1:
Specification document*.
https://www.first.org/cvss/v3-1/specification-document

MITRE Corporation. (2026). *ATT&CK Enterprise Matrix*.
https://attack.mitre.org/

MITRE Corporation. (2026). *Common Attack Pattern Enumeration and
Classification (CAPEC)*. https://capec.mitre.org/

MITRE Corporation. (2026). *Common Weakness Enumeration (CWE)*.
https://cwe.mitre.org/

MITRE Corporation. (2026). *D3FEND: A knowledge graph of cybersecurity
countermeasures*. https://d3fend.mitre.org/

OWASP Foundation. (2021). *OWASP Top 10 — 2021: The ten most critical
web application security risks*. https://owasp.org/Top10/

OWASP Foundation. (2020). *Web Security Testing Guide* (v4.2).
https://owasp.org/www-project-web-security-testing-guide/

SigmaHQ. (2026). *Sigma: Generic signature format for SIEM systems*
[Software]. GitHub. https://github.com/SigmaHQ/sigma

World Wide Web Consortium. (2026). *Content Security Policy Level 3*.
https://www.w3.org/TR/CSP3/

## Especificaciones técnicas (IETF)

Blanchet, M. (2015). *Finding the authoritative Registration Data
Access Protocol (RDAP) service* (RFC 7484). Internet Engineering Task
Force. https://doi.org/10.17487/RFC7484

Eastlake, D., & Panitz, A. (1999). *Reserved top level DNS names*
(RFC 2606). Internet Engineering Task Force.
https://doi.org/10.17487/RFC2606

Kitterman, S. (2014). *Sender Policy Framework (SPF) for authorizing
use of domains in email, version 1* (RFC 7208). Internet Engineering
Task Force. https://doi.org/10.17487/RFC7208

Levine, J., & Delany, M. (2014). *A "Null MX" no service resource
record for domains that accept no mail* (RFC 7505). Internet
Engineering Task Force. https://doi.org/10.17487/RFC7505

Margolis, D., Brotman, A., Ramakrishnan, B., Jones, J., & Risher, M.
(2018). *SMTP TLS reporting* (RFC 8460). Internet Engineering Task
Force. https://doi.org/10.17487/RFC8460

Margolis, D., Risher, M., Ramakrishnan, B., Brotman, A., & Jones, J.
(2018). *SMTP MTA Strict Transport Security (MTA-STS)* (RFC 8461).
Internet Engineering Task Force. https://doi.org/10.17487/RFC8461

Moriarty, K., & Farrell, S. (2021). *Deprecating TLS 1.0 and TLS 1.1*
(RFC 8996). Internet Engineering Task Force.
https://doi.org/10.17487/RFC8996

Popov, A. (2015). *Prohibiting RC4 cipher suites* (RFC 7465). Internet
Engineering Task Force. https://doi.org/10.17487/RFC7465

Rescorla, E. (2018). *The Transport Layer Security (TLS) protocol
version 1.3* (RFC 8446). Internet Engineering Task Force.
https://doi.org/10.17487/RFC8446

## Herramientas cuyos criterios se estudiaron

Diquet, A. (2026). *SSLyze: Fast and powerful SSL/TLS scanning
library* [Software]. GitHub. https://github.com/nabla-c0d3/sslyze

Hoikkala, J. (2026). *ffuf: Fast web fuzzer written in Go* [Software].
GitHub. https://github.com/ffuf/ffuf

Overflow, E. (2026). *Can I take over XYZ? A list of services and how
to claim (sub)domains with dangling DNS records* [Software]. GitHub.
https://github.com/EdOverflow/can-i-take-over-xyz

ProjectDiscovery. (2026). *Nuclei: Fast and customisable vulnerability
scanner based on simple YAML based DSL* [Software]. GitHub.
https://github.com/projectdiscovery/nuclei

Risher, B. (2026). *feroxbuster: A fast, simple, recursive content
discovery tool* [Software]. GitHub.
https://github.com/epi052/feroxbuster

Wetter, D. (2026). *testssl.sh: Testing TLS/SSL encryption*
[Software]. GitHub. https://github.com/drwetter/testssl.sh

---
---

# Apéndice — cómo re-medir antes de enviar

Si tocas el código entre hoy y el envío, vuelve a correr estos tres y
actualiza la Tabla 2. Cada uno deja su informe fechado en `reports/`.

```bash
python -m lab.recon_validation
```

```bash
python -m lab.domain_validation
```

```bash
python -m lab.validation --reps 3
```

El tercero necesita la clave de la API de Groq cargada y tarda unos
80 segundos; no lo corras al mismo tiempo que `pytest`, porque los dos
modifican el mismo `app.py`.
