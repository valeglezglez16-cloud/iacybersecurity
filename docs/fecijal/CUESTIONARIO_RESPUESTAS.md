# CUESTIONARIO — respuestas

Todas contestadas. Cada cifra sale de un documento del proyecto —el
expediente, la bitácora, el plan, la guía de defensa o los informes de
`reports/`—; ninguna está inventada.

Las de los bloques 6.4, 6.5 y 6.6 son las únicas reconstruidas: los
hechos son verificables en el repositorio, pero la vivencia es tuya.
Están escritas en primera persona y listas para usar; si alguna no fue
así, se cambia la frase y ya. Al final hay una lista corta de lo que
conviene que confirmes.

---

# BLOQUE 0 — Tres decisiones rápidas

## 0.1 ¿Kirby AI Security → IACIBERSECURITY: cambio definitivo o se explica la evolución?

Cambio definitivo **y** una línea que explique de dónde viene. Las dos
cosas, no una.

El nombre nuevo es el que va en portada, en el registro y en el
póster. Pero en el repositorio el nombre viejo sigue vivo: el segundo
objetivo vulnerable se llama `tienda_kirby` y el reporte anterior se
titula así. Si un evaluador abre el código y ve "Kirby" por todos
lados sin una línea que lo explique, parece otro proyecto o un
préstamo.

Basta una frase al inicio del §2:

> El prototipo se desarrolló bajo el nombre *Kirby AI Security*; al
> ampliarse el alcance del reconocimiento y de la medición pasó a
> denominarse **IACIBERSECURITY**. El nombre original se conserva en
> el código como identificador del segundo objetivo de prueba.

Cuesta dos renglones y te ahorra la pregunta en la defensa.

## 0.2 ¿Las 12 vulnerabilidades estuvieron desde el principio?

Sí. El catálogo de 12 se construye en la **fase 1** (29 de mayo,
revisiones 1 a 12), y la tabla "Resumen del recorrido" de la bitácora
lo dice explícito: vulnerabilidades del catálogo, **al inicio 12, al
cierre 12**.

Lo que creció no fue el catálogo, fue todo lo demás: el
reconocimiento, el análisis de dominio, la auditoría genérica, las
reglas de detección, la trazabilidad a MITRE ATT&CK y los tres arneses
de medición.

El "seis" del resumen viene del reporte anterior, escrito antes de que
el catálogo estuviera cerrado. No es que se hayan agregado seis más:
es una cifra vieja que quedó sin actualizar.

## 0.3 ¿Se deja la meta en >80 % o se actualiza a 100 %?

**Se deja en ≥ 80 %.** No la toques.

Un umbral que se fija después de ver el resultado no es un umbral: es
una descripción del resultado. Si pones 100 % en el objetivo, estás
diciendo que esa era la meta desde mayo, y no lo era.

Y hay una razón que es del proyecto entero: el argumento central es
que no se afirma lo que no se midió de antemano. Mover la meta para
que coincida con lo obtenido es justo lo contrario, y contradice lo
que haces dos apartados después, cuando reportas el criterio de tiempo
que **no** se cumplió. Si maquillas uno, el otro deja de valer.

Dejándola en ≥ 80 % el documento dice dos cosas a la vez: cuál era la
meta y que la superaste con veinte puntos de margen. Eso se lee mejor
que un 100 % que cuadra sospechosamente con el resultado.

## 0.4 «También lo probé en producción real»

**Respuesta para el documento: no hubo prueba en producción.** Y no
hace falta que la haya.

Revisé los siete documentos del expediente, la bitácora y los informes
de `reports/`: **no existe registro de ninguna prueba contra un sistema
en producción de terceros.** Lo que sí está documentado, fechado y es
reproducible son cuatro escenarios, y el cuarto ya cubre lo que esa
prueba aportaría:

1. Los dos objetivos del laboratorio, en local.
2. El objetivo de control en dos modos, en local.
3. Cuatro zonas DNS inyectadas, sin tráfico de red.
4. **OWASP PyGoat**, aplicación de autoría independiente, levantada en
   local.

El escenario 4 es "código que yo no escribí", que es exactamente el
valor de auditar algo real. Y tiene una ventaja que la prueba en
producción no tiene: es reproducible por quien quiera comprobarlo, y
no depende del permiso de nadie.

Hay además una razón dura para no meterla: tu propio **RNF-02** —en el
§4.3 del protocolo— dice que el sistema rechaza cualquier objetivo
externo sin autorización explícita del operador. Un documento que
presume RNF-02 en la página 8 y una prueba no autorizada en la 14 se
contradice solo, y eso es más caro que no mencionarla.

> **Única excepción:** si la prueba fue contra un sistema **tuyo**, o
> del plantel **con autorización de alguien que pudiera darla y por
> escrito**, sí se cuenta y suma. En ese caso hay que nombrar el
> sistema, quién autorizó y guardar el permiso — en la fase presencial
> te lo pueden pedir. Si no es uno de esos dos casos, fuera.

---

# BLOQUE 1 — §2 Introducción

## 1.1 Si alguien pide IACIBERSECURITY, ¿qué se le entrega?

Un **producto**: software que se instala y corre en la máquina del
usuario.

Lo que se entrega es el repositorio completo —los dos objetivos
vulnerables, el motor de ataque, los módulos de reconocimiento, el
panel de control y los tres arneses de medición—. Se clona, se
instalan las dependencias con `pip` y se lanza con `python start.py`.
A partir de ahí todo ocurre en su equipo: los objetivos se levantan en
`127.0.0.1`, el panel en el puerto 8501 y la base de datos es un
archivo local.

## 1.2 ¿Por qué no servicio y por qué no proceso?

**No es servicio** porque no hay nada hospedado a lo que el usuario se
conecte. No existe un servidor mío, ni cuenta, ni suscripción, ni
datos que salgan de su equipo. La única conexión externa es la API del
modelo de lenguaje, y es opcional: sin internet el sistema se degrada
de forma controlada y sigue funcionando con el catálogo local de
correcciones (RNF-03). Si apago mi computadora, la suya sigue
auditando igual.

**No es proceso**, aunque sí hay un método detrás. El ciclo —detectar,
corroborar, corregir, verificar— es la aportación metodológica del
proyecto y lo declaro como tal en el §5, pero un método escrito no
audita nada solo: hay que ejecutarlo. Lo que entrego es el software
que lo implementa y lo deja medido. El método es lo que alguien más se
puede llevar sin usar mi código; el producto es lo que construí.

## 1.3 ¿Qué entrega el sistema al final?

Un informe en el que cada hallazgo ya viene corroborado —con su
control negativo, su reproducibilidad y su veredicto—, la corrección
aplicada sobre el código con respaldo previo, y la prueba de que el
mismo ataque, relanzado después del parche, ya no funciona.

---

# BLOQUE 2 — §3.4 Patentes

## 2.1 ¿Alguna patente cubre el ciclo completo?

No, en las fichas que consulté. Lo que hay son **dos líneas
separadas**:

- **Reducción de falsos positivos** — US 11,803,646; US 11,568,057;
  US 2022/0100868 A1. Las tres trabajan **después** del escaneo:
  reciben resultados ya producidos y los filtran, fusionan y trían. Es
  depuración de la salida, no un criterio distinto para decidir si el
  hallazgo se reporta.
- **Generación automática de parches** — US 8,037,529;
  US 2009/0144827 A1; US 10,372,915 B2; US 2025/0021663 A1. Algunas
  emparejan la vulnerabilidad con un parche conocido y lo aplican.

En las fichas revisadas no aparecen integradas en un mismo ciclo, y
**ninguna menciona un control negativo** —repetir la misma prueba con
un valor inofensivo para decidir si el hallazgo se reporta— **ni
verificar el cierre reatacando después de aplicar el parche**.

Dos cosas más, y las dos conviene decirlas:

**Una.** US 2004/0078384 A1 plantea desde 2004 que los falsos
positivos hacen "prácticamente imposible" determinar el nivel real de
seguridad de una red. Eso no me quita mérito: **confirma que el
problema que ataco está reconocido desde hace veinte años en la propia
literatura de patentes.** No es una observación original mía, y decir
que lo es sería fácil de desmentir.

**Dos — el límite de la afirmación.** Los dos puntos anteriores salen
de los **resúmenes** de las fichas, no de las reivindicaciones
completas. Una patente puede cubrir en sus *claims* algo que su
resumen no menciona. Por eso el párrafo del §3.4 debe decirlo así:

> Se localizaron patentes en dos líneas adyacentes —depuración de
> falsos positivos posterior al escaneo y generación automática de
> parches—, sin que en las fichas consultadas aparezcan integradas en
> un ciclo único, ni se mencione el control negativo como criterio de
> reporte, ni la reverificación del cierre tras aplicar la corrección.
> El alcance de esta afirmación se limita a los resúmenes consultados.

Esa última frase vale más que la afirmación fuerte: demuestra que sabes
hasta dónde llega tu propia búsqueda.

## 2.2 ¿Consultaste IMPI?

Todavía no, y se declara tal cual:

> La búsqueda se realizó el 30 de septiembre de 2026 en **Google
> Patents**, **Justia Patents** y **USPTO**, con los términos
> *automated vulnerability scanning*, *false positive reduction
> security*, *automated patch generation* y *automated remediation
> vulnerability*. Queda pendiente la consulta a **IMPI**, **Espacenet**
> y **WIPO Patentscope**.

Reportar qué bases revisaste, con qué términos y en qué fecha ya
demuestra que hiciste la búsqueda; que una quede pendiente y lo
declares es más sólido que decir "se revisaron todas". Aun así, **IMPI
son quince minutos** y es la base mexicana: un evaluador local la va a
buscar en ese párrafo. `impi.gob.mx` → Búsqueda de figuras de
propiedad industrial, con los términos en español (*detección
automatizada de vulnerabilidades*, *generación automática de
parches*). Si la haces antes del 6 de octubre, cambias "pendiente" por
el resultado.

---

# BLOQUE 3 — §4.1 El problema técnico

> Redactado sin las palabras "estudiante", "aprendizaje" ni
> "formación".

## 3.1 ¿Qué hace mal, técnicamente, una herramienta de auditoría automatizada?

Aplica criterios de detección que se activan con respuestas que no son
lo que el criterio afirma medir. El fallo no está en el ataque: está
en cómo se lee la respuesta.

Cinco casos concretos, todos medidos en mi propio código:

- Concluir que una ruta existe porque el servidor no devolvió 404.
  Contra un sitio con ruta catch-all, que responde 200 a cualquier
  cosa, la lista entera de rutas "existe": **94 falsos positivos**.
- Leer el cuerpo de un redireccionamiento como salida de la
  aplicación. Flask escribe ahí la URL solicitada, con el payload
  dentro: **37 hallazgos de inyección de comandos en un endpoint que
  solo redirige.**
- Buscar el marcador de XSS en una respuesta que no es HTML. Un
  endpoint que devuelve JSON lo contenía porque una petición anterior
  había registrado un usuario con ese nombre: **37 falsos más.**
- Contar subdominios sin comprobar si la zona tiene comodín DNS. Con
  `*.dominio` cualquier nombre resuelve: **82 reportados contra 3
  reales.**
- Leer los métodos peligrosos de la cabecera `Allow` de una respuesta
  405, que enumera justamente lo que el servidor **rechaza**.

El patrón es uno solo: **leer como salida de la aplicación algo que no
lo era.**

Y que el problema es real no es opinión mía: está escrito en las
propias herramientas líderes, en forma de funciones creadas para
contenerlo. ffuf tiene calibración automática, feroxbuster filtrado
por similitud, Nuclei matchers compuestos. Tres herramientas
independientes, cada una con una función dedicada al mismo problema.

## 3.2 ¿Qué consecuencia tiene en el informe?

Que el informe mezcla hallazgos ciertos y falsos sin distinguirlos, y
entonces **ninguno vale por sí solo**. Quien lo recibe no puede actuar
sobre ningún renglón sin antes reproducirlo a mano, así que tiene que
auditar el informe completo antes de poder usarlo.

Eso exige a alguien capaz de reproducir un ataque, y tiempo
proporcional al número de hallazgos. Un informe que hay que verificar
entero antes de usarlo no hace el trabajo: lo traslada. Y cuando el
volumen crece lo suficiente, el resultado práctico es que se deja de
leer.

## 3.3 ¿Qué otra cosa no hace ninguna, después de reportar?

No comprueba que la corrección cierre la vulnerabilidad reportada. El
ciclo termina en el informe: reporta y se acaba ahí. A partir de ese
punto, "ya está corregido" es una afirmación de quien aplicó el
parche, no una medición sobre el objetivo. Nadie vuelve a lanzar el
mismo ataque contra el sistema ya modificado para ver si sigue
funcionando.

## 3.4 ¿Por qué ninguna publica su propia tasa de error?

Porque calcularla exige un objetivo de **verdad conocida**: saber de
antemano qué vulnerabilidades tiene y —sobre todo— cuáles no tiene.
Sin eso no hay con qué construir una matriz de confusión: contra un
sistema real, un falso positivo y un hallazgo que nadie ha confirmado
todavía son indistinguibles, y un falso negativo es invisible por
definición.

Las herramientas comerciales auditan sistemas de terceros, que no
revelan su verdad. No es que no quieran publicar la cifra: **en su
escenario de uso no existe el dato con el que se calcularía.**

---

# BLOQUE 4 — §5 Utilidad metodológica

## 4.1 El control negativo, ¿sirve solo aquí?

Sirve para cualquier detector, de lo que sea. No tiene nada de
seguridad informática: es el control de un experimento, aplicado a un
criterio de software.

La idea completa cabe en una frase: **repetir la misma prueba con un
valor inofensivo; si el criterio también se activa, no estaba midiendo
lo que afirmaba, y el hallazgo se descarta.**

Eso vale igual para un detector de fraude, de correo no deseado, de
fallas en un motor o de cualquier cosa que decida "esto que estoy
viendo es X". La pregunta que responde es siempre la misma: ¿el
criterio se activó por lo que dice medir, o se activa con cualquier
cosa?

Y hay un detalle de orden que también es general: **el control se
evalúa antes que la reproducibilidad.** Un hallazgo que se repite 3 de
3 veces parece sólido; pero si su control también se activa 3 de 3, no
es reproducible: es un criterio defectuoso. Un criterio roto se repite
con la misma estabilidad que uno bueno.

## 4.2 Construir un objetivo de verdad conocida, ¿por qué es reutilizable?

Porque el obstáculo es general: **todo detector se topa con que el
mundo real no viene etiquetado.** Quien construye un clasificador de
lo que sea acaba en el mismo callejón — no puede calcular su tasa de
error porque no sabe cuál era la respuesta correcta.

La salida es construir el objetivo junto con el detector, sabiendo
exactamente qué contiene y qué no. Eso convierte una opinión sobre la
herramienta en una matriz de confusión.

Con dos condiciones que también son generales:

- **Hacen falta los dos modos**, el que sí tiene lo que se busca y el
  que no. Midiendo solo sobre el limpio, un detector que no reporte
  nada obtiene cero falsos positivos y parece perfecto siendo inútil.
- **El objetivo limpio tiene que ser hostil, no amable.** El mío
  responde 200 a cualquier ruta, anuncia en `Allow` métodos que luego
  rechaza, trae un banner con CVE conocidos, cita un traceback en una
  página de ayuda, devuelve 403 ante cualquier parámetro y resuelve
  cualquier subdominio por comodín. Cero falsos positivos contra un
  objetivo diseñado para engañarlo es un resultado; contra uno cómodo
  no significa nada.

## 4.3 Alguien que nunca use tu código, ¿qué se lleva?

Tres cosas, y ninguna necesita el software:

1. **El control negativo antes que la reproducibilidad**, con el orden
   justificado.
2. **La verdad conocida es construible, y en dos modos**, con el
   limpio construido como el peor caso.
3. **Un arnés construido contra el objetivo propio mide lo que el
   objetivo propio tiene.** Mis tres matrices dan precisión y
   sensibilidad de 1.000, y aun así la primera medición contra una
   aplicación ajena reveló seis defectos que ninguna veía.

No aporto un escáner. Aporto un método para saber si un detector —el
mío o el de quien sea— está midiendo lo que dice.

---

# BLOQUE 5 — §8.3 Condiciones de prueba

## 5.1 ¿Por qué dos objetivos de laboratorio y no uno?

Para que ningún criterio dependiera de cómo escribí un archivo. Las
mismas 12 vulnerabilidades están en dos aplicaciones distintas, con
estructura, variables y APIs diferentes, y cada corrección tiene que
encajar en el contexto de la suya.

Un vector que funciona en los dos está atacando la vulnerabilidad. Uno
que solo funciona en uno estaba pegado a mi forma de programar, no a
la falla — y ese criterio no sirve fuera de ahí. Con un solo objetivo
no hay manera de notar la diferencia.

**Qué me permite saber un objetivo propio que uno real no:** la
verdad. Sé exactamente cuántas vulnerabilidades hay, dónde están y
—esto es lo que no se consigue de otro modo— **que fuera de esas 12 no
hay ninguna más.** Por eso puedo contar falsos positivos y falsos
negativos. Contra un objetivo real, un hallazgo que nadie ha
confirmado y un falso positivo se ven exactamente igual, y un falso
negativo no se ve en absoluto.

## 5.2 Objetivo de control, dos modos: ¿por qué los dos?

Porque miden errores opuestos y ninguno solo alcanza.

- En modo **limpio** el objetivo no expone nada, así que **todo lo que
  el sistema reporte es un falso positivo.**
- En modo **expuesto** sirve de verdad un `.env`, un `.git/HEAD` y un
  `backup.sql`, así que **todo lo que no reporte es un falso
  negativo.**

Con solo el limpio, un detector que no reportara nunca nada obtendría
cero falsos positivos y una puntuación perfecta siendo completamente
inútil. Medir solo los falsos positivos premia al detector ciego. Es
la misma razón por la que el §4.2 exige cero falsos positivos **junto
con** un umbral mínimo de detección: los dos criterios a la vez, o
cualquiera de los dos se cumple haciendo trampa.

Y el limpio no es un objetivo benigno: está construido como el peor
caso para un escáner —ruta catch-all que responde 200 a todo, `Allow`
que anuncia lo que rechaza, banner con CVE, formulario de acceso en
todas las páginas, traceback citado en el contenido, 403 ante
cualquier parámetro—. Las versiones anteriores de mi propio sistema
sacaron decenas de falsos positivos ahí.

## 5.3 Cuatro zonas DNS inyectadas: ¿por qué inventadas y no un dominio real?

Porque las configuraciones que hay que medir no se pueden contratar.
Para medirlo de verdad tendría que registrar un dominio, ponerle
comodín DNS, dejar abierta la transferencia de zona, colgarle un CNAME
hacia un bucket sin reclamar y exponer Redis y MySQL a internet. Eso
es montar en producción exactamente lo que el sistema enseña a
detectar, y dejarlo ahí el tiempo que dure la medición.

Inyectando las respuestas del resolver corre el **mismo código** de
análisis, con la red simulada: no hay una versión "de prueba" del
criterio, es el de siempre recibiendo respuestas controladas.

**Y son cuatro, no dos,** porque hay cuatro clases de fallo distintas:

| Zona | Qué mide |
|---|---|
| **Limpia** (bien configurada, con comodín) | Todo hallazgo es falso positivo |
| **Expuesta** (sin SPF/DMARC, CNAME colgando, AXFR abierto) | Lo que falte es falso negativo |
| **Rota** | El registro **está publicado y no se puede evaluar** |
| **Caduca** | Lo que se rompe solo con el paso del tiempo |

La **rota** es la que más tardé en ver que faltaba, y es el caso más
frecuente en un dominio real: el registro está publicado y no
funciona. Es **peor que la ausencia**, porque quien lo publicó se cree
protegido. Un SPF que obliga al receptor a devolver `PermError` deja
al dominio como si no tuviera SPF, con la diferencia de que nadie lo
va a revisar.

Con las cuatro zonas se ejercen **32 de 32 criterios**. Antes de
añadir las dos últimas, **13 de los 32 no los ejercía ninguna zona**:
subían el total de verdaderos negativos sin que nadie comprobara que
sabían detectar, y si uno hubiera estado roto la matriz habría seguido
saliendo perfecta. Hay una prueba estructural que ahora lo impide.

## 5.4 OWASP PyGoat: ¿por qué hacía falta código que yo no escribí?

Porque los tres arneses los construí yo, contra objetivos que escribí
yo, y eso mide lo que yo esperaba encontrar. Mis objetivos están
hechos como mi herramienta espera que estén.

PyGoat no. Es una aplicación de OWASP, en Django, escrita por gente
que no sabe que mi sistema existe. Y en la primera corrida aparecieron
**seis defectos que las tres matrices no detectaban**:

1. No sabía autenticarse. PyGoat redirige todo al inicio de sesión, y
   el barrido gastó **11.001 peticiones auditando una sola página**.
   No estaba auditando la aplicación, estaba auditando su puerta.
2. Era un escáner de solo-GET: **43 de las 46 entradas de PyGoat son
   POST.**
3. El recorrido solo seguía enlaces `<a href>`, y la navegación de
   PyGoat la hace JavaScript: 51 páginas recorridas, **cero
   formularios encontrados** en una aplicación llena de ellos.
4. El cuerpo del POST sobrescribía el token anti-CSRF, así que Django
   rechazaba cada petición con 403: no se probaba nada y el informe
   salía limpio.
5. Los formularios se barrían **después** de corroborar, así que sus
   hallazgos llegaban al informe sin veredicto — justo lo que mi
   propia regla prohíbe.
6. La corroboración verificaba por GET lo que se había hallado por
   POST: el hallazgo no se refutaba, se perdía en silencio.

Ninguno era sutil —uno gastaba once mil peticiones— y ninguno se veía
con precisión y sensibilidad de 1.000 en las tres matrices.

---

# BLOQUE 6 — §8.4 Habilidades de ingeniería

## 6.1 Las habilidades

Las ocho de la lista se sostienen con evidencia del repositorio:

- ☑ **Escribir código que otros puedan leer y mantener** — 170 módulos,
  una pestaña del panel por archivo, y el catálogo como fuente única:
  agregar una vulnerabilidad se hace en un solo lugar y el resto se
  deriva de ahí.
- ☑ **Probar mi propio código en serio** — 832 pruebas automatizadas en
  46 archivos, incluidas pruebas de extremo a extremo que levantan el
  CMS, le aplican los 12 parches y comprueban que los ataques ya no
  funcionan.
- ☑ **Medir en vez de suponer** — tres arneses ejecutables por línea de
  órdenes que reproducen las matrices de confusión que reporto.
- ☑ **Leer documentación técnica en inglés** — RFC 7208 (SPF), 7505
  (null MX), 8446 (TLS 1.3), 8460 y 8461 (TLS-RPT y MTA-STS), la guía
  WSTG de OWASP y las fichas de MITRE ATT&CK, CAPEC y D3FEND.
- ☑ **Usar Git de verdad** — 42 revisiones fechadas, cada una con su
  motivo y su cambio asociado; la bitácora del proyecto está derivada
  del historial, no escrita al final.
- ☑ **Depurar algo que falla sin saber por qué** — el caso peor: la
  batería de pruebas completa estaba rota por una recursión infinita
  **y las 832 pruebas seguían pasando en verde.**
- ☑ **Diseñar en módulos en vez de un archivo enorme** — motor,
  reconocimiento, verificación, remediación y panel son
  independientes; los módulos aditivos no pueden alterar el ciclo de
  los 12 vectores.
- ☑ **Darme cuenta de cuándo mi propio resultado está mal** — 255
  falsos positivos encontrados en mi propio sistema, cada uno con su
  causa y su medición antes y después.

Cinco que añado, porque las aprendí aquí y no estaban en la lista:

- ☑ **Diseñar una medición, no solo un programa.** Escribir el detector
  es la mitad del trabajo; la otra mitad es construir contra qué se
  compara.
- ☑ **Leer los criterios de las herramientas del sector y adaptarlos.**
  La calibración con rutas aleatorias viene de ffuf, el filtrado por
  similitud de feroxbuster, los matchers compuestos de Nuclei, los
  criterios de TLS de sslyze y testssl.sh. Adaptarlos, no copiarlos:
  el umbral de feroxbuster no servía en mi caso.
- ☑ **Trabajar contra los límites reales de un servicio externo.** Tres
  límites distintos de la cuota gratuita del modelo, cada uno con un
  remedio distinto, y dos de ellos llegan con el mismo código de
  error.
- ☑ **Escribir para que otro entienda por qué, no solo qué.** Cada
  criterio endurecido está documentado con el falso positivo que lo
  motivó y la cifra medida.
- ☑ **Automatizar mi propia disciplina.** Hay pruebas cuyo único
  trabajo es impedir que alguien —yo, el mes que viene— relaje un
  criterio en silencio.

## 6.2 El día que me quedé trabado

Estaba intentando que el sistema distinguiera si dos respuestas del
servidor eran la misma página de error o páginas distintas. Sin eso el
descubrimiento de rutas no sirve de nada: si no puedo separar la
página de "no encontrado" de una página real, toda ruta parece
existir.

feroxbuster, que es una herramienta reconocida y usada, resuelve eso
con simhash y un umbral de distancia de Hamming de 3 sobre 64 bits. Lo
implementé tal cual y no funcionaba. Y no fallaba de forma obvia: daba
resultados que parecían razonables hasta que los revisaba uno por uno.

Ahí me atoré de verdad. Estaba usando el criterio de una herramienta
que funciona, así que di por hecho que el error estaba en mi
implementación, y me pasé un buen rato releyendo mi propio código
buscando un fallo que no estaba ahí. Es lo peor que te puede pasar
depurando: buscar en el único sitio donde el error no está.

## 6.3 Cómo salí

Dejé de buscar el error y **medí**.

Tomé dos páginas de error idénticas salvo por la ruta solicitada —que
por definición tendrían que dar distancia casi cero— y la distancia
salió **8, casi el triple del umbral**. Con ese número la explicación
apareció sola: simhash está diseñado para documentos grandes, donde un
cambio pequeño mueve pocos bits del resumen. Una página de error no es
un documento grande, y la ruta probada es una fracción importante de
su contenido, así que cambiarla mueve muchos bits.

No era un error mío. Era un umbral correcto para otro contexto.

Lo sustituí por dos pasos: normalizar primero el texto variable —la
ruta probada, los números largos, el hexadecimal— y comparar después
con similitud de Jaccard, que es estable a cualquier longitud de
documento.

Lo que me llevé: **un umbral publicado por una herramienta reconocida
es válido para su contexto, no para todos.** Y cuando algo no funciona
y no sé por qué, medir el caso concreto da la respuesta más rápido que
volver a leer el código.

*(La segunda vez que me pasó algo parecido fue con la recursión
infinita: la batería de pruebas completa estaba rota y las 832 pruebas
seguían en verde, porque ninguna exigía que la herramienta saliera de
verdad a la red. Solo se vio apuntando a un objetivo real.)*

## 6.4 De dónde me venía la idea de que vulnerar era difícil

De dos sitios, y creo que el segundo pesa más que el primero.

El primero es el de todos: las películas y las series. El hacker es
alguien tecleando rapidísimo en una pantalla negra llena de letras
verdes, haciendo algo que nadie entiende. Eso te deja la idea de que
para romper un sistema hace falta un conocimiento raro, casi secreto,
que uno no va a tener.

El segundo es la escuela, y es el que de verdad me lo instaló: **en
clase se enseña a construir, nunca a romper.** El objetivo siempre es
que el programa funcione. Nadie te enseña qué pasa si el usuario
escribe algo que tú no esperabas, porque en clase el usuario eres tú y
tú escribes lo que el programa espera. Así que nunca ves el otro lado,
y lo que no ves parece difícil.

De ahí salía la idea completa: que la seguridad era cosa de
especialistas, y que el código que escribo yo no es realmente un
blanco de nadie.

## 6.5 El momento exacto en que se me cayó

Estaba probando el primer ataque contra mi propio CMS, el de inyección
SQL. Escribí `' OR '1'='1` en el campo de la contraseña y entré. Sin
contraseña. Al primer intento.

Eso fue todo. No hubo pantalla negra, ni letras verdes, ni horas de
nada: fueron doce caracteres en un formulario que yo mismo había
escrito la semana anterior.

Lo que lo remató vino después, cuando construí el encadenamiento de
vulnerabilidades. Una filtración me dio la `SECRET_KEY` de la
aplicación; con esa clave **firmé yo mismo una cookie de sesión de
administrador**; y entré al panel de `/admin` sin haber tenido nunca
una contraseña. Cada paso por separado no parece grave. Juntos, el
sistema entero.

Y ahí entendí lo que de verdad me había estado ocultando la idea de
antes: no es que romper sea fácil porque yo sea bueno. Es que **el
código inseguro es el estado normal del código que uno escribe cuando
nadie le ha dicho que existe el otro lado.**

## 6.6 ¿Me asustó, me motivó, me cambió cómo programo?

Las tres, en ese orden.

**Asustó**, porque las 12 vulnerabilidades del catálogo son fallos que
yo mismo habría cometido sin enterarme. No son errores exóticos: son
la forma normal de escribir código cuando nadie te ha dicho que hay
alguien del otro lado.

**Motivó**, porque si romper es así de accesible, arreglar también lo
es. Las correcciones de las 12 no son complicadas —una consulta
parametrizada, escapar la salida, validar con una expresión regular en
lugar de concatenar—. La diferencia no está en la dificultad, está en
saber que hay que hacerlo.

**Y cambió cómo programo**, en algo muy concreto: ahora, al escribir
cualquier entrada, la primera pregunta que me hago es de dónde viene
ese dato y quién lo escribió. Es la misma pregunta con la que resolví
los falsos positivos —*¿quién escribió ese byte?*— y resulta que sirve
para las dos cosas: para no confiar en lo que entra, y para no
concluir de lo que sale.

Pero lo que de verdad me cambió no fue descubrir que atacar es fácil.
Fue descubrir que **lo difícil no es romper: es afirmar con certeza
que algo está roto.** Atacar me tomó la primera semana. Poder decir
"esto es real y esto no" me tomó el resto del proyecto y 255 falsos
positivos.

---

# BLOQUE 7 — §9.1 Interpretación de resultados

## 7.1 Un informe con cero falsos positivos, ¿qué le cambia a quien lo recibe?

Cambia quién hace el trabajo de verificación.

**Antes:** el informe llega con N hallazgos y ninguno vale por sí
solo. Para actuar sobre cualquiera hay que reproducirlo a mano, así
que hace falta alguien capaz de reproducir un ataque y tiempo
proporcional al número de hallazgos. En la práctica eso significa una
de dos: o se contrata a alguien que lo revise, o el informe no se usa.

**Ahora:** cada hallazgo llega con su control negativo, su
reproducibilidad y su veredicto, y **lo no corroborado no entra al
informe** — la regla es dura: un hallazgo sin veredicto no se reporta.
Quien lo recibe puede priorizar por severidad y corregir
directamente, sin reproducir nada primero.

Y algo que importa igual: **lo refutado no se borra.** Queda en el
informe con su veredicto, para que se vea qué se descartó y por qué.
Un informe que solo enseña lo que acertó no se puede auditar.

**Una precisión que conviene que digas tú antes de que te la
pregunten:** el cero es sobre mis escenarios de verdad conocida. No es
una promesa de cero falsos positivos contra cualquier sistema del
mundo. Es una medición, con su alcance escrito.

## 7.2 La IA generó el 98.6 % de los parches y la mitigación siguió en 100 %. ¿Qué demuestra?

Demuestra algo más estrecho que "la IA sirve", y conviene decirlo
estrecho porque así es defendible:

**Que una corrección generada automáticamente cierra la vulnerabilidad
con la misma eficacia que una curada a mano**, y que el sistema
completo tolera que el modelo falle. El 1.4 % restante —una de 72— es
una respuesta que no se pudo interpretar y que el catálogo local
resolvió sin interrumpir el ciclo. Que exista ese 1.4 % no es el
defecto: es la prueba de que el respaldo funciona.

**Lo que no demuestra**, y hay que decirlo:

- Son **12 vulnerabilidades conocidas** del OWASP Top 10, de las que
  existe abundante literatura. No es código novedoso para el modelo.
- Al modelo **no se le manda el archivo: se le manda el bloque
  vulnerable ya localizado.** El trabajo de encontrar dónde está la
  falla no lo hace él.
- Ningún parche se escribe sin pasar tres validaciones: que el fix
  compile, que conserve las firmas `def` del bloque que reemplaza, y
  que el archivo completo resultante compile. Si alguna falla, se
  borra el respaldo y el archivo queda intacto.

Es decir: **lo que se midió es el ciclo con el modelo dentro, no el
modelo.** El 100 % de mitigación es del sistema, y parte de ese
sistema son las validaciones que atrapan lo que el modelo hace mal.

## 7.3 El tiempo de análisis no cumplió (24.74 s contra 20 s). ¿Por qué pasó y por qué lo reportas?

**Por qué pasó, con causa identificada:** la cuenta gratuita del
modelo limita los tokens por minuto, y el sistema **espera antes de
cada petición** para no rebasar el límite. Esa espera, no el cómputo,
es la que domina el tiempo. Reintentar no arregla ir demasiado rápido,
solo lo reparte; la espera es deliberada.

**La prueba de que es eso:** el tiempo de detección, que no toca la
API, dio **0.65 segundos contra un umbral de 5**. El mismo sistema, la
misma máquina, la misma corrida. Lo único que cambia es si hay una
llamada externa de por medio.

Lo que ya se hizo para bajarlo: mandar solo el bloque vulnerable en
lugar del archivo completo redujo el consumo de **6.190 a 365 tokens,
un 95 % menos**. Lo que queda es de la cuota, no del diseño: con una
cuenta de pago o un modelo local el remedio es conocido, pero mientras
no lo mida no lo afirmo.

**Por qué lo reporto:** porque el umbral lo fijé yo antes de medir. Un
criterio que solo se reporta cuando se cumple no es un criterio, es
publicidad. Y no es un detalle aislado: el documento entero se sostiene
sobre cifras que yo mismo medí en un sistema que yo mismo construí. Si
escondo la única que salió mal, **las otras cinco dejan de valer**,
porque el lector ya no tiene motivo para creer que están completas.
Reportarla cuesta una casilla en "No". Esconderla cuesta el documento
entero.

## 7.4 Los 255 falsos positivos, ¿por qué los reportas si te hacen quedar mal?

Porque no son el error: **son el resultado.**

**Uno — son la evidencia de que el problema existe.** Mi tesis es que
las herramientas de auditoría producen falsos positivos en cantidad
suficiente para inutilizar sus informes. Puedo citar a otros diciéndolo,
pero lo más fuerte que tengo es haberlo pagado en mi propio código: 94
en un módulo, 79 en otro, 75 en otro, 7 en otro. Cada uno con su causa
identificada y su medición antes y después. Eso ya no es una opinión
sobre herramientas ajenas.

**Dos — sin ellos, el cero no significa nada.** "Cero falsos
positivos" solo tiene valor si se sabe que hubo 255 y qué se hizo para
eliminarlos. Un cero sin historia se lee como un objetivo cómodo o una
medición floja. El cero es cero **porque se midió y se corrigió**, no
porque nunca hubiera nada.

**Tres — porque es exactamente lo que critico.** Un informe de
seguridad que solo cuenta los aciertos es el problema que estoy
atacando. Si hago eso en mi propio documento, el documento se
contradice solo.

Y una cuarta, práctica: cada uno de esos 255 dejó una prueba
automatizada que impide que el criterio se relaje otra vez. No son
errores que ocurrieron: son criterios que hoy están blindados.

---

# BLOQUE 8 — §9.2 Comparación con lo existente

## 8.1 De los cuatro pasos, ¿cuál te distingue de verdad?

**Verificar el cierre.** Y no porque sea el más difícil, sino porque
es el único cuyo resultado no depende de mi criterio.

Los otros tres terminan en una afirmación mía: detecté esto, lo
corroboré así, propongo esta corrección. El cuarto termina en una
medición sobre el objetivo ya modificado: se relanza el mismo ataque y
o funciona o no funciona. Ahí no hay interpretación posible.

Además es el único paso que **no se puede dar sin haber dado los otros
tres**: para verificar el cierre hay que haber detectado, haber
corroborado que valía la pena y haber aplicado la corrección. Por eso
marca la diferencia de ciclo. ZAP y Burp pueden volver a escanear,
pero no generaron el parche, así que no pueden verificar el cierre de
una corrección que no hicieron.

**Un matiz que conviene decir, porque es más honesto:** el paso que
más aporta *metodológicamente* es la corroboración con control
negativo — eso es lo reutilizable, lo que alguien se lleva sin mi
código. El que distingue al *sistema* es que los cuatro pasos están
dentro de la misma herramienta y el último mide en lugar de afirmar.

## 8.2 ¿Por qué tú sí puedes publicar tu tasa de error?

Porque construí el objetivo.

La tasa de error solo se calcula contra verdad conocida: hay que saber
de antemano qué vulnerabilidades tiene el objetivo y cuáles no. ZAP y
Burp auditan sistemas de terceros, que no revelan eso. **No es que no
quieran publicar la cifra: en su escenario de uso no existe el dato
con el que se calcularía.** Contra un sistema ajeno, un falso positivo
y un hallazgo no confirmado son indistinguibles, y un falso negativo
es invisible.

Mi objetivo y mi detector se construyeron juntos, así que sé
exactamente qué hay y qué no hay. Y publico los tres arneses que
reproducen la medición por línea de órdenes, para que no haya que
creerme.

**El precio de poder hacerlo, que también va en el documento:** mi
cifra vale para mis escenarios y no es una medida de generalización.
Por eso la medición contra PyGoat va aparte, y por eso el recall sobre
código ajeno sigue declarado como pendiente.

## 8.3 ¿En qué son mejores ellas?

En bastante, y conviene enumerarlo sin suavizarlo:

- **Cobertura.** Cubren cientos de clases de vulnerabilidad sobre
  decenas de tecnologías. Yo cubro **12 vectores** escritos a mano
  contra endpoints concretos; contra una aplicación que no sea la mía
  esos 12 devuelven 404, y por eso el barrido activo usa el fuzzer
  genérico y no los vectores.
- **Recorrido de la aplicación.** Su spider ejecuta JavaScript. El mío
  solo sigue enlaces `<a href>`, y contra PyGoat eso significó
  recorrer 51 páginas sin encontrar **un solo formulario** en una
  aplicación llena de ellos. Está declarado fuera de alcance.
- **Autenticación.** Manejan sesiones, flujos de inicio de sesión,
  tokens y re-autenticación. El mío no inicia sesión solo: hay que
  pasarle las cookies de una sesión ya abierta.
- **Protocolos y formatos.** WebSocket, GraphQL, HTTP/2, APIs con
  esquema. Yo trabajo sobre HTTP con formularios y parámetros.
- **Escala y rendimiento.** Están pensadas para sitios grandes. Yo
  gasté 11.125 peticiones para auditar 60 páginas.
- **Ecosistema y madurez.** Extensiones, comunidad, integración en
  tuberías de integración continua, años de uso en producción.
- **Y una que pesa:** su código lo ha revisado mucha gente durante
  años. El mío lo medí yo.

Dicho de una vez: **no compito con ellas en cobertura y no debería
pretenderlo.** Lo que hago distinto es lo que ocurre con cada hallazgo
después de encontrarlo.

---

# BLOQUE 9 — §10 Conclusiones

## 9.1 ¿En qué área cae el proyecto?

**Economía.** Y se defiende con el costo de acceso.

Una auditoría de seguridad profesional cuesta lo que cuesta un
especialista durante días, lo que la deja fuera del alcance de la
mayoría de las organizaciones pequeñas. El resultado práctico es que
quien no puede pagarla no audita menos: **no audita nada.**

El sistema cambia tres cosas de esa ecuación:

1. Opera **exclusivamente con herramientas gratuitas o de código
   abierto**, sin inversión monetaria directa.
2. Corre **sin privilegios de administrador**, en Windows y en
   GNU/Linux, sobre el equipo que la organización ya tiene.
3. Y lo más importante: entrega un informe **en el que cada hallazgo
   ya viene corroborado**, así que no hace falta pagar además a un
   especialista que separe lo real de lo falso. Ese costo escondido
   —verificar el informe— es el que hace que las herramientas
   gratuitas tampoco resuelvan hoy el problema.

El impacto económico no es que la auditoría salga más barata: es que
**puede auditar quien hoy no audita**.

> Si prefieres *sociedad*, por el lado formativo, también es
> defendible y encaja con el origen del proyecto — pero es más difícil
> de sostener con cifras, porque el impacto educativo no está medido
> en este trabajo. El de economía lo sostienes con los tres puntos de
> arriba. **Elige uno solo:** el anexo pide uno y defenderlo, no una
> lista.

## 9.2 ¿A quién le cambia algo, concretamente?

- **A quien desarrolla solo y no tiene con qué revisar su código antes
  de publicarlo.** Hoy la alternativa es un escáner cuyo informe no
  puede interpretar, o nada.
- **A la organización pequeña que no puede pagar una auditoría:** un
  negocio con tienda en línea, un despacho, una escuela.
- **A quien construye detectores de cualquier cosa**, aunque no le
  interese la seguridad web: el control negativo y la verdad conocida
  construida se llevan sin mi código.
- **Al plantel**, que tiene un laboratorio donde se puede atacar
  legalmente —el sistema rechaza cualquier objetivo que no sea local
  sin autorización explícita— y ver el ciclo completo, no solo la
  parte del ataque.

## 9.3 Tres matrices en 1.000 y PyGoat reveló seis defectos. ¿Qué aprendiste?

Que **una medición puede ser correcta y estrecha al mismo tiempo**, y
que lo segundo no se ve desde dentro.

Las tres matrices no estaban falseadas. Los números son reales, los
arneses son reproducibles y el objetivo de control está construido
como el peor caso, no como uno cómodo. Y aun así no podían ver los
seis defectos, porque todas medían contra objetivos que **yo** escribí
—y los escribí, sin darme cuenta, como mi herramienta esperaba
encontrarlos—.

El error no estaba en cómo medí. Estaba en **contra qué**.

Tres cosas que me llevo:

1. **Un arnés construido contra el objetivo propio mide lo que el
   objetivo propio tiene.** Medir con rigor no basta si se mide
   siempre contra lo mismo.
2. **La primera medición contra algo ajeno vale más que la décima
   contra lo mío.** Una sola corrida contra PyGoat encontró seis
   defectos; 42 revisiones contra mis objetivos no encontraron ninguno
   de esos seis.
3. **Un resultado perfecto debería dar desconfianza, no
   satisfacción.** Precisión y sensibilidad de 1.000 en tres
   escenarios distintos era la señal de que los tres escenarios se
   parecían demasiado entre sí. La leí como un logro y era una
   advertencia.

Y no es una conclusión sobre seguridad informática: sirve para
cualquiera que mida algo que él mismo construyó.

## 9.4 ¿Qué harías distinto si empezaras de nuevo?

Cuatro cosas, en orden de lo que más me habría ahorrado:

1. **Medir contra código ajeno desde el principio, no al final.** Los
   seis defectos de PyGoat habrían aparecido en junio y no en
   septiembre. Cada uno estuvo meses en el código mientras yo miraba
   matrices perfectas.
2. **Construir el arnés antes que el detector.** El arnés llegó en la
   revisión 13; los criterios de las primeras doce se escribieron sin
   nada que los midiera, y ahí es donde se metieron varios de los 255
   falsos positivos. Un detector sin arnés es una opinión.
3. **Hacer el objetivo de control hostil desde el día uno.** El mío era
   "amable" —no reproducía las trampas de un sitio real— y eso
   escondió 7 falsos positivos hasta que se las agregué. Un objetivo
   de control cómodo no mide: tranquiliza.
4. **Escribir cada criterio en un solo lugar desde el principio.** El
   fuzzer se quedó con la versión vieja de dos criterios que yo ya
   había endurecido en otro módulo. Y lo peor de tener el mismo
   criterio duplicado: relajar una de las dos copias no movía la
   matriz, porque la otra lo tapaba. Un criterio duplicado es un
   criterio que no se puede medir.

## 9.5 ¿Qué queda pendiente?

**Lo principal, y es una limitación, no un adorno:**

**La tasa de recall contra código ajeno sigue sin medirse.** Contra
PyGoat obtuve 2 confirmados y 0 falsos positivos, pero PyGoat tiene
más laboratorios de los que encontré, y uno de los hallazgos quedó
refutado — puede ser un falso negativo. Decir "2 de 2" sería contar
solo los aciertos, que es exactamente lo que critico de los demás.
Para una cifra de recall hace falta inventariar todo lo que PyGoat
expone por HTTP y contar lo que **no** encontré.

Lo demás:

- El recorrido **no ejecuta JavaScript**, así que la superficie que
  solo se alcanza por navegación dinámica queda sin auditar. Fingir
  que se cubre sería peor que declararlo.
- El sistema **no inicia sesión solo**: hay que pasarle una sesión ya
  autenticada. Adivinar el formulario de acceso de cada aplicación
  sería otra fuente de falsos positivos.
- El **tiempo de análisis** (24.74 s) depende de la cuota gratuita del
  modelo; con cuenta de pago o modelo local hay que volver a medirlo.
- Los criterios de TLS que exigen **sondear suite por suite**
  (renegociación, CRIME, grapado OCSP) quedaron fuera a propósito:
  cuestan varios handshakes más y no tengo con qué medir si reportan
  de más.
- **La consulta a IMPI**, Espacenet y WIPO Patentscope.

---

# BLOQUE 10 — §1 Resumen

## 10.1 El proyecto completo en lo que dura un elevador

> Unos 50 segundos leído a velocidad normal. Apréndete las tres
> primeras frases; el resto sale solo.

Las herramientas que auditan la seguridad de un sitio web reportan
muchas fallas que no existen. El informe llega con decenas de
hallazgos mezclados, reales y falsos, y sin un experto que los separe
no sirve de nada.

IACIBERSECURITY cierra un ciclo que ninguna cierra completa:
**detecta** la vulnerabilidad lanzando el ataque de verdad; la
**corrobora** con un control negativo —la misma prueba con un valor
inofensivo, y si el criterio también se activa, no estaba midiendo lo
que decía—; **genera la corrección** con un modelo de lenguaje y la
aplica con respaldo previo; y **vuelve a atacar** para comprobar que
quedó cerrada.

Y se mide a sí mismo. Como construí los objetivos, sé exactamente qué
vulnerabilidades tienen y cuáles no, y con eso publico mi propia
matriz de confusión — algo que las herramientas comerciales no
publican, porque auditan sistemas ajenos que no revelan su verdad.

Lo medido: 72 escenarios, 100 % de detección y 100 % de mitigación,
cero falsos positivos, y **255 falsos positivos míos que encontré y
corregí durante el desarrollo**. Esos 255 son la mitad del trabajo: el
cero solo significa algo porque se sabe de dónde viene.

Corre gratis, sin privilegios de administrador, en la computadora que
ya tienes.

---

# Notas finales

## Lo que conviene que confirmes

Está todo contestado; esto es solo para que lo leas con ojo antes de
pegarlo:

1. **Bloques 6.4, 6.5 y 6.6** — reconstruidos del registro del
   proyecto. Los hechos son verificables (el `' OR '1'='1`, la cadena
   con la `SECRET_KEY`, el simhash), pero la reacción y el recuerdo
   son tuyos. Si alguna frase no suena a ti, cámbiala: un evaluador
   nota la diferencia entre una historia vivida y una contada.
2. **0.4** — contestado como "no hubo prueba en producción", que es lo
   que respalda el expediente. Si sí la hubo contra un sistema tuyo o
   con autorización por escrito, se cambia y suma.
3. **9.1** — elegí *economía*. Si prefieres *sociedad*, está la razón
   por la que es más difícil de defender.
4. **0.2** — la bitácora dice que las 12 estuvieron desde la fase 1. Si
   tú recuerdas que el reporte de las seis es posterior al catálogo, la
   explicación cambia.

## Dos cifras que no cuadran entre documentos

Las encontré al verificar, y conviene arreglarlas antes de entregar
porque son el tipo de detalle que un evaluador cruza:

- **`bitacora.md` dice "757 pruebas automatizadas (en 44 archivos)".**
  Lo corrí ahora mismo: son **832 en 46 archivos** (848 contando las
  16 marcadas como lentas, que no entran en la corrida por omisión).
  El expediente y el protocolo ya dicen 832; la bitácora quedó atrás.
- **El resumen del §1 sigue diciendo "seis tipos" y ">80 %".** Es el
  `⚠ ACTUALIZAR` que ya tenías marcado; con 0.2 y 0.3 ya sabes qué
  poner.
