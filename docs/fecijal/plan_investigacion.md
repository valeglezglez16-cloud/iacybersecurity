# Plan de investigación — Modalidad Ingenierías (Anexo 2)

**BORRADOR DE TRABAJO**

| | |
|---|---|
| **Proyecto** | `[COMPLETAR — nombre definitivo]` |
| **Categoría** | Sistemas Informáticos (SI) |
| **Área** | Sistemas de software — seguridad cibernética |
| **Modalidad** | Ingenierías (tecnológico) |
| **Nivel** | Bachillerato |
| **Institución** | `[COMPLETAR]` |
| **Estudiante líder** | `[COMPLETAR]` |
| **Asesor** | `[COMPLETAR — docente de la institución]` |

> Estructura conforme al punto 4.2 de la convocatoria FECIJal 2026. Para
> modalidad Ingenierías corresponde **meta de ingeniería** (no hipótesis) y
> **ejecución y construcción** (no experimento).

---

## 1. Introducción

Una auditoría de seguridad informática consiste en buscar, de forma
sistemática, las fallas por las que un atacante podría comprometer un sistema.
Cuando se realiza de forma manual requiere personal especializado y varios
días de trabajo, lo que la sitúa fuera del alcance económico de la mayoría de
las pequeñas y medianas empresas.

Existen herramientas que automatizan parte de ese trabajo. Sin embargo,
arrastran una limitación reconocida por la propia industria: producen un
número elevado de **falsos positivos**, es decir, reportan como vulnerabilidad
algo que no lo es. El resultado es un informe extenso en el que los hallazgos
reales están mezclados con los falsos y sin forma inmediata de distinguirlos.
Para una organización sin personal de seguridad, ese informe resulta
inutilizable.

Este proyecto desarrolla un sistema de auditoría de seguridad web que aborda
esa limitación mediante tres decisiones de diseño: corroborar cada hallazgo
con un control negativo antes de reportarlo, proponer y aplicar la corrección
correspondiente, y volver a atacar para verificar que la vulnerabilidad quedó
efectivamente cerrada. Para poder medir su propio desempeño, el sistema
incluye además un laboratorio de objetivos cuyo conjunto de vulnerabilidades
es conocido de antemano, lo que permite calcular la matriz de confusión del
detector.

---

## 2. Antecedentes

*(Desarrollado en extenso en el documento `antecedentes.md`; se resume aquí.)*

Las herramientas de auditoría web actuales se agrupan en tres familias:
escáneres de vulnerabilidades (OWASP ZAP, Burp Suite, Nuclei), herramientas de
descubrimiento de contenido (ffuf, feroxbuster) y analizadores de
configuración criptográfica (SSLyze, testssl.sh). Varias asignan al hallazgo
un nivel de confianza, pero ninguna somete el criterio a un control negativo
antes de reportarlo: la carga de decidir si un hallazgo es real recae sobre
quien lee el informe.

Que el falso positivo sea el problema central de estas herramientas no es una
suposición de este proyecto: está escrito en las herramientas mismas, en forma
de funciones creadas para contenerlo. ffuf incorpora calibración automática
(`-ac`) porque la regla "si no devuelve 404, existe" falla contra sitios con
ruta catch-all; feroxbuster incorpora filtrado por similitud de contenido
porque comparar tamaños no basta; Nuclei incorpora matchers compuestos porque
una sola condición produce demasiados falsos. La existencia de estas tres
funciones, en tres herramientas independientes y líderes en su nicho, es la
mejor evidencia disponible de que el problema es real y estructural.

En paralelo existen laboratorios de práctica deliberadamente vulnerables
(DVWA, OWASP Juice Shop, WebGoat). Su aportación es que su conjunto de
vulnerabilidades es conocido, lo que permite saber si una herramienta acertó.
Pero son objetivos, no auditores: no miden el desempeño de nada ni corrigen
las fallas que contienen.

El vacío que este proyecto aborda es la unión de ambas líneas: construir el
objetivo de verdad conocida **y** el auditor, de modo que el segundo pueda
medirse contra el primero, y añadir dos etapas que las herramientas revisadas
no integran en un solo ciclo automatizado: la corroboración de cada hallazgo
por control negativo y la verificación de que el parche aplicado cerró la
vulnerabilidad.

---

## 3. Definición del problema y meta de ingeniería

### 3.1 Problema

Las herramientas de auditoría de seguridad web automatizada producen falsos
positivos en cantidad suficiente para comprometer la utilidad de sus informes,
no verifican que las correcciones aplicadas cierren efectivamente las
vulnerabilidades reportadas, y no publican su propia tasa de error porque
medirla requiere un objetivo de verdad conocida que los sistemas reales no
ofrecen.

### 3.2 Meta de ingeniería

> Desarrollar un sistema de auditoría de seguridad web automatizada que
> corrobore cada hallazgo mediante control negativo antes de reportarlo,
> aplique y verifique la corrección correspondiente, y demuestre su propio
> desempeño mediante una matriz de confusión calculada contra objetivos de
> verdad conocida, alcanzando una tasa de falsos positivos nula sin pérdida de
> detecciones reales.

### 3.3 Criterios de éxito

El sistema se considera exitoso si cumple simultáneamente:

| Criterio | Umbral |
|---|---|
| Tasa de detección sobre objetivos vulnerables | ≥ 80 % |
| Tasa de mitigación tras aplicar la corrección | ≥ 80 % |
| Falsos positivos contra objetivos corregidos | 0 |
| Preservación funcional del objetivo tras el parche | 100 % |
| Tiempo medio de detección por vector | < 5 s |
| Tiempo medio de análisis y propuesta de corrección | < 20 s |
| Reproducibilidad de las tasas entre corridas | Coeficiente de variación < 5 % |

La exigencia de falsos positivos nulos **junto con** un umbral de detección
mínimo es deliberada: medir solamente la primera premiaría a un detector
ciego, que no reportando nada obtendría cero falsos positivos.

---

## 4. Justificación

**Pertinencia social.** Contratar una auditoría de seguridad manual requiere
personal especializado y varios días de trabajo, un costo que deja fuera a las
organizaciones pequeñas. Estas, además, rara vez cuentan con personal propio
capaz de hacer el triaje de un informe automatizado. Una herramienta cuyo
informe sea directamente accionable —sin necesidad de descartar los falsos
positivos a mano— reduce la barrera de entrada a una práctica que hoy les
resulta inaccesible.

`[MEJORA OPCIONAL: esta sección gana fuerza con una cifra de fuente oficial`
`sobre el peso de las MIPYMES en México. La fuente es INEGI, Censos`
`Económicos. Consultar el dato exacto y citarlo; no escribir una cifra`
`aproximada de memoria.]`

**Pertinencia técnica.** La contribución no es un escáner más. Es un método:
someter cada hallazgo a un control negativo antes de afirmarlo, y medir el
desempeño del detector contra verdad conocida. Ese método es independiente de
las vulnerabilidades concretas que se busquen y puede aplicarse a otras
herramientas del mismo tipo.

**Pertinencia formativa.** El proyecto aplica el razonamiento experimental a
un dominio donde habitualmente no se aplica. Un hallazgo de seguridad es una
afirmación empírica y, como tal, admite ser sometida a control, réplica y
refutación. El sistema trata cada hallazgo en esos términos y conserva en el
informe los que resultaron refutados, junto con el motivo.

**Consideración ética.** El sistema opera exclusivamente sobre objetivos
locales de laboratorio o sobre objetivos externos con autorización explícita
del operador, restricción aplicada en el propio motor y no solamente en la
interfaz. Las reglas de detección generadas se orientan a la defensa: permiten
a un administrador identificar en sus registros los ataques correspondientes.

---

## 5. Objetivos

### 5.1 Objetivo general

Desarrollar y validar un sistema de auditoría de seguridad web que reporte
únicamente hallazgos corroborados, verifique el cierre de las vulnerabilidades
corregidas y demuestre su desempeño mediante matrices de confusión calculadas
contra objetivos de verdad conocida.

### 5.2 Objetivos específicos

1. Construir un laboratorio con dos objetivos web que contengan un conjunto
   conocido y documentado de vulnerabilidades representativas del OWASP Top 10.
2. Implementar un motor de detección con un vector de ataque por
   vulnerabilidad, trazable a los marcos CWE, CAPEC y MITRE ATT&CK.
3. Diseñar un procedimiento de corroboración basado en control negativo y
   reproducibilidad, aplicable a cada tipo de hallazgo.
4. Implementar un módulo de remediación que proponga la corrección, la aplique
   con respaldo previo y validación sintáctica, y verifique su efecto
   reatacando el objetivo.
5. Extender la auditoría al reconocimiento externo: rutas, cabeceras,
   configuración criptográfica, DNS, subdominios y transporte de correo.
6. Generar reglas de detección en formato Sigma que permitan identificar cada
   ataque en los registros del sistema auditado.
7. Construir arneses de medición que calculen la matriz de confusión del
   sistema y la dispersión de sus indicadores entre corridas.

---

## 6. Metodología

### 6.1 Enfoque

Desarrollo iterativo con medición obligatoria. Cada criterio de detección
incorporado al sistema debe superar una medición contra objetivos de verdad
conocida antes de considerarse válido. Un criterio que incremente la tasa de
falsos positivos se descarta o se corrige, con independencia de su origen.

### 6.2 Construcción de la verdad conocida

El obstáculo central para medir un detector de vulnerabilidades es que los
sistemas reales no revelan cuáles tienen. El proyecto lo resuelve
construyendo tres escenarios de verdad conocida, uno por cada dimensión que se
audita:

**a) Objetivos del laboratorio.** Dos aplicaciones web con exactamente doce
vulnerabilidades documentadas. Los positivos son los objetivos en estado
vulnerable; los negativos, los mismos objetivos ya corregidos. Todo hallazgo
sobre un objetivo corregido es, por construcción, un falso positivo.

**b) Objetivo de control para el reconocimiento.** Un servidor que se levanta
en dos modos: limpio, en el que no expone nada y por tanto cualquier hallazgo
es falso positivo; y expuesto, en el que sirve archivos sensibles reales y por
tanto lo que no se detecte es un falso negativo. Los dos modos son necesarios:
con solo el primero, un detector que no reportara nada obtendría una
puntuación perfecta.

**c) Zonas DNS inyectadas.** No es posible registrar un dominio con comodín y
transferencia de zona abierta solamente para medir. El proyecto inyecta al
mismo código una zona completa simulada, en modo limpio y en modo expuesto,
de modo que el criterio se mide sin tráfico de red.

### 6.3 Procedimiento de corroboración

Todo hallazgo atraviesa tres comprobaciones, en este orden:

1. **Control negativo.** Se repite la misma prueba sustituyendo el valor
   sospechoso por uno inofensivo. Si el criterio también se activa con el
   valor inofensivo, el criterio no está midiendo lo que afirma medir.
2. **Reproducibilidad.** La observación debe repetirse N veces (por omisión,
   tres).
3. **Estabilidad de la línea base.** Se comprueba que la respuesta normal del
   objetivo no contenga ya el marcador buscado.

El orden importa y es una decisión de diseño: **el control se evalúa primero**,
porque un hallazgo que se reproduce tres de tres veces pero cuyo control
también se activa tres de tres no es reproducible, es un criterio defectuoso.

Los hallazgos reciben uno de cuatro veredictos: confirmado, probable, refutado
o no concluyente. Únicamente los dos primeros son reportables. La distinción
entre *refutado* y *no concluyente* es deliberada: no haber podido medir no
equivale a haber descartado.

### 6.4 Origen de los criterios de detección

Los criterios no se inventan. Se toman de herramientas reconocidas del sector,
se estudian, se implementan y se miden contra el laboratorio propio. El
resultado de esa medición decide si se adoptan:

- **Adoptado:** la calibración con rutas aleatorias de ffuf. Antes de
  aplicarla, el módulo producía 94 falsos positivos contra el objetivo de
  control; después, 0.
- **Descartado:** el umbral de similitud de feroxbuster (distancia de Hamming
  ≤ 3 sobre 64 bits con simhash). Al medirlo, dos páginas de error idénticas
  salvo por la ruta arrojaban distancia 8, porque simhash está diseñado para
  documentos grandes. Se sustituyó por normalización previa del texto variable
  y similitud de Jaccard, estable a cualquier longitud.

### 6.5 Alcance y límite del diseño de medición

Los tres escenarios fueron construidos por el propio proyecto. Esto impone un
límite que conviene precisar, porque no afecta por igual a todo lo que se
mide.

**Lo que el diseño sí demuestra.** Que el ciclo cierra: una vulnerabilidad
presente se detecta, la corrección se aplica y el reataque confirma que ya no
funciona, conservando el objetivo su funcionalidad. Esa cadena es verificable
con independencia de quién escribió el objetivo, porque lo que se comprueba es
una transición de estado —vulnerable a no vulnerable— y no la capacidad de
reconocer código ajeno.

**Lo que el diseño no demuestra.** Que el detector generalice a aplicaciones
escritas por terceros. Los doce vectores se miden contra objetivos cuyas
vulnerabilidades son precisamente las que el catálogo describe, de modo que la
tasa de detección del apartado 8.1 no debe leerse como una medida de
generalización.

**Por qué la medición de falsos positivos sí es exigente.** Los escenarios de
control (b) y (c) están construidos deliberadamente como el caso más
desfavorable para un escáner, no como uno benigno: ruta catch-all que responde
200 a todo, cabecera `Allow` que anuncia métodos que luego rechaza, banner con
CVE conocidos, formulario de acceso en todas las páginas, traceback citado en
el contenido, respuesta 403 ante cualquier parámetro, y comodín DNS que hace
resolver los 70 nombres de la lista. Un detector laxo obtiene aquí decenas de
falsos positivos: de hecho, las versiones previas de este sistema los
obtuvieron, y esa es la medición que consta en el apartado 8.5. Que la cifra
actual sea cero contra un objetivo diseñado para engañarlo es, por tanto, un
resultado y no una consecuencia de haber elegido un objetivo cómodo.

**Trabajo pendiente identificado.** Medir contra objetivos vulnerables de
autoría independiente (OWASP Juice Shop, DVWA) para obtener una estimación de
generalización. Está declarado como limitación en el apartado 9.

### 6.6 Instrumentos de medición

Tres arneses ejecutables por línea de órdenes, que reproducen los resultados
reportados:

| Arnés | Qué mide |
|---|---|
| `python -m lab.validation --reps 3` | Ciclo completo sobre los objetivos del laboratorio |
| `python -m lab.recon_validation` | Reconocimiento de rutas y afirmaciones del informe |
| `python -m lab.domain_validation` | Reconocimiento de dominio, sin tráfico de red |

Además, 757 pruebas automatizadas fijan los criterios endurecidos, de
modo que una modificación posterior no pueda relajarlos sin que una prueba
falle.

---

## 7. Ejecución y construcción

### 7.1 Arquitectura

| Componente | Función |
|---|---|
| Objetivos del laboratorio | Dos aplicaciones web con 12 vulnerabilidades documentadas |
| Catálogo | Fuente única de verdad: nombre, severidad, CVSS, OWASP, CWE, corrección |
| Motor de ataque | Un vector por vulnerabilidad, con invariante estructural de evidencia |
| Reconocimiento | Rutas, cabeceras, métodos, criptografía, DNS, subdominios, correo |
| Auditoría genérica | Exploración y prueba automatizada sobre objetivos autorizados |
| Verificación | Control negativo, reproducibilidad y veredicto por hallazgo |
| Remediación | Propuesta de corrección, respaldo, validación sintáctica y aplicación |
| Detección | Doce reglas en formato Sigma, cada una declarando su fuente de registro |
| Trazabilidad | Correspondencia con CWE, CAPEC, MITRE ATT&CK y D3FEND |
| Arneses de medición | Cálculo de las matrices de confusión |
| Panel de control | Interfaz de operación y consulta de informes |

Implementación en Python. 28 246 líneas de código, 166 módulos y 757 pruebas
automatizadas. Desarrollado entre el 29 de mayo y el 22 de septiembre de 2026
en 42 revisiones registradas con control de versiones.

### 7.2 Resguardos incorporados

El módulo de remediación no escribe sobre el archivo si la ruta de destino
queda fuera del proyecto, si la corrección propuesta no compila, si el parche
elimina una firma de función del bloque que sustituye, si el respaldo releído
no coincide con el original, o si el archivo resultante completo no compila.
Ante cualquiera de estas condiciones elimina el respaldo y deja el archivo
intacto.

El motor aplica una invariante estructural: si durante un ataque no se recibió
ninguna respuesta del objetivo, no se emite hallazgo. Sin esta comprobación,
un objetivo caído produciría hallazgos.

### 7.3 Decisiones de diseño derivadas de medición

Cada entrada describe un criterio que el sistema aplicaba de forma incorrecta,
cómo se detectó el error y qué medición respalda su corrección. Se incluyen en
el plan porque documentan el razonamiento técnico del desarrollo, no solo su
resultado.

1. **Dir-busting sin calibrar.** Contar como existente cualquier respuesta que
   no sea 404 produce 94 falsos positivos contra un sitio con ruta catch-all.
   Corregido con calibración previa contra rutas aleatorias.

2. **Eco del framework leído como salida de la aplicación.** El cuerpo de un
   redireccionamiento lo escribe el framework e incluye la URL solicitada, con
   el payload dentro. Producía 37 hallazgos de inyección de comandos en un
   endpoint que solo redirige.

3. **Marcador en respuesta no-HTML.** Un endpoint que devuelve JSON contenía
   el marcador de XSS por un registro previo en la base de datos. Producía 37
   hallazgos falsos.

4. **Comodín DNS.** Con un comodín configurado, cualquier nombre resuelve y la
   lista completa de subdominios "existe": 82 reportados contra 3 reales.

5. **CVE inferido del número de versión.** Las distribuciones aplican el
   parche y conservan el número de versión, de modo que desde el exterior es
   imposible determinarlo. Los CVE pasaron a ser hipótesis etiquetadas, fuera
   del informe y fuera de la puntuación.

6. **Regla de detección sobre un registro que no contiene la señal.** Una
   regla declaraba detectar inyección de comandos en el registro de acceso,
   pero la herramienta se invoca por POST y el registro solo conserva la línea
   de petición: la regla no habría funcionado nunca en producción. Cada regla
   declara ahora su fuente de registro, y seis de las doce requieren
   instrumentar la aplicación.

7. **Criterio que penaliza al servidor bien configurado.** En TLS 1.3 las
   suites se renombraron sin incluir el intercambio de claves, porque la
   confidencialidad persistente es obligatoria (RFC 8446). Buscar `ECDHE` en
   el nombre marcaría como inseguros justamente a los servidores mejor
   configurados.

---

## 8. Resultados

Todos los valores de este apartado provienen de informes generados por los
arneses de medición del proyecto, con marca de tiempo y reproducibles con las
órdenes indicadas en 6.6. Informes de respaldo:

| Apartado | Informe |
|---|---|
| 8.1, 8.2 y 8.3 | `reports/validacion_20260928_164126.md` |
| 8.4 (reconocimiento) | `reports/recon_20260929_153946.md` |
| 8.4 (dominio) | `reports/domain_20260929_170732.md` |
| 8.5 | `reports/cobertura_attack_20260921_184030.md` |

### 8.1 Ciclo completo sobre los objetivos del laboratorio

Dos objetivos × doce vectores × tres repeticiones = 72 escenarios.
Corrida del 28 de septiembre de 2026, con el módulo de remediación asistida
activo.

| Indicador | Meta | Resultado | ¿Cumple? |
|---|---|---|:--:|
| Tasa de detección | ≥ 80 % | **100 %** (72 de 72) | Sí |
| Tasa de mitigación tras el parche | ≥ 80 % | **100 %** (72 de 72) | Sí |
| Preservación funcional | 100 % | **100 %** | Sí |
| Falsos positivos sobre objetivo corregido | 0 | **0** | Sí |
| Tiempo medio de detección | < 5 s | **0.65 s** (máx. 6.77 s) | Sí |
| Tiempo medio de análisis | < 20 s | **24.74 s** (máx. 74.75 s) | **No** |
| Tiempo medio de verificación del cierre | — | 0.09 s (máx. 0.38 s) | — |

**Sobre el criterio no cumplido.** El tiempo medio de análisis supera el umbral
fijado. La causa es identificable: el modelo se consume a través de una cuenta
gratuita con límite de tokens por minuto, y el sistema espera deliberadamente
antes de cada petición para no excederlo. Esa espera —no el cómputo— domina el
tiempo medido. El criterio se reporta como no cumplido porque lo es; la
alternativa sería suprimir la espera y provocar errores de cuota, lo que
degradaría un indicador más importante.

Matriz de confusión del detector:

```
                      | Realmente vuln | Realmente sano |
  detecta             |   VP = 72      |   FP = 0       |
  no detecta          |   FN = 0       |   VN = 72      |
```

Precisión 1.000 · Sensibilidad 1.000 · F1 1.000 · Exactitud 1.000

### 8.2 Origen de las correcciones aplicadas

El módulo de remediación propone la corrección mediante un modelo de lenguaje
y recurre a un catálogo local de respaldo cuando la respuesta del modelo no es
utilizable.

| Origen de la corrección | Proporción |
|---|---:|
| Propuesta por el modelo (Llama 3.3 / GPT-OSS vía Groq) | **98.6 %** |
| Catálogo local de respaldo | 1.4 % |

**Este es el resultado más relevante del apartado.** No mide que el modelo
participe, sino que sus correcciones *funcionan*: la tasa de mitigación se
mantiene en 100 % con 71 de las 72 correcciones generadas por el modelo. Es
decir, las correcciones propuestas automáticamente cerraron las
vulnerabilidades con la misma eficacia que las curadas manualmente.

El 1.4 % restante corresponde a respuestas del modelo que no pudieron
interpretarse como JSON válido tras dos intentos. El sistema recurrió entonces
al catálogo, que es precisamente la función del respaldo: una respuesta
inservible no debe interrumpir el ciclo.

**Comparación con la corrida previa.** Una medición anterior (22 de septiembre)
reportó 0 % de correcciones provenientes del modelo. La causa no era el diseño
sino la configuración: el arnés se ejecutó sin que la clave de API estuviera
disponible en el entorno, y el sistema resolvió las 72 correcciones desde el
catálogo. Se documenta aquí porque ilustra un riesgo real de medición: **un
componente puede parecer inútil cuando lo que falla es su configuración.**

### 8.3 Dispersión entre corridas

La media indica cuánto; la dispersión indica si ese cuánto se repite.

| Indicador | n | Media | Desv. típica | CV |
|---|---:|---:|---:|---:|
| Tasa de detección | 6 | 100.00 % | 0.00 % | **0.00 %** |
| Tasa de aplicación del parche | 6 | 100.00 % | 0.00 % | **0.00 %** |
| Tasa de mitigación | 6 | 100.00 % | 0.00 % | **0.00 %** |
| Preservación funcional | 6 | 100.00 % | 0.00 % | **0.00 %** |
| Tiempo de ataque | 6 | 649.47 ms | 45.92 ms | 7.07 % |
| Tiempo de verificación | 6 | 90.60 ms | 23.22 ms | 25.63 % |

Las cuatro tasas presentan desviación típica nula: el resultado se repitió de
forma idéntica en las seis corridas. La dispersión se concentra en los tiempos,
que dependen de la carga del equipo y de la latencia de red.

### 8.4 Reconocimiento y análisis de dominio

Medición ejecutada el 28 de septiembre de 2026. Informes de respaldo:
`reports/recon_20260929_153946.md` y `reports/domain_20260929_170732.md`.

| Arnés | VP | FP | FN | VN | Precisión | Sensibilidad | Especificidad | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Reconocimiento de rutas y afirmaciones | 13 | **0** | 0 | 120 | 1.000 | 1.000 | 1.000 | 1.000 |
| Análisis de dominio | 48 | **0** | 0 | 506 | 1.000 | 1.000 | 1.000 | 1.000 |

**Diseño de los escenarios de control.** Ambos están construidos
deliberadamente como el caso más desfavorable para un escáner:

- *Reconocimiento*: aplicación de página única con ruta catch-all que responde
  200 a cualquier ruta, repite en el cuerpo la ruta solicitada y menciona las
  palabras «admin», «configuración» y «API_KEY». Además reúne las trampas que
  producen falsos positivos contra un sitio real: anuncia PUT, DELETE y TRACE
  en la cabecera `Allow` pero los responde con 405, publica un banner con CVE
  conocidos, tiene un formulario de acceso en la cabecera, cita un traceback
  en su página de ayuda y responde 403 a cualquier petición con parámetros.
- *Dominio*: la zona limpia está bien configurada **y tiene comodín DNS**, de
  modo que los 70 nombres de la lista resuelven. Es la configuración que
  convierte a un escáner sin calibrar en una máquina de falsos positivos. La
  zona expuesta carece de SPF y DMARC, tiene un CNAME huérfano, un bucket sin
  reclamar, transferencia de zona abierta, Redis y MySQL visibles y un
  certificado vencido emitido para otro nombre.

Se miden dos dimensiones por separado: las **rutas** que el sistema reporta y
las **afirmaciones** que hace sobre el objetivo (cabeceras, métodos, WAF,
CORS, paneles, CVE). La segunda dimensión se incorporó porque el objetivo de
control original resultaba demasiado benigno; al añadirle las trampas
anteriores aparecieron siete falsos positivos que antes no se medían.

### 8.5 Cobertura de marcos de referencia

De las once técnicas de reconocimiento de MITRE ATT&CK que un escáner web
autorizado puede ejercer, el sistema cubre **nueve por completo (81.8 %)**, una
parcialmente y una no. El criterio es estricto: cuenta únicamente lo que
ejerce el módulo de reconocimiento, y las coberturas parciales no suman.

### 8.6 Medición contra código de autoría independiente

Los apartados anteriores miden el sistema contra objetivos construidos
por el propio proyecto. Este lo mide contra **OWASP PyGoat**, una
aplicación deliberadamente vulnerable desarrollada por terceros
(Django), desplegada localmente para la prueba.

| Indicador | Resultado |
|---|---|
| Páginas recorridas | 60 |
| Parámetros probados | 2 760 |
| Peticiones | 11 125 |
| Hallazgos | 3 |
| **Confirmados por control negativo** | **2** |
| Refutados | 1 |
| No concluyentes | 0 |
| **Falsos positivos** | **0** |

Los dos hallazgos confirmados corresponden a los laboratorios de XSS
que el propio PyGoat documenta como vulnerables: son verdaderos
positivos sobre código que este proyecto no escribió.

**Lo que esta medición no dice.** No es una tasa de recall. PyGoat
expone más laboratorios de los que se encontraron, y uno de los tres
hallazgos fue refutado por el control negativo sin que se haya
determinado si era un falso negativo. Reportar «2 de 2» sería contar
únicamente los aciertos. Obtener una cifra de recall exige inventariar
previamente qué expone el objetivo por HTTP, y está identificado como
trabajo pendiente.

**Valor metodológico de la prueba.** Su aportación principal no fue el
número, sino que **reveló seis defectos del sistema que las tres
matrices de confusión no detectaban**, todos ellos invisibles contra
los objetivos propios porque estos están construidos como el sistema
espera:

| Defecto | Cómo se manifestaba |
|---|---|
| Sin soporte de autenticación | 11 001 peticiones para auditar una sola página |
| Inyección solo por GET | El objetivo recibe 43 entradas por POST y 3 por GET |
| El recorrido solo sigue enlaces `<a href>` | 51 páginas recorridas, cero formularios hallados |
| El cuerpo POST sobrescribía el token anti-CSRF | El servidor rechazaba toda petición; el informe salía limpio |
| Los formularios se probaban tras la corroboración | Hallazgos sin veredicto en el informe |
| La corroboración usaba un transporte distinto al de la detección | Hallazgos válidos quedaban sin reproducir |

Ninguno era sutil —el primero gastaba once mil peticiones en una
página— y ninguno aparecía con precisión y sensibilidad de 1.000 en
los tres arneses propios.

### 8.7 Falsos positivos corregidos durante el desarrollo

| Módulo | Antes | Después | Eliminados |
|---|---:|---:|---:|
| Descubrimiento de rutas | 94 | 0 | 94 |
| Auditoría genérica | 81 hallazgos | 6 | 75 |
| Subdominios | 82 | 3 reales | 79 |
| Reconocimiento externo | 7 | 0 | 7 |
| | | **Total** | **255** |

---

## 9. Conclusiones

**1. La meta de ingeniería se cumplió sobre los escenarios medidos, con una
excepción declarada.** El sistema alcanza tasa de falsos positivos nula sin
pérdida de detecciones reales en los tres arneses de medición, y las cuatro
tasas se repitieron de forma idéntica en las seis corridas (desviación típica
nula). El único criterio no alcanzado es el tiempo medio de análisis, que
superó el umbral de 20 s por efecto de la espera deliberada que impone el
límite de tokens de la cuenta gratuita empleada.

**2. El control negativo es el instrumento decisivo.** Los 255 falsos
positivos corregidos durante el desarrollo comparten una causa: un criterio
que se activaba con algo distinto de lo que afirmaba medir. El control
negativo —repetir la prueba con un valor inofensivo— los revela sin necesidad
de conocer la verdad del objetivo, lo que lo hace aplicable a sistemas reales
donde esa verdad no existe.

**3. Un umbral publicado por una herramienta reconocida no se adopta por
autoridad.** El caso de simhash lo ilustra: un umbral correcto para su
contexto de origen resultó inaplicable al caso propio, y solo la medición lo
reveló.

**4. La verdad conocida es construible.** El obstáculo para medir un detector
es que los sistemas reales no revelan sus vulnerabilidades. Construir el
objetivo junto con el auditor resuelve ese obstáculo y permite reportar la
matriz de confusión del propio sistema, algo que las herramientas comerciales
no publican.

**5. Un arnés construido contra el objetivo propio mide lo que el
objetivo propio tiene.** Los tres arneses arrojan precisión y
sensibilidad de 1.000, y aun así la primera medición contra una
aplicación de autoría independiente (OWASP PyGoat) reveló seis
defectos del sistema que ninguno de ellos detectaba: falta de
autenticación, inyección solo por GET, recorrido limitado a enlaces,
sobrescritura del token anti-CSRF, orden incorrecto entre barrido y
corroboración, y verificación por un transporte distinto al de la
detección. Todos eran invisibles contra los objetivos propios porque
estos están construidos como el sistema espera encontrarlos.

Es la conclusión metodológica más importante del trabajo: **medir con
rigor no basta si se mide siempre contra lo mismo.** Tras las
correcciones, el sistema obtuvo 2 verdaderos positivos y 0 falsos
positivos sobre PyGoat. La tasa de recall sobre código ajeno sigue sin
medirse y es el trabajo pendiente identificado.

**6. La remediación asistida produce correcciones que funcionan.** El 98.6 %
de las correcciones aplicadas (71 de 72) fueron generadas por el modelo de
lenguaje, y la tasa de mitigación se mantuvo en 100 %. Es decir, las
correcciones propuestas automáticamente cerraron las vulnerabilidades con la
misma eficacia que las curadas manualmente. El 1.4 % restante corresponde a
respuestas que no pudieron interpretarse y que el catálogo de respaldo
resolvió sin interrumpir el ciclo, que es su función.

**7. Un componente puede parecer inútil cuando lo que falla es su
configuración.** Una medición previa de este mismo sistema reportó 0 % de
correcciones provenientes del modelo, y la lectura natural de ese dato habría
sido que el componente no aportaba nada. La causa real era que el arnés se
ejecutó sin la clave de API disponible en el entorno. Es una variante del
error que este proyecto persigue en todo su desarrollo —concluir a partir de
una medición cuyo contexto no se comprobó— y su corrección movió el indicador
de 0 % a 98.6 % sin modificar una sola línea del componente evaluado.

---

## 10. Referencias bibliográficas

*(Listado completo en el documento `bibliografia.md`, con indicación del
criterio concreto que cada fuente aporta al sistema.)*

Marcos y taxonomías: OWASP Top 10 (2021); OWASP Web Security Testing Guide
v4.2; MITRE CWE; MITRE ATT&CK Enterprise; MITRE CAPEC; MITRE D3FEND; CVSS v3.1
(FIRST.org); Sigma (SigmaHQ).

Especificaciones IETF: RFC 2606; RFC 7208; RFC 7465; RFC 7482; RFC 7483;
RFC 7484; RFC 7505; RFC 8446; RFC 8460; RFC 8461; RFC 8996.

Herramientas cuyos criterios se estudiaron y portaron: ffuf (Hoikkala);
feroxbuster (Risher); nuclei (ProjectDiscovery); SSLyze (Diquet); testssl.sh
(Wetter); can-i-take-over-xyz (Overflow y colaboradores).

Tecnologías de implementación: Flask; Streamlit; cryptography; dnspython;
Requests; Llama 3.3 (Meta) vía Groq; pytest.
