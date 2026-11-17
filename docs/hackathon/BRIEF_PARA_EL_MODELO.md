# Brief completo — Hackathon Jalisco Internacional 2026

**Para pegar en una conversación nueva con el modelo que va a producir los entregables.**
Todo lo que sigue está verificado contra las fuentes que se citan. Lo que no
está verificado se marca con ⚠.

---

## 0. Qué se te pide

Produce los **seis entregables** del Hackathon Jalisco Internacional 2026 para
el proyecto **IACYBERSECURITY**, en el **Reto 03 — Industria 4.0**.

Hay un proyecto real, funcionando y medido. **No inventes resultados, cifras ni
funcionalidades.** Todo lo medido está en la sección 4; si necesitas un dato que
no esté ahí, pídelo o decláralo como no medido.

---

## 1. Reglas del hackathon que no se pueden incumplir

Del *Kit del Reto Hackathon Jalisco 2026* (17 páginas, publicado el 3 de
noviembre de 2026). Las siete indicaciones aplican a los cinco retos:

1. **Delimita el problema.** Elegir un municipio, región o grupo de población de
   Jalisco y explicar por qué. Decir **quién usaría la solución** y **con qué
   indicador** se mide si la situación mejora.
2. **Usar al menos dos datasets del catálogo** de 45 del anexo A. Otras fuentes
   pueden complementar, pero **no cuentan** como los dos obligatorios.
3. **Demostrar cómo se usó cada dataset.** Citar nombre, institución, año o
   periodo y cobertura (municipal, estatal), y explicar **qué datos se tomaron y
   para qué**: describir el problema, diseñar la solución o comprobar
   resultados. *Mencionar la fuente sin usar sus datos no cuenta.*
4. **Integrar tres áreas de conocimiento** distintas y explicar qué aportó cada
   una. No hace falta que los integrantes estudien tres carreras distintas.
5. **Prototipo de software** que se pueda mostrar funcionando. Si algo está
   simulado, decirlo y explicar qué falta.
6. **Citar fuentes y declarar el uso de IA**, claramente, en la presentación.
7. **Revisar los cinco criterios de éxito** del reto antes de entregar.

### Criterios de éxito del Reto 03 (son la lista de revisión)

1. Identificar y caracterizar **el problema productivo con datos específicos del
   contexto industrial de Jalisco**.
2. Proponer una solución tecnológica funcional o prototipada que responda
   directamente al problema identificado.
3. Demostrar el uso de al menos dos datasets de fuentes oficiales verificables.
4. Integrar perspectivas de al menos tres áreas de conocimiento distintas.
5. **Incluir un análisis de viabilidad que contemple la escala, el costo de
   implementación y el perfil de la empresa objetivo.**

> El criterio 5 es el más débil del proyecto hoy: no existe escrito. Es donde un
> jurado de Industria 4.0 va a apretar. Hay que escribirlo con los datos de la
> sección 4, no con supuestos.

### Nota propia del Reto 03

> «Muchos datos de máquinas y fábricas no son públicos. Puedes simular sensores
> o generar datos de prueba para demostrar tu prototipo, siempre que lo digas
> claramente. **Los datos simulados no cuentan como los dos datasets
> obligatorios.**»

---

## 2. Fechas y entregables

| Cuándo | Qué |
|---|---|
| **15 de noviembre de 2026, a más tardar** | Subir el proyecto a la plataforma del Hackathon, en una carpeta en la nube (p. ej. Google Drive) con permiso de lectura para cualquiera con el enlace. **Una carpeta por entregable.** |
| 20 y 21 de noviembre de 2026 | Presentación virtual, **15 minutos**, ante los expertos |
| Enero de 2027 | Los 15 mejores pasan a la Gran Final presencial (Guadalajara o Realicó, La Pampa) |

### Los seis entregables y su formato

| Código (anexo B) | Entregable | Formato | Qué debe contener |
|---|---|---|---|
| **RC** | Reporte científico | **Formato propuesto:** https://bit.ly/4fRr2VM | Problema, fuentes y datasets, método y viabilidad. Aquí se explica cómo se usó cada dataset y qué aportó cada área de conocimiento |
| **INFO** | Infografía | Libre | Problema, solución e impacto |
| **MU** | Manual de usuario | Libre | Cómo se usa el software y **cuáles son sus limitaciones** |
| **ET** | Entregable técnico | Libre | Código o archivos del prototipo y lo necesario para probarlo |
| **PITCH** | Presentación ejecutiva | Libre (PPT, Canva, PDF) | **Máximo 8 diapositivas.** Síntesis defendible |
| **VIDEO** | Video demostrativo | **Publicado en YouTube** | El software funcionando y resultados observables |

**Obligatorio además:** usar los identificadores gráficos del Hackathon,
descargables de `www.hackathon.solacyt.org`.
Dudas: `contacto@solacyt.org`, indicando el número de equipo.

---

## 3. El proyecto y el encuadre al Reto 03

### Qué es IACYBERSECURITY

Una herramienta que audita la seguridad de aplicaciones web **cerrando el ciclo
completo**: ataca, descarta sus propias falsas alarmas, corrige con inteligencia
artificial y vuelve a atacar para comprobar que la falla quedó cerrada y que la
aplicación sigue funcionando.

Corre **entero en la computadora del usuario**: sin servidor, sin cuentas, sin
privilegios de administrador y con **costo de operación $0**.

### Por qué encaja en Industria 4.0 (este es el argumento, úsalo)

El reto dice que el problema de las MIPYMES es que **«tienen acceso limitado a
soluciones tecnológicas adaptadas a su escala y presupuesto»**.

El argumento de fondo: **la Industria 4.0 consiste en conectar la operación, y
conectarla es exactamente lo que la expone.** Una MIPYME que digitaliza —tablero
de producción, pedidos en línea, acceso remoto a su sistema— abre una puerta que
antes no existía, y no tiene con qué comprobar que quedó cerrada. La seguridad
no es un añadido a la Industria 4.0: es su condición previa.

El ámbito del reto que lo cubre es el primero: *«automatización de procesos:
… automatizar tareas repetitivas en líneas de manufactura **o servicios**»*.
Auditar una aplicación es hoy trabajo manual y repetitivo —reproducir hallazgo
por hallazgo a mano—; eso es lo que automatiza el sistema.

> **Sé honesto en el reporte:** este es el segundo mejor encaje, no el primero.
> El proyecto nació como laboratorio educativo de seguridad. No finjas que nació
> para Industria 4.0; defiende por qué sirve ahí.

### Los tres ámbitos del Reto 03 (textual)

- **Automatización de procesos:** reducir intervención manual, mejorar la
  consistencia de la producción o automatizar tareas repetitivas en líneas de
  manufactura o servicios. ← *el nuestro*
- **Mantenimiento predictivo:** anticipar fallas en maquinaria o equipos.
- **Cadena de suministro inteligente:** trazabilidad, logística o gestión de
  proveedores.

---

## 4. Datos verificados (no inventar ninguno)

### 4.1 Datasets obligatorios elegidos

**Dataset #27 del catálogo — Uso de tecnología digital en los negocios
(Censos Económicos 2024, INEGI).** Cobertura: entidad federativa.
Fuente: comunicado de prensa 93/25, *Censos Económicos 2024, resultados
definitivos, Jalisco*, 24 de julio de 2025.
https://www.inegi.org.mx/contenidos/saladeprensa/boletines/2025/ce/CE_2024_Def_Jal.pdf

| Dato (Jalisco) | Cifra |
|---|---|
| Establecimientos en 2024 | **426 865** (2 508 898 personas ocupadas) |
| Unidades económicas del sector privado y paraestatal, 2023 | **365 421** (2 092 026 personas) |
| **Microempresas** (≤ 10 personas) | **94.2 %** de las unidades; 40.6 % del personal; 20.9 % del valor agregado |
| Pymes (11 a 250) / Grandes (> 250) | 5.6 % / 0.2 % |
| **Unidades que usaron internet para sus actividades** | **106 816** |
| De esas, que usaron herramientas digitales | **93 976** |
| Herramientas más frecuentes | Buscadores 83.2 %, repositorios 61.1 % |
| Unidades informales, 2023 | 51.3 % (formales 48.7 %) |

> **El dato de internet se preguntó por primera vez en esta edición del censo.**
> Es nuevo, es oficial, y es exactamente el problema: 106 816 negocios de Jalisco
> ya están conectados, la inmensa mayoría son microempresas, y ninguno tiene con
> qué comprobar que esa conexión no es una puerta abierta.

**Dataset #20 del catálogo — Censo Económico (INEGI).** «Producción, valor
agregado, empleo y establecimientos **por sector y municipio** en Jalisco».
Es la fuente de la tabla de Tonalá de la sección 4.2. **Con #27 y #20 ya están
los dos obligatorios**, y los dos son entradas distintas del catálogo del
anexo A.

⚠ **Riesgo a tener en cuenta:** #20 y #27 salen los dos de los Censos
Económicos 2024. Son entradas separadas del catálogo, así que cumplen la letra
de la indicación 2, pero un jurado estricto podría leerlos como una sola fuente.
**Recomendación: sumar un tercero de otro instrumento** para que no haya
discusión:

- **#09 DENUE (INEGI)** — registro georreferenciado de empresas por giro, tamaño
  y ubicación. Es el mejor para **delimitar el municipio** y contar el universo
  concreto. ⚠ **No se puede descargar con un enlace**: INEGI lo reparte con un
  programa de escritorio o con una API que pide un token gratuito.
- **#06 Indicadores municipales de Jalisco (IIEG)** — 125 municipios, datos
  socioeconómicos y de servicios. Accesible sin token. Alternativa si el DENUE
  no se consigue.
- **#23 ENAPROCE (INEGI, 2018)** — nivel de tecnificación, adopción digital y
  **capacitación** en MIPYMES. Es otro instrumento (encuesta, no censo) y
  justifica una decisión de diseño: si las MIPYMES tienen poca capacitación, la
  herramienta tiene que explicar en español y correr sin especialista. **Es el
  tercero más fácil de conseguir y el que mejor cierra el argumento.**

⚠ **Una cifra que NO se debe usar:** un buscador atribuyó a Jalisco «6.1 % de
unidades económicas con ventas por internet». Se fue al comunicado oficial y
**no está ahí** — venía de un análisis del ITESO, no del censo. No citarla como
dato del INEGI.

### 4.2 El municipio: Tonalá — y por qué

**Tonalá está elegido.** No por cercanía: por lo que dicen los datos.

Fuente: INEGI, *Censos Económicos 2024 — Minimonografía Jalisco*, tabla 2,
«Los 10 municipios con mayor participación según variables seleccionadas, 2023».
https://www.inegi.org.mx/contenidos/programas/ce/2024/doc/mjal_ce24.pdf

| Municipio | Unidades económicas | Personal ocupado | Remuneraciones | Valor agregado |
|---|---|---|---|---|
| Guadalajara | 24.5 % | 30.2 % | 29.9 % | 28.8 % |
| Zapopan | 13.3 % | 19.9 % | 24.7 % | 24.0 % |
| San Pedro Tlaquepaque | 6.7 % | 7.4 % | 8.4 % | 9.5 % |
| Tlajomulco de Zúñiga | 4.9 % | 6.6 % | 9.0 % | 8.3 % |
| **Tonalá** | **4.9 %** | **2.9 %** | **1.6 %** | **1.7 %** |

**El argumento sale solo de esa fila.** Tonalá concentra el **4.9 % de las
unidades económicas** del estado y solo el **1.7 % del valor agregado**: es el
municipio del área metropolitana con más negocios por unidad de valor
producido. Muchísimos establecimientos muy pequeños.

Compáralo: Guadalajara produce 1.18 veces más valor que unidades aporta;
Zapopan, 1.80. **Tonalá, 0.35.** Es el perfil exacto de la MIPYME que el reto
describe como la que *«tiene acceso limitado a soluciones tecnológicas
adaptadas a su escala y presupuesto»*.

**Cifra derivada, decláralo así:** 4.9 % de las 365 421 unidades económicas del
estado son **unas 17 900 unidades económicas en Tonalá**. Es una estimación
hecha a partir del porcentaje publicado, no un absoluto que el INEGI publique en
esa tabla. Si consigues el absoluto en los tabulados del CE 2024 (Tonalá es el
municipio 097 de Jalisco), úsalo y cita el tabulado.

⚠ **Lo que falta y conviene conseguir:** el desglose de Tonalá **por tamaño de
unidad** y **por uso de internet**. El dato estatal de internet (106 816) no
está desglosado por municipio en el comunicado. Si no se consigue, dilo: se
aplica la proporción estatal y se declara como estimación.

### 4.3 Resultados medidos del sistema

Medición del 2 y 5 de noviembre de 2026. **72 escenarios** = 2 objetivos × 12
vectores × 3 repeticiones.

| Indicador | Umbral fijado antes de medir | Resultado |
|---|---|---|
| Detección sobre el objetivo vulnerable | ≥ 80 % | **100 %** (72 de 72) |
| Falsos positivos sobre el objetivo corregido | 0 | **0** |
| Mitigación verificada tras el parche | ≥ 80 % | **100 %** (72 de 72) |
| Preservación funcional tras el parche | 100 % | **100 %** (5 de 5 endpoints) |
| Detección por vector | < 5 s | **0.67 s** |
| Análisis y corrección por vulnerabilidad | < 20 s | **24.7 a 40.7 s — NO CUMPLIDO** |
| Reproducibilidad entre corridas | CV < 5 % | **0 %** en las tasas |
| Costo de operación | $0 | **$0** |

Matriz de confusión del ciclo: **VP 72 · FP 0 · FN 0 · VN 72**.
Otros dos barridos con verdad conocida: rutas y archivos expuestos **41 aciertos,
0 falsos**; configuración de dominio y correo **48 aciertos, 0 falsos**.

**Contra código ajeno** (OWASP PyGoat, que no escribimos): 3 hallazgos,
**2 corroborados** (laboratorios de XSS documentados por el propio proyecto) y
**1 refutado** por su control negativo. ⚠ **La sensibilidad no está medida**: no
se conoce el inventario completo de lo que PyGoat expone, así que no se puede
decir «2 de 2».

**Reproducibilidad en otro equipo:** instalado desde cero en un entorno nuevo,
sin privilegios de administrador, las tres tasas se reprodujeron sin variación y
el tiempo de ataque cambió **0.8 %**.

**Errores propios corregidos: 255 falsos positivos** de la propia herramienta,
por módulo:

| Módulo | Antes | Después |
|---|---|---|
| Descubrimiento de rutas | 94 | 0 |
| Subdominios | 82 | 3 |
| Auditoría genérica | 81 | 6 |
| Reconocimiento externo | 7 | 0 |

**Alcance del desarrollo:** 30 283 líneas de código, 170 módulos, **982 pruebas
automatizadas**, 73 registros de control de versiones en 16 días de trabajo
entre el 29 de mayo y el 6 de noviembre de 2026.

### 4.4 Las doce vulnerabilidades del catálogo (todas del OWASP Top 10)

Inyección SQL · XSS reflejado · XSS almacenado · Ejecución remota por carga de
archivos · Referencia directa insegura a objetos · Recorrido de rutas ·
Inyección de comandos · Divulgación de información · Falsificación de petición
del lado del servidor · Inyección de plantillas · Redirección abierta ·
Falsificación de petición entre sitios.

### 4.5 La aportación metodológica (es lo distintivo, úsalo)

**El control negativo.** Cada hallazgo se repite con un valor inofensivo en el
mismo campo. Si el criterio también se activa sin ataque, el hallazgo se
descarta: no medía lo que afirmaba medir. Es el control de un experimento
aplicado a un criterio de software.

En la búsqueda de patentes realizada (Google Patents, Justia, USPTO, Espacenet y
WIPO PATENTSCOPE; pendiente el IMPI) **no apareció en ninguna de las fichas
revisadas**. Hay patentes que reducen falsos positivos atacando de verdad
(EP 3100192, Cronus Cyber, 2014) y que validan un hallazgo para priorizar
(EP 4575858, Wiz, 2023), pero ninguna comprueba que el criterio **no** se active
sin ataque.

**La IA opina, no decide.** El modelo propone el parche y lo explica en español,
pero nunca cambia un veredicto: verificar es observar el efecto en el objetivo, y
el modelo no toca el objetivo. Si su parche no pasa las validaciones, entra el
del catálogo local, y el informe dice cuál se aplicó.

---

## 5. Las tres áreas de conocimiento

Propuesta (ajústala si encuentras mejor argumento, pero **explica qué aportó
cada una**, que es lo que pide la indicación 4):

| Área | Qué aportó |
|---|---|
| **Ingeniería de software** | La arquitectura del ciclo cerrado, el catálogo como fuente única, el parcheador con respaldo y validación, las 982 pruebas |
| **Seguridad informática** | Los doce vectores del OWASP Top 10, los criterios de explotación, el mapeo a CWE/CVSS/MITRE ATT&CK, las reglas de detección Sigma |
| **Estadística / diseño experimental** | El banco de verdad conocida, las matrices de confusión, el control negativo, las repeticiones y el criterio de reproducibilidad |

Una cuarta posible, si el reporte la necesita: **economía / análisis del sector
productivo**, para el perfil de la MIPYME objetivo con los Censos Económicos.

---

## 6. Qué falta decidir y producir

### Decisiones abiertas

1. ~~El municipio~~ — **resuelto: Tonalá.** La justificación con datos está en
   la sección 4.2.
2. **El indicador de mejora.** Debe ser medible. Candidatos: vulnerabilidades
   del OWASP Top 10 abiertas y verificadas como cerradas por empresa; costo de
   una auditoría (de $N a $0); días entre detección y cierre verificado.
3. **El perfil de empresa objetivo** (giro y tamaño), para el análisis de
   viabilidad del criterio 5.

### El análisis de viabilidad (criterio 5) — lo que hay que escribir

Con datos reales, no supuestos. Elementos disponibles:

- **Costo:** $0 de operación. Herramientas libres. La IA usa una cuenta gratuita
  con límite de tokens por minuto, que es la causa medida de los 24.7 a 40.7 s.
- **Escala:** corre en una computadora común, sin servidor ni cuentas, sin
  privilegios de administrador.
- **Perfil de la empresa objetivo:** 94.2 % de las unidades económicas de
  Jalisco son microempresas; 106 816 usan internet.
- **Límite honesto:** quien lo use necesita acceso al código de su sitio para
  aplicar el parche. Para una MIPYME con sitio hecho por terceros, el sistema
  **detecta y explica**, pero el parche lo aplica quien mantiene el sitio.

---

## 7. Límites que hay que declarar (no esconder)

El proyecto gana credibilidad por decir lo que no sabe. Repítelo en el reporte:

- El **umbral de 20 s no se cumplió** (24.7 a 40.7 s). La causa está medida: el
  límite de tokens por minuto de la cuenta gratuita, no el cómputo — la
  detección, que no llama al modelo, tarda 0.67 s.
- La **sensibilidad frente a código ajeno no está medida**.
- El recorrido **no ejecuta JavaScript** y el sistema **no inicia sesión por sí
  mismo**: la superficie accesible solo por navegación dinámica queda sin
  auditar.
- El motor **rechaza todo objetivo que no sea local**; los módulos de
  reconocimiento solo apuntan a un sitio externo si quien los invoca declara
  tener autorización. El acceso no autorizado es delito (Código Penal Federal,
  arts. 211 bis 1 y siguientes).
- Los datos del laboratorio son **ficticios** y el registro advierte de no usar
  contraseñas reales.
- La evaluación con especialistas y con usuarios sin formación técnica está
  **diseñada y pendiente de aplicar**.
- El camino de la IA **no es determinista**: entre 3 y 7 de sus 12 parches no
  pasan las validaciones según la corrida, y por eso las cifras del capítulo de
  resultados se miden con los parches del catálogo, que sí lo son.

---

## 8. Qué ya existe y se puede reutilizar

En el repositorio del proyecto:

| Archivo | Qué es | Sirve para |
|---|---|---|
| `docs/fecijal/ANEXO2_protocolo_IACYBERSECURITY.docx` | Protocolo de 36 páginas: antecedentes, meta de ingeniería, metodología, resultados, 37 referencias | Base del **RC** |
| `docs/fecijal/cartel/cartel_cientifico_*.pdf` | Cartel de 90 × 130 cm con 5 figuras vectoriales | Base de la **INFO** |
| `docs/fecijal/cartel/cartel.py` | Generador del cartel desde `contenido.py` | Rehacer la infografía |
| `docs/fecijal/triptico/contenido.py` | **Fuente única del texto**: todas las secciones | Reutilizar redacción |
| `docs/capturas/*.png` | Capturas del panel y de los objetivos de prueba | **MU**, **PITCH**, **VIDEO** |
| El código del sistema | 30 283 líneas, 170 módulos, 982 pruebas | **ET** |

**Importante:** el protocolo y el cartel están escritos para FECIJAL, con
encuadre educativo. **Hay que reencuadrarlos a Industria 4.0 y a Jalisco**, no
copiarlos tal cual.

---

## 9. Cómo quiero que trabajes

1. **No inventes cifras.** Si una cifra no está en la sección 4, no existe.
2. **Cada dataset debe usarse, no citarse.** Por cada uno: qué dato se tomó, de
   qué año, con qué cobertura y para qué sirvió.
3. **Separa lo medido de lo estimado.** Si estimas, dilo y di con qué supuesto.
4. **Declara el uso de IA** en la presentación, como pide la indicación 6.
5. **Usa los identificadores gráficos del Hackathon** en los documentos.
6. **Entrega los seis, con los códigos de carpeta del anexo B**: RC, INFO, MU,
   ET, PITCH, VIDEO.
7. Si algo del brief te parece insuficiente para cumplir un criterio,
   **dilo antes de escribir**, no lo rellenes.

---

## 10. Datos del equipo

| Campo | Valor |
|---|---|
| Proyecto | IACYBERSECURITY |
| Integrantes | Israel Valeriano González González · Haziel González Casas |
| Asesor | Pedro Ulises Martínez Rangel |
| Reto | 03 — Industria 4.0 |
| ⚠ Número de equipo | **Falta.** Lo piden para cualquier duda a `contacto@solacyt.org` |
