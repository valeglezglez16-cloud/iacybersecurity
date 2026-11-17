# Antecedentes

Proyecto: sistema de auditoría de seguridad web con verificación de hallazgos.
FECIJal 2026 — Sistemas Informáticos (SI), nivel bachillerato.

---

## 1. El estado de la herramienta automatizada

La auditoría automatizada de seguridad web no es un campo nuevo. Existen
herramientas maduras y ampliamente adoptadas, que pueden agruparse en tres
familias según lo que hacen:

**Escáneres de vulnerabilidades.** OWASP ZAP, Burp Suite y Nuclei recorren un
sitio, inyectan valores en los puntos de entrada que encuentran y reportan las
respuestas que coinciden con un patrón conocido de vulnerabilidad.

**Herramientas de descubrimiento de contenido.** ffuf y feroxbuster prueban
listas de rutas contra un servidor para encontrar archivos y directorios que
no están enlazados desde la aplicación.

**Analizadores de configuración criptográfica.** SSLyze y testssl.sh negocian
conexiones con un servidor y reportan qué versiones de protocolo, qué cifrados
y qué características del certificado aceptó.

Las tres familias comparten una característica: **reportan, pero no
corroboran**. La herramienta emite un hallazgo cuando una respuesta coincide
con su criterio, y la tarea de decidir si ese hallazgo es real queda del lado
de quien lee el informe.

---

## 2. El problema que persiste: los falsos positivos

Que el falso positivo es el problema central de estas herramientas no es una
afirmación de este proyecto: **está escrito en las propias herramientas**, en
forma de funciones creadas específicamente para contenerlo.

- ffuf incorpora una opción de **calibración automática** (`-ac`) que, antes
  de probar la lista de rutas, solicita rutas aleatorias para aprender cómo
  responde ese servidor concreto a lo que no existe. Esa función existe porque
  la regla ingenua —"si no devuelve 404, existe"— falla contra cualquier sitio
  con ruta catch-all.

- feroxbuster incorpora **filtrado por similitud de contenido**, porque
  comparar el tamaño de las respuestas no basta para distinguir una página real
  de una página de error.

- Nuclei incorpora **matchers compuestos** (`matchers-condition: and`), que
  permiten exigir varias condiciones simultáneas antes de dar un hallazgo por
  bueno, precisamente porque una sola condición produce demasiados falsos.

La existencia de estas tres funciones, en tres herramientas independientes y
líderes en su nicho, es la mejor evidencia disponible de que el problema es
real y estructural.

Su consecuencia práctica es conocida por cualquiera que haya recibido el
informe de un escáner: un documento con decenas o centenas de entradas, en el
que las reales están mezcladas con las falsas y sin forma de distinguirlas.
Para una organización con personal de seguridad, eso significa horas de
triaje. Para una pequeña o mediana empresa, que no tiene ese personal,
significa que el informe no se usa.

---

## 3. Los laboratorios de práctica

En paralelo existe una segunda familia de proyectos: aplicaciones web
deliberadamente vulnerables, construidas para practicar. DVWA, OWASP Juice
Shop, WebGoat y bWAPP son las más conocidas.

Su aportación es que el conjunto de vulnerabilidades que contienen es
**conocido de antemano**. Eso permite algo que con un sitio real es imposible:
saber si una herramienta acertó o se equivocó, porque hay contra qué
contrastar el resultado.

Sin embargo, estos laboratorios son objetivos, no auditores. Sirven para que
una persona practique; no miden el desempeño de una herramienta ni cierran
las vulnerabilidades que contienen.

---

## 4. El vacío que aborda este proyecto

Las dos familias anteriores dejan tres huecos:

**Primero: el hallazgo no se corrobora.** Un escáner emite una afirmación
—"este parámetro es vulnerable a inyección"— basada en una sola observación.
Un método experimental exigiría, como mínimo, repetir la observación y
contrastarla con un control. Ninguna de las herramientas revisadas aplica un
control negativo antes de reportar.

**Segundo: el ciclo no se cierra.** La herramienta reporta y termina. Que la
vulnerabilidad se corrija, y sobre todo que la corrección **efectivamente la
cierre**, queda fuera de su alcance. En la práctica, verificar el cierre exige
repetir manualmente la auditoría.

**Tercero: la herramienta no se mide a sí misma.** Un escáner no publica su
propia tasa de error, entre otras razones porque medirla exige un objetivo del
que se conozca la verdad, y los objetivos reales no la ofrecen.

Este proyecto ataca los tres huecos combinando las dos familias: construye el
laboratorio de verdad conocida **y** el auditor, de modo que el segundo pueda
medirse contra el primero. Sobre esa base añade dos etapas que las
herramientas existentes no tienen —la corroboración de cada hallazgo mediante
control negativo, y la verificación de que el parche aplicado cerró la
vulnerabilidad— y reporta su propia matriz de confusión como resultado.

---

## 5. Antecedente metodológico: de dónde se toman los criterios

El proyecto no propone criterios de detección inventados. Cada criterio que
reduce falsos positivos se tomó de una herramienta del sector, se estudió, se
midió contra el laboratorio propio y, en los casos en que no resultó aplicable,
se sustituyó documentando el motivo.

Dos ejemplos de ese proceso:

**Caso en que el criterio ajeno se adoptó.** La calibración con rutas
aleatorias de ffuf se portó tal cual. Antes de aplicarla, el módulo de
descubrimiento producía 94 falsos positivos contra el objetivo de control;
después, 0, sin perder ninguna detección real.

**Caso en que el criterio ajeno se descartó.** El umbral de similitud de
feroxbuster (distancia de Hamming ≤ 3 sobre 64 bits, calculada con simhash) se
implementó y se midió: dos páginas de error idénticas salvo por la ruta
solicitada arrojaban distancia 8, muy por encima del umbral. La causa es que
simhash está pensado para documentos grandes, y una página de error no lo es.
Se sustituyó por normalización previa del texto variable —la ruta probada, los
números largos, el hexadecimal— y similitud de Jaccard, que es estable a
cualquier longitud.

Este segundo caso ilustra el criterio metodológico que rige el proyecto: un
umbral publicado por una herramienta reconocida no se adopta por autoridad,
se comprueba contra el caso propio.

---

## 6. Antecedente directo del propio proyecto

El sistema se desarrolló entre mayo y septiembre de 2026, en 42 revisiones
registradas con control de versiones. Varias de ellas documentan la corrección
de falsos positivos que el propio sistema producía, con la medición
correspondiente antes y después:

| Módulo | Falsos positivos antes | Después | Causa |
|---|---:|---:|---|
| Descubrimiento de rutas | 94 | 0 | Dir-busting sin calibrar |
| Auditoría genérica | 75 de 81 hallazgos | 6 hallazgos | Eco del framework leído como salida de la aplicación |
| Subdominios | 79 de 82 | 3 reales | Comodín DNS no detectado |
| Reconocimiento externo | 7 | 0 | Banner, cabeceras, WAF y fugas sin control |

Esta tabla es, en sí misma, un antecedente: describe el punto de partida real
del sistema y la distancia recorrida hasta su estado actual.
