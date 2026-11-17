# Declaratoria de Uso Ético y Responsable de Inteligencia Artificial

**BORRADOR DE TRABAJO — Anexo 3, FECIJal 2026**

> **Advertencia antes de usar este documento.** Las secciones marcadas con
> `[VERIFICAR]` contienen afirmaciones sobre tu propia participación que
> **solo tú puedes sostener**. No las firmes sin leerlas y ajustarlas a lo
> que realmente ocurrió. Una declaratoria que exagere tu contribución es peor
> que una que la describa con exactitud: el punto 6.3 de la convocatoria
> sanciona la sustitución de la autoría intelectual, y tres evaluadores
> especialistas van a conversar contigo sobre el proyecto.
>
> Las secciones sin marca son hechos verificables en el repositorio y puedes
> sostenerlas sin problema.

---

## 1. Herramientas de inteligencia artificial empleadas

Se declara el uso de las siguientes herramientas durante el desarrollo del
proyecto:

**1.1 Asistente de programación (Claude, de Anthropic).**
Empleado como herramienta de apoyo en la escritura de código, la redacción de
documentación técnica y la revisión de la implementación. Su participación
está registrada de forma explícita y verificable en el historial de control de
versiones del proyecto: **40 de las 42 revisiones incluyen la línea
`Co-Authored-By: Claude`**, conforme a la práctica estándar de atribución de
asistencia automatizada en repositorios de software.

El proyecto no oculta esta participación: es consultable por cualquier
evaluador mediante `git log` sobre el repositorio entregado.

**1.2 Modelo de lenguaje Llama 3.3 (Meta), servido por la API de Groq.**
Este uso es distinto del anterior: **no es una herramienta de desarrollo, es
un componente del sistema construido.** El proyecto incluye un módulo de
remediación asistida que envía el bloque de código vulnerable al modelo y
recibe una propuesta de corrección. Su desempeño es objeto de medición del
propio proyecto, no un auxiliar de su elaboración.

---

## 2. Naturaleza y alcance del uso

### 2.1 En qué se empleó la asistencia automatizada

- Escritura de código de implementación a partir de especificaciones y
  decisiones de diseño definidas previamente.
- Redacción y ordenamiento de documentación técnica.
- Revisión de código en busca de errores e inconsistencias.
- Apoyo en la localización de la documentación oficial de los marcos de
  referencia empleados (OWASP, MITRE ATT&CK, CWE, CAPEC, RFC del IETF).

### 2.2 En qué NO se empleó

- **No se generaron ni alteraron datos, resultados o mediciones.** Todas las
  cifras reportadas provienen de la ejecución real de los arneses de medición
  del proyecto y son reproducibles con las órdenes documentadas. Los informes
  con marca de tiempo que las respaldan se entregan en la carpeta `reports/`.
- **No se fabricaron fuentes bibliográficas.** Cada referencia citada
  corresponde a un documento público verificable, y en cada caso se indica qué
  criterio concreto del sistema procede de ella.
- **No se sustituyó la verificación experimental.** Los criterios de detección
  no se dieron por buenos porque una herramienta los propusiera: se midieron
  contra un objetivo de verdad conocida, y varios se descartaron por esa
  medición.

---

## 3. Autoría intelectual del proyecto

`[VERIFICAR — esta sección es la que debes ajustar a la verdad de tu caso]`

Se declara que las siguientes aportaciones corresponden a quien suscribe:

- La identificación del problema abordado: la tasa de falsos positivos como
  obstáculo real para que una auditoría automatizada sea utilizable.
- La decisión metodológica central del proyecto: que un hallazgo no se reporte
  sin haber superado un control negativo y una comprobación de
  reproducibilidad.
- El diseño del esquema de medición: construir un objetivo de verdad conocida
  para poder calcular una matriz de confusión del propio sistema.
- La selección de los criterios portados de herramientas del sector y la
  decisión, en cada caso, de adoptarlos o descartarlos según el resultado de
  medirlos contra el caso propio.
- La interpretación de los resultados obtenidos y las conclusiones derivadas.

`[VERIFICAR: si alguna de estas cinco no describe lo que realmente hiciste,`
`quítala o reescríbela. Es preferible una lista corta y verdadera.]`

---

## 4. Evidencia del proceso de desarrollo

La participación intelectual de quien suscribe es comprobable por medios
independientes de esta declaración:

- **Historial de control de versiones**: 42 revisiones fechadas entre el 29 de
  mayo y el 22 de septiembre de 2026, cada una con el motivo del cambio
  documentado.
- **Registro de decisiones técnicas revertidas**: el proyecto documenta
  criterios que fueron implementados, medidos y posteriormente descartados por
  no resultar aplicables —por ejemplo, el umbral de similitud por simhash de
  feroxbuster, sustituido tras medir que arrojaba distancia 8 donde el umbral
  publicado es 3—. Un criterio descartado por medición propia es evidencia de
  juicio técnico ejercido.
- **255 falsos positivos identificados y corregidos**, cada uno con su causa
  documentada y su medición antes y después.
- **757 pruebas automatizadas** (en 44 archivos) que fijan los criterios endurecidos
  para impedir que se relajen en revisiones posteriores.

---

## 5. Declaración final

`[VERIFICAR — leer completa antes de firmar]`

Declaro que el uso de herramientas de inteligencia artificial en este proyecto
se limitó al apoyo complementario descrito en los apartados 1 y 2, sin
sustituir la autoría, el análisis, la metodología ni las aportaciones
intelectuales de quien suscribe; que los datos, resultados y fuentes
presentados son auténticos, reproducibles y no fueron generados ni alterados
por dichas herramientas; y que estoy en condiciones de explicar el problema
abordado, la metodología empleada, los resultados obtenidos y las conclusiones
del proyecto.

Nombre: `[COMPLETAR]`
Institución: `[COMPLETAR]`
Proyecto: `[COMPLETAR]`
Fecha: `[COMPLETAR]`
Firma: ______________________

---

## Anexo de trabajo: preguntas para autoevaluarte

No forma parte de la declaratoria. Es para que compruebes, antes de firmar,
que puedes sostener el apartado 3. Si puedes responder estas cinco sin
consultar notas, la declaración es sólida:

1. ¿Por qué se descartó simhash para comparar páginas de error, y qué se puso
   en su lugar?
2. ¿Por qué hay que calibrar con nombres aleatorios antes de contar
   subdominios, y qué pasa si no se hace?
3. ¿Por qué un 429 "por minuto" y un 429 "por día" no se tratan igual?
4. ¿Por qué una regla de detección que lee el registro de acceso no puede
   detectar una inyección enviada por POST?
5. ¿Por qué el control negativo se evalúa **antes** que la reproducibilidad?

Si alguna no la puedes contestar, esa parte del sistema todavía no es tuya.
Estúdiala en el repositorio: el razonamiento está documentado en las notas del
proyecto y en los mensajes de las revisiones correspondientes.
