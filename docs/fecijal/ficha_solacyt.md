# IACIBERSECURITY

## Sistema de auditoría y remediación automatizada de vulnerabilidades web con verificación de hallazgos

**Ficha técnica — SOLACYT / Infomatrix**

| | |
|---|---|
| **Categoría** | Desarrollo de Software / Ciberseguridad |
| **Nivel** | Media Superior |
| **Integrantes** | Haziel González Casas · Israel Valeriano González |
| **Institución** | Centro de Enseñanza Técnica Industrial (CETI) |
| **Carrera** | Desarrollo de Software |
| **Asesor técnico** | Pedro Ulises Martínez Rangel |
| **Asesor metodológico** | Pedro Rodríguez Álvarez |

---

## 1. Resumen ejecutivo

Las herramientas de auditoría de seguridad web automatizada producen falsos
positivos en cantidad suficiente para inutilizar sus informes, y no verifican
que las correcciones aplicadas cierren realmente las vulnerabilidades.
IACIBERSECURITY es un sistema que cierra ese ciclo: detecta la vulnerabilidad,
corrobora el hallazgo mediante un control negativo antes de reportarlo, genera
la corrección con un modelo de lenguaje, la aplica mediante parcheo quirúrgico
—sustituyendo únicamente el bloque afectado— y vuelve a atacar para verificar
el cierre. Para medir su propio desempeño incorpora objetivos de verdad
conocida, lo que permite calcular su matriz de confusión. Sobre 72 escenarios
medidos alcanza 100 % de detección, 100 % de mitigación y **cero falsos
positivos**, con el 98.6 % de las correcciones generadas automáticamente por
el modelo.

*(148 palabras)*

---

## 2. Planteamiento del problema y justificación

### El problema

Una auditoría de seguridad manual requiere personal especializado y varios
días de trabajo, un costo que deja fuera a las organizaciones pequeñas. Las
herramientas automatizadas existentes reducen ese costo, pero arrastran tres
limitaciones:

**Falsos positivos.** Reportan como vulnerabilidad aquello que no lo es, en
cantidad suficiente para que el informe resulte inutilizable sin un experto
que haga el triaje. Que el problema sea real no es una suposición: está
escrito en las propias herramientas líderes, en forma de funciones creadas
para contenerlo —ffuf incorpora calibración automática, feroxbuster filtrado
por similitud de contenido, Nuclei matchers compuestos—.

**No verifican el cierre.** La herramienta reporta y termina. Que la
corrección efectivamente cierre la vulnerabilidad queda fuera de su alcance y,
en la práctica, exige repetir la auditoría a mano.

**No publican su tasa de error.** Entre otras razones porque medirla requiere
un objetivo del que se conozca la verdad, y los sistemas reales no la ofrecen.

### Justificación

**Pertinencia técnica.** La aportación no es un escáner más, sino un método:
someter cada hallazgo a un control negativo antes de afirmarlo, y medir el
desempeño del detector contra verdad conocida. Ese método es independiente de
las vulnerabilidades concretas que se busquen.

**Pertinencia formativa.** Los estudiantes de desarrollo de software egresan
con conocimiento limitado sobre riesgos de seguridad web. El sistema incluye
un entorno vulnerable controlado que permite practicar el ciclo completo
—atacar, detectar, corregir, verificar— sin tocar sistemas ajenos.

**Pertinencia social.** Una herramienta cuyo informe sea directamente
accionable, sin necesidad de descartar falsos positivos a mano, reduce la
barrera de entrada a una práctica hoy inaccesible para organizaciones sin
personal de seguridad.

---

## 3. Objetivos

### Objetivo general

Desarrollar y validar un sistema de auditoría de seguridad web que reporte
únicamente hallazgos corroborados, genere y aplique la corrección
correspondiente, verifique que la vulnerabilidad quedó cerrada, y demuestre su
propio desempeño mediante matrices de confusión calculadas contra objetivos de
verdad conocida.

### Objetivos específicos

1. Construir objetivos web con un conjunto conocido y documentado de
   vulnerabilidades del OWASP Top 10, que sirvan como banco de pruebas de
   verdad conocida.
2. Implementar un motor de detección con un vector por vulnerabilidad,
   trazable a los marcos CWE, CAPEC y MITRE ATT&CK.
3. Diseñar un procedimiento de corroboración basado en control negativo y
   reproducibilidad, aplicable a cada tipo de hallazgo.
4. Integrar un modelo de lenguaje que analice el bloque vulnerable y genere la
   corrección, con categoría OWASP, puntuación CVSS y explicación en español.
5. Implementar parcheo quirúrgico con respaldo previo, validación sintáctica y
   reversión automática ante cualquier anomalía.
6. Verificar el cierre reatacando el objetivo con el mismo conjunto de
   vectores.
7. Generar reglas de detección en formato Sigma para el lado defensivo.
8. Construir arneses de medición que calculen la matriz de confusión del
   sistema y la dispersión de sus indicadores entre corridas.

---

## 4. Arquitectura técnica y metodología

### 4.1 Pila tecnológica

| Capa | Tecnología |
|---|---|
| Lenguaje | Python |
| Objetivos vulnerables | Flask + SQLite |
| Motor de ataque y reconocimiento | Python, Requests, dnspython, cryptography |
| Modelo de lenguaje | Llama 3.3 / GPT-OSS, servidos por la **API de Groq** |
| Interfaz | Streamlit |
| Persistencia | SQLite |
| Pruebas | pytest — 757 pruebas automatizadas |

**Nota sobre el modelo.** El sistema consume el modelo a través de la API de
Groq, no en ejecución local: requiere conexión a internet y una clave de API.
La ejecución local mediante servidores de inferencia propios está identificada
como trabajo futuro en el apartado 7, junto con la razón que la motiva.

### 4.2 Flujo del sistema

```
   OBJETIVO
      │
      ▼
 ┌──────────────┐   12 vectores + reconocimiento externo
 │   DETECTAR   │   (rutas, cabeceras, TLS, DNS, correo)
 └──────┬───────┘
        ▼
 ┌──────────────┐   Control negativo → ¿el criterio se activa
 │  CORROBORAR  │   también con un valor inofensivo?
 └──────┬───────┘   Reproducibilidad → N repeticiones
        │           Línea base → ¿ya estaba el marcador?
        │
        ├── REFUTADO / NO CONCLUYENTE ──► no entra al informe
        │
        ▼ CONFIRMADO / PROBABLE
 ┌──────────────┐   El modelo recibe el BLOQUE vulnerable,
 │   ANALIZAR   │   no el archivo completo
 └──────┬───────┘   Devuelve: CVSS, OWASP, explicación, parche
        ▼
 ┌──────────────┐   Respaldo previo · validación sintáctica
 │   PARCHEAR   │   Sustituye el bloque, no el archivo
 └──────┬───────┘   Revierte ante cualquier anomalía
        ▼
 ┌──────────────┐   Se relanza el MISMO vector
 │  VERIFICAR   │   ¿sigue explotable? → mitigación
 └──────┬───────┘
        ▼
 ┌──────────────┐   Regla Sigma por vector, declarando
 │   DETECTAR   │   de qué registro sale su señal
 │  (defensa)   │
 └──────────────┘
```

### 4.3 Diferenciadores técnicos

**Parcheo quirúrgico.** El sistema no reescribe el archivo: sustituye
únicamente el bloque afectado. Esto no es solo una decisión de elegancia, es
lo que hace viable el uso del modelo. Enviar el archivo completo del objetivo
costaba unos 6 200 tokens por petición —el límite por minuto completo de una
cuenta gratuita— y empujaba al modelo a devolver el archivo entero, que no
cabía en la respuesta: el resultado se truncaba y el análisis fallaba sin
explicación. Enviando solo el bloque: **365 tokens, una reducción del 95 %**.

**Corroboración por control negativo.** Antes de reportar, el sistema repite
la misma prueba sustituyendo el valor sospechoso por uno inofensivo. Si el
criterio también se activa, el criterio no mide lo que afirma medir y el
hallazgo se descarta. El orden importa: el control se evalúa **antes** que la
reproducibilidad, porque un hallazgo que se repite tres de tres veces pero
cuyo control también se activa tres de tres no es reproducible, es un criterio
defectuoso.

**Medición del propio desempeño.** El sistema construye tres escenarios de
verdad conocida y calcula su matriz de confusión contra ellos. Los escenarios
de control están diseñados como el caso más desfavorable: ruta catch-all que
responde 200 a todo, cabecera `Allow` que anuncia métodos que luego rechaza,
banner con CVE conocidos, comodín DNS que hace resolver cualquier nombre.

**Resguardos del parcheo.** El sistema no escribe si la ruta sale del
proyecto, si la corrección no compila, si el parche elimina una firma de
función del bloque que sustituye, si el respaldo releído no coincide con el
original, o si el archivo resultante no compila. Ante cualquiera de estas
condiciones, elimina el respaldo y deja el archivo intacto.

### 4.4 Metodología

Desarrollo iterativo con medición obligatoria. Cada criterio de detección debe
superar una medición contra objetivos de verdad conocida antes de considerarse
válido, y un criterio que incremente los falsos positivos se descarta o se
corrige, con independencia de su origen.

Los criterios no se inventan: se toman de herramientas reconocidas del sector
(ffuf, feroxbuster, Nuclei, SSLyze, testssl.sh), se miden contra el laboratorio
propio y se adoptan o descartan según el resultado. Un ejemplo de cada caso:

- **Adoptado.** La calibración con rutas aleatorias de ffuf. Antes: 94 falsos
  positivos contra el objetivo de control. Después: 0.
- **Descartado.** El umbral de similitud de feroxbuster (distancia de Hamming
  ≤ 3 sobre 64 bits con simhash). Medido, dos páginas de error idénticas salvo
  por la ruta daban distancia 8, porque simhash asume documentos grandes. Se
  sustituyó por normalización previa y similitud de Jaccard.

---

## 5. Resultados y validación

Todas las cifras provienen de informes generados por los arneses de medición
del sistema, con marca de tiempo y reproducibles por línea de órdenes.

### 5.1 Ciclo completo — 72 escenarios

Dos objetivos × doce vectores × tres repeticiones.

| Indicador | Meta | Resultado | ¿Cumple? |
|---|---|---|:--:|
| Tasa de detección | ≥ 80 % | **100 %** (72/72) | Sí |
| Tasa de mitigación tras el parche | ≥ 80 % | **100 %** (72/72) | Sí |
| Preservación funcional del objetivo | 100 % | **100 %** | Sí |
| Falsos positivos sobre objetivo corregido | 0 | **0** | Sí |
| Tiempo medio de detección | < 5 s | **0.65 s** | Sí |
| Tiempo medio de análisis y parcheo | < 20 s | 24.74 s | **No** |

**Sobre el criterio no cumplido.** El tiempo de análisis supera el umbral. La
causa es identificable: el modelo se consume por una cuenta gratuita con
límite de tokens por minuto, y el sistema espera deliberadamente antes de cada
petición para no excederlo. Esa espera —no el cómputo— domina el tiempo
medido. Se reporta como no cumplido porque lo es.

### 5.2 Origen de las correcciones

| Origen | Proporción |
|---|---:|
| Generada por el modelo de lenguaje | **98.6 %** (71 de 72) |
| Catálogo local de respaldo | 1.4 % |

**Es el resultado más relevante.** No mide que el modelo participe, sino que
sus correcciones funcionan: con el 98.6 % de los parches generados
automáticamente, la tasa de mitigación se mantuvo en 100 %. El 1.4 % restante
son respuestas que no pudieron interpretarse y que el catálogo de respaldo
resolvió sin interrumpir el ciclo, que es su función.

### 5.3 Matrices de confusión

| Escenario | VP | FP | FN | VN | Precisión | Sensibilidad |
|---|---:|---:|---:|---:|---:|---:|
| Ciclo completo (laboratorio) | 72 | **0** | 0 | 72 | 1.000 | 1.000 |
| Reconocimiento de rutas y afirmaciones | 13 | **0** | 0 | 120 | 1.000 | 1.000 |
| Análisis de dominio | 48 | **0** | 0 | 506 | 1.000 | 1.000 |

### 5.4 Reproducibilidad

| Indicador | n | Media | Desv. típica | CV |
|---|---:|---:|---:|---:|
| Tasa de detección | 6 | 100.00 % | 0.00 % | **0.00 %** |
| Tasa de mitigación | 6 | 100.00 % | 0.00 % | **0.00 %** |
| Preservación funcional | 6 | 100.00 % | 0.00 % | **0.00 %** |
| Tiempo de ataque | 6 | 649 ms | 46 ms | 7.07 % |

Las tasas se repitieron de forma idéntica en las seis corridas.

### 5.5 Falsos positivos corregidos durante el desarrollo

| Módulo | Antes | Después | Eliminados |
|---|---:|---:|---:|
| Descubrimiento de rutas | 94 | 0 | 94 |
| Auditoría genérica | 81 hallazgos | 6 | 75 |
| Subdominios (comodín DNS) | 82 | 3 reales | 79 |
| Reconocimiento externo | 7 | 0 | 7 |
| | | **Total** | **255** |

Esta tabla documenta el proceso, no solo el resultado: son errores que el
sistema cometía, detectados por medición propia y corregidos con la
comprobación correspondiente.

### 5.6 Alcance y cobertura

- 12 vulnerabilidades del OWASP Top 10, trazadas a CWE, CAPEC, ATT&CK y D3FEND
- 12 reglas de detección Sigma; 6 operan sobre el registro de acceso y 6
  declaran requerir instrumentación de la aplicación
- Cobertura de MITRE ATT&CK: 9 de 11 técnicas aplicables (81.8 %), con
  criterio estricto
- 28 246 líneas de código, 166 módulos, 757 pruebas automatizadas
- 42 revisiones registradas entre mayo y septiembre de 2026

---

## 6. Consideraciones éticas y de alcance

El sistema aplica la restricción de objetivo **en el motor, no solo en la
interfaz**: los doce vectores operan únicamente contra un objetivo local, sin
excepción, y los módulos de reconocimiento exigen autorización explícita del
operador para cualquier host externo.

Las reglas Sigma generadas son del lado defensivo: permiten a un administrador
reconocer estos ataques en sus propios registros. La trazabilidad a MITRE
ATT&CK es cita del marco teórico, no emulación de actores.

---

## 7. Conclusiones y trabajo futuro

### Conclusiones

1. **El ciclo cierra y es reproducible.** Detectar, corregir y verificar el
   cierre funcionó en las 72 combinaciones medidas, con desviación típica nula
   entre corridas y sin degradar la funcionalidad del objetivo.

2. **La remediación asistida produce correcciones que funcionan.** El 98.6 %
   de los parches los generó el modelo y la mitigación se mantuvo en 100 %:
   las correcciones automáticas cerraron las vulnerabilidades con la misma
   eficacia que las curadas manualmente.

3. **El control negativo es el instrumento decisivo.** Los 255 falsos
   positivos corregidos comparten una causa: un criterio que se activaba con
   algo distinto de lo que afirmaba medir. El control negativo los revela sin
   necesidad de conocer la verdad del objetivo, lo que lo hace aplicable a
   sistemas reales donde esa verdad no existe.

4. **Un umbral publicado no se adopta por autoridad.** El caso de simhash lo
   ilustra: correcto en su contexto de origen, inaplicable al caso propio, y
   solo la medición lo reveló.

### Limitaciones declaradas

**Los objetivos del laboratorio fueron construidos por el propio proyecto.**
Esto valida que el ciclo cierra, pero no demuestra que el detector generalice
a código de terceros. La tasa de detección del 100 % no debe leerse como una
medida de generalización.

**El tiempo de análisis no alcanza el umbral fijado**, por efecto del límite
de tokens de la cuenta empleada.

### Trabajo futuro

1. **Ejecución local del modelo.** Enviar código de un cliente a una API de
   terceros es un riesgo de confidencialidad real para un uso profesional.
   Migrar la inferencia a un servidor local eliminaría esa exposición y la
   dependencia de conectividad. Es la mejora de mayor valor pendiente.
2. **Medición contra objetivos de autoría independiente** (OWASP Juice Shop,
   DVWA) para obtener una estimación de generalización del detector.
3. **Soporte para más lenguajes y marcos**, más allá de Python y Flask.
4. **Integración con canalizaciones de integración continua** (GitHub Actions,
   GitLab CI), de modo que la auditoría se ejecute en cada cambio de código.

---

## 8. Referencias principales

OWASP Top 10 (2021) · OWASP Web Security Testing Guide v4.2 · MITRE CWE ·
MITRE ATT&CK Enterprise · MITRE CAPEC · MITRE D3FEND · CVSS v3.1 (FIRST.org) ·
Sigma (SigmaHQ) · RFC 7208, 7505, 8446, 8460, 8461 (IETF) · ffuf (Hoikkala) ·
feroxbuster (Risher) · Nuclei (ProjectDiscovery) · SSLyze (Diquet) ·
testssl.sh (Wetter) · can-i-take-over-xyz (Overflow et al.) · Happe, A. y
Cito, J. (2023)

*(Listado completo con indicación del criterio que cada fuente aporta en el
documento de bibliografía del proyecto.)*
