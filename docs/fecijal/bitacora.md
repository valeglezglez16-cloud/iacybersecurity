# Bitácora de desarrollo

Proyecto: sistema de auditoría de seguridad web con verificación de hallazgos.
FECIJal 2026 — Sistemas Informáticos (SI), nivel bachillerato.

Periodo: **29 de mayo — 22 de septiembre de 2026** (117 días).
Registro: **42 revisiones** con control de versiones (Git), cada una fechada,
con su motivo documentado y su cambio de código asociado.

Nota metodológica: esta bitácora no se redactó al final. Se deriva del
historial de control de versiones del proyecto, que registra cada cambio en el
momento en que se hizo. Las fechas, los mensajes y el contenido de cada
revisión son verificables en el repositorio con `git log`.

---

## Fase 1 — Construcción del laboratorio (29 de mayo de 2026)

Revisiones 1 a 12.

Se construye la base del sistema: los dos objetivos web deliberadamente
vulnerables, el catálogo de 12 vulnerabilidades como fuente única de verdad, el
motor de ataque, el módulo de parcheo y el panel de control.

| # | Revisión | Qué aporta |
|---|---|---|
| 1 | Bootstrap del repositorio | Estructura, documentación y herramientas |
| 2 | Score de confianza por hallazgo | Primer intento de acotar falsos positivos |
| 3 | `verify_patch_closes` | **Se cierra el ciclo: atacar → parchear → reverificar** |
| 4 | Moderación de peticiones del fuzzer | Respeto a `robots.txt` y limitación de ritmo |
| 5 | Mapeo de versión de software a CVE | Reconocimiento por banner |
| 6 | Exportador de informe en PDF | Entregable para el auditado |
| 7-10 | Panel de control | Agrupación de pestañas, verificación automática del parche |
| 11-12 | Documentación y limpieza | Changelog y análisis estático |

**Resultado de la fase.** El sistema completo funciona de extremo a extremo.
La revisión 3 establece la característica que define al proyecto: no basta con
detectar y parchear, hay que volver a atacar para comprobar que el parche
cerró la vulnerabilidad.

---

## Fase 2 — Medición reproducible (31 de agosto de 2026)

Revisión 13.

Se detecta que el ciclo de parcheo tenía defectos y que el proyecto carecía de
una medición formal. Se construye el arnés de validación: levanta cada objetivo
en estado vulnerable, lo ataca, aplica los 12 parches, lo vuelve a atacar y
mide detección, mitigación, preservación funcional, tiempos y matriz de
confusión.

**Resultado de la fase.** El proyecto pasa de "funciona" a "está medido". A
partir de aquí, cualquier cambio en los criterios de detección debe
comprobarse volviendo a correr el arnés.

---

## Fase 3 — El problema de los falsos positivos (18 de septiembre de 2026)

Revisiones 14 a 19. **La fase más importante del proyecto.**

Al correr el sistema contra objetivos reales —no contra el laboratorio
propio— aparecen falsos positivos en cantidad. La fase se dedica íntegramente
a encontrar su causa y a corregirla, midiendo antes y después en cada caso.

| # | Revisión | Medición |
|---|---|---|
| 14 | Blindaje de criterios y dispersión entre corridas | Se añade la desviación típica: la media dice cuánto, la dispersión dice si se repite |
| 17 | Corroboración contra hosts desplegados | **81 hallazgos → 6.** 75 eran falsos |
| 18 | Dir-busting calibrado | **94 falsos positivos → 0** |
| 19 | Corroboración de cada exposición, con evidencia | Se exige reproducibilidad y control negativo antes de afirmar |

**Las tres causas encontradas.** Las tres nacen del mismo error de fondo: leer
como salida de la aplicación algo que no lo era.

1. **Dir-busting sin calibrar.** El criterio "si no devuelve 404, existe"
   falla contra un sitio con ruta catch-all: la lista entera de rutas
   "existía". Se adopta la calibración con rutas aleatorias de ffuf.

2. **Eco del framework.** Flask responde con un redireccionamiento cuyo cuerpo
   contiene la URL solicitada, con el payload dentro. El sistema leía ese eco
   como prueba de ejecución de comandos: 37 hallazgos falsos en un endpoint
   que solo redirige.

3. **Marcador en respuesta no-HTML.** Un endpoint que devuelve JSON contenía
   el marcador de XSS porque una petición anterior había registrado un usuario
   con ese nombre. Ni era reflexión del parámetro, ni un carácter `<` dentro de
   una cadena JSON abre una etiqueta: 37 hallazgos falsos más.

**Resultado de la fase.** Se establece la regla metodológica que rige el resto
del proyecto: **al añadir un criterio de detección, preguntarse siempre quién
escribió ese byte.**

---

## Fase 4 — Reconocimiento externo y trazabilidad (20 y 21 de septiembre de 2026)

Revisiones 20 a 39.

Se extiende el alcance del reconocimiento al nivel de dominio (DNS,
subdominios, correo, certificado, puertos) y se conecta el proyecto con los
marcos de referencia del sector.

| # | Revisión | Qué aporta |
|---|---|---|
| 20 | Análisis de dominio con control negativo por hallazgo | Cada tipo de hallazgo con su propio control |
| 22 | Nada entra al informe sin corroborar | **7 falsos positivos → 0** |
| 24 | La API se conecta sola y su estado se comprueba | Se deja de suponer el estado y se mide |
| 26 | Elegir el modelo que la cuenta tiene | Degradación entre modelos |
| 27, 30, 31 | Trazabilidad a MITRE ATT&CK, CAPEC y D3FEND | Cada vector mapeado a técnica y táctica adversaria |
| 28, 37 | Reglas de detección (Sigma) | **Se añade el eslabón que faltaba: atacar → detectar → parchear → verificar** |
| 29 | RDAP | Estado de registro del dominio |
| 32, 35, 38 | Límites de la API del modelo | Tres límites distintos, cada uno con su remedio |

**Los cuatro falsos positivos del reconocimiento externo.** El objetivo de
control resultó ser demasiado amable: no reproducía las trampas de un sitio
real. Al añadírselas aparecieron 7 hallazgos en un objetivo que no tiene
ninguno.

- **CVE inferido del banner.** `Server: Apache/2.4.49` no implica
  vulnerabilidad: las distribuciones aplican el parche y conservan el número de
  versión. Los CVE pasan a ser hipótesis etiquetadas, fuera del informe.
- **Método peligroso leído de la cabecera `Allow`.** El `Allow` de una
  respuesta 405 enumera justamente lo que el servidor rechaza. Se pasa a
  lanzar el método, como indica la guía WSTG de OWASP.
- **Fuga que era contenido del sitio.** Una página de ayuda que cita un
  traceback hace que el patrón aparezca en toda respuesta. Control: la página
  base.
- **"Posible WAF" por un 403.** Hay filtros que rechazan cualquier petición
  con parámetros, lleve payload o no. Control: la misma URL con un valor
  inofensivo.

**La lección de la revisión 37.** Las reglas de detección se habían probado
contra registros escritos a mano. Al probarlas contra el registro real del
sistema bajo ataque se descubrió que una regla declaraba detectar inyección de
comandos en el registro de acceso, cuando la herramienta se invoca por POST y
lo único que queda escrito es la línea de petición: **la regla no habría
disparado nunca en producción**. Otras dos disparaban 16 y 2 veces contra
tráfico legítimo. Es el mismo error de la fase 3, en versión de detección:
concluir a partir de datos que uno mismo fabricó.

---

## Fase 5 — Criptografía y transporte de correo (22 de septiembre de 2026)

Revisiones 40 a 42.

| # | Revisión | Qué aporta |
|---|---|---|
| 40 | No hay hallazgo sin respuesta del objetivo | Invariante estructural: si no volvió ni una respuesta, no se emite hallazgo |
| 41 | Criptografía TLS | Criterios portados de SSLyze y testssl.sh |
| 42 | Transporte de correo (MTA-STS, TLS-RPT) | RFC 8461 y RFC 8460 |

**Dos falsos positivos evitados, ambos contra servidores bien configurados**,
que es el error más caro de todos:

- **TLS 1.3 renombró las suites.** `TLS_AES_256_GCM_SHA384` no lleva el
  intercambio de claves en el nombre porque en TLS 1.3 la confidencialidad
  persistente es obligatoria (RFC 8446). Buscar `ECDHE` en el nombre marcaría
  como inseguros justamente a los servidores mejor configurados.
- **Una clave EC de 256 bits no es una clave de 256 bits.** Equivale a RSA de
  unos 3072. Aplicarle el umbral de RSA marcaría casi todos los certificados
  modernos. El umbral se aplica por tipo de clave.

---

## Resumen del recorrido

| Indicador | Al inicio | Al cierre |
|---|---|---|
| Vulnerabilidades del catálogo | 12 | 12 |
| Objetivos auditables | 1 (laboratorio) | Cualquier objetivo autorizado |
| Etapas del ciclo | Atacar → parchear | Atacar → **detectar** → parchear → **verificar** |
| Corroboración de hallazgos | Ninguna | Control negativo + reproducibilidad |
| Medición propia | Ninguna | 3 matrices de confusión con verdad conocida |
| Falsos positivos corregidos | — | **255 medidos y eliminados** |

Desglose de los 255, cada cifra medida en su propio escenario y no
intercambiable con las demás (son módulos, objetivos y corridas distintos):

| Módulo | Antes | Después | Falsos eliminados |
|---|---:|---:|---:|
| Descubrimiento de rutas | 94 | 0 | **94** |
| Auditoría genérica (fuzzer) | 81 hallazgos | 6 hallazgos | **75** |
| Análisis de dominio (subdominios) | 82 | 3 reales | **79** |
| Reconocimiento externo | 7 | 0 | **7** |
| | | **Total** | **255** |

---

## Evidencia complementaria disponible

- **Historial completo de control de versiones**: 42 revisiones fechadas,
  consultable con `git log --reverse --date=short`.
- **Informes generados por el propio sistema** en la carpeta `reports/`:
  validación (tablas 9, 10 y 11 con matriz de confusión), reconocimiento,
  análisis de dominio, anexo de trazabilidad y reglas de detección, con marca
  de tiempo cada uno.
- **757 pruebas automatizadas** (en 44 archivos) que fijan los criterios endurecidos,
  de modo que un cambio futuro no pueda relajarlos en silencio.
- **Tres arneses de medición** ejecutables por línea de órdenes, que
  reproducen las matrices de confusión reportadas.
