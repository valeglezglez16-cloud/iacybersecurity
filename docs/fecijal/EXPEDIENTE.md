# EXPEDIENTE IACIBERSECURITY — todo en un lugar

Actualizado: 30 de septiembre de 2026
Cierre del registro FECIJal: **6 de octubre de 2026**

---

# 1. DATOS (confirmados)

| Campo | Valor |
|---|---|
| Nombre del proyecto | **IACIBERSECURITY** |
| Líder del proyecto | Israel Valeriano González González |
| Integrante | Haziel González Casas |
| Asesor técnico | Pedro Ulises Martínez Rangel |
| Asesor metodológico | Pedro Rodríguez Álvarez *(por confirmar si firma)* |
| Institución | Centro de Enseñanza Técnica Industrial (CETI) |
| Programa académico | Desarrollo de Software |
| Tipo de proyecto | **Ingenierías** (tecnológico) |
| Categoría | Educación media superior |
| Área de conocimiento | **Sistemas Informáticos** |
| Subárea | Sistemas de software — seguridad cibernética |

**Ojo:** la portada del Anexo 2 **NO lleva** el nombre ni el logotipo
del CETI. Sí lleva el logotipo de la Feria.

---

# 2. DE QUÉ TRATA EL PROYECTO

## El problema

Las herramientas que auditan la seguridad de un sitio web reportan
muchas fallas que no existen. El informe llega con decenas de
hallazgos mezclados —reales y falsos— y sin un experto que los separe,
no sirve de nada.

Que el problema sea real no es una opinión: **está escrito en las
propias herramientas líderes**, en forma de funciones creadas para
contenerlo. ffuf tiene calibración automática, feroxbuster filtrado
por similitud, Nuclei matchers compuestos. Tres herramientas
independientes, cada una con una función dedicada al mismo problema.

## Qué hace el sistema

Cierra un ciclo que ninguna herramienta cierra completo:

```
DETECTAR  →  CORROBORAR  →  CORREGIR  →  VERIFICAR EL CIERRE
```

1. **Detecta** la vulnerabilidad lanzando el ataque.
2. **Corrobora** con un control negativo antes de reportarla.
3. **Corrige** generando el parche con un modelo de lenguaje.
4. **Verifica** volviendo a atacar, para comprobar que quedó cerrada.

## La idea central: el control negativo

Repetir la misma prueba con un valor **inofensivo**. Si el criterio
también se activa, no estaba midiendo lo que afirmaba, y el hallazgo
se descarta.

El orden importa: **el control se evalúa antes que la
reproducibilidad**. Un hallazgo que se repite 3 de 3 veces pero cuyo
control también dispara 3 de 3 no es reproducible — es un criterio
defectuoso.

## Cómo se mide a sí mismo

El obstáculo para medir un detector es que los sistemas reales no
revelan qué vulnerabilidades tienen. El proyecto lo resuelve
construyendo objetivos de **verdad conocida**, y con eso calcula su
propia matriz de confusión: algo que las herramientas comerciales no
publican.

## Componentes

| Componente | Función |
|---|---|
| Dos objetivos vulnerables | Banco de pruebas con 12 vulnerabilidades documentadas |
| Catálogo | Fuente única: severidad, CVSS, OWASP, CWE, corrección |
| Motor de ataque | Un vector por vulnerabilidad |
| Reconocimiento | Rutas, cabeceras, TLS, DNS, subdominios, correo |
| Fuzzer | Auditoría genérica sobre objetivos autorizados |
| Verificación | Control negativo, reproducibilidad, veredicto |
| Explotabilidad | Demuestra el hallazgo obteniendo algo real |
| Remediación | Propone, respalda, valida sintaxis y aplica el parche |
| Detección | 12 reglas Sigma, cada una declara su fuente de registro |
| Trazabilidad | CWE, CAPEC, MITRE ATT&CK, D3FEND |
| Arneses de medición | Calculan las matrices de confusión |
| Panel de control | Interfaz de operación |

---

# 3. RESULTADOS MEDIDOS

Todos salen de informes con marca de tiempo en `reports/`.

## 3.1 Ciclo completo — 72 escenarios

*(2 objetivos × 12 vectores × 3 repeticiones)*

| Indicador | Meta | Resultado | ¿Cumple? |
|---|---|---|:--:|
| Tasa de detección | ≥ 80 % | **100 %** | Sí |
| Tasa de mitigación | ≥ 80 % | **100 %** | Sí |
| Preservación funcional | 100 % | **100 %** | Sí |
| Falsos positivos | 0 | **0** | Sí |
| Tiempo de detección | < 5 s | **0.65 s** | Sí |
| Tiempo de análisis | < 20 s | 24.74 s | **No** |

El criterio no cumplido tiene causa identificada: la cuenta gratuita
del modelo limita tokens por minuto y el sistema espera antes de cada
petición. Esa espera —no el cómputo— domina el tiempo.

## 3.2 Las tres matrices de confusión

| Escenario | VP | FP | FN | VN | Precisión | Sensibilidad |
|---|---:|---:|---:|---:|---:|---:|
| Ciclo completo | 72 | **0** | 0 | 72 | 1.000 | 1.000 |
| Reconocimiento de rutas | 13 | **0** | 0 | 120 | 1.000 | 1.000 |
| Análisis de dominio | 48 | **0** | 0 | 506 | 1.000 | 1.000 |

## 3.3 Remediación asistida

| Origen de la corrección | Proporción |
|---|---:|
| Generada por el modelo de lenguaje | **98.6 %** (71 de 72) |
| Catálogo local de respaldo | 1.4 % |

Con el 98.6 % de los parches generados automáticamente, la mitigación
se mantuvo en 100 %.

## 3.4 Medición contra código ajeno (OWASP PyGoat)

| | |
|---|---|
| Páginas / parámetros / peticiones | 60 / 2 760 / 11 125 |
| Hallazgos | 3 |
| **Confirmados** | **2** |
| Refutados | 1 |
| **Falsos positivos** | **0** |

Los dos confirmados son laboratorios XSS que PyGoat documenta como
vulnerables. **No es una tasa de recall** — eso sigue sin medirse.

Su valor real: reveló **6 defectos** que las tres matrices no
detectaban (sin autenticación, solo GET, recorrido solo por enlaces,
token CSRF sobrescrito, orden del barrido, transporte de
corroboración).

## 3.5 Falsos positivos corregidos durante el desarrollo

| Módulo | Antes | Después | Eliminados |
|---|---:|---:|---:|
| Descubrimiento de rutas | 94 | 0 | 94 |
| Auditoría genérica | 81 | 6 | 75 |
| Subdominios | 82 | 3 | 79 |
| Reconocimiento externo | 7 | 0 | 7 |
| | | **Total** | **255** |

## 3.6 Tamaño y alcance

| | |
|---|---|
| Líneas de código Python | 30 283 |
| Módulos | 170 |
| Pruebas automatizadas | **832** (en 46 archivos) |
| Revisiones con control de versiones | 42 |
| Periodo de desarrollo | 29 mayo – 22 septiembre 2026 |
| Vulnerabilidades del catálogo | 12 (OWASP Top 10) |
| Cobertura MITRE ATT&CK | 9 de 11 técnicas (81.8 %) |
| Reglas de detección Sigma | 12 (6 desde log de acceso) |

---

# 4. ESTADO DE CADA DOCUMENTO

| Documento | Estado |
|---|---|
| Portada Anexo 2 | ✔ Lista (falta ID, fecha, logo) |
| Guion de los 11 apartados | ✔ Listo — **tú escribes el contenido** |
| Bibliografía técnica (~30 fuentes) | ✔ Existe |
| Bitácora (42 revisiones) | ✔ Existe |
| Informes de `reports/` | ✔ Existen con marca de tiempo |
| Diagrama del ciclo | ✔ Existe |
| Logo IACIBERSECURITY | ✔ Listo (PNG y SVG) |
| Resumen para la plataforma | ✔ Listo (239 palabras) |
| Texto del póster | ✔ Listo |
| **Contenido del Anexo 2** | ✗ **Lo escribes tú** |
| **Anexo 3 — Declaratoria** | ✗ **Lo llenas y firmas tú** |
| Fuentes arbitradas (mín. 5) | ✗ Faltan ~4 |
| Búsqueda de patentes | ✗ Falta |
| Capturas del panel | ✗ Faltan |

---

# 5. QUÉ FALTA, POR RESPONSABLE

## Trámite (depende de terceros)

| | Qué | Dónde |
|---|---|---|
| 1 | **Núm. de ID del proyecto** | app.femeci.mx, al registrar |
| 2 | **Logotipo de la Feria** | Sitio de COECYTJAL |
| 3 | **Firma de Pedro Ulises Martínez Rangel** | Los dos anexos |
| 4 | **¿Firma también Pedro Rodríguez Álvarez?** | Por confirmar |

## Decisiones tuyas

| | Qué |
|---|---|
| 5 | **Fecha** de los documentos |
| 6 | **Marcas Sí/No** de la sección 2 del Anexo 3 |
| 7 | Si marcas algún Sí: **descripción del uso de IA** — herramienta, tipo de apoyo, momento del proceso |
| 8 | **Tu firma** y tu **rúbrica** en cada renglón de la sección 3 |

## Escritura tuya

| | Qué |
|---|---|
| 9 | Los **11 apartados** del Anexo 2 *(el guion tiene las preguntas)* |
| 10 | **Capturas del panel** para el apartado de metodología |

## Investigación (puedo ayudarte)

| | Qué |
|---|---|
| 11 | **5+ fuentes arbitradas**, máximo 5 años de antigüedad |
| 12 | **Búsqueda en bases de patentes** y diseños industriales |
| 13 | **Formato APA** de toda la bibliografía |

---

# 6. CALENDARIO

| Fecha | Qué |
|---|---|
| **6 de octubre** | **Cierra el registro de FECIJal** |
| 19 de octubre | Publican los 35 finalistas de prepa |
| 23 de octubre | Taller científico-tecnológico (IBM México, Teams) |
| 30 de octubre | Taller de tríptico y exposición |
| 9 de noviembre | Límite para subir el plan final ajustado |
| 18 de noviembre | Exposición presencial — UNIVA Zapopan |
| 19 de noviembre | Premiación |

Contacto: **fecijal@univa.mx** · 33 3134 0800 ext. 2003 · dudas:
33 3142 5263

---

# 7. LO PRIMERO

De los 13 pendientes, el que bloquea todo lo demás es el **registro en
app.femeci.mx**: sin él no hay Núm. de ID, y sin ID no se cierra la
portada. Y cierra en menos de una semana.
