# Búsqueda en bases de patentes — resultados

Para el apartado **3.4** del Anexo 2, que pide *"resultados de la
revisión y búsqueda de información tecnológica en bases de datos de
patentes y diseños industriales"*.

> Esto son **los datos de la búsqueda**. El párrafo que va en el
> protocolo lo escribes tú, interpretando qué significan para tu
> proyecto. Y **revisa al menos dos o tres fichas completas** antes de
> citarlas: citar una patente que no abriste es el punto 3.4 de la
> declaratoria.

---

## Método de búsqueda

| | |
|---|---|
| **Fecha** | 30 de septiembre de 2026 |
| **Bases consultadas** | Google Patents · Justia Patents · USPTO |
| **Términos** | *automated vulnerability scanning*, *false positive reduction security*, *automated patch generation*, *automated remediation vulnerability* |
| **Pendiente de consultar** | **IMPI** (impi.gob.mx) — es la base mexicana y un evaluador local espera verla · Espacenet · WIPO Patentscope |

---

## Patentes localizadas

### Grupo A — Reducción de falsos positivos

| Núm. | Título | Año | Qué cubre |
|---|---|---|---|
| **US 11,803,646** | Vulnerability scanning | 2023 | Procesa resultados de escaneo para marcar falsos positivos, fusionar y triar hallazgos, produciendo informes concisos y accionables |
| **US 11,568,057** | Systems and methods for triaging software vulnerabilities | 2023 | Reducción de falsos positivos y duplicados en resultados de escaneo |
| **US 2022/0100868 A1** | Systems and methods for triaging software vulnerabilities | 2022 | Combina juicios de triaje SAST y DAST para proponer acciones de remediación de forma unificada |
| **US 2004/0078384 A1** | System and method for network vulnerability detection and reporting | 2004 | Plantea que los falsos positivos hacen "prácticamente imposible" determinar el nivel real de seguridad de una red |

### Grupo B — Generación automática de parches

| Núm. | Título | Año | Qué cubre |
|---|---|---|---|
| **US 8,037,529** | Buffer overflow vulnerability detection and patch generation | 2011 | Deriva parches automáticamente reduciendo la tasa de falsos positivos y negativos |
| **US 2009/0144827 A1** | Automatic data patch generation for unknown vulnerabilities | 2009 | Genera parches de datos dinámicamente para remediar vulnerabilidades |
| **US 2025/0021663 A1** | Optimizing security patches by analyzing executable code vulnerability information | 2025 | Optimiza la generación y distribución de parches de seguridad |
| **US 10,372,915 B2** | Cybersecurity vulnerability management systems and method | 2019 | Motor de remediación que empareja la vulnerabilidad con un parche conocido y lo aplica automáticamente |
| **JP 2005038428 A** · **CN 1577272 A** · **KR 101231410 B1** | Automatic detection and patch of vulnerable files | 2005–2013 | Misma familia de patentes en Japón, China y Corea: detección y parcheo de archivos binarios vulnerables en red |

### Grupo C — Gestión y priorización

| Núm. | Título | Año | Qué cubre |
|---|---|---|---|
| **US 2024/0250979 A1** | Automated cybersecurity vulnerability prioritization | 2024 | Informa del impacto de cada vulnerabilidad y las opciones de remediación: parche permanente, temporal o mitigación |
| **US 2024/0419794 A1** | Identifying vulnerabilities across software code repositories | 2024 | Inicia acciones automatizadas para remediar vulnerabilidades en repositorios |
| **US 2015/0332055 A1** | Locating security vulnerabilities in source code | 2015 | Localización de vulnerabilidades en código fuente |

---

## Lo que muestran los datos

Sin interpretar — solo lo que se observa:

1. **El problema de los falsos positivos está patentado desde 2004.**
   US 2004/0078384 ya lo plantea en esos términos. No es un problema
   nuevo ni una observación original del proyecto.
2. **Hay patentes de reducción de falsos positivos** (grupo A) y
   **patentes de generación de parches** (grupo B), pero en las fichas
   revisadas aparecen como líneas separadas.
3. Las del grupo A trabajan **después** del escaneo: filtran, fusionan
   y trían resultados ya producidos.
4. **Ninguna de las fichas consultadas menciona un control negativo**
   —repetir la misma prueba con un valor inofensivo— como criterio
   para decidir si un hallazgo se reporta.
5. **Ninguna menciona verificar el cierre** reatacando después de
   aplicar el parche.

> **Aviso honesto:** los puntos 4 y 5 salen de los **resúmenes** de las
> fichas, no de leer las reivindicaciones completas. Una patente puede
> cubrir en sus reivindicaciones algo que su resumen no menciona. Si
> vas a afirmar que nadie lo cubre, abre al menos las del grupo A y
> lee sus *claims*.

---

## Lo que te falta hacer

1. **Consultar IMPI** — es la base mexicana y un evaluador local
   esperará verla mencionada. `impi.gob.mx` → Búsqueda de figuras de
   propiedad industrial.
2. **Abrir dos o tres fichas completas**, sobre todo US 11,803,646 y
   US 11,568,057, que son las más cercanas a tu tema.
3. **Escribir el párrafo del apartado 3.4** con lo que concluyas.

> Recuerda: **si no encuentras nada que cubra tu ciclo completo, eso
> también es un resultado válido y se reporta.** Decir "se revisaron
> estas bases con estos términos y se localizaron N patentes en líneas
> adyacentes, pero ninguna integra X" demuestra que hiciste la
> búsqueda.

---

## Enlaces

- US 11,803,646 — https://patents.justia.com/patent/11803646
- US 2022/0100868 A1 — https://patents.google.com/patent/US20220100868A1/en
- US 2024/0250979 A1 — https://patents.google.com/patent/US20240250979A1/en
- US 2025/0021663 A1 — https://patents.google.com/patent/US20250021663A1/en
- US 10,372,915 B2 — https://patents.google.com/patent/US10372915B2/en
- US 2009/0144827 A1 — https://patents.google.com/patent/US20090144827A1/en
- US 2004/0078384 A1 — https://patents.google.com/patent/US20040078384A1/en
- US 2015/0332055 A1 — https://patents.google.com/patent/US20150332055A1/en
- US 2024/0419794 A1 — https://patents.google.com/patent/US20240419794A1/en
- JP 2005038428 A — https://patents.google.com/patent/JP2005038428A/en
