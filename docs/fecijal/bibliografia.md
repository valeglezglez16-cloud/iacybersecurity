# Referencias bibliográficas

Proyecto: sistema de auditoría de seguridad web con verificación de hallazgos.
FECIJal 2026 — Sistemas Informáticos (SI), nivel bachillerato.

Nota sobre esta lista: no es un listado de lecturas generales. Cada entrada se
cita porque un criterio, un umbral o una decisión de diseño del sistema se tomó
de ella, y se indica explícitamente cuál. Las herramientas del sector se citan
como fuente de método, no como dependencia del proyecto.

---

## 1. Marcos y taxonomías de referencia

**OWASP Foundation** (2021). *OWASP Top 10 — 2021: The Ten Most Critical Web
Application Security Risks*. https://owasp.org/Top10/
· Clasificación de las 12 vulnerabilidades del catálogo. Las categorías
A01 (Broken Access Control), A03 (Injection), A05 (Security Misconfiguration)
y A10 (Server-Side Request Forgery) estructuran el catálogo del laboratorio.

**OWASP Foundation.** *Web Security Testing Guide (WSTG)*, v4.2.
https://owasp.org/www-project-web-security-testing-guide/
· Criterio de comprobación de métodos HTTP peligrosos: la guía establece que
el método debe **lanzarse** contra el servidor, no inferirse de la cabecera
`Allow` de una respuesta 405. Esta lectura corrigió 4 falsos positivos por
objetivo auditado.

**MITRE Corporation.** *Common Weakness Enumeration (CWE)*.
https://cwe.mitre.org/
· Identificador de debilidad de cada vulnerabilidad del catálogo
(CWE-89, CWE-79, CWE-22, CWE-639, CWE-1336, entre otros).

**MITRE Corporation.** *ATT&CK Enterprise Matrix*.
https://attack.mitre.org/ (consultado el 21 de septiembre de 2026)
· Trazabilidad de cada vector y cada tipo de hallazgo a técnica y táctica
adversaria. Se leyeron las fichas completas de las técnicas marcadas como
cobertura total, incluidas sus secciones de mitigación y detección. La tabla
"Procedure Examples" de cada ficha es la fuente de los grupos (G####) y
software (S####) citados en el anexo de trazabilidad.

**MITRE Corporation.** *Common Attack Pattern Enumeration and Classification
(CAPEC)*. https://capec.mitre.org/
· Patrón de ataque asociado a cada vector. Donde la fuente no publica
correspondencia (CWE-639 y CWE-1336 no listan CAPEC), la celda se deja vacía
y el motivo se documenta.

**MITRE Corporation.** *D3FEND: A Knowledge Graph of Cybersecurity
Countermeasures*. https://d3fend.mitre.org/
· Contramedida defensiva correspondiente a cada técnica ofensiva mapeada.

**FIRST.org.** *Common Vulnerability Scoring System (CVSS) v3.1:
Specification Document*. https://www.first.org/cvss/v3-1/specification-document
· Puntuación de severidad de cada vulnerabilidad del catálogo.

**SigmaHQ.** *Sigma — Generic Signature Format for SIEM Systems*.
https://github.com/SigmaHQ/sigma
· Formato de las 12 reglas de detección generadas por el proyecto. La
estructura `logsource` / `detection` / `condition` es la que obliga a declarar
de qué registro proviene la señal de cada regla.

---

## 2. Especificaciones técnicas (IETF)

**Eastlake, D. y Panitz, A.** (1999). *Reserved Top Level DNS Names*.
RFC 2606, IETF. https://www.rfc-editor.org/rfc/rfc2606
· Dominios reservados (`.invalid`, `.test`) empleados como control negativo
en la comprobación de transferencia de zona (AXFR).

**Kitterman, S.** (2014). *Sender Policy Framework (SPF) for Authorizing Use
of Domains in Email, Version 1*. RFC 7208, IETF.
https://www.rfc-editor.org/rfc/rfc7208
· Define que un registro SPF se identifica por el marcador `v=spf1`. Esta
lectura corrigió un falso negativo: comprobar únicamente que el nombre
responde al TXT da por existente un SPF cuando lo que hay es un token de
verificación de terceros.

**Popov, A.** (2015). *Prohibiting RC4 Cipher Suites*. RFC 7465, IETF.
https://www.rfc-editor.org/rfc/rfc7465
· Fundamento del criterio que marca RC4 como cifrado retirado en el análisis
del handshake TLS.

**Newton, A. y Hollenbeck, S.** (2015). *Registration Data Access Protocol
(RDAP) Query Format*. RFC 7482, IETF.
https://www.rfc-editor.org/rfc/rfc7482

**Newton, A. y Hollenbeck, S.** (2015). *JSON Responses for the Registration
Data Access Protocol (RDAP)*. RFC 7483, IETF.
https://www.rfc-editor.org/rfc/rfc7483
· Formato de consulta y de respuesta empleado para leer el estado de registro
de un dominio (candado de transferencia, fechas de expiración).

**Blanchet, M.** (2015). *Finding the Authoritative Registration Data (RDAP)
Service*. RFC 7484, IETF. https://www.rfc-editor.org/rfc/rfc7484
· Mecanismo de arranque que indica qué servidor RDAP atiende cada TLD. De
aquí sale una regla del proyecto: muchos ccTLD no publican servidor RDAP —
entre ellos `.mx` — y en ese caso el resultado correcto es "no medido", nunca
"sin candado de transferencia".

**Levine, J. y Delany, M.** (2014). *A "Null MX" No Service Resource Record
for Domains That Accept No Mail*. RFC 7505, IETF.
https://www.rfc-editor.org/rfc/rfc7505
· Define el registro `0 .` como declaración de que el dominio no recibe
correo. Contarlo como un MX válido invierte exactamente la conclusión que se
busca, por lo que los registros vacíos se descartan.

**Rescorla, E.** (2018). *The Transport Layer Security (TLS) Protocol
Version 1.3*. RFC 8446, IETF. https://www.rfc-editor.org/rfc/rfc8446
· Establece que en TLS 1.3 la confidencialidad persistente (forward secrecy)
es obligatoria y que las suites se renombraron sin incluir el intercambio de
claves. De aquí sale el guardia que evita marcar como inseguro justamente al
servidor mejor configurado.

**Margolis, D., Brotman, A., Ramakrishnan, B., Jones, J. y Risher, M.**
(2018). *SMTP TLS Reporting*. RFC 8460, IETF.
https://www.rfc-editor.org/rfc/rfc8460

**Margolis, D., Risher, M., Ramakrishnan, B., Brotman, A. y Jones, J.**
(2018). *SMTP MTA Strict Transport Security (MTA-STS)*. RFC 8461, IETF.
https://www.rfc-editor.org/rfc/rfc8461
· Fundamento del análisis de protección del transporte de correo. STARTTLS es
oportunista por diseño y puede ser suprimido por un atacante en la ruta;
MTA-STS cierra esa degradación y TLS-RPT informa cuando ocurre.

**Moriarty, K. y Farrell, S.** (2021). *Deprecating TLS 1.0 and TLS 1.1*.
RFC 8996, IETF. https://www.rfc-editor.org/rfc/rfc8996
· Fundamento del criterio que marca como obsoletas las versiones de protocolo
negociadas por debajo de TLS 1.2.

---

## 3. Herramientas del sector: origen de los criterios portados

Estas herramientas no se emplean en el proyecto. Se estudiaron para extraer de
ellas el criterio que resuelve un problema concreto de falsos positivos, y ese
criterio se reimplementó de forma independiente.

**Hoikkala, J.** *ffuf — Fast web fuzzer written in Go*.
https://github.com/ffuf/ffuf
· De aquí procede la **calibración automática** (opción `-ac`): antes de
probar la lista de rutas se solicitan rutas aleatorias para aprender cómo
responde ese servidor a lo inexistente. Sin este paso, un sitio con ruta
catch-all hace que la lista entera "exista". Medido contra el objetivo de
control del proyecto: 94 falsos positivos reducidos a 0.

**Risher, B. (epi052).** *feroxbuster — A fast, simple, recursive content
discovery tool*. https://github.com/epi052/feroxbuster
· De aquí procede la idea de comparar **contenido y no tamaño** al decidir si
dos respuestas son la misma página de error. Su umbral de distancia de
Hamming (3 sobre 64 bits con simhash) se midió y se descartó para este caso:
dos páginas de error idénticas salvo la ruta daban distancia 8, muy por encima
del umbral, porque simhash asume documentos grandes. Se sustituyó por
normalización previa y similitud de Jaccard, estable a cualquier longitud.

**ProjectDiscovery.** *nuclei — Fast and customisable vulnerability scanner
based on simple YAML based DSL*. https://github.com/projectdiscovery/nuclei
· De aquí procede el **matcher compuesto** (`matchers-condition: and`): una
ruta se da por existente solo si cumple varias condiciones simultáneas —no ser
la respuesta de calibración, tener un código de estado de existencia y, cuando
el artefacto tiene firma conocida, que el cuerpo la cumpla.

**Diquet, A.** *SSLyze — Fast and powerful SSL/TLS scanning library*.
https://github.com/nabla-c0d3/sslyze

**Wetter, D.** *testssl.sh — Testing TLS/SSL encryption*.
https://github.com/drwetter/testssl.sh
· De ambas proceden los criterios de criptografía negociada y de certificado:
cifrados retirados (RC4, 3DES, DES, NULL, EXPORT, anónimos, RC2), longitud de
clave de sesión, ausencia de confidencialidad persistente, tamaño de clave
según su tipo y algoritmo de firma. Se portaron únicamente los criterios
deterministas —los que se resuelven con el handshake que ya se realiza para
leer el certificado— y se dejaron fuera a propósito los que exigen sondear
suite por suite.

**Overflow, E. y colaboradores.** *can-i-take-over-xyz — "Can I take over
XYZ?" A list of services and how to claim (sub)domains with dangling DNS
records*. https://github.com/EdOverflow/can-i-take-over-xyz
· Fuente de las firmas de apropiación de subdominio. Del catálogo se tomaron
únicamente las firmas inequívocas: se excluyeron deliberadamente las genéricas
("404 Not Found", "page not found", cuerpo vacío) y los servicios marcados
como *edge case* —GitHub Pages, Heroku, Shopify, Zendesk— en los que reclamar
el recurso exige verificar la propiedad del dominio, de modo que un registro
CNAME huérfano no implica apropiación posible.

---

## 4. Tecnologías empleadas en la implementación

**Pallets Projects.** *Flask — A lightweight WSGI web application framework*.
https://flask.palletsprojects.com/
· Framework de los dos objetivos web del laboratorio.

**Snowflake Inc.** *Streamlit — A faster way to build and share data apps*.
https://streamlit.io/
· Interfaz del panel de control del sistema.

**Python Cryptographic Authority.** *cryptography*.
https://cryptography.io/
· Análisis del certificado en formato DER. Necesario porque la interfaz
estándar de Python (`ssl.getpeercert()`) no expone el tipo de clave, su
tamaño ni el algoritmo de firma.

**Nominum / dnspython contributors.** *dnspython — DNS toolkit for Python*.
https://www.dnspython.org/
· Consultas DNS del módulo de reconocimiento de dominio.

**Reitz, K. y colaboradores.** *Requests: HTTP for Humans*.
https://requests.readthedocs.io/
· Cliente HTTP del motor de ataque y de reconocimiento.

**Meta AI.** *Llama 3.3*. Servido a través de la API de **Groq Inc.**
https://groq.com/
· Modelo empleado en el módulo de remediación asistida para proponer la
corrección de cada bloque vulnerable.

**Krekel, H. y colaboradores.** *pytest — helps you write better programs*.
https://docs.pytest.org/
· Marco de las 757 pruebas automatizadas del proyecto,
repartidas en 44 archivos de prueba.

---

## Nota sobre fechas de consulta

Las fichas de MITRE ATT&CK se consultaron el 21 de septiembre de 2026 y esa
fecha se registra en el anexo de trazabilidad generado por el proyecto. El
resto de las fuentes normativas (RFC, OWASP, CWE, CAPEC, CVSS) corresponden a
versiones publicadas y estables, indicadas en cada entrada.
