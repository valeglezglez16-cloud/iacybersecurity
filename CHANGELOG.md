# Changelog

Formato basado en [Keep a Changelog](https://keepachangelog.com/).

## [Unreleased]

### Added
- **Conciencia de borde en el recon (`attacks/perimetro.py`)**: el recon
  ya no da por hecho que quien contesta es el servidor del objetivo.
  Clasifica cada respuesta —página del sitio, reto anti-bot, bloqueo,
  límite de tasa, redirección—, nombra el CDN/WAF por cabeceras que el
  proveedor documenta (nunca por `Server`) y por CNAME, evalúa la
  cadena de redirecciones con el criterio del HTTP Observatory y
  reconoce las cinco formas de redirección de canonicalización. Lo que
  no es auditable no se audita: queda inconcluso con el motivo.
- **Cabeceras de seguridad auditadas en varias rutas, no solo en la
  portada**: `rep.matriz_cabeceras`. Una ausencia solo se afirma si se
  da en todas las rutas auditables; cuando varía por ruta es un
  hallazgo propio, `header-inconsistente` —la protección existe y no
  cubre el sitio entero—. Antes era un falso negativo silencioso.
- **Calibración por familia de ruta** (`discovery`): sondas de
  directorio con barra final (estrategia `advanced` de ffuf) y por
  extensión (`.env`, `.php`, `.json`, `.sql`, estilo feroxbuster), más
  conteo de palabras y líneas y plantilla del `Location`. Estados
  nuevos `CANONICA` e `INVERIFICABLE`: lo descartado queda a la vista
  con su motivo en vez de desaparecer.
- **Campo `rep.salvedades`**: lo que el informe tiene que decir y no es
  un hallazgo (atribución al borde, auditoría o barrido no
  concluyentes). Aparte de `findings` a propósito, para que nadie —el
  arnés de medición incluido— lo cuente como hallazgo.
- **Segundo objetivo de control** (`tests/fixtures/cdn_target.py`):
  plataforma administrada con CDN, canonicalización en dos saltos,
  cabeceras solo en el documento, cabecera que varía por ruta y reto
  anti-bot. Medido con `python -m lab.recon_validation --borde` y en
  `tests/test_e2e_cdn_fp.py`. Antes: recall 0.500 (perdía el hallazgo
  por ruta), TN 6. Ahora: precisión 1.000, recall 1.000, TN 179.

### Added
- **Cookies auditadas por ruta, no solo en la portada**: el muestreo
  prioriza login, admin, api, registro y pago, y lee también los
  `action` de los formularios. La cookie de sesión de cualquier
  framework (`ci_session`, `laravel_session`, `PHPSESSID`) nace en el
  acceso: antes se detectaba y la corroboración la perdía. Medido:
  **FN 0 → 2, recall 1.000 → 0.600** al mutar la corroboración para
  que vuelva a mirar solo la raíz.
- **Correlación de cadenas** (`attacks/correlacion.py`): agrupa
  hallazgos ya corroborados en escenarios compuestos — sesión
  interceptable, suplantación de correo, transporte de correo sin
  vigilancia. No detecta nada, no toca la severidad de sus eslabones y
  no entra en el exposure score. Hacen falta TODOS los eslabones: una
  cadena con un hueco es una especulación.
- **Atribución de cookies al borde**: `__cf_bm`, `incap_ses`, `_abck` y
  compañía se listan y no se auditan. Son del proveedor, no del sitio.
- **Guarda estructural para el recon de rutas**
  (`tests/test_recon_kinds.py`): todo tipo de hallazgo que el motor
  emite tiene que tener rama de corroboración, o se detecta y
  desaparece. Los tipos se leen del AST y de ejercer los criterios
  puros, no de una lista a mano. Los 22 actuales la tienen.

### Fixed
- **La cookie de sesión salía `INCONCLUSIVO`**: una cookie de sesión se
  emite UNA vez, así que al relanzar la petición con la misma sesión el
  servidor no repite el `Set-Cookie` y el sondeo no encontraba nada —
  0 intentos, `INCONCLUSIVE`, hallazgo perdido, y con el motivo "no se
  pudo lanzar ninguna petición de prueba", que encima engañaba. Ahora
  se corrobora con **sesión limpia contra la ruta que la emitió**
  (`url_origen`). Medido: FN 0 → 2, recall 1.000 → 0.600 al quitarlo.
- **Los hallazgos refutados de dominio mostraban el `kind`, no el
  título**: dos puertos distintos refutados salían como dos tarjetas
  idénticas (`port-exposed`) y el informe no decía qué se había
  descartado. Un descarte que no se puede auditar es tan opaco como un
  hallazgo sin evidencia.
- **El resumen de puertos contaba los refutados**: decía "3 (21, 110,
  3306)" cuando dos no habían pasado la verificación, contradiciendo al
  propio informe tres líneas más abajo. Ahora cuenta los corroborados y
  dice cuántos se refutaron.
- **El traductor del navegador alteraba las rutas y las cabeceras**:
  `/login` se renderizaba como `/iniciar sesión` y
  `content-security-policy` traducido. `components.tech()` marca los
  valores técnicos con `translate="no"` y `notranslate`, y los escapa.
  Un informe vale por ser evidencia reproducible: una ruta traducida no
  se puede pegar en un `curl`.
- **El exposure score no declaraba su alcance**: mide la exposición de
  la URL y no incluye dominio, puertos ni TLS, así que un 9/100 se leía
  como "el sitio está bien" teniendo un MySQL público en el mismo
  informe. La fórmula no cambió; ahora dice qué cubre y avisa de los
  hallazgos de dominio ALTO/CRÍTICO que quedan fuera.
- **`HttpOnly` se leía por su valor en vez de por su clave**: es un
  atributo sin valor, así que el tarro de cookies lo guarda como
  `{'HttpOnly': None}` y `bool(_rest.get('HttpOnly'))` daba False para
  toda cookie que SÍ lo lleva. Sobrevivió porque las dos capas
  discrepaban: la corroboración mira la clave y refutaba el hallazgo,
  pero la tabla del tablero lo pintaba en rojo. Lo destapó una trampa
  nueva: ningún objetivo de control emitía una cookie con HttpOnly.
- **El tablero afirmaba ausencias que el motor no sostenía**: el panel
  de recon pintaba un chip rojo `AUSENTE` por cada cabecera que no
  viniera en la respuesta, sin mirar si la respuesta era del sitio.
  Contra un objetivo detrás de un filtro anti-bot eso eran ocho chips
  afirmando que no hay CSP, ni HSTS, ni X-Frame-Options en un sitio que
  sí las tiene. Ahora distingue «no medido» de «ausente» y de «solo en
  N de M rutas», y muestra la URL auditada y la cadena de
  redirecciones.
- **El `exposure_score` castigaba lo que no se pudo medir**: 20/100 a
  un objetivo que solo había devuelto un reto anti-bot. «No se pudo
  medir» no es «está mal configurado», y un número se cita sin leer la
  salvedad.
- **Sesión HTTP del recon**: juego completo de cabeceras de navegador
  (`Sec-Fetch-*`, `Upgrade-Insecure-Requests`, `Sec-CH-UA`) y
  reintentos con espera creciente solo ante 429/503, respetando
  `Retry-After`. Un UA de Chrome sin esas cabeceras sigue delatándose,
  y auditar la página de bloqueo era el origen del trío «sin CSP, sin
  HSTS, sin X-Frame-Options».

### Added (anterior)
- Documentación de proyecto: `README`, `LICENSE` (MIT), `CONTRIBUTING`,
  `SECURITY`, `.env.example` y diagrama de arquitectura.
- Integración continua (GitHub Actions): tests rápidos + lint + bandit.
- Configuración de tooling: `ruff`, `black`, `mypy`, `pre-commit`.
- Score de confianza por hallazgo en los ataques (`confidence`),
  mostrado en el log del dashboard (chip `conf:` para medium/low).
- Verificación automática del parche (`verify_patch_closes`): tras
  aplicar un fix se espera el reload de Flask y se re-lanza el ataque
  puntual para confirmar que ya no funciona. Expuesto en el tab Parches.
- Mapeo recon: versión de software del header `Server`/`X-Powered-By`
  → CVEs conocidos (tabla curada estática `attacks/cve_map.py`).
- Reporte PDF ejecutivo de hallazgos (`reportlab`, opcional).
- Modo guiado: walkthrough de 5 pasos con niveles de dificultad
  (Principiante/Intermedio/Avanzado).
- Fuzzer: pausa configurable entre requests y soporte de `robots.txt`
  (politeness).
- Dispersión entre corridas en el arnés de validación: `Dispersion`,
  `dispersion()` y `format_dispersion_markdown()` en `lab/metrics.py`;
  `per_run_indicators()` y `dispersion()` en `ValidationReport`. Nueva
  **Tabla 11** en el reporte Markdown y en `to_dict()`: desviación
  típica, rango y coeficiente de variación por indicador. La Tabla 10
  dice cuánto; la 11 dice si ese cuánto se repite.
- Blindaje de falsos positivos en `recon`, `chains` y `fuzzer`: los
  criterios de detección se extrajeron a funciones puras y quedaron
  fijados en `test_recon_fp.py`, `test_chains_fp.py` y
  `test_fuzzer_fp.py` (antes no tenían ningún test propio).
- Tests de `_extract_json` (`ai_patcher`): la máquina de estados que
  recorta el JSON del modelo no tenía cobertura, y al fallar hacía
  caer al fallback del catálogo en silencio.
- `attacks/discovery.py`: descubrimiento de rutas con auto-calibración
  (ffuf `-ac`), similitud de contenido, matcher compuesto y firmas por
  artefacto. Reemplaza el dir-busting por código de estado.
- `attacks/recon_verify.py`: las exposiciones y fugas del recon se
  corroboran antes de afirmarse (reproducibilidad + control con ruta
  aleatoria) y se guarda la evidencia del cuerpo que lo prueba. La
  etiqueta EXPOSICION CRITICA y el score de exposición cuentan solo
  lo verificado.
- `lab/recon_validation.py` y `tests/fixtures/control_target.py`:
  matriz de confusión del recon contra un objetivo de control con
  ground-truth conocido, en modo limpio y expuesto.
- Recon externo a nivel **dominio** (`attacks/domain.py`,
  `attacks/domain_verify.py`, `attacks/domain_recon.py`): comodín DNS
  calibrado, enumeración de subdominios (wordlist + Certificate
  Transparency), subdomain takeover y CNAME colgando con firmas de
  proveedor, SPF/DMARC/DKIM, CAA, DNSSEC, certificado (vigencia,
  cobertura del nombre, confianza, TLS 1.0/1.1), transferencia de zona
  (AXFR) y puertos de administración y base de datos. La pestaña Recon
  acepta un dominio pelado y el análisis se omite contra IPs y contra
  el objetivo local.
- Cada hallazgo de dominio pasa por su **control negativo** propio
  (apex por SOA para las ausencias, hermano aleatorio de la zona para
  el takeover, apex del proveedor para el CNAME colgando, zona
  `.invalid` para el AXFR, puerto alto aleatorio para el escaneo).
  Lo refutado o no medido no se reporta, pero queda a la vista.
- `lab/domain_validation.py`: matriz de confusión del recon de dominio
  con zonas inyectadas (limpia con comodín / expuesta). Medido:
  TP=18, FP=0, FN=0, TN=232; la calibración de comodín baja los
  subdominios reportados de 82 a los 3 reales.
- Recon: la pestaña muestra la calibración y las rutas descartadas con
  su motivo, para poder auditar si filtra de más.
- `attacks/verify.py`: corroboración de hallazgos para objetivos sin
  ground-truth. Reproducibilidad (N repeticiones), **control negativo**
  (el mismo campo con un valor benigno) y estabilidad del baseline.
  Estados `CONFIRMED` / `PROBABLE` / `REFUTED` / `INCONCLUSIVE`.
- `attacks/remediation.py`: guía de remediación accionable cuando no
  hay código que parchear — qué cambiar, patrón correcto y cómo
  verificar el cierre. Derivada del catálogo, sin duplicarlo.
- `run_fuzzer(verify_findings=True, verify_reps=N)` y
  `FuzzReport.reportable`; ambos expuestos en el tab Avanzado, con la
  guía de remediación descargable en Markdown.

### Added
- **Trazabilidad al marco adversario** (`lab/attack_map.py`): cada
  vector y cada hallazgo del recon mapeado a MITRE ATT&CK (técnica y
  táctica), CAPEC, D3FEND y su señal observable. Nada inventado: todo
  se leyó de su ficha oficial, y donde la fuente no publica
  correspondencia queda el hueco con su motivo (ATT&CK no tiene
  técnica para CSRF; CWE-639 y CWE-1336 no listan CAPEC).
- **Detección** (`lab/detection.py`): una regla Sigma por cada uno de
  los 12 vectores, con etiqueta ATT&CK, cierra el ciclo atacar →
  **detectar** → parchear → verificar. Cada regla declara de qué log
  sale su señal: 6 se detectan con el log de acceso y 6 exigen
  instrumentar la aplicación, porque ese log no registra el cuerpo.
  Los números salen de medir contra el log real del CMS bajo ataque,
  guardado como fixture.
- **Anexo para la tesis** (`python -m lab.annex`): tabla de
  trazabilidad en Markdown y CSV, cobertura ATT&CK y las reglas Sigma,
  generados desde las tres fuentes sin copiarlas.
- **RDAP en el recon de dominio**: caducidad del dominio y candado de
  transferencia (estado EPP), vía el bootstrap de IANA. Cubre
  T1596.002 y T1590.001. Cobertura de Reconnaissance 7/11 → 9/11.
- **Quién emplea estas técnicas** (`attack_map.ADVERSARIOS`): grupos
  (G####) y software ofensivo (S####) que ATT&CK asocia a T1190,
  leídos de la tabla "Procedure Examples" de la ficha. Aparecen en el
  anexo de cobertura. Es cita para el marco teórico, **no
  implementación**: un test recorre `attacks/` y `lab/` y falla si uno
  de esos identificadores aparece fuera del mapa.

- **Invariante del motor: no hay hallazgo sin respuesta del objetivo.**
  `CMSAttacker._ok()` descarta el hallazgo si en ese ataque no volvió
  ni una respuesta. Antes la regla la garantizaba solo la forma de
  escribir los 12 vectores, que es una convención y nadie la
  comprobaba.
- **Criptografía TLS en el recon de dominio** (`tls_crypto_findings`):
  cifrados retirados, clave de sesión corta, ausencia de forward
  secrecy, clave débil y firma SHA-1/MD5. Criterios de sslyze y
  testssl.sh, leídos del handshake que ya se hacía. Matriz de dominio:
  TP 20 → 25, TN 238 → 243, FP = 0 y FN = 0.

- **Protección del transporte de correo** (`transport_findings`):
  MTA-STS (RFC 8461) y TLS-RPT (RFC 8460), con el guardia de que sin
  MX no hay nada que proteger.
- **Puertos de acceso remoto**: VNC (5900) y TeamViewer (5938), de la
  guía «Internet Exposure Reduction» de CISA. NO se copian 22, 80 ni
  443 de esa lista: es una guía de inventario de activos, no de
  vulnerabilidades, y reportarlos daría un hallazgo en el 100 % de los
  objetivos. Matriz de dominio: TP 25 → 27, TN 243 → 249, FP y FN = 0.

### Changed
- **El prompt del analizador manda el bloque vulnerable, no el
  archivo entero**: de ~6.190 a 365 tokens por petición (95 % menos).
  Antes agotaba el límite por minuto de la cuenta en una sola llamada
  y el modelo se quedaba sin respuesta para cerrar el JSON, así que
  el 100 % de los parches salía del catálogo local.
- **La degradación de modelo ahora funciona donde de verdad se usa**:
  exigía la lista de modelos que solo rellena `health_check()`, y el
  arnés de validación no lo llama, así que nunca degradaba. Con la
  cuota diaria agotada insistió contra el mismo modelo toda la corrida
  hasta agotar el límite de tiempo. Además el conjunto de modelos sin
  cuota pasa a ser de módulo, como el espaciador: es un hecho de la
  cuenta y el arnés crea un analizador por repetición.
- **Un 429 por minuto ya no descarta el modelo**: Groq devuelve el
  mismo código para el límite por minuto (transitorio, "reintenta en
  5,3 s") y para el diario (ese modelo no atiende hasta mañana).
  Tratarlos igual descartó `gpt-oss-20b` a mitad de una corrida y
  sirvió el resto desde un modelo peor. Ahora se separan por el
  mensaje: solo el diario degrada; el de por minuto espera lo que pide
  la API y reintenta con el mismo modelo.
- Tres límites del plan gratuito, cada uno con su remedio: espaciador
  para los tokens por minuto, cambio automático de modelo cuando uno
  agota su cuota diaria, y reintento sin modo JSON estricto cuando el
  modelo pequeño no consigue cerrarlo.
- **La API se conecta sola.** `lab/config.py` carga `.env` al arrancar
  (`start.py` antes de lanzar nada, para que CMS, Kirby y dashboard
  hereden la clave; y el propio dashboard). Antes `python-dotenv`
  estaba en requirements y `.env.example` documentaba el archivo, pero
  nadie llamaba a `load_dotenv()`: había que pegar la clave en la barra
  lateral en cada arranque.
- **El estado de la API se comprueba, no se supone.** `health_check()`
  pide la lista de modelos (no gasta tokens) y devuelve el motivo del
  fallo: sin clave, formato inválido, rechazada, límite, red, modelo no
  disponible o falta el paquete. El LED de la barra lateral, la pestaña
  de Análisis IA, `start.py --check` y el arranque lo usan. Antes se
  encendía con `bool(api_key)`.
- `verify_api()` y `python -m ai_patcher.llm_analyzer`: verificación de
  punta a punta —configuración, conexión y un análisis real que debe
  venir del modelo y estar completo—, porque una clave puede autenticar
  y devolver JSON inservible.
- Cliente de Groq con `timeout` y `max_retries` explícitos; si el
  modelo preferido no está en la cuenta se cambia al de respaldo al
  conectar, no a mitad de un análisis.
- La clave se puede guardar en `.env` desde el tablero (acción
  explícita) y nunca se imprime entera: `config.mask()` enseña prefijo
  y últimos cuatro.
- **Nada entra al informe del recon sin corroborar.** `reportable()`
  exige veredicto: antes, lo que no se había llegado a comprobar pasaba
  por defecto. Se añadió un control negativo por tipo de afirmación
  (cabeceras, métodos, WAF, CORS, paneles, banner) y un `checks` con
  el veredicto y el motivo de cada una. Medido contra el objetivo de
  control endurecido: **7 falsos positivos → 0**, sin perder detección
  (las 6 exposiciones reales siguen saliendo, y el panel de acceso del
  CMS ahora también).
- Los CVEs deducidos del banner dejan de ser hallazgos: son hipótesis
  etiquetadas, fuera de `findings` y del score de exposición. El
  backport de parches no cambia el número de versión.
- Recon externo robusto contra sitios reales: reintento sin validar el
  certificado (un cert vencido abortaba el recon entero), 10
  redirecciones en vez de 3, y User-Agent de navegador para no acabar
  auditando la página de bloqueo de un WAF.
- `tests/fixtures/control_target.py` reproduce ahora las cinco trampas
  de un sitio en producción: `Allow` generoso con 405 real, banner con
  CVEs, formulario de acceso en la cabecera, traceback citado en la
  ayuda y 403 ante cualquier query. `lab/recon_validation.py` mide dos
  dimensiones (rutas y afirmaciones): TP=9, FP=0, FN=0, TN=119.
- Material translúcido (vibrancy) en el dashboard: láminas de vidrio
  esmerilado —tinte al 5 %, `backdrop-filter`, canto iluminado y filo
  de luz— sobre un lienzo con tres manchas de color grandes y
  desaturadas. El color del fondo no es ornamento: sin algo detrás que
  desenfocar, el vidrio no se ve. Dos radios de desenfoque (28px para
  las láminas grandes, 14px para lo que se repite) y chips sin
  desenfoque, porque cada capa la resuelve el compositor. Texto denso
  sobre vidrio oscuro, desplegables opacos y salida a superficies
  sólidas con `@supports not (backdrop-filter)` y
  `prefers-reduced-transparency`.
- Rediseño del dashboard con lenguaje visual tipo Apple: lienzo negro
  con la escala de grises del sistema, separadores de 1px por alfa,
  esquinas amplias, botones en cápsula, tipografía semibold con
  interletrado negativo y un único acento azul `#0a84ff` reservado a
  lo interactivo. Fuera la rejilla de fondo, los halos radiales y los
  filetes degradados: el espacio pasa a ser el ornamento. Las
  severidades mantienen su paleta desaturada porque significan algo.
- Nuevo `.streamlit/config.toml` con el tema nativo (acento, radios,
  tamaño base, paleta de gráficas): los widgets propios de Streamlit
  no se pueden estilar de forma estable desde CSS.
- Reducción de falsos positivos en `fuzzer`, `vectors/sql`,
  `vectors/cmd` y `recon` (baseline-aware, medianas para time-based,
  reflejo en contexto ejecutable, regex de leaks endurecidas).
- Dashboard: las 12 pestañas se agrupan en 4 secciones (Operación,
  Análisis, Pentest, Config) con sub-pestañas.
- CI: matriz `ubuntu-latest`/`windows-latest` x Python 3.11/3.13. La
  lógica Windows-first de `lab/procutil.py` (reloader de Flask,
  cp1252, `localhost` → `::1`) no se ejecutaba nunca en CI.
- CI: gate de cobertura de 42 % a 59 %, siguiendo la cobertura real.
  Un gate muy por debajo del estado actual no protegía nada.
- CI: `mypy` corría con una configuración rota (`Source file found
  twice`) y abortaba antes de comprobar nada — el paso «informativo»
  llevaba tiempo sin dar señal. Con `--explicit-package-bases` ya
  analiza: 30 errores en 10 archivos, pendientes de saldar.
- CI y pre-commit: se retira `black`. Reformatearía 93 de 97 archivos,
  así que nunca iba a pasar; un gate que no puede pasar es ruido.
  `ruff` se mantiene como gate real de lint.
- CI: nuevo smoke del arnés de validación (`--reps 1`) con el reporte
  publicado como artifact. Antes la medición del Capítulo IV solo
  corría a mano.

### Fixed
- Regex de `filesystem-path-leak` en recon: exigía doble backslash y
  nunca matcheaba un stack trace real de Windows.
- CORS en `recon`: se comparaba el `Access-Control-Allow-Origin` por
  substring, así que `https://evil.example.com.sitio-propio.com` —un
  dominio del propio sitio— contaba como reflexión del Origin. Ahora
  se compara el host resuelto. Un wildcard sin `credentials` deja de
  reportarse como crítico.
- Cadenas de explotación: un HTTP 200 con el formulario de login de
  `/admin` contiene la palabra "admin" y se reportaba como TAKEOVER
  COMPLETO contra un objetivo bien protegido.
- `fuzzer`: reimplementaba en versión laxa los criterios ya endurecidos
  de `vectors/cmd` (eco HTML-escapado) y `vectors/redirect` (host por
  substring). Ahora los importa en vez de duplicarlos.
- **Eco URL-encodeado** en `vectors/cmd`: `_echo_variants` no cubría
  `quote()` / `quote_plus()`, así que el payload devuelto dentro de un
  href o del cuerpo de un redirect dejaba su propio token y contaba
  como ejecución. Daba 37 Command Injection falsas en un endpoint que
  solo respondía HTTP 308.
- Los cuerpos **3xx** ya no se analizan en busca de ejecución ni de
  reflexión: los escribe el framework e incluyen la URL pedida.
- **Dir-busting sin calibrar** en `recon`: contaba cualquier
  200/301/302/401/403 como "existe". Contra un SPA con ruta catch-all
  las 40 entradas de la wordlist "existían" y los 13 archivos críticos
  salían como EXPOSICION CRITICA. Medido contra el objetivo de control:
  **94 falsos positivos → 0**, sin perder detección real.
- **XSS reflejado solo sobre HTML**: `/api/users` devolvía
  `application/json` con el marcador almacenado de una petición
  anterior. Ni era reflexión del parámetro, ni un `<` dentro de un
  string JSON abre una etiqueta. Daba 37 XSS falsos.
