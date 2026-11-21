# CyberSec CMS Lab — notas para Claude Code

## Reglas duras

- No modificar `tienda_kirby/`. Es target deliberadamente vulnerable con
  temática propia. Solo se usa como backend para atacar.
  **Una excepción, pedida y acotada (31/10/2026): la tienda tiene
  `/register`.** El motivo es que «se filtran los usuarios» era una
  frase mientras la tabla solo tenía tres filas de ejemplo; con gente
  que acaba de darse de alta en la demo, `/api/users` devuelve SUS
  correos y SUS contraseñas y la vulnerabilidad `info` se entiende sin
  explicarla. Tres condiciones, y las tres con prueba
  (`test_kirby_register.py`):
  · **el registro va escrito SIN fallas** — consulta parametrizada,
    plantillas sin `|safe`. NO es la vulnerabilidad 13: el catálogo
    tiene 12 y es la fuente única de la que se derivan el atacante, los
    parches, las reglas Sigma y el mapeo ATT&CK. Una decimotercera por
    la puerta de atrás sería un agujero sin fix, sin detección y sin
    medir — peor que no tenerlo. Hay prueba sobre el AST de la función
    (no un grep del archivo, que casaría con el `/login` vulnerable de
    unas líneas antes), y medido por mutación: al hacerla concatenar,
    falla.
  · **los 12 patrones intactos y los 12 fixes siguen aplicando** — el
    diff son 62 líneas AÑADIDAS y ninguna modificada, y se exige además
    que la ruta sobreviva al parcheo: si un fix se la comiera, la
    tienda parcheada perdería la página de alta y eso es pérdida de
    funcionalidad, no mitigación.
  · **el `.pristine` tiene que traerla** — si no, el primer `restore()`
    borra el registro. Hay prueba, y es el mismo filo que ya documenta
    la regla del bind.
  La contraseña se guarda en claro, igual que las de ejemplo: es lo que
  hace la fuga demostrable. Por eso el formulario **avisa en grande de
  no escribir una contraseña real** — quien se registra en una demo no
  tiene por qué saber que el siguiente paso es proyectarla—, y ese
  aviso tiene prueba porque es parte de la funcionalidad, no adorno.
  Verificado de extremo a extremo: vulnerable entrega 4 usuarios con
  contraseña en claro; parcheada da **401** sin sesión y, con sesión
  válida, los campos son `email/id/role/username` — **sin `password`**.
- No generar payloads con propósito ofensivo real. El lab es educativo.
- No desplegar el sistema fuera de `localhost`. **Y eso incluye a qué
  interfaz bindean los targets.** Los dos arrancaban con
  `app.run(host='0.0.0.0', …, debug=True)`, que es TODAS las
  interfaces: en una red compartida cualquiera alcanzaba dos
  aplicaciones con doce fallas puestas a propósito —una de ellas
  ejecución de comandos— y con `debug=True` quedaba servida la cadena
  que este mismo documento describe (path traversal → SECRET_KEY →
  cookie forjada → `/admin`). La regla estaba escrita y aplicada en el
  MOTOR (`target_policy`), pero no en el arranque de los objetivos.
  Ahora bindean `127.0.0.1`, y `test_target_policy.py` lo exige sobre
  el archivo vivo **y sobre el `.pristine`**: un snapshot con
  `0.0.0.0` reintroduce el problema en el primer `restore()`.

## Entradas críticas

- `start.py` — lanzador. Soporta `--check`, `--demo`, `--self-test`,
  `--clean`, `--no-kirby`, `--no-browser`, `--ci`. Fuerza
  `PYTHONUTF8=1` en los procesos hijos para evitar errores cp1252 en
  Windows.
- `lab/catalog.py` — fuente única de las 12 vulnerabilidades. Cada
  `Vulnerability` agrupa nombre, severidad, CVSS, OWASP, CWE, endpoint,
  payloads reforzados, fix y patrón vulnerable. Helpers:
  `patch_for(key, target)` devuelve `(patrón, fix)` para `cms` o
  `kirby`; `target_kind_from_file(path)` deriva el target.
- `lab/vulns/<key>.py` y `lab/vulns/kirby/<key>.py` — bloques
  vulnerables literales (texto exacto, whitespace original) de
  `cms/app.py` y `tienda_kirby/app.py`. **NO son módulos Python**: son
  fragmentos. No los pases por `ast.parse` aislados; su validez se
  verifica aplicándolos (test_catalog + e2e). Si tocas cualquiera de
  los dos `app.py`, regenera los patrones del target afectado.
- `lab/fixes/<key>.py` y `lab/fixes/kirby/<key>.py` — código corregido
  que reemplaza al patrón. Debe encajar contextualmente (variables,
  APIs, indentación) con el archivo del target correspondiente.
- `lab/snapshots.py` — snapshots `<app>.py.pristine` del estado
  vulnerable. `restore(target)` repone el código vulnerable (Flask
  debug-reload lo recarga). `resolve_target_path()` es la fuente única
  de dónde vive cada `app.py` — el proyecto está en un directorio
  anidado y resolver `../cms/app.py` a mano apunta fuera del paquete.
  `ensure_pristine` solo refresca el snapshot si el archivo vivo
  conserva los 12 patrones del catálogo (`is_fully_vulnerable`): así un
  cambio legítimo al target no deja el snapshot atrás para siempre, y
  código parcheado nunca puede pisarlo.
- `lab/reset.py` — `reset_lab()`: restaura código desde pristine +
  `POST /lab/reset` a cada target. Lo usa el botón del dashboard.
- `attacks/cms_attacker.py` — `CMSAttacker` consume el catálogo.
  `AttackResult.key` apunta al catálogo. Los vectores están en
  `attacks/vectors/<key>.py`.
  **`_ok()` exige haber ejercido el objetivo**: si en ese ataque no
  volvió ni una respuesta, no emite el hallazgo. Antes la regla
  «cada hallazgo sale de una respuesta real» la garantizaba solo la
  forma de escribir los 12 vectores (`if r is None: continue`), que es
  una convención, y una convención no la comprueba nadie. Ojo con el
  contador: `_req_count` cuenta INTENTOS y sube aunque la petición
  reviente —con un objetivo caído daría hallazgos—, así que la
  invariante mira `_resp_count`, que solo sube cuando vuelve una
  respuesta. `_start_clock()` lo reinicia por ataque.
- `attacks/recon.py` — `run_recon()` reconocimiento de pentest
  (fingerprint, cabeceras, cookies, métodos, dir-busting, archivos
  sensibles, leaks, WAF, CORS, exposure score). WAF se detecta SOLO
  por cabeceras/página de bloqueo, nunca por el body (CDN links dan
  falsos positivos).
- `attacks/chains.py` — `run_all_chains()` exploit chains: encadena
  vulnerabilidades (SSTI/path/debug → SECRET_KEY → forja cookie de
  sesión Flask → /admin sin login; disclosure → takeover).
- `attacks/fuzzer.py` — `run_fuzzer()` mini-DAST genérico: spider +
  param mining + inyección automática (SQLi error/boolean/time, XSS,
  cmd, path, SSTI, open redirect) en cualquier target. Pensado para
  auditar páginas propias con autorización.
- Estos 3 módulos son ADITIVOS e independientes de los 12 vectores y
  los fixes: NO afectan la regla atacar+reparar Kirby ni el ciclo
  12→0→12.
- `attacks/discovery.py` — descubrimiento de rutas sin falsos
  positivos. El dir-busting ingenuo ("si no es 404, existe") era la
  mayor fuente de FP del proyecto: **94 falsos** contra un SPA con
  ruta catch-all. Cuatro técnicas, tomadas de las herramientas del
  sector:
  · `calibrate()` pide rutas ALEATORIAS y aprende la respuesta de
    "no encontrado" de ESE servidor (ffuf `-ac`).
  · `fingerprint()` + `similar()` comparan contenido, no tamaño.
    **No usar simhash**: medido, dos páginas de error idénticas salvo
    la ruta daban hamming = 8 sobre 64 bits, muy por encima del
    umbral 3 de feroxbuster, que asume páginas grandes. Se normaliza
    fuera la ruta probada, los números largos y el hex, y se mide
    Jaccard (estable a cualquier longitud).
  · `classify_path()` es un matcher compuesto (nuclei
    `matchers-condition: and`): NO-es-404 Y status de existencia Y,
    si la ruta tiene firma, que el contenido la cumpla.
  · `_SIGNATURES` valida el CUERPO del artefacto: un `.env` real
    tiene `CLAVE=valor`, `.git/HEAD` empieza por `ref: refs/`. Si el
    cuerpo es HTML es la página de la app, no el archivo.
  `declared_paths()` — `robots.txt` y `sitemap.xml` son la fuente más
  autorizada que existe sobre qué rutas tiene un sitio: las escribió
  quien lo montó. El recon ya las leía… **y las dejaba en el informe
  sin probarlas**, que es recall tirado a la basura. Es lo que hace
  `--extract-links` de feroxbuster. Van por la MISMA tubería calibrada
  que la wordlist, porque que el sitio declare una ruta no prueba que
  exista. Tres guardias, y los tres son el mismo error con otra cara —
  tomar por ruta algo que no lo es:
  · **`Disallow: /` no es una ruta**, es "no indexes nada". Probarla
    reporta la raíz del sitio, que siempre existe.
  · **un `<loc>` de otro host no se toca**: los sitemaps apuntan a
    CDNs y a terceros, y seguirlos sería escanear a alguien que no es
    el objetivo — lo prohíbe RNF-02 antes que el criterio.
  · **los comodines de robots no son literales** (`/admin/*.php`): se
    prueba el prefijo.
  Medido sin alimentar lo declarado: **FN = 0 → 1**, y la matriz
  nombra el archivo perdido.
  `sourcemaps_referenciados()` / `sourcemap_confirma()` — un `.js.map`
  publicado devuelve el código ORIGINAL, y con `sourcesContent` los
  archivos enteros antes de empaquetar. **Dos etapas, como hace
  Escape**, y cada una protege de algo distinto:
  · **etapa 1** — el bundle tiene que DECLARAR su mapa
    (`//# sourceMappingURL=`) antes de pedirlo. Pedir `/app.js.map` a
    ciegas contra un catch-all da 200 siempre, y hay proyectos que
    generan el mapa solo en desarrollo: reportarlo por el nombre
    afirma algo del despliegue que no se midió.
  · **la firma del cuerpo** — JSON con `version`, `mappings` y
    `sources`, y que no sea HTML.
  Un mapa `data:` se reporta sin pedir nada: viaja DENTRO del
  javascript que ya se sirve, así que la exposición ya ocurrió. Un
  mapa de otro host no se toca —lo prohíbe RNF-02—, y lo mismo con
  los `<script src>` de un CDN.
  Medido mutando cada guarda por separado: sin la etapa 1, **FN 0→2**;
  sin la firma, **FN 0→2**; sin las dos, **FN 0→4**.
  Regla: la firma es puerta EXTRA, no requisito universal. Una ruta
  sin firma que difiere de la calibración EXISTE (`FOUND`, con
  `content_verified=False`); exigir firma a todo tiraba `/debug` y
  `/api/users`, que son hallazgos reales. Solo `critical_ready`
  (FOUND + contenido confirmado) permite reclamar EXPOSICION CRITICA.
  `test_discovery.py` exige que TODO archivo de `_CRITICAL_FILES`
  tenga firma.
- `attacks/perimetro.py` — conciencia de BORDE: **qué respuesta estoy
  auditando, y de quién es**. El recon daba por hecho que quien
  contesta es el servidor del objetivo. Contra un sitio detrás de una
  plataforma administrada eso es falso la mitad del tiempo, y una
  revisión externa lo midió: 80-90 % de acierto contra un servidor
  tradicional, **22 % (2 de 9) detrás de un CDN**. Módulo PURO: recibe
  `(status, cabeceras, cuerpo, cookies)` y no habla HTTP.
  · `clasificar_respuesta()` separa la página del objetivo de un reto
    anti-bot, un bloqueo, un límite de tasa o una redirección. Lo que
    no es auditable **no se audita**: queda inconcluso con el motivo.
    `cf-mitigated: challenge` es la única señal que decide sola —
    Cloudflare la documenta como fiable y presente en todos los tipos
    de reto—; una frase del cuerpo NUNCA decide sola, porque keyear
    sobre `challenge-platform` marca como reto **14 de 19 respuestas
    normales** (ese script se inyecta también en páginas 200). Y la
    guarda simétrica: un widget Turnstile en el formulario propio del
    sitio es una página normal con contenido, no un interstitial —
    marcarlo dejaría sin auditar justo al que puso protección de más.
  · `cdn_por_cabeceras()` / `cdn_por_cname()` nombran al proveedor por
    cabeceras que él mismo documenta y por el CNAME. **`Server` no
    produce etiqueta de CDN jamás**: nombra software de servidor y no
    promete nombrar un CDN, ni en un sentido ni en el otro (bbc.com
    sale por Fastly y su `Server` dice BBC-GTM). Es la regla de
    `cdncheck`.
  · `describir_borde()` fija la ATRIBUCIÓN. Con un CDN delante, las
    cabeceras, el TLS y las páginas de error observadas pueden ser del
    BORDE: el informe lo dice en vez de atribuirle al cliente la
    configuración de su proveedor, y avisa de que la prueba pasó por un
    filtro en vez de presentarlo como alcance completo.
  · `es_cookie_de_borde()` — la misma atribución una capa más abajo:
    `__cf_bm`, `incap_ses`, `_abck` acaban en el mismo tarro que las
    del sitio. Se LISTAN (para que se vea que estaban) y no se
    auditan: reprocharle al cliente los atributos de una cookie que no
    emite ni puede cambiar es inventarle un defecto.
  · `redireccion_canonica()` — las CINCO formas en que un 30x reescribe
    la MISMA ruta sin decir nada sobre si existe: barra final (la regla
    de feroxbuster), esquema, `www`, portada y fuera del sitio (el
    `--exclude-redirect` de dirsearch). **Honestamente: el motor ya las
    descartaba** —`classify_path` devolvía `NOT_FOUND` con "status 301
    no prueba existencia"—, así que esto no quita un falso positivo:
    lo NOMBRA y lo deja a la vista en `unconfirmed`. Medido: las rutas
    marcadas como canonicalización pasan de **0 a ≥10** por corrida,
    que es la diferencia entre un informe auditable y uno que descarta
    en silencio.
  · `veredicto_cadena()` — la ruta de redirecciones con el criterio del
    HTTP Observatory: el primer salto tiene que ser http → https en el
    MISMO host, o el HSTS del dominio original no llega a aplicarse. Y
    `url_auditada`, sin la cual un informe sobre un sitio que redirige
    no dice de qué página habla.
  · `consistencia_cabecera()` — decide sobre la MATRIZ de rutas, no
    sobre una muestra de uno. Tres estados, y el tercero es el que
    faltaba: ausente en todas, presente en todas, e **INCONSISTENTE**.
    Ver la lección medida más abajo.
- `attacks/correlacion.py` — cadenas de hallazgos: lo que juntos
  significan más que por separado. "Sin HSTS" se lee como un aviso de
  cumplimiento; "sin HTTPS obligatorio + sin HSTS + cookie de sesión
  sin `Secure`" se lee como lo que es. **La regla dura: esto NO detecta
  nada.** Recibe las etiquetas de lo ya corroborado y las agrupa; no
  lanza una petición, no reevalúa un criterio, no toca la severidad de
  ningún eslabón y no entra en el `exposure_score` —contarlo ahí sería
  contar dos veces los mismos defectos—. Es la disciplina de
  `exploit.attach()` y del triage del modelo, y por construcción no
  puede introducir un falso positivo que no estuviera ya en sus
  eslabones. Dos guardas contra el otro riesgo, que es exagerar:
  · **hacen falta TODOS los eslabones** — una cadena con un hueco es
    una especulación. Sin la cookie sin `Secure`, la sesión no viaja en
    claro y afirmar el escenario sería inventarlo;
  · **el impacto se escribe en términos de lo observado**, no de lo que
    un atacante podría hacer después.
  Las etiquetas llevan `kind:detalle` porque el tipo solo no basta:
  `cookie:httponly` protege de otra cosa que `cookie:secure`, y
  confundirlos subiría a HIGH un escenario que no existe. Las tres
  cadenas no se pueden ejercer contra los objetivos de control (las dos
  primeras necesitan hallazgos de DOMINIO, que se omiten contra el
  laboratorio local), así que se miden INYECTANDO el conjunto de
  etiquetas, igual que el arnés de dominio inyecta zonas falsas.
- `attacks/recon_verify.py` — corroboración de los hallazgos del
  recon, el equivalente de `verify.py` para rutas. "EXPOSICION
  CRITICA: /web.config" es la afirmación más fuerte del informe y
  descansaba en UNA sola petición. Ahora exige reproducirse N veces
  y superar un control negativo — que aquí es una **ruta aleatoria**
  a la que se aplica EL MISMO criterio: si el cuerpo de algo que no
  existe también pasa la firma de `.env`, el servidor devuelve ese
  contenido para todo. Además guarda EVIDENCIA (`evidence_for`), el
  fragmento real anclado en la coincidencia de la firma, no los
  primeros caracteres: en un `web.config` lo interesante está a
  mitad del archivo.
  Las fugas (`verify_leak_with_baseline`) añaden un control que sí
  existe: **la página normal**. Si el marcador ya está ahí (una
  sección de ayuda que CITA un traceback), la petición no provocó
  nada. Si la página base filtra de verdad, eso se reporta por su
  cuenta, así que no se pierde detección.
  `run_recon(..., verify_findings=True, verify_reps=3)` por defecto.
  La etiqueta EXPOSICION CRITICA y el score de exposición cuentan
  SOLO lo corroborado; los refutados no se borran, quedan con su
  veredicto.
  **Regla dura: `reportable()` exige veredicto.** Un hallazgo sin
  corroborar NO entra al informe (antes el filtro era optimista y por
  ahí pasaba todo lo no comprobado). `require_verdict=False` sigue
  existiendo, pero hay que pedirlo a mano.
  `verify_checks(checks, ReconProbes, reps)` corrobora el RESTO del
  informe, cada afirmación con su control:
  · cabecera ausente → solo sobre la PÁGINA REAL (200); control: una
    cabecera que la respuesta sí trae. Auditar un 403 de WAF daba
    "sin CSP + sin HSTS + sin X-Frame-Options" de una sentada.
  · método peligroso → se LANZA el método; control: un verbo
    inventado. El `Allow` de un 405 lista lo que el servidor rechaza.
  · TRACE → exige el ECO de una cabecera propia, no un 200.
  · "posible WAF" → control: la misma URL con un valor inofensivo.
  · CORS reflejado → tres orígenes ALEATORIOS distintos; reflejar uno
    puede ser una lista blanca que coincide.
  · panel de acceso → control: la página de "no encontrado" del
    servidor. Un formulario de login en la cabecera del sitio hace
    que, con catch-all, toda ruta parezca un panel.
- `attacks/headers.py` — calidad de las cabeceras de seguridad, no
  solo su presencia. El recon comprobaba si CSP y HSTS ESTABAN; una
  CSP puede estar y no detener nada (`script-src 'unsafe-inline' *`),
  y un HSTS con `max-age=0` APAGA la proteccion en vez de darla. Eso
  pasaba el filtro: un falso NEGATIVO silencioso, peor que uno
  positivo porque nadie lo ve. Modulo PURO, sin red, y en un solo
  sitio porque lo usan los DOS lados —`recon.py` y `recon_verify.py`—,
  que es la leccion de `domain.marcador_en_txt`.
  Tres criterios se excluyen A PROPOSITO porque marcarian como
  insegura una configuracion CORRECTA:
  · **`'unsafe-inline'` con nonce o hash** — en CSP nivel 3 el
    navegador lo IGNORA cuando hay un nonce-source o hash-source en la
    misma directiva. Ponerlo es la pauta de compatibilidad hacia atras
    recomendada. Es el mismo error que buscar `ECDHE` en una suite
    TLS 1.3 o aplicar el umbral de RSA a una clave EC de 256 bits:
    **la tercera vez que este proyecto se topa con el patron**.
  · **comodin o esquema suelto con `'strict-dynamic'`** — ahi el
    navegador descarta las expresiones de host y de esquema.
  · **`includeSubDomains` ausente** — puede ser deliberado, y sin
    conocer la topologia del dominio no hay como distinguir el
    descuido de la decision.
  Medido con el arnes del recon, relajando las guardas en memoria:
  **con guardas TP=11 FP=0; relajadas TP=11 FP=2** — los dos falsos
  contra la politica bien configurada, y sin ganar ni una deteccion.
  La trampa vive en el modo LIMPIO de `control_target.py` (la pauta
  CSP3 completa, con `'unsafe-inline'` Y `https:`) y la CSP debil en
  el modo expuesto. `test_headers.py` lo fija.
  **HSTS ya se mide.** El objetivo de control tiene modo `--tls`
  (certificado autofirmado al vuelo) y el arnés corre una fase sobre
  HTTPS, porque el RFC 6797 obliga al agente a IGNORAR la cabecera
  recibida por HTTP y `hsts_findings` se calla ahí: la matriz no
  ejercía NI UNO de sus criterios. La trampa del modo expuesto es
  `max-age=0`, que no es una HSTS floja sino una orden de DEJAR de
  tratar al host como HSTS — está puesta y apaga la protección.
  `--hsts=VALOR` ejerce los otros dos (`hsts-invalida`, `hsts-corta`),
  y `test_headers.py` exige por estructura que los tres estén
  cubiertos. Medido relajando el criterio a presencia: **FN = 0 → 2**.
  La fase TLS destapó además un criterio que la matriz nunca había
  podido alcanzar: **una cookie sin `Secure` solo se reporta sobre
  HTTPS**, así que vivía fuera de toda medición.
  `clickjacking_protegido()` — el clickjacking se afirma por el
  EFECTO, no por la cabecera. X-Frame-Options NO esta obsoleto, pero
  `frame-ancestors` impide el embebido igual y con mas control: un
  sitio que la usa esta protegido. El recon exigia la cabecera sin
  mirar la CSP — **era un falso positivo VIVO en el codigo**, que el
  arnes no veia porque el fixture mandaba las dos cosas. Trampa 8:
  el modo limpio ya no manda XFO y protege por CSP. Medido: sin la
  guarda, **FP = 0 -> 1**. `frame-ancestors` no hereda de
  `default-src`: o se declara o no protege.
  `csp_report_only_findings()` — **la tercera vez que aparece la misma
  lección**, después de `max-age=0` en HSTS y de la CSP con
  `'unsafe-inline'`: la cabecera está y no protege.
  `Content-Security-Policy-Report-Only` no bloquea nada por diseño —
  el navegador deja pasar la violación y manda un aviso—, así que un
  informe que diga "tiene CSP" hace concluir al lector que hay
  protección. La guarda que lo separa de un falso positivo: si TAMBIÉN
  viaja la CSP que obliga, el modo informe es la pauta recomendada
  para estrenar una política sin romper el sitio, y marcarlo
  penalizaría a quien lo está haciendo bien. Solo se reporta cuando va
  SOLO. El segundo hallazgo es más fuerte: modo informe SIN
  `report-uri` ni `report-to` no bloquea Y no informa a nadie.
  Tiene rama propia de corroboración (`verify_csp_report_only`)
  porque mira DOS cabeceras y la rama genérica solo sabe pasar una:
  enrutarlo por ahí lo dejaba sin veredicto, y lo no corroborado no
  entra al informe. Es el agujero de MTA-STS otra vez.
  `cookie_prefix_findings()` — prefijos `__Host-` / `__Secure-` de RFC
  6265bis. Misma clase que `SameSite=None` sin `Secure`: si el nombre
  lleva el prefijo y no se cumplen sus condiciones, el navegador
  **ignora la cookie por completo**. No es que proteja menos, es que
  la sesión no se guarda. Dos cosas que NO se reportan a propósito:
  · **la AUSENCIA de prefijo** — es endurecimiento, no un requisito, y
    el propio escáner de Nextcloud lo clasifica como "hardening, no
    una vulnerabilidad". Marcarlo reprocha una configuración correcta.
  · **nada sobre `__Secure-` salvo `Secure`** — ese prefijo no impone
    Domain ni Path; exigirlos sería inventar la norma.
  Sí se avisa de lo que se PARECE al prefijo y no lo es
  (`__host-`, `Host__`): la comparación es sensible a mayúsculas y
  termina en guion, así que esos nombres no reciben ninguna
  protección y quien los escribió cree que sí. Es un error
  documentado en el mundo real.
  `cookie_findings()` — la AUSENCIA de `SameSite` NO se reporta: los
  navegadores aplican `Lax` por omision y marcarla seria un falso
  positivo contra el comportamiento por defecto. Lo que si se
  reporta es `SameSite=None` SIN `Secure`: la norma exige
  acompanarlos y sin el la cookie se RECHAZA — esta puesta y no
  funciona. Trampa 9 del fixture.
- `attacks/subrecursos.py` — integridad de los subrecursos de terceros.
  El recon miraba CABECERAS y RUTAS; esto mira el CUERPO: que scripts y
  hojas de estilo carga la pagina, de donde, y si se verifican. Es el
  riesgo que ninguna cabecera detecta — que el codigo que corre en el
  navegador del visitante lo sirva un tercero. Modulo PURO: usa el HTML
  que el recon ya descargo, asi que no cuesta ni una peticion mas.
  Portado de dos fuentes que DISCREPAN, y la discrepancia es la
  leccion:
  · **Mozilla HTTP Observatory** (`content.py::subresource_integrity`)
    excluye los recursos del MISMO dominio registrable: son tuyos.
  · **nuclei** (`http/misconfiguration/missing-sri.yaml`) marca
    cualquier `src` que contenga `//`, sin mirar el origen — incluidos
    los scripts propios con URL absoluta. Por eso su propio template se
    clasifica `severity: info`, no como vulnerabilidad.
  Se sigue a Mozilla. **Medido relajando la guarda al criterio de
  nuclei: FP = 0 -> 3** contra el objetivo bien configurado. De nuclei
  se toma lo que Mozilla no hace: validar el VALOR del atributo
  (`^sha(256|384|512)-`) **y su LONGITUD**, porque un digest con el
  prefijo correcto y la medida equivocada el navegador lo descarta
  igual — `sha384-tiene` pasaba la primera version, y lo encontro una
  prueba propia, no la lectura.
  Tres hallazgos: `sri-ausente` (LOW), `sri-invalida` (MEDIUM, **la
  cuarta vez que aparece el patron «esta puesto y no protege»**, tras
  `max-age=0`, la CSP en modo informe y los prefijos de cookie) y
  `subrecurso-http` (HIGH, contenido mixto activo; solo se puede
  reportar sobre HTTPS, asi que vive en la fase TLS del arnes — igual
  que HSTS y la cookie sin `Secure`).
  Lo que NO se reporta, cada cosa con su motivo: recurso del mismo
  dominio registrable, URL relativa, `data:` URI, respuesta que no es
  HTML, `<link>` que no sea hoja de estilo, y `subrecurso-http` cuando
  la pagina ya va por HTTP (ahi el hallazgo es `no-https`: «un hecho,
  un hallazgo»).
  **Un limite DECLARADO**: el dominio registrable se compara por las
  dos ultimas etiquetas, asi que con sufijos publicos de varias
  etiquetas (`co.uk`, `com.mx`) dos dominios de duenos distintos se
  toman por el mismo y el hallazgo se PIERDE. Es un falso negativo
  elegido a conciencia: la alternativa era una lista de sufijos a
  medias, o una dependencia con dos caminos segun este instalada —
  que es exactamente el fallo del `bleach`.
- `attacks/domain.py` — criterios del recon a nivel DOMINIO, puros y
  sin red. El recon de rutas audita una URL; aquí se audita la zona:
  comodín DNS, subdominios, subdomain takeover, SPF/DMARC, CAA,
  DNSSEC, certificado, puertos y AXFR. Tres reglas fijadas:
  · **comodín DNS** — `calibrate_zone()` pide nombres ALEATORIOS antes
    de nada. Es el catch-all de `discovery.py` trasladado al DNS: sin
    esto, con `*.dominio` la wordlist entera "existe". Medido contra la
    zona de control: **82 subdominios reportados → 3** (los que de
    verdad existen), 79 falsos.
  · **firmas de takeover** — solo las inequívocas de
    can-i-take-over-xyz. Fuera "404 Not Found" (Cargo Collective),
    "page not found" (Uptimerobot), cuerpo vacío (Smugmug) y los
    `edge case` (GitHub Pages, Heroku, Shopify, Zendesk): ahí reclamar
    el recurso exige verificar el dominio, así que un CNAME colgando
    NO implica takeover. `test_domain_recon.py` lo exige.
  · **ausencia ≠ no medido** — `DnsAnswer.absent` solo con NXDOMAIN o
    NODATA. Si el resolver falla, no se afirma que falte SPF.
- `attacks/domain.py::tls_crypto_findings` — criptografía negociada y
  del certificado, portado de sslyze y testssl.sh. Solo los criterios
  DETERMINISTAS: salen del handshake que ya se hacía para leer el
  certificado, así que no cuestan una petición más ni abren superficie
  nueva de sondeo. Cifrados retirados (RC4, 3DES, DES, NULL, EXPORT,
  anónimos, RC2), clave de sesión < 128 bits, ausencia de forward
  secrecy, clave débil y firma SHA-1/MD5. Fuera quedan a propósito los
  que exigen sondear suite por suite (renegociación, CRIME, grapado
  OCSP): son varios handshakes más y no hay con qué medir si reportan
  de más. `_leer_clave_y_firma()` parsea el DER con `cryptography`
  porque `getpeercert()` no expone ni el tipo de clave, ni su tamaño,
  ni el algoritmo de firma; si no puede leerlo devuelve "no medido".
- `attacks/domain.py::transport_findings` — protección del TRANSPORTE
  del correo: MTA-STS (RFC 8461) y TLS-RPT (RFC 8460). SPF y DMARC
  dicen *quién* puede enviar; no dicen si el correo viaja cifrado.
  STARTTLS es oportunista por diseño, así que un atacante en la ruta
  puede suprimirlo. **Sin MX no se reporta nada**: un dominio que no
  recibe correo no tiene entrega que degradar, y darlo por carente es
  el mismo error que contar un null MX como MX.
  `marcador_en_txt()` vive en `domain.py`, no en el módulo de red,
  porque lo usan los DOS lados —el que descubre y el que corrobora—;
  tenerlo dos veces es como el fuzzer se quedó con la versión vieja.
  Exige el marcador y mira TODOS los registros: un nombre `_algo`
  acumula tokens de verificación de terceros.
- `attacks/domain.py::parse_spf` — `spf-ptr` y el peso del exceso de
  consultas. Dos cosas que el criterio tenía a medias:
  · **`ptr` no se reportaba.** RFC 7208 es normativo: *"This mechanism
    SHOULD NOT be published"*. Obliga a una consulta inversa por cada
    comprobación, lenta y falible, y si falla degrada la evaluación.
  · **`spf-lookups` pesaba LOW.** Pasar de 10 consultas obliga al
    receptor a devolver `PermError`: la política NO se evalúa, así que
    el dominio queda como si no tuviera SPF —y `spf-missing` es
    MEDIUM—. Rebajarlo decía que importa menos que faltar, y es al
    revés. Ahora MEDIUM.
  El conteo sigue siendo de PRIMER NIVEL y por tanto una COTA
  INFERIOR: si ya así pasa de 10, está roto seguro.
- `attacks/domain.py::https_findings` — **un hecho, un hallazgo**. Si
  el dominio no ofrece TLS, reprocharle además que «no redirige a
  HTTPS» es el mismo hecho contado dos veces, y sugiere una corrección
  imposible: no se puede redirigir a un servicio que no existe. El
  hallazgo correcto ahí es `no-https`, que dice qué hay que levantar
  primero. Es la misma guarda que ya existía para no contar dos veces
  un certificado vencido como `tls-untrusted`.
- `attacks/domain_verify.py` — corroboración, un control negativo por
  tipo de hallazgo: ausencia de registro → el apex por SOA (si también
  "falta", el resolver está roto); takeover → un hermano ALEATORIO de
  la zona (si la huella sale ahí, no es de ese nombre); CNAME colgando
  → el apex del proveedor; AXFR → una zona `.invalid`; puerto → un
  puerto alto aleatorio (si también abre, hay un filtro que acepta
  todo). Donde no hay control útil (certificado) se mide solo
  reproducibilidad y el veredicto lo hace constar. **No reimplementa
  ningún criterio**: vuelve a llamar a `attacks/domain.py`.
  **`_EMAIL_KINDS` es una lista, y lo que no esté en ella se
  PIERDE**: no queda «sin corroborar», queda INCONCLUSIVE, que no es
  reportable. Medido al añadir `spf-ptr`: se detectaba bien y la
  corroboración lo tumbaba, un falso negativo silencioso. Es el
  mismo agujero que ya dieron MTA-STS y TLS-RPT al enrutarse por
  `_ABSENCE_QUERIES`. `test_domain_recon.py` lo exige por
  estructura: todo `kind` que emita `email_findings` tiene que estar
  en `_EMAIL_KINDS`.
- `attacks/domain_recon.py` — el I/O (dnspython, requests, socket,
  ssl) y la orquestación. `run_domain_recon()` acepta un dominio pelado
  o una URL y recibe las sondas por inyección, así que se mide sin red.
  Se integra en `run_recon(..., domain_checks=True)` y se OMITE cuando
  el objetivo es una IP o el laboratorio local: el ciclo 12→0→12 y el
  arnés del Capítulo IV no cambian. `exposure_score` sigue midiendo lo
  mismo a propósito.
- `lab/domain_validation.py` — matriz de confusión del recon de
  dominio. No se puede registrar una zona con comodín y AXFR abierto
  solo para medir, así que se le inyecta una ZONA FALSA completa y
  corre el MISMO código. Dos modos: LIMPIO (bien configurado **y con
  comodín**: todo hallazgo es FP) y EXPUESTO (sin SPF/DMARC, CNAME
  colgando, bucket sin reclamar, AXFR abierto, Redis y MySQL a la
  vista: lo que falte es FN). CLI: `python -m lab.domain_validation`.
  **Cuatro** modos, no dos: LIMPIO, EXPUESTO, **ROTO** y **CADUCA**.
  Los dos primeros medían los extremos y se saltaban el caso más
  frecuente en un dominio real: el registro está PUBLICADO y no se
  puede evaluar. Es la misma clase que `max-age=0` en HSTS o
  una CSP con `'unsafe-inline'`, y es **peor que la ausencia** porque
  quien lo publicó se cree protegido. `zona_rota()` parte de la
  limpia y rompe SOLO el SPF, para que lo que aparezca sea
  atribuible a ese cambio.
  **Renombrar una zona obliga a renombrar todo lo que la
  referencia** —`_dmarc.<zona>`, `_mta-sts.<zona>`, el SOA y el
  CERTIFICADO—. Cambiar solo `nombre` dio 4 falsos positivos que no
  tenían nada que ver con lo que se medía, más 1 del certificado: la
  zona de control también se rompe por descuido.
  **CADUCA** es la cuarta: lo que se rompe SOLO con el paso del
  tiempo —certificado por vencer, cadena no confiable, TLSv1.0,
  dominio expirado y en redención, sin HTTPS—. Recoge además los
  criterios MUTUAMENTE EXCLUYENTES con los de la rota, que por eso
  no se pueden medir allí: `spf-no-all` frente a `+all`, y
  `dmarc-sp-none` (exige p=reject) frente a `dmarc-none` (exige
  p=none).
  **Un criterio sin trampa no está medido, aunque esté en el
  universo.** Medido: **13 de los 32 criterios no los ejercía
  ninguna zona** —subían el TN en las cuatro sin que nadie
  comprobara que saben detectar, y si uno estuviera roto la matriz
  seguiría saliendo perfecta—. Ahora 32/32, y
  `test_domain_recon.py` lo exige por estructura en las dos
  direcciones: todo `kind` del universo lo ejerce alguna zona, y
  todo lo esperado existe en el universo.
  Medido (29/09/2026): TP=48, FP=0, FN=0, TN=506 (al empezar la
  sesión: TP=27, TN=249). La cifra anterior era TP=18, TN=232, de antes de esos dos módulos:
  al añadir tipos de hallazgo suben TP y TN a la vez, así que **re-medir y
  actualizar aquí**, nunca citar la vieja.
- `lab/recon_validation.py` — matriz de confusión del recon, el
  equivalente del arnés del Capítulo IV para un módulo que no tenía
  ground-truth. Levanta `tests/fixtures/control_target.py` en dos
  modos: LIMPIO (no expone nada → todo hallazgo es FP) y `--exposed`
  (sirve .env, .git/HEAD, backup.sql reales → lo que falte es FN).
  Hacen falta los dos: un recon que no reporte nada tendría FP = 0 y
  sería inútil. CLI: `python -m lab.recon_validation`. Medido:
  **TP=41, FP=0, FN=0, TN=133** (20/11/2026; antes TN=143, y antes
  TP=35, TP=22/TN=129). Al añadir tipos de hallazgo sube el TP, así que
  **re-medir y actualizar aquí**, nunca citar la vieja.
  **El TN bajó de 143 a 133 y eso es una mejora, no una regresión**:
  eran 10 comprobaciones de `HttpOnly` que se creaban sobre cookies que
  SÍ lo llevan y que la corroboración refutaba una por una (30
  peticiones tiradas). Al arreglar la lectura del atributo dejan de
  crearse, así que ya no hay nada que refutar. **Cuidado con leer el TN
  como "cosas bien descartadas"**: también sube cuando el escáner
  afirma de más y su propio control lo tumba.
  Con `--borde` corre además el SEGUNDO objetivo de control
  (`tests/fixtures/cdn_target.py`): un sitio detrás de una plataforma
  administrada, en tres modos (limpio / inconsistente / hostil).
  Medido: **TP=4, FP=0, FN=0, TN=179** (20/11/2026). Antes de este
  blindaje, contra el MISMO objetivo: **TP=2, FN=2, TN=6, recall
  0.500** — o sea que el fallo no era de precisión, era de recall.
  **Cuatro fases, no dos**: limpio, expuesto, TLS y `--solo-informe`.
  La última va aparte por lo mismo que los escenarios de HSTS: en el
  modo expuesto la CSP que OBLIGA tiene que seguir estando —es la que
  sostiene `csp-unsafe-inline` y `csp-comodin`—, así que el único modo
  de ejercer el criterio del modo informe es quitarla en una corrida
  propia.
  **Al mutar las guardas nuevas sale FN, no FP**, y eso dice algo de
  la arquitectura: `reportable()` exige veredicto y cada criterio
  nuevo tiene su control negativo, así que un criterio relajado deja
  de discriminar, su propio control dispara, y el hallazgo se REFUTA
  antes de llegar al informe. Relajar cuesta recall, no precisión.
  Medido: criterios nuevos apagados, **FN 0 → 12**.
  **Una guarda que no se pudo medir, y se dice:** la de no reportar la
  AUSENCIA de prefijo de cookie. Al relajarla la matriz no se mueve,
  porque `cookie-sin-prefijo` no tiene rama de corroboración y la
  regla dura lo descarta antes de llegar al informe. Está justificada
  por la norma y por la práctica —es endurecimiento, no un defecto—,
  **no por una medición**, y mezclar las dos cosas sería justo lo que
  este proyecto no hace.
  Mide **dos dimensiones**: las RUTAS que reporta y las AFIRMACIONES
  que hace (cabeceras, métodos, WAF, CORS, paneles, CVEs). La segunda
  se añadió porque el objetivo de control era demasiado amable y no
  reproducía las trampas de un sitio real; con ellas aparecieron 7
  falsos positivos de golpe. Al añadir un tipo de afirmación nuevo hay
  que añadir también su trampa al fixture, o no se está midiendo.
- `attacks/triage.py` — segunda opinión del modelo sobre lo ya
  corroborado. El encargo era "un bot que verifique que todo sea de
  verdad explotable", y hace casi lo contrario por una razón que ya
  está medida fuera de aquí: **un modelo de lenguaje no puede
  verificar una explotación**. Verificar es observar el efecto en el
  objetivo; el modelo no toca el objetivo, lee un texto y opina.
  · XBOW lo resume: *"confidence is not actual proof"*. Su agente
    sospechó una SQLi y fue OTRO sistema el que tuvo que reproducir el
    comportamiento temporal antes de reportar nada.
  · El PageBreak de Google usa validadores **que no escribe la IA**.
  · Horizon3 reparte igual: el modelo decide qué fuzzear, sqlmap
    confirma.
  · Y la cifra que cierra la discusión: un estudio sobre 300
    respuestas midió que los modelos malinterpretan enunciados
    concretos del código en cerca del **43 %** de los casos.
  **La regla dura: el triage solo ANOTA.** Escribe en `check["triage"]`
  y en ningún otro sitio. No toca `verdict`, no toca `severity`, no
  quita hallazgos y no puede crear ninguno. Es la disciplina de
  `exploit.py::attach()`, y existe por dos motivos simétricos: si
  pudiera ASCENDER un hallazgo metería falsos positivos, y si pudiera
  BORRARLO metería falsos negativos, que aquí son peores porque nadie
  los ve. Por construcción no puede mover la matriz, y
  `test_triage.py` lo exige.
  Dos guardas anti-alucinación: lista CERRADA de etiquetas
  (`SIN_OBJECION` / `SOSPECHOSO`; **`EXPLOTABLE` no es una de ellas**)
  y descarte de toda opinión sobre un `kind` que no se le mandó.
  Al modelo va la EVIDENCIA, no el cuerpo de la respuesta: no cabe en
  los 8.000 tokens por minuto de la cuenta, e invitarlo a sacar
  conclusiones nuevas es justo lo que no debe hacer.
  `run_recon(..., ia_triage=True)`, apagado por omisión porque gasta
  tokens. Sin clave o sin red el informe sale sin opinión y el recon
  sigue (RNF-03).
  **Medido contra el objetivo de control expuesto (10/10/2026):** de 9
  hallazgos corroborados marcó 2. Uno señalaba un defecto REAL del
  informe —el hallazgo `banner` llegaba sin evidencia— y se corrigió;
  tras eso bajó a 1. El que queda es un error del modelo: no acepta
  que un control negativo sostenga una afirmación de ausencia. La
  matriz no se movió en ningún momento, que es el punto.
- `attacks/exploitability.py` — el escalón que falta después de
  corroborar: **DEMOSTRAR**. Un hallazgo corroborado dice que el
  criterio se reprodujo y que su control no disparó; esto intenta
  obtener del objetivo algo concreto y solo entonces lo marca
  `EXPLOITABLE`.
  **El principio es todo el módulo: la prueba tiene que ser algo que
  el payload NO contiene.** Mandar el testigo `ABC123` y verlo volver
  es REFLEXIÓN —lo hace cualquier formulario—; mandar `{{7*191}}` y
  recibir `1337` es EJECUCIÓN, porque ese número no viajaba en la
  petición. Es «¿quién escribió ese byte?» un nivel más adentro.
  `_validar_pruebas()` corre **al importar, no en un test**: una
  prueba que se autocumple convierte el módulo en un generador de
  falsos positivos con aire de rigor, así que mejor que no arranque.
  No es hipotético — **rechazó la primera prueba de SQLi que se
  escribió** (`1 AND 8191*3=24573`, con el resultado dentro del
  payload); la corrección fue pedirle al motor que SELECCIONE el
  cálculo.
  Tres estados a propósito: `EXPLOITABLE`, `NOT_PROVEN` y `ERROR`. **No
  demostrado no es no explotable**: puede que la vulnerabilidad sea
  real y que este módulo no sepa probarla —no hay demostración
  automática para XSS ni para Open Redirect, y `tipos_demostrables()`
  lo publica para que el informe no insinúe que se comprobó y falló—.
  Por eso `FuzzReport.demostrados` **no sustituye** a `reportable`:
  tratarla como «las únicas reales» convertiría un límite de la
  herramienta en una conclusión sobre el objetivo.
  No puede introducir falsos positivos: corre después de la
  corroboración, solo sobre lo ya reportable, y nunca toca el
  veredicto anterior.
- `run_recon(..., active_scan=True)` — el recon puede lanzar el
  barrido ACTIVO. **Dos puertas, no una**: hay que pedirlo
  (`active_scan`, que por omisión es False) y tener autorización
  (`authorized`) si el objetivo no es local. El recon normal OBSERVA
  lo que el objetivo publica; esto INYECTA, y una herramienta que
  inyecta sin que se lo pidan es una trampa para quien solo quería
  mirar.
  Usa el fuzzer genérico, **no los 12 vectores**, y no solo por
  RNF-02: los vectores pegan a endpoints escritos a mano del
  laboratorio (`/tools/ping`, `/admin/pages/new`, `/api/users`), así
  que contra un objetivo ajeno devolverían 404. `check_lab_target()`
  sigue sin admitir `authorized`, y `test_exploitability.py` lo exige
  por la FIRMA (el docstring menciona la palabra justo para decir que
  no la admite).
- `attacks/verify.py` — corroboración de hallazgos. Contra los targets
  del lab el ground-truth se conoce y un FP se ve en la matriz de
  confusión; contra un host desplegado NO hay con qué contrastar, así
  que un hallazgo es una afirmación hasta que se corrobora. `judge()`
  es puro y decide sobre tres señales: reproducibilidad (N veces),
  CONTROL NEGATIVO (el mismo campo con un valor benigno) y estabilidad
  del baseline. El orden importa: **el control se evalúa primero**, un
  hallazgo que se reproduce 3/3 pero cuyo control también dispara 3/3
  no es reproducible, es un criterio que mide otra cosa. Estados:
  `CONFIRMED` / `PROBABLE` / `REFUTED` / `INCONCLUSIVE`; solo los dos
  primeros son `reportable`. `INCONCLUSIVE` ≠ `REFUTED`: no haber
  podido medir no es haber descartado.
- `attacks/remediation.py` — lo que reemplaza al parche cuando no hay
  código fuente. `remediation_for(vuln)` traduce el nombre que reporta
  el fuzzer a una clave del catálogo y devuelve qué cambiar, el patrón
  correcto (ILUSTRATIVO: usa las variables del lab) y **cómo verificar
  el cierre**, con la señal negativa concreta a observar. El catálogo
  sigue siendo la fuente única: aquí no se duplica severidad, CVSS,
  OWASP, CWE ni mitigaciones. `test_remediation.py` exige que TODA
  vuln del catálogo tenga procedimiento de verificación.
- `run_fuzzer(..., verify_findings=True, verify_reps=3)` corrobora cada
  hallazgo AL FINAL, nunca durante el barrido (cuesta 2·reps peticiones
  por hallazgo). Los refutados NO se borran: quedan en `findings` con
  su veredicto para que se vea qué se descartó y por qué.
  `FuzzReport.reportable` da la vista filtrada.
- `lab/target_policy.py` — RNF-02, aplicado en el MOTOR, no solo en la
  UI. `check_lab_target()` (los 12 vectores: solo objetivo local, sin
  excepción) y `check(url, authorized=)` (recon/fuzzer/chains: host
  externo solo con autorización explícita del llamador). El tab
  "Avanzado" y el de Recon pasan `authorized=` según su casilla; la CLI
  exige `--authorized`.
- `lab/attack_map.py` — trazabilidad al marco adversario. Cada vector
  y cada tipo de hallazgo del recon se mapea a ATT&CK (técnica y
  táctica), CAPEC, D3FEND y la señal que deja en el objetivo. Tres
  reglas duras:
  · **no duplica el catálogo** — severidad, CVSS, OWASP y CWE siguen
    en `lab/catalog.py`; `traceability_rows()` une, no copia;
  · **no inventa un identificador** — todo se leyó de su ficha
    oficial (21/09/2026). Donde la fuente no publica correspondencia
    la celda queda vacía y el motivo se escribe: CWE-639 y CWE-1336
    no listan CAPEC, y **ATT&CK no tiene técnica para CSRF**;
  · **`completa=True`** marca solo las técnicas de las que se leyó la
    ficha entera (mitigaciones y detección).
  `coverage()` usa criterio ESTRICTO: cuenta solo lo que ejerce el
  módulo de recon —que un vector reproduzca una técnica no significa
  que el recon sepa descubrirla— y las parciales no suman. La primera
  versión contaba las dos cosas y daba 100 %. Medido hoy: **9/11
  (81,8 %)**, y la lista de aplicables incluye a propósito lo que NO
  se cubre.
  `ADVERSARIOS` cita los grupos (G####) y el software (S####) que
  ATT&CK asocia a cada técnica, leídos de la tabla "Procedure
  Examples" de la ficha. Es lo que contesta a "esto, ¿quién lo usa?"
  en la defensa. Es **cita, no implementación**: `test_attack_map.py`
  recorre `attacks/` y `lab/` y falla si alguno de esos
  identificadores aparece fuera de `attack_map.py`, para que nadie
  confunda el marco teórico con emular al actor.
- `lab/detection.py` — el eslabón que faltaba: atacar → **detectar** →
  parchear → verificar. Una regla Sigma por vector, con su etiqueta
  ATT&CK (de `attack_map`) y su severidad (del catálogo). **Cada regla
  declara de qué log sale su señal**: el log de acceso no registra el
  cuerpo, así que los ataques por POST —SQLi, XSS almacenado, subida,
  command injection— NO son detectables ahí y lo dicen
  (`requiere_instrumentacion`). Medido contra el log REAL del CMS bajo
  ataque (`tests/fixtures/acceso_real.log`): **6 de 12 desde el log de
  acceso, 6 exigen instrumentar**.
  **Una regla `LOG_APP` debe apoyarse en un campo que el servidor web
  no escribe** —el cuerpo, o algo que solo la aplicación sabe
  (`recurso_ajeno`, `token_csrf`)—. Cuando la marca era solo prosa,
  IDOR y CSRF miraban únicamente `path` y disparaban 16 y 2 veces
  sobre tráfico legítimo del propio log. `test_detection.py` lo fija
  por estructura, no por el log de ejemplo.
- `lab/annex.py` — `python -m lab.annex` genera el anexo de la tesis:
  trazabilidad (md + csv), cobertura ATT&CK y las reglas Sigma. Une
  las tres fuentes sin copiarlas, así que se regenera y no se
  desincroniza.
- `lab/config.py` — configuración y secretos, en un solo sitio.
  `python-dotenv` llevaba tiempo en `requirements.txt` y `.env.example`
  decía "copia esto a .env"… pero **nadie llamaba a `load_dotenv()`**:
  la clave solo llegaba exportándola a mano o pegándola en la barra
  lateral, en CADA arranque. De ahí que "la API no se conectara sola".
  `load_env()` la carga (sin pisar lo que ya esté exportado: quien
  lanza con `GROQ_API_KEY=… python start.py` manda), `save_groq_key()`
  la persiste en `.env` solo desde una acción explícita del usuario, y
  `mask()` es la ÚNICA forma en que una clave sale por pantalla o a un
  log. La llaman `start.py` (antes de lanzar nada, para que los hijos
  hereden el entorno) y `dashboard/app.py`.
- `ai_patcher/llm_analyzer.py` — `LLMSecurityAnalyzer` (Groq + Llama
  3.3; `GPTSecurityAnalyzer` queda como alias retrocompatible).
  `health_check()` comprueba la API de VERDAD pidiendo la lista de
  modelos: no gasta tokens y aun así ejerce red, autenticación y
  disponibilidad del modelo; si el preferido no está en la cuenta pero
  sí el de respaldo, cambia solo. Devuelve `ApiHealth` con el MOTIVO
  (`NO_KEY`, `BAD_KEY`, `AUTH`, `RATE_LIMIT`, `NETWORK`, `MODEL`,
  `SDK_MISSING`), porque un LED rojo sin motivo no ayuda a arreglarlo.
  `verify_api()` va un paso más allá y es lo que hay que correr para
  decir que la API *sirve*: manda una vulnerabilidad de prueba y exige
  que el dossier venga del modelo (`source == "ai"`) y esté completo —
  una clave puede autenticar y devolver JSON inservible. CLI:
  `python -m ai_patcher.llm_analyzer` (sale 1 si no sirve).
  El cliente se crea con `timeout` explícito: sin él un análisis podía
  dejar el spinner girando sin decir nada.
  **El prompt manda el BLOQUE vulnerable, no el archivo.** Mandar las
  680 líneas del target costaba ~6.200 tokens por petición —el límite
  por minuto entero de la cuenta gratuita— y empujaba al modelo a
  devolver el archivo completo, que no cabe en la respuesta: el JSON
  se cortaba y el dossier caía al catálogo local sin decir por qué.
  El parcheador nunca necesitó el archivo: `apply_patch` sustituye un
  bloque. Medido: **6.190 → 365 tokens, 94 % menos** (94,1 %; decia 95 % por redondear hacia arriba, y lo cazo una revision del protocolo). Tampoco se le
  pide que devuelva el bloque vulnerable: ya se lo mandamos nosotros.
  Tres límites distintos del plan gratuito, y cada uno con su remedio:
  · **TPM (8.000/min)** — `_Pacer` espera ANTES de pedir. Reintentar
    no arregla ir demasiado rápido, solo lo reparte. Ajustable con
    `GROQ_TPM`.
  · **TPD (200.000/día, por modelo)** — `_bajar_de_modelo()` pasa al
    siguiente de `MODEL_PREFERENCE` en vez de rendirse al catálogo.
    **Los dos llegan como 429 y NO significan lo mismo**: la
    diferencia está en el mensaje (`per day` frente a `try again in
    5.3s`). `_es_cuota_diaria()` los separa y solo el diario degrada;
    el de por minuto espera `_espera_sugerida()` y reintenta con el
    MISMO modelo. Medido: tratar un TPM como cuota agotada descartó
    `gpt-oss-20b`, que habría respondido seis segundos después, y
    sirvió el resto de la corrida desde un modelo peor. Un 429 sin
    detalle se lee como transitorio: reintentar cuesta una espera,
    degradar cuesta toda la corrida.
    **El conjunto de modelos sin cuota (`_AGOTADOS`) es de MÓDULO**,
    como `_PACER`: que un modelo se agotó hoy es un hecho de la
    cuenta, no de la instancia. `lab/validation.py` crea un analizador
    por repetición, así que con el conjunto por instancia lo aprendido
    se perdía y se volvía a empezar por el modelo agotado.
    **Y `_bajar_de_modelo()` no exige `modelos_disponibles`**: esa
    lista solo la rellena `health_check()`, que el arnés no llama, así
    que estaba vacía, no había candidatos y la degradación existía
    solo si alguien se había acordado de comprobar la API antes.
    Medido corriendo el arnés con la cuota de `gpt-oss-120b` agotada:
    insistió contra ese modelo toda la corrida hasta agotar el límite
    de tiempo. Sin saber qué tiene la cuenta se prueba
    `MODEL_PREFERENCE` entera — un modelo no habilitado cuesta una
    petición, rendirse cuesta la medición.
  · **modo JSON estricto** — los modelos pequeños fallan
    `json_validate_failed`; se reintenta sin `response_format` y
    `_extract_json` recorta el objeto.
  `api_key=None` significa automático (entorno/.env) y `api_key=""`
  significa "sin clave" a propósito — es como los tests piden el
  fallback, y por eso no se colapsan los dos casos.
  El fallback deriva el target del `AttackResult.target_file` y usa
  `patch_for(key, target)`. Temperatura 0.2, `response_format`
  json_object y 2 intentos antes de caer al fallback.
  `apply_patch` NO escribe si: el path sale de `project_root`, el fix no
  compila, el parche pierde una firma `def` del bloque que reemplaza, el
  respaldo releído no coincide con el original, o el archivo COMPLETO
  resultante no compila. Prueba literal → normalizado → fuzzy y acepta
  el primer candidato que compile; si no hay ninguno, borra el respaldo
  y deja el archivo intacto. Deja `last_backup_path` y
  `last_patch_report` para que el dashboard los registre.
- `lab/validation.py` — arnés de medición del Capítulo IV.
  `run_validation(targets, reps)` levanta cada target vulnerable en un
  puerto libre, lo ataca (fase A = positivos), aplica los 12 parches,
  lo vuelve a atacar (fase B = negativos) y mide detección, mitigación,
  preservación funcional, tiempos y matriz de confusión. Emite Tabla 9
  y Tabla 10 en md/json/csv a `reports/`. CLI:
  `python -m lab.validation --reps 3`. Restaura SIEMPRE el código del
  target en el `finally`; aborta si el puerto de desarrollo (5000/8000)
  está ocupado, porque entonces mediría otra cosa.
  Ataque y verificación se reportan POR SEPARADO a propósito: detectar
  para en el primer payload que pega, verificar el cierre debe agotar
  todos. Promediarlos juntos escondería eso.
  NO correr `pytest` mientras el arnés corre: ambos mutan el mismo
  `app.py` y los tests leerían el archivo en fase parcheada.
- `lab/procutil.py` — arranque/parada de los targets. `kill_process_tree`
  (Flask debug deja un proceso hijo reloader que sobrevive a
  `terminate()` y se queda con el puerto), `free_port`, `launch_source`.
  Lo usan `lab/validation.py` y `tests/_procutil.py`.
- `lab/persistence.py` — SQLite `database/lab_history.db`.
- `lab/exporters.py` — JSON / CSV / Markdown.
- `dashboard/` — entrada en `app.py`. Theme aislado (`theme.py`),
  helpers en `components.py`, una pestaña por archivo en `tabs/`.
  `dashboard/cache.py` envuelve las lecturas de `persistence` con
  `@st.cache_data(ttl=8)`; tras cualquier escritura (save_run,
  save_patch, save_baseline, reset) hay que llamar `cache.invalidate()`.
  Usar `components.diff_view` (st.code nativo), NO `diff_block` (HTML
  crudo): el `<pre>` inyectado dispara el bug `removeChild` de
  Streamlit. No reintroducir animaciones CSS `infinite` ni
  `animation` global en `.stMarkdown` (causaban lag por repaint).
- **Navegacion: control segmentado ARRIBA, `st.tabs` DENTRO. No anidar
  `st.tabs`.** Streamlit no carga las pestanas bajo demanda: ejecuta el
  `render()` de TODOS los modulos en cada rerun y deja el contenido en
  el DOM, oculto por CSS. Con dos niveles anidados eran **19 pestanas
  montadas a la vez y 12.979 nodos**, medido en el navegador — y es el
  disparador documentado del `NotFoundError: removeChild` de Streamlit,
  que saltaba al parchear.
  Medido tras aplanar: la seccion Operacion, que es la ruta de la
  demostracion, pasa de **12.979 a 1.021 nodos (92 % menos)**; la
  seccion Analisis se queda en 11.231 porque sus cinco sub-pestanas
  pintan tablas e historial, y eso es contenido, no anidamiento.
  **Cero errores** en siete cambios de seccion con rerun de por medio,
  donde antes saltaba.
  Guarda que no se puede quitar: `segmented_control` admite
  DESELECCIONAR y devuelve `None`; sin el respaldo al primer elemento
  la pagina se queda en blanco y parece rota.
  **Lo que NO se afirma**: que el bug este cerrado. Nunca se consiguio
  reproducir a voluntad —se probaron y descartaron cuatro hipotesis
  con evidencia del DOM: HTML indentado, bloque dentro de un `<p>`,
  etiquetas sin cerrar y `<style>` reinyectado—, asi que esto quita la
  causa documentada y lo hace mucho menos probable, no demostrado
  imposible.
- **Un `st.expander` CONSTRUYE su contenido aunque este cerrado**: solo
  lo oculta por CSS. El Historial tenia dentro de uno un `P.get_run()`
  y un `st.code()` con resaltado, dentro de un bucle con `limit=50`:
  eran **cincuenta consultas a SQLite y cincuenta bloques resaltados en
  CADA rerun**, abiertas o no las corridas. Y `get_run` ni siquiera
  estaba en `dashboard/cache.py`, asi que iban directas a la base.
  Medido en el navegador: esa pestana sola pesaba **10.203 nodos y
  4.927 `span`** —el 91 % de su seccion— y **crecia con cada corrida
  guardada**. Ahora se abre UNA a la vez, con el estado en la sesion
  (Streamlit no dice si un expander esta abierto) y el detalle se pide
  solo entonces. Medido: **Historial 10.203 -> 1.791 nodos y 4.927 ->
  282 spans**; abrir una corrida cuesta **+89 nodos**. La seccion
  Analisis entera: 11.231 -> 2.819.
  Regla: nada caro dentro de un `expander` —ni consulta, ni
  `st.code`, ni grafica—. Si cuesta, va detras de un boton.
- `dashboard/theme.css` — tema, lenguaje visual tipo Apple. Tokens de
  superficie, borde, texto, elevación (`--sh-*`), movimiento
  (`--ease`, `--dur`), radios (`--radius*`) y tipografía
  (`--font-ui`, `--font-mono`). Tres decisiones lo definen:
  · la jerarquía la hace la SUPERFICIE (escala de grises de iOS en
    oscuro: `#000` → `#1c1c1e` → `#2c2c2e`), no el borde; los
    separadores son 1px por ALFA (6-22 % de blanco);
  · el COLOR es funcional: azul de sistema `#0a84ff` solo para lo
    interactivo; las severidades conservan la paleta desaturada
    porque significan algo y el Python las usa en línea;
  · el ESPACIO es el ornamento. La rejilla de 34px se quitó: daba
    profundidad, pero también textura, y la textura es lo que separa
    un panel de instrumento de una interfaz limpia.
  · el MATERIAL es de VIDRIO (`--glass*`): tinte claro al 5 %,
    `backdrop-filter`, canto de 1px iluminado y filo superior de luz.
    Las cuatro cosas a la vez, o no parece vidrio.
  Tres reglas del vidrio, todas pagadas:
  · **el lienzo necesita color**. Un `backdrop-filter` sobre negro
    plano no se ve: no hay nada detrás que desenfocar. Por eso
    volvieron las manchas radiales — ahora tres, grandes y
    desaturadas, una detrás de la columna de contenido. Siguen siendo
    ESTÁTICAS y `fixed`: dan profundidad sin repintar.
  · **dos radios de desenfoque**. `--glass-blur` (28px) solo para las
    láminas grandes (sidebar, cabecera, expander, consola);
    `--glass-blur-sm` (14px) para lo que se REPITE (tarjetas,
    métricas, campos). Cada `backdrop-filter` es una capa que el
    compositor resuelve, y un informe pinta decenas de tarjetas. Los
    chips no llevan desenfoque: a ese tamaño no se aprecia y pueden
    ser cincuenta.
  · **la translucidez nunca se paga con legibilidad**. El texto denso
    va sobre `--glass-dark` (vidrio tintado en negro), los
    desplegables son opacos porque se abren sobre el contenido, y al
    final del archivo hay salida a superficies sólidas con
    `@supports not (backdrop-filter)` y
    `@media (prefers-reduced-transparency: reduce)`.
  Reglas fijadas en `tests/test_theme.py`, no relajarlas:
  · nada de `infinite` ni `animation` global en `.stMarkdown`;
  · todo keyframe definido debe usarse, y toda `animation` existir;
  · `prefers-reduced-motion` anula duraciones y delays;
  · los nombres de clase (`.card`, `.chip`, `.sev`, `.term-box`…) los
    inyecta el Python como string: renombrarlos rompe la UI en silencio.
- El escalonado de entrada va en el CONTENEDOR (`stColumn`,
  `stElementContainer`), no en el elemento: Streamlit envuelve cada
  métrica en su propia columna, así que un `nth-child` sobre
  `[data-testid="stMetric"]` da siempre 0ms.
- El comodín `[data-testid="stSidebar"] *` debe excluir
  `[data-testid="stIconMaterial"]`: si no, los iconos del sidebar pierden
  la fuente Material y el chevron sale como el texto literal
  `keyboard_arrow_right` encima del label.
- `.streamlit/config.toml` — tema NATIVO de Streamlit. Los widgets
  propios (casilla, radio, slider, spinner, enlaces) se pintan con
  `primaryColor` y sus clases son hashes de emotion que cambian en
  cada versión: no hay CSS estable que los alcance, así que el acento,
  los radios y el tamaño base se declaran ahí. Mismos valores que los
  tokens del CSS — si cambias uno, cambia el otro. **Se lee al
  arrancar**: tras editarlo hay que reiniciar el dashboard. `theme.css`
  lleva un respaldo con `:has(input:checked)` para que el rojo por
  defecto no aparezca mientras tanto.
- `dashboard/theme.py` — `css()` relee `theme.css` cuando cambia su
  mtime. Antes era una constante de módulo y, como Streamlit cachea los
  módulos entre reruns, editar el CSS no hacía nada hasta reiniciar el
  servidor.

## Ataques: deteccion blind time-based

`attacks/vectors/sql.py` y `cmd.py` tienen un refuerzo blind que mide
latencia (CTE recursivo SQLite / ping encadenado). Solo corre cuando
`attacker.fast` es False (la demo manual), nunca en e2e/fast, para no
ralentizar la suite. Tras el parche no hay delay (query parametrizada /
regex IP), asi que el time-based tampoco dispara: el cierre se mantiene.

## Ataques: evasion y profundidad de impacto

- `attacks/mutations.py` — motor de evasion. `mutate(payload, perfil)`
  deriva variantes (encoding, doble encoding, mayúsculas alternadas,
  comentarios SQL, entidades HTML, `....//`, null byte). Cada
  transformación está documentada contra el tipo de filtro que la
  motiva. Se aplica como SEGUNDA ola, solo cuando `attacker.fast` es
  False, porque cuesta una petición por variante.
- `attacks/exploit.py` — escalada POSTERIOR a la confirmación: convierte
  "existe" en "esto obtuve" (SSTI → SECRET_KEY, path → código fuente y
  credenciales, IDOR → cuántos registros ajenos, SQLi → extracción).
  Corre solo tras un hallazgo ya confirmado, así que **no puede
  introducir falsos positivos**; si no consigue nada, el hallazgo se
  reporta igual. `attach()` nunca toca `success`.

Regla al ampliar un ataque: medir con `python -m lab.validation --full`.
La matriz de confusión debe seguir dando **FP = 0**. Ampliar la
detección sin esa comprobación es como se cuelan los falsos positivos.

Para el RECON la comprobación es `python -m lab.recon_validation`, que
sí tiene ground-truth propio (el objetivo de control). **FP debe seguir
dando 0 y FN también**: medir solo FP premia a un escáner ciego. Y
`--borde`, que mide el segundo objetivo —plataforma administrada con
CDN— en sus tres modos. Los dos, porque miden fallos distintos: el
primero es un servidor tradicional y el segundo fue el que destapó un
problema de **recall**, no de precisión. Al añadir un tipo de hallazgo
nuevo hay que añadir su trampa a UNO de los dos objetivos, y
`tests/test_recon_kinds.py` exige por estructura que tenga rama de
corroboración: sin ella se detecta y desaparece.

Para el recon de DOMINIO, `python -m lab.domain_validation` (offline,
zonas inyectadas). Misma regla: FP = 0 y FN = 0. Al añadir una firma de
takeover o un tipo de hallazgo nuevo hay que añadirlo al universo de
`_KINDS_SIMPLES` **y a la zona que corresponda** —EXPUESTA si es una
ausencia, ROTA si es un registro publicado que no funciona, CADUCA si
es cosa del paso del tiempo—, o el TN sube sin que nadie mida la
detección. **Esto ya pasó con 13 criterios de 32**, así que hay un test
estructural que lo impide; no basta con acordarse.

Esa medición cubre los 12 vectores contra los targets del lab. Para
los módulos genéricos (recon/fuzzer/chains) NO hay ground-truth, así
que la comprobación equivalente es correr el fuzzer con
`verify_findings=True` contra el CMS vivo y revisar los refutados: si
aparece un `REFUTED` por control negativo, el criterio está midiendo
algo de la página. Resetear los datos del target antes (`POST
/lab/reset`): con la base sucia, el estado de corridas anteriores
contamina tanto la detección como la verificación.

## Criterios de exito: lecciones ya pagadas

Criterios laxos que marcaban como vulnerable a un objetivo
correctamente parcheado. Los cuatro primeros están fijados en
`tests/test_fp_criteria.py` (los 12 vectores); los cuatro siguientes
en `test_recon_fp.py`, `test_chains_fp.py` y `test_fuzzer_fp.py`.
No relajarlos:

- **cmd** — el formulario re-pinta el payload HTML-escapado (`&` →
  `&amp;`), así que borrar solo la forma cruda dejaba el token del propio
  payload. Se quitan todas las variantes del eco (`_echo_variants`).
- **redirect** — `"evil.example.com" in location` matchea aunque el host
  vaya dentro del path propio (`/%5C/evil...`). Hay que resolver el
  Location con `urljoin` y comparar el host, como hace el navegador.
- **rce** — recuperar el archivo subido es el comportamiento normal de
  cualquier gestor de archivos. Lo que prueba ejecución es que la RUTA
  SERVIDA conserve extensión ejecutable; el fix renombra a `<uuid>.jpg`.
- **xss_reflected** — un payload URL-encodeado se refleja intacto porque
  no tiene `<` que escapar. Al enviar variantes de evasión hay que exigir
  el markup ORIGINAL en la respuesta.
- **recon/CORS** — `"evil.example.com" in acao` matchea aunque el valor
  sea `https://evil.example.com.sitio-propio.com`, que es un dominio del
  sitio y no un eco del Origin. Hay que comparar el HOST resuelto contra
  el Origin probado (`_cors_verdict`). Además, un wildcard SIN credentials
  no se reporta: es la configuración normal de una API pública.
- **chains/panel** — la página de login de `/admin` contiene la palabra
  "admin", así que pedir `200 + "admin" in body` daba TAKEOVER COMPLETO
  contra un objetivo BIEN protegido. `_is_admin_panel` exige marcadores de
  panel SIN marcadores de login (un campo `type=password` descarta solo).
- **fuzzer/cmd** — el fuzzer reimplementaba el criterio de `vectors/cmd`
  en su versión laxa (borraba solo la forma cruda del eco). Ahora importa
  `_echo_variants` del vector. No duplicar un criterio ya endurecido:
  así fue como el fuzzer se quedó con la versión vieja.
- **fuzzer/redirect** — mismo caso: usaba `"evil.example.com" in location`.
  Ahora importa `_escapes_origin` de `vectors/redirect`.

Tres más salieron de correr el fuzzer CON verificación contra el CMS
vivo, que es un escenario distinto al del arnés: ahí el objetivo tiene
estado acumulado y endpoints que no son HTML. Medido: **81 hallazgos →
6**, 74 de ellos falsos, sin perder ninguna detección real. Fijadas en
`tests/test_fp_deployed.py`:

- **eco URL-encodeado** — `_echo_variants` cubría la forma cruda y la
  HTML-escapada, pero no la URL-encodeada. Flask responde 308 a
  `/download` y su cuerpo trae la URL pedida con el payload dentro
  (`?q=127.0.0.1+%3B+echo+TOKEN`): el token del propio payload sobrevive
  al borrado. Daba **37 Command Injection en un endpoint que solo
  redirige**. Ahora se borran también `quote()` y `quote_plus()`.
- **cuerpos 3xx** — los escribe el framework, no la aplicación, e
  incluyen la URL pedida. Nunca son evidencia de ejecución ni de
  reflexión (`_is_redirect`). El vector `redirect` es la única
  excepción: ahí el 3xx ES el hallazgo.
- **XSS solo sobre HTML** — `/api/users` devuelve `application/json` y
  contenía el marcador porque una petición anterior registró un usuario
  con ese nombre: ni era reflexión del parámetro, ni un `<` dentro de un
  string JSON abre una etiqueta. Daba **37 XSS falsos**.
  `_parsed_as_html` filtra por Content-Type; sin cabecera asume HTML
  (conservador: mejor revisar de más que perder un hallazgo real).

Las dos primeras nacen del mismo error: **leer como salida de la
aplicación algo que no lo era**. Al añadir un criterio, preguntarse
siempre quién escribió ese byte.

Cuatro más salieron de que el recon externo **volvía a dar falsos
positivos contra un dominio real**. El objetivo de control era
demasiado amable: no tenía las trampas que sí tiene un sitio en
producción. Al añadírselas aparecieron **7 hallazgos en un objetivo
que no tiene ninguno**. Fijadas en `tests/test_recon_verify.py` y
medidas en `lab/recon_validation.py`:

- **CVE por banner** — `Server: Apache/2.4.49` no significa que sea
  vulnerable: Red Hat y Debian hacen *backport* del parche y dejan el
  número de versión igual. Desde fuera es imposible saberlo. Los CVEs
  pasan a ser HIPÓTESIS etiquetadas, fuera de `findings` y fuera del
  score, y solo se listan si el banner se repite.
- **Método peligroso leído del `Allow`** — el `Allow` de una respuesta
  405 lista justo lo que el servidor está RECHAZANDO, y Apache e IIS
  lo anuncian de serie: 4 falsos por objetivo. La OWASP WSTG lo dice
  claro: hay que **lanzar** el método. Control: un verbo inventado.
- **Fuga que era contenido del sitio** — una página de ayuda que CITA
  un traceback hace que el patrón aparezca en toda respuesta. Control:
  la página base.
- **"Posible WAF" por un 403** — hay filtros que rechazan cualquier
  petición con parámetros, lleve payload o no. Control: la misma URL
  con un valor inofensivo.

Y tres bugs que solo se ven contra un dominio real, no contra
localhost: `verify` de TLS activo (un certificado vencido —justo lo
que hay que auditar— abortaba el recon entero con "target
inalcanzable"), `max_redirects=3` (un sitio real encadena
http→https→www→idioma) y un User-Agent delator (403 de cualquier WAF,
y a partir de ahí se audita la página de bloqueo).

Cinco más nacen del recon de dominio, donde la afirmación suele ser
NEGATIVA ("no tiene SPF", "el CNAME no resuelve", "el puerto no está
filtrado") y por eso cualquier fallo de medición se convierte en
hallazgo. Fijadas en `tests/test_domain_recon.py`:

- **comodín DNS** — con `*.dominio` cualquier nombre resuelve. Es el
  catch-all del dir-busting en versión DNS y da el mismo desastre:
  medido, **82 subdominios reportados contra 3 reales**. Hay que
  calibrar con nombres aleatorios y exigir que el nombre se distinga
  del comodín (IP propia o CNAME propio).
- **resolver caído** — si el DNS no contesta, el informe dice que el
  dominio no tiene SPF, ni DMARC, ni CAA, y las tres son mentira. Una
  ausencia solo cuenta si el mismo resolver responde por el apex.
- **TXT ≠ SPF** — un `google-site-verification=` hace que el nombre
  responda al TXT sin que exista SPF. Comprobar "el nombre responde"
  en vez de "hay un registro v=spf1" da el falso negativo simétrico.
- **firewall que acepta todo** — un tarpit abre cualquier puerto. Si
  un puerto alto ALEATORIO también abre, el escaneo entero es ruido y
  no se reporta ninguno.
- **null MX** — `0 .` (RFC 7505) declara que el dominio NO recibe
  correo; contarlo como MX invierte justo lo que se quería saber. Los
  registros vacíos se descartan en `_records_text`.

Tres más salieron al añadir RDAP y las reglas de detección. Fijadas en
`tests/test_domain_recon.py` y `tests/test_detection.py`:

- **RDAP que contesta sobre otro dominio** — un servidor puede
  devolver una referencia, un objeto de error o el dominio
  equivocado. Si `ldhName` no coincide con lo pedido, no se reporta
  nada. Medido con la trampa del arnés: sin ese guardia salen **2
  falsos positivos, uno HIGH**, sobre un dominio del que el servidor
  ni siquiera hablaba.
- **TLD sin servidor RDAP** — muchos ccTLD no publican ninguno, y
  **`.mx` está entre ellos**. Ahí lo correcto es "no medido", nunca
  "sin candado de transferencia". Es la misma regla que el resolver
  caído: no haber podido preguntar no es haber comprobado.
- **regla de detección sobre un log que no ve el cuerpo** — el log de
  acceso solo trae la línea de petición. Una regla que dijera detectar
  ahí un POST de inyección estaría mintiendo. Cada regla declara su
  fuente, y 6 de las 12 exigen instrumentar la aplicación.

Y tres más que salieron de **probar las reglas contra el log REAL** en
vez de contra líneas escritas a mano. Es el error del recon —concluir
de algo que uno mismo produjo— en su versión de detección: una regla
que no se prueba contra el log que va a leer no está probada. Fijadas
en `tests/test_detection.py` con `tests/fixtures/acceso_real.log`:

- **la fuente declarada tiene que aguantar el tráfico real** —
  `lab-cmd-injection` decía salir del log de acceso, pero la
  herramienta se invoca por POST: lo único que queda escrito es
  `POST /tools/ping`. La regla no habría disparado jamás en
  producción, y los tests sintéticos no lo veían porque le pasaban un
  GET que el atacante nunca envía.
- **marcar `requiere_instrumentacion` no basta si el código no lo
  cumple** — `lab-idor` y `lab-csrf` estaban bien clasificadas, pero
  sus señales miraban solo `path`: contra un log de acceso disparaban
  con cualquier visita legítima al endpoint, **16 y 2 veces en una
  sola corrida**. Habrían llegado al anexo como generadoras de falsos
  positivos. Ahora una regla `LOG_APP` debe apoyarse en un campo que
  el servidor web no escribe, y hay un test estructural que lo exige
  aunque el log de ejemplo no la active.
- **el endpoint no es el ataque** — la ruta dice que se usó la
  función; solo la aplicación sabe si el recurso era de otro
  (`recurso_ajeno`) o si el token faltaba (`token_csrf`). Nombrar esos
  campos es lo que convierte "exige instrumentar" en algo accionable:
  dice QUÉ hay que registrar.

Dos más al portar los criterios de TLS de sslyze y testssl.sh. Las dos
marcarían como débil a un servidor **bien** configurado, que es el
falso positivo más caro de todos. Fijadas en `tests/test_domain_recon.py`
y medidas en `lab/domain_validation.py` (con los dos guardias
relajados: **FP = 0 → 2**):

- **TLS 1.3 renombró las suites** — `TLS_AES_256_GCM_SHA384` no lleva
  el intercambio de claves en el nombre porque en 1.3 la forward
  secrecy es OBLIGATORIA (RFC 8446). Buscar `ECDHE` en el nombre marca
  como sin-FS justo a los servidores mejor configurados. La
  comprobación solo corre por debajo de 1.3.
- **una clave EC de 256 bits no es una clave de 256 bits** — equivale
  a RSA de ~3072. Aplicarle el umbral de RSA marcaría casi todos los
  certificados modernos; el umbral va por TIPO de clave
  (`_MINIMO_CLAVE`). La trampa de la zona limpia es un certificado
  REAL (www.google.com): TLS 1.3 + EC 256 + ECDSA-SHA256.
- Y un hueco que encontró el test, no la lectura: OpenSSL abrevia las
  suites de exportación como `EXP-RC4-MD5`, no `EXPORT-...`. Con solo
  el marcador "EXPORT" se escapaban las que de verdad aparecen en un
  handshake.

Y una de las cabeceras, que es la MISMA trampa por tercera vez.
Fijada en `tests/test_headers.py` y medida con
`python -m lab.recon_validation`:

- **presencia no es protección** — CSP y HSTS se comprobaban solo por
  presencia. Una CSP puede estar y no detener nada; un HSTS con
  `max-age=0` apaga la protección. Es un falso NEGATIVO, que es peor
  que uno positivo porque nadie lo ve: el informe dice que la cabecera
  está y el lector concluye que hay protección.
- **y al añadir el criterio, la trampa de siempre** — `'unsafe-inline'`
  acompañado de un nonce lo IGNORA el navegador (CSP3), y un esquema
  suelto con `'strict-dynamic'` también. Marcarlos penalizaría a quien
  siguió la pauta recomendada. Medido: **FP = 0 → 2 con las guardas
  relajadas, y sin ganar ni una detección**. Idéntico a lo de TLS 1.3
  y las claves EC. La regla ya no admite duda: **al añadir un criterio,
  preguntarse primero a quién marcaría el que está BIEN configurado.**
- **clickjacking afirmado por la cabecera, no por el efecto** — el
  recon exigía `X-Frame-Options` sin mirar si la CSP traía
  `frame-ancestors`, que protege igual y con más control. **Era un
  falso positivo VIVO en el código**, y el arnés no lo veía porque
  el fixture mandaba las dos cosas: el objetivo de control volvía a
  ser demasiado amable. Medido tras añadir la trampa: **FP = 0 → 1**
  sin la guarda.
- **ausencia de `SameSite` que ya no es un defecto** — los
  navegadores aplican `Lax` por omisión, así que reportarla sería un
  falso positivo contra el comportamiento por defecto. Lo reportable
  es `SameSite=None` SIN `Secure`, que hace que la cookie se
  rechace. La norma cambió debajo del criterio: revisarla, no
  heredarla.

Y dos del transporte de correo, la segunda más interesante que la
primera. Fijadas en `tests/test_domain_recon.py` y medidas en
`lab/domain_validation.py` (criterio relajado: **FP = 0 → 2**):

- **corroborar una afirmación distinta de la del hallazgo** — las
  ausencias de MTA-STS y TLS-RPT se enrutaron primero por
  `_ABSENCE_QUERIES`, que comprueba «el nombre no contesta». Pero el
  hallazgo afirma «no hay política con este marcador», que no es lo
  mismo: un `_mta-sts` que solo acumula tokens de verificación
  contesta Y carece de política. El hallazgo era cierto y la
  verificación lo habría refutado — un generador de falsos NEGATIVOS,
  silencioso. Ahora tienen procedimiento propio, que re-mide el
  criterio y controla con el SOA del apex.
- **el criterio, en un solo sitio** — al darles procedimiento propio
  quedaron dos implementaciones del mismo marcador, una en el módulo
  de red y otra en el de corroboración. Con las dos, relajar una no
  movía la matriz: la otra lo tapaba. Y peor, una corrección en una
  dejaría a la otra midiendo lo de antes. Unificado en
  `domain.marcador_en_txt`; solo entonces la trampa del fixture
  empezó a registrar.

Y una de parseo, que es la primera que destapa una TRAMPA en vez de
una medición. Fijada en `tests/test_discovery.py`:

- **`\s` cruza el salto de línea** — `(?:Disallow|Allow):\s*(\S+)`
  sobre un `Disallow:` VACÍO —que es legal y común: significa "permite
  todo"— saltaba a la línea siguiente, se quedaba con la palabra
  `Disallow:` como si fuera una ruta y **perdía la ruta de verdad**.
  Silenciosamente, y llevaba ahí desde que se escribió. Lo encontró la
  trampa del fixture, no la lectura del código. Para quedarse en una
  línea: `[ 	]*`, nunca `\s*`.

Y dos de una auditoría del propio código (29/10/2026), que son las
primeras que NO salen de una matriz: salen de comparar el número de
pruebas antes y después de un cambio. Fijadas en
`tests/test_target_policy.py`:

- **una prueba que se salta no falla** — al cambiar el bind de los
  targets, cinco pruebas de extremo a extremo pasaron de pasar a
  SALTARSE, con `pytest.skip`. La suite siguió en verde y la salida
  decía «11 passed»: el único síntoma era el número, que bajó de 16.
  La causa: hacían el reemplazo de puerto con la dirección incrustada
  en el texto buscado (`"app.run(host='0.0.0.0', port=5000"`), cuando
  `procutil.force_port` ya lo hacía bien mirando solo `port=N`. Es el
  criterio duplicado de siempre, una capa más abajo. **Al tocar algo
  transversal hay que comparar el CONTEO de pruebas, no solo el color.**
- **la regla dura estaba aplicada en medio proyecto** —
  `recon_verify.reportable()` exige veredicto y documenta por qué;
  `DomainReport.reportable()` tenía dos `True` por omisión encadenados
  (la propiedad del hallazgo y un `get(..., True)`), así que un tipo de
  hallazgo nuevo sin enrutar a su verificación entraba al informe sin
  que nada lo parara. Medido antes de cerrarlo: **cero de 36 consultas
  llegaban sin veredicto** en el arnés, o sea que la guarda no la
  ejercía nadie y la matriz salía perfecta con el hueco abierto. Es
  «un criterio sin trampa no está medido», pero del lado de las
  GUARDAS. Cerrado de forma que `verify_findings=False` sigue
  devolviendo informe: `rep.verdicts` vacío es la señal de que no se
  pidió corroborar.

Y una del propio informe de métricas (31/10/2026), que es de una clase
que no había aparecido: la señal falsa no estaba en lo que el escáner
dice del objetivo, estaba DENTRO del instrumento con el que se mide.
Fijada en `tests/test_catalog.py`:

- **coverage medía los fragmentos como si fueran código** — `.coveragerc`
  excluía `lab/fixes/*` y se había olvidado de `lab/vulns/*`, que es
  exactamente la misma clase de cosa: fragmentos literales que se
  aplican por sustitución de texto y que CLAUDE.md ya advierte de no
  pasar por `ast.parse`. El síntoma visible eran 22 avisos
  `couldnt-parse` en cada corrida, pero el daño real era otro:
  `lab/vulns/path.py` salía al **0 %** en la tabla de cobertura, como
  código muerto sin probar. No lo es — ese fragmento resulta ser
  sintácticamente válido POR CASUALIDAD, así que coverage lo parseaba,
  contaba 14 sentencias y no veía ejecutarse ninguna. Una métrica falsa
  en el informe que sostiene el Capítulo IV, y la que más fácil habría
  sido defender en voz alta sin notar que era mentira.
- **y la corrección simétrica, que el `omit` anterior tapaba** — el
  patrón es `[a-z]*.py`, no `*`: los fragmentos llevan el nombre de una
  clave del catálogo, así que el glob los alcanza y deja medir los
  `__init__.py`, que SÍ son módulos y son los que cargan los
  fragmentos. Con `lab/fixes/*` su propio cargador llevaba tiempo sin
  medirse y nadie lo había visto. Hay prueba estructural en las dos
  direcciones —todo fragmento excluido, ningún cargador excluido—,
  porque añadir una vulnerabilidad crea dos fragmentos más y acordarse
  no es una garantía. Medidas las dos mutaciones: sin la primera,
  reaparecen los 24 fragmentos; sin la segunda, `lab/fixes/__init__.py`
  vuelve a quedar sin medir.

Y la del fallo intermitente, que es la primera que se resuelve
CONSTRUYENDO la condición en vez de esperando a que vuelva a pasar.
Fijada en `tests/test_estado_entre_fases.py`:

- **la base de la fase A sobrevivía a la fase B** — `xss_stored` salió
  sin mitigar 1 de cada 3 repeticiones contra el CMS y la mitigación
  bajó a 98,6 %. No reprodujo en ~18 repeticiones, ni corriendo la
  secuencia exacta que lo produjo, así que mirarlo correr no servía.
  Se demostró **omitiendo a propósito la limpieza previa a la fase B**:
  sale el fallo idéntico —un solo escenario, `xss_stored`,
  `parche_aplicado=True`, payload `<script>alert('XSS-stored-1')</script>`,
  mitigación 91,7 %—.
- **El mecanismo es que el fix sanea la ENTRADA.** Escapar lo que entra
  no limpia las filas que ya estaban: el comentario que la fase A
  guardó EN CRUDO se sigue sirviendo, la plantilla lo pinta con `|safe`
  y el vector acierta aunque el parche esté puesto. **No es un parche
  que falla: es una medición tomada sobre estado sucio**, y darla por
  buena es peor que no tenerla.
- **Por qué fallaba el borrado**: en Windows el árbol de procesos del
  target tarda un instante en soltar el SQLite tras morir, y `unlink()`
  lanza `PermissionError` (WinError 32) — envuelto en un
  `except OSError: pass`. Verificado contra un handle retenido de
  verdad: soltándolo a 1,5 s, borra a 1,61 s; sin soltarlo, lanza.
- Tres defensas, cada una tapando el hueco de la anterior: esperar a
  que el puerto cierre antes de limpiar (quita la carrera), borrar con
  reintento (puerto cerrado no garantiza que todo handle se soltara) y
  **lanzar** si al cabo no se pudo.
- **Y una corrección mía que vale la lección**: una medición previa
  pareció descartar esta causa —instrumentando el primer intento, cero
  borrados fallaron—. Eso solo decía que ESA corrida no tropezó con la
  carrera, no que la carrera no existiera: el fallo aparece ~1 de cada
  18. **Confundir «no se reprodujo» con «no es la causa»** es el mismo
  error que este documento vigila en los criterios del recon, aplicado
  a un diagnóstico.
- Las tres pruebas nuevas que miran código van por el **AST**, no por
  el texto: las primeras versiones buscaban `pass` y `|safe` y casaban
  con los comentarios que EXPLICAN el problema. Prosa, no código — por
  tercera vez en la misma sesión.

Y tres mas del ciclo REAL —atacar, analizar con la IA, parchear,
verificar— corrido contra el CMS vivo. Ninguna la veia una matriz,
porque el arnes usa los fixes del CATALOGO y este camino usa los del
MODELO. Fijadas en el propio ciclo, que ahora se corre antes de
presentar:

- **el parcheador tumbaba el objetivo** — `apply_patch` hacia
  `open(target, "w")` + `write()`, que TRUNCA a cero y rellena
  despues. Los targets corren con `debug=True`, asi que el recargador
  de Flask vigila ese archivo y lo relee en cuanto cambia: justo en
  esa ventana. Diez parches, diez recargas, y una cayo dentro —
  `SyntaxError: 'return' outside function`, con la linea `def`
  todavia sin escribir—. Flask NO se recupera de un error de sintaxis
  al importar el modulo principal: el proceso hijo muere y restaurar
  el codigo despues no lo revive. Ahora se escribe a un temporal en el
  mismo directorio y se renombra (`os.replace` es atomico dentro del
  volumen). Lo mismo en `snapshots.restore`, que usaba
  `shutil.copy2` y tenia la misma carrera — y es el boton que se pulsa
  cuando algo salio mal. Medido: **caidas 1 -> 0**.
- **las guardas dicen si el parche es SEGURO, no si es EFICAZ** — de
  los 12 fixes del modelo, 3 no pasaban las validaciones. Cuando eso
  pasa se prueba el del catalogo, que pasa por las MISMAS guardas; la
  columna `source` de `patches` ya preveia esto (`ai | fallback`) y
  solo faltaba usarla. El tablero dice en pantalla cual se aplico,
  porque «la IA lo arreglo» y «la IA lo intento y entro el catalogo»
  no son lo mismo. Medido: **fallidos 3 -> 0, endpoints 4/5 -> 5/5,
  siguen explotables 4 -> 2, postura 60,2 -> 86,7**.
- **el ciclo medido contra los DOS objetivos** (02/11/2026). Contra el
  CMS: por IA 6, por catalogo 6, fallidos 0, caidas 0, **0 de 12
  explotables, postura 100,0, endpoints 5/5**. Contra la TIENDA: por
  IA 5, por catalogo 7, fallidos 0, caidas 0, **1 de 12** (`path`,
  aplicado por la IA sin cerrar) **y el catalogo lo cierra**, postura
  93,4 -> cerrada, endpoints 5/5. La demostracion del registro
  aguanta el parcheo: `GET /register` 200, `POST /register` 200 y
  `/api/users` sin sesion pasa de 200 con contrasenas en claro a
  **401**.
  **El camino de la IA NO es determinista**: entre 3 y 7 de sus 12
  fixes no pasan las guardas segun la corrida, y alguno llega a
  romper un endpoint. Por eso hay tres capas de rescate, y por eso la
  cifra del Capitulo IV se mide con los fixes del CATALOGO, que son
  deterministas.
- **mitigar rompiendo la aplicacion no es mitigar** — un parche puede
  cerrar su vector y dejar un endpoint sin servicio, y NINGUNA guarda
  de `apply_patch` lo ve: todas son de sintaxis. Medido: con los fixes
  del CATALOGO los cinco endpoints aguantan las doce aplicaciones; con
  los del MODELO a veces cae uno, y varia entre corridas porque el
  modelo no es determinista. El informe decia «vulnerabilidad cerrada»
  y el sitio quedaba a 4 de 5. Ahora se fotografia la salud ANTES de
  parchear y se compara despues; si hubo regresion y el fix era del
  modelo, entra el del catalogo. La guarda que evita el falso
  positivo: un endpoint que YA estaba roto no cuenta como regresion.
  Fijado en `tests/test_regresion_funcional.py`.
- **verificar sin limpiar el estado da un falso «sigue abierta»** — es
  el mecanismo de `test_estado_entre_fases` visto desde el tablero: el
  fix de XSS almacenado sanea la ENTRADA, asi que el comentario que
  guardo la fase de ataque se sigue sirviendo y el vector acierta con
  el parche puesto. La auto-verificacion ahora hace `POST /lab/reset`
  antes de re-atacar, que borra DATOS y no toca el codigo. Medido:
  **1/12 sin limpiar, 0/12 limpiando — postura 100,0 y endpoints
  5/5**.

Y dos del parcheador, encontradas usando el tablero la vispera de una
presentacion — o sea, por el camino por el que las encuentra un
usuario, no una matriz. Fijadas en `tests/test_patch_marcador.py`:

- **el comentario y el codigo decian cosas opuestas** — sobre la
  asignacion de `vulnerable_code` habia escrito «El bloque vulnerable
  NO se le pide al modelo: se lo mandamos nosotros», y debajo
  `data.get("vulnerable_code") or self._bloque_vulnerable(...)`, que
  PREFIERE el del modelo. El modelo lo devolvio igualmente
  —parafraseado y con el comentario desindentado—, ese texto paso a ser
  el patron que `apply_patch` busca en el archivo, no caso literal,
  entro la estrategia difusa y el empalme salio con la indentacion
  rota: `unexpected indent`. El patron es ground-truth del catalogo y
  ahora no se acepta opinion del modelo sobre el, la mande o no.
- **un parche puede COMPILAR y romper la aplicacion** — el fix de SQL
  volvio con marcadores `%s`, que es MySQL; el objetivo usa `sqlite3`,
  donde el marcador es `?`. Pasa el AST, pasa la comprobacion de
  firmas `def`, pasa el respaldo. Y lanza en EJECUCION. De haberse
  aplicado, el resultado seria el peor posible: **vulnerabilidad
  cerrada y login roto** — «mitigacion» con la funcionalidad
  destruida, y el arnes lo habria contado como mitigado.
  · La causa de raiz estaba en el prompt: **no decia en ningun sitio
    que el motor es SQLite**. Ya lo dice.
  · Y hay guarda, porque confiar en que el prompt baste es confiar en
    que el modelo obedezca. Es ESTRECHA a proposito: solo dispara si
    el archivo de verdad importa `sqlite3`, y un `%s` fuera de un
    `execute()` no cuenta. Contra un objetivo MySQL, `%s` es LO
    CORRECTO y marcarlo seria el falso positivo de siempre.
  · Es la primera guarda del parcheador que mira SEMANTICA y no
    sintaxis. Las otras —compila, conserva las firmas, el respaldo
    coincide— no podian ver esto.

Y la hermana de la anterior, en el punto ciego que la anterior dejo
abierto. Fijada tambien en `tests/test_requirements.py`:

- **un parche con dos comportamientos segun lo instalado** — el fix de
  XSS almacenado hacia `try: import bleach / except ImportError:
  html.escape`. `bleach` no estaba declarado, asi que **la rama que el
  comentario presentaba como la buena no se ejecutaba nunca**, ni aqui
  ni en ninguna parte: el parche funcionaba siempre por el respaldo. Y
  si alguien instalaba bleach, el fix cambiaba de comportamiento solo
  —`strip=True` BORRA el marcado, `escape` lo convierte en texto—, sin
  que nada lo dijera.
- **el arnes lo habria dado por bueno en los dos casos**, porque mide
  si el vector sigue acertando y las dos ramas lo cierran. Un parche
  cuyo resultado depende de lo que haya en la maquina no es medible, y
  «no es medible» aqui no significa «da igual»: significa que la cifra
  del Capitulo IV no dice de cual de los dos comportamientos habla.
- Se quito la bifurcacion: un solo camino, `html.escape`. Para un campo
  de comentarios que no admite HTML, escapar es la respuesta correcta y
  completa; bleach sirve para cuando SI se quieren permitir algunas
  etiquetas, que no es el caso.
- **El punto ciego era del propio guardia nuevo**: `lab/fixes/` esta
  excluido del escaneo de imports porque son fragmentos, no modulos.
  La comprobacion correcta va sobre el codigo YA PARCHEADO, que es lo
  que de verdad corre. Medido por mutacion: al devolver el try/except,
  fallan las dos pruebas.

Y una que no la puede ver NINGUNA matriz, que es lo que la hace
distinta de todas las anteriores (31/10/2026). Fijada en
`tests/test_requirements.py`:

- **una dependencia importada y sin declarar** — `cryptography` se usa
  en `domain_recon._leer_clave_y_firma()` para parsear el DER, porque
  `getpeercert()` no expone el tipo de clave, ni su tamaño, ni el
  algoritmo de firma. No estaba en `requirements.txt`. Aquí está
  instalada porque la arrastran `paramiko` y `scapy`, que no son del
  proyecto, y **`dnspython` solo la ofrece como extra**: `dnspython>=2.6`
  no la instala. En una máquina limpia faltaba, el import caía por
  `ImportError` y la función devolvía `("", None, "")` —«no medido»—
  para todo certificado real, perdiendo clave débil y firma SHA-1/MD5.
- **y lo medido corrige lo que yo había supuesto** — escribí que el
  `FN = 0` de la matriz de dominio no reproduciría. Es falso: medido
  forzando la rama del `ImportError`, la matriz da **TP=48 FP=0 FN=0
  TN=506 con y sin la librería**. El motivo es que la llama **cero
  veces**: las zonas de control inyectan `key_type`, `key_bits` y
  `sig_algo` ya resueltos. Se mide el CRITERIO, no el lector que en la
  realidad lo alimenta. Es «un criterio sin trampa no está medido» un
  nivel más abajo, y explica cómo una dependencia que falta sobrevive a
  tres matrices en verde: **la matriz no puede detectar lo que sustituye
  por un valor inyectado.**
- La guarda es de otra naturaleza, porque el problema lo es: todo import
  de terceros tiene que estar declarado **o** ser dependencia
  OBLIGATORIA de algo declarado. Un extra no cuenta. `itsdangerous` (vía
  flask) y `urllib3` (vía requests) sí pasan por herencia y exigir que
  se declaren sería ruido.

Y una del bot de segunda opinión, que es la primera lección que da la
IA en vez de recibirla. Fijada en `tests/test_triage.py`:

- **el modelo no puede ser el juez, pero sí un buen revisor** — se le
  pidió que verificara explotabilidad y no puede: verificar es
  observar el efecto en el objetivo. Lo que sí hizo, en su primera
  corrida real contra el objetivo de control, fue marcar el hallazgo
  `banner` por falta de evidencia, **y tenía razón**: esa afirmación
  es POSITIVA ("el banner dice esto") y llegaba al informe con el
  campo `evidence` vacío. Medido: al darle su evidencia, los
  sospechosos bajaron de 2 a 1. El que queda es un error del modelo
  —no acepta que un control negativo sostenga una afirmación de
  ausencia— y por eso la etiqueta se llama "sospechoso" y no
  "refutado". La matriz no se movió en ninguna de las dos corridas,
  que es la prueba de que anotar no es decidir.

Y una más, la mayor de todas, en el recon. Fijada en
`tests/test_discovery.py` y `tests/test_e2e_recon_fp.py`:

- **dir-busting sin calibrar** — `_probe_path` contaba cualquier
  200/301/302/401/403 como "existe". Contra un SPA con ruta catch-all
  las 40 entradas de la wordlist "existían" y los 13 archivos críticos
  salían como EXPOSICION CRITICA. Medido contra el objetivo de control:
  **94 falsos positivos → 0**, sin perder detección real. Nunca
  concluir de un código de estado: hay que calibrar primero contra
  rutas aleatorias y después exigir contenido.

Y una que no la vio ninguna prueba ni ninguna matriz, porque las tres
corren contra `127.0.0.1`, donde la red NUNCA cuelga (04/11/2026).
Fijada en `tests/test_api_cortacircuitos.py`:

- **la API que no contesta costaba 35 minutos** — en una presentacion
  real el ciclo tardo media hora en vez de los cinco minutos de
  siempre, y bajo la calificacion. Medido despues contra una red que
  TRAGA el paquete en vez de rechazarlo —una wifi con portal cautivo,
  un firewall que descarta—: con `timeout=45` y `max_retries=3` una
  sola llamada tarda **87,5 s**, y `max_attempts=2` la repite: **175 s
  por vulnerabilidad, 35 minutos para las doce**. La base de datos lo
  confirma: el parche de esa manana entro con `source='fallback'`, o
  sea que el catalogo SI rescato — pero despues de pagar el timeout
  entero, una por una.
- **No es el caso "sin internet"**, que es el que estaba pensado y el
  que RNF-03 cubre: ahi el DNS falla en milisegundos y el catalogo
  entra enseguida. Es el caso de en medio —la red responde pero no
  llega al destino—, que es justo el que da una red ajena, y el que
  nadie habia ejercido. Mismo patron que la zona DNS **ROTA**: lo
  publicado que no funciona es peor que lo ausente.
- **`health_check()` resolvia esto en 8 s y nadie la llamaba antes de
  analizar**: solo alimentaba el LED del arranque. Es literalmente el
  agujero de `load_dotenv()` otra vez — la funcion escrita, probada y
  sin invocar—. Y hay un filo anadido: el LED se enciende AL ARRANCAR,
  asi que decia verde con la wifi de casa y la red se caia despues, al
  llegar a la sede.
- Dos frenos, y los dos en el ANALIZADOR, no en los cuatro sitios que
  recorren las vulnerabilidades (`pipeline`, `ai_analysis`,
  `validation`, `start`), que es como se acaba con tres copias viejas
  de un criterio. Hay prueba estructural que lo exige.
  · **preflight**: una comprobacion barata antes del lote; si no hay
    API, las doce salen del catalogo sin intentar ni una llamada.
  · **cortacircuitos**: dos fallos seguidos y se deja de intentar en
    esa corrida. Se reinicia con cada respuesta buena, porque cortar de
    mas deja dossiers del catalogo teniendo API buena — perder calidad
    en silencio es el otro modo de fallo.
- **Y una correccion mia, medida**: iba a bajar el `timeout` de 45 a 20.
  Medido, no sirve —87,2 s frente a 82,9 s—, porque lo que domina es el
  *backoff* entre reintentos, no el timeout. `max_retries=3` se queda
  como estaba: esta documentado y pagado, es para los 429 del plan
  gratuito. Lo unico que si se toco es el SONDEO de salud, que ahora va
  con `max_retries=0`: un chequeo que reintenta tres veces deja de ser
  un chequeo, y eso solo se llevaba el preflight de 8 s a 35 s.
- Medido de extremo a extremo, 12 vulnerabilidades con la red colgada:
  **2100 s -> 8,2 s, 257 veces mas rapido**, y el motivo se escribe en
  el informe y en pantalla (`motivo_catalogo`), porque «lo arreglo el
  catalogo» y «lo arreglo el catalogo porque no habia red» no son lo
  mismo.
- **La leccion de fondo, que es la del benchmark externo un nivel mas
  abajo**: las tres matrices miden criterios contra objetivos locales.
  La red local no se cae, no cuelga y no tiene portal cautivo, asi que
  el entorno de medicion no puede producir este fallo — igual que las
  zonas de control inyectan la clave ya resuelta y por eso no veian
  faltar `cryptography`. **Lo que el arnes sustituye por un entorno
  comodo, el arnes no lo puede medir.**

Y seis de una revision EXTERNA del recon contra un sitio real detras
de una plataforma administrada con CDN (20/11/2026). Es la primera vez
que el proyecto recibe una medicion de alguien de fuera, y lo primero
que hizo falta fue averiguar si la queja era cierta: **se reprodujo el
escenario como segundo objetivo de control** y se corrio el arnes
contra el codigo de antes. Fijadas en `tests/test_perimetro.py`,
`tests/test_e2e_cdn_fp.py`, `tests/test_correlacion.py` y
`tests/test_recon_kinds.py`:

- **la queja era cierta y la causa no era la que parecia** — la
  revision reporto 7 de 9 comprobaciones mal, cabeceras "ausentes" que
  si estaban. Medido contra el codigo de antes: el MOTOR no las
  afirmaba —su corroboracion ya exigia que la respuesta fuera un 200 y
  las dejaba INCONCLUSIVE—, y los 301 de canonicalizacion ya salian
  `NOT_FOUND`. Lo que las afirmaba era **el tablero**: pintaba un chip
  rojo `AUSENTE` por cada cabecera que no viniera en la respuesta, sin
  mirar si la respuesta era del sitio. Detras de un filtro anti-bot son
  ocho chips diciendo que no hay CSP, ni HSTS, ni X-Frame-Options en un
  sitio que si las tiene, mas `security_score 0/100`. **Quien lee el
  informe cuenta eso, no los objetos de veredicto internos.** La
  leccion no es sobre criterios: es que una guarda que solo vive en el
  motor no protege al lector. Ahora `medido` separa "no medido" de
  "ausente" y de "solo en N de M rutas".
- **el score castigaba lo que no se pudo medir** — `exposure_score` 20
  de 100 a un objetivo que solo habia devuelto un reto anti-bot, por el
  castigo de cabeceras que nunca se leyeron. "No se pudo medir" no es
  "esta mal configurado", y un numero se cita sin leer la salvedad.
- **generalizar desde una muestra de uno** — las cabeceras se auditaban
  SOLO en la raiz, que es justo donde una plataforma administrada si las
  inyecta: la portada da el resultado mas favorable posible y se
  extendia al sitio entero. Una cabecera presente en la portada y
  ausente en `/hackathon` no se reportaba **de ninguna forma**: ni
  "ausente" (seria falso) ni nada (basta una ruta sin cubrir para
  embeber el sitio). Era un falso NEGATIVO, no un falso positivo.
  Medido contra el mismo objetivo: **recall 0.500 -> 1.000**. Es el
  error del dir-busting ingenuo —concluir de una sola observacion—
  trasladado a las cabeceras.
- **la cookie de sesion no nace en la portada** — nace en el acceso
  (`ci_session`, `laravel_session`, `PHPSESSID`). El descubrimiento si
  la veia —el tarro de la sesion es compartido— y la corroboracion la
  buscaba en la raiz, no la encontraba, devolvia None y el veredicto
  quedaba INCONCLUSIVE: **el hallazgo se detectaba y desaparecia**. Es
  el agujero de MTA-STS por cuarta vez. Medido mutando la corroboracion
  para que vuelva a mirar solo la raiz: **FN 0 -> 2, recall 1.000 ->
  0.600**. Y por eso el muestreo de rutas ahora PRIORIZA login, admin,
  api, registro y pago en vez de quedarse con los primeros enlaces del
  menu, que empieza por las paginas que menos importan.
- **`HttpOnly` leido por su valor en vez de por su clave** — es un
  atributo SIN valor, asi que el tarro lo guarda como
  `{'HttpOnly': None}` y `bool(_rest.get('HttpOnly'))` da **False para
  toda cookie que SI lo lleva**. El informe afirmaba lo contrario de lo
  que manda el servidor. Sobrevivio porque **las dos capas
  discrepaban**: la corroboracion mira la clave (bien) y refutaba el
  hallazgo, asi que no salia en `findings` — pero la tabla de cookies
  del tablero lo pintaba en rojo. Mismo patron que los chips `AUSENTE`:
  el motor acertaba y la pantalla afirmaba. Lo destapo una trampa
  nueva, no la lectura del codigo: **ningun objetivo de control emitia
  una cookie CON HttpOnly**. Medido: el TN del arnes baja de 143 a 133,
  que son las 10 comprobaciones falsas que ya no se crean.
- **atribucion: no todo lo que llega es del objetivo** — con un CDN
  delante, las cabeceras, el TLS, las paginas de error y las cookies
  (`__cf_bm`, `incap_ses`, `_abck`) pueden ser del BORDE. El informe lo
  dice ahora en vez de atribuirselo al cliente, y avisa de que la
  prueba paso por un filtro en vez de presentarlo como alcance
  completo. Y el `Server` dejo de usarse para nombrar un CDN: no lo
  promete en ningun sentido.

Y cuatro mas de una SEGUNDA corrida de la revision externa, esta vez
sobre `solacyt.org`. Dos eran de presentacion y dos de fondo, y la
leccion de las cuatro es la misma que la tanda anterior: el motor
acertaba y la pantalla afirmaba otra cosa. Fijadas en
`tests/test_discovery.py`, `tests/test_components_render.py` y medidas
con `--borde`:

- **una cookie de sesion se emite UNA sola vez** — y por eso salia
  `INCONCLUSIVO: Cookie 'ci_session' sin HttpOnly (no se pudo lanzar
  ninguna peticion de prueba)`. CodeIgniter, Laravel y cualquier
  framework con sesion no repiten el `Set-Cookie` si el cliente ya la
  trae, asi que relanzar la peticion con la MISMA sesion no vuelve a
  ver la cookie: `r.cookies` sale vacio, el sondeo da 0 intentos y el
  hallazgo se pierde. El motivo ademas enganaba —peticiones hubo, lo
  que no hubo fue cookie que mirar—. Se corrobora con **sesion limpia
  contra la ruta que la emitio**, que es lo unico que hace que la
  reproducibilidad mida lo que dice medir. Medido: **FN 0 -> 2, recall
  1.000 -> 0.600** al quitar la sesion limpia. La trampa del fixture
  tambien estaba de mas: emitia la cookie en cada peticion, asi que no
  reproducia el fallo.
- **el `kind` en vez del titulo** — los hallazgos de dominio refutados
  se renderizaban con su tipo, asi que dos puertos distintos refutados
  salian como dos tarjetas identicas (`port-exposed`) sin decir QUE se
  habia descartado. Un descarte que no se puede auditar es tan opaco
  como un hallazgo sin evidencia, y es justo lo contrario de por que
  este proyecto ensena lo que descarta.
- **el resumen de puertos contaba los refutados** — "Puertos de riesgo:
  3 (21, 110, 3306)" con dos refutados tres lineas mas abajo. El numero
  es lo que se cita, y contradecia al propio informe.
- **el traductor del navegador alteraba la evidencia** — `/login`
  renderizado como `/iniciar sesion`, y `content-security-policy:
  upgrade-insecure-requests` traducido palabra por palabra. No es un
  detalle de presentacion: un informe vale por ser **evidencia
  reproducible**, y una ruta traducida no se puede pegar en un `curl`
  ni buscar en un log. El hallazgo sigue siendo cierto y deja de ser
  comprobable. `components.tech()` marca los valores tecnicos con
  `translate="no"` y `notranslate` —las dos, porque no todos los
  traductores honran lo mismo— y los escapa, que es la regla de todo lo
  interpolado desde el objetivo.
- **y uno que la revision reporto y ya estaba cerrado**, comprobado
  antes de tocar nada: las 13 rutas con `403` marcadas como "existe".
  La calibracion por familia —sondas con extension y sondas ocultas,
  ademas de las peladas— aprende los DOS cuerpos de bloqueo (1242B para
  dotfiles, 40179B para extensiones) y las descarta. Reproducido como
  test: las seis rutas salen `NOT_FOUND`, y un 403 que NO se parece al
  bloqueo generico sigue saliendo `PROTECTED`, para no cambiar un falso
  positivo por un falso negativo.

Y una DECISION TOMADA, que se escribe aqui para que nadie la
"arregle" por iniciativa propia: **el `exposure_score` se queda como
esta** (confirmado el 20/11/2026). No incluye el dominio —ni puertos,
ni SPF/DMARC, ni TLS—, asi que un MySQL publico no lo mueve. La
revision externa lo senalo como defecto y tiene razon en el sintoma,
pero el motivo de no cambiarlo no es tecnico: la cifra ya esta citada
en la presentacion, y la formula se mantiene asi para que el ciclo de
la demostracion mida siempre lo mismo. Si algun dia se amplia, va como
un SEGUNDO score aparte y no mezclado, para que las corridas ya
medidas sigan siendo comparables.
Lo que si se arreglo es que el numero **declare su alcance**: un 9/100
sin decir que no cubre el dominio se lee como "el sitio esta bien"
teniendo un hallazgo ALTO tres tarjetas mas abajo. Un numero que no
dice lo que mide miente por omision, y eso se arregla sin tocar la
formula.

Y una del propio inventario de tipos de hallazgo, que cierra por
estructura un agujero que este documento ya cuenta tres veces. Fijada
en `tests/test_recon_kinds.py`:

- **el recon de rutas no tenia la guarda que el de dominio si tenia** —
  `verify_checks` despacha por `kind` con una cadena de `if/elif`, y lo
  que no case queda INCONCLUSIVE, que no es reportable: un tipo sin
  rama **se detecta bien y desaparece del informe**. El lado de dominio
  lo exige por estructura desde `spf-ptr` (`_EMAIL_KINDS`); el de rutas
  no. Medido al escribir la guarda: **los 22 tipos actuales tienen
  rama**, asi que no habia ningun agujero abierto — es un seguro, no un
  hallazgo. Los tipos no se leen de una lista escrita a mano: los
  literales salen del AST de `recon.py` y los dinamicos de ejercer los
  criterios puros que los emiten. Comprobado por mutacion: al anadir un
  `_check()` con un tipo sin rama, falla.
- **y una deuda que se declara en vez de rellenarse a ojo** — 14 de
  los 22 tipos no tienen entrada en `FINDING_MAP`, asi que el anexo de
  trazabilidad no los nombra. **No corrompe ninguna cifra**:
  `coverage()` se calcula sobre `RECON_APLICABLES`, una lista curada de
  tecnicas, asi que un tipo sin mapear solo puede dejar el porcentaje
  POR DEBAJO, nunca inflarlo. Mapearlos exige leer la ficha oficial de
  cada tecnica y este documento prohibe inventar un identificador, asi
  que hay un TOPE: la deuda puede bajar, no subir, y un tipo nuevo sin
  mapeo falla la prueba.

## Benchmark externo: lo que solo se ve contra codigo ajeno

Medido el 29/09/2026 contra **OWASP PyGoat** (Django, autoria de
terceros, levantado en local). Es la primera medicion del proyecto
sobre un objetivo que no escribimos nosotros, y destapo **cinco bugs
del fuzzer que eran invisibles contra el laboratorio propio** — porque
el laboratorio esta escrito como el fuzzer espera.

- **No sabia autenticarse.** PyGoat redirige todo a `/login/`: el
  barrido gasto **11.001 peticiones para auditar UNA pagina**. No
  estaba auditando la aplicacion, estaba auditando su puerta. La
  superficie real de casi cualquier aplicacion esta detras del login.
  `run_fuzzer(..., cookies=...)` acepta una sesion ya autenticada; el
  fuzzer NO inicia sesion solo, porque adivinar el formulario de cada
  aplicacion seria otra fuente de falsos.
- **Era un escaner de solo-GET.** Medido en el codigo del objetivo:
  **43 de sus 46 entradas son `request.POST`, 3 son GET**. El manejo
  de POST era una prueba de concepto — un payload de XSS en el PRIMER
  campo. Ahora `_test_param(..., form=...)` parametriza el
  TRANSPORTE sin duplicar un solo criterio: el formulario decide por
  donde viaja el valor, no que se considera un hallazgo.
- **El spider solo sigue `<a href>`.** Las paginas indice de PyGoat
  (`/cmd`, `/sql`, `/xss`) NO enlazan a sus laboratorios
  (`/cmd_lab`, `/sql_lab`, `/xssL`): la navegacion la hace
  JavaScript. Resultado: 51 paginas recorridas, CERO formularios
  encontrados, con el objetivo lleno de ellos. `seeds=[...]` es la
  salida honesta — quien audita suele conocer rutas—; ejecutar el JS
  del objetivo queda fuera de alcance y fingir que se cubre seria
  peor que declararlo.
- **El cuerpo del POST pisaba el token anti-CSRF.** Se rellenaban
  todos los campos con `"1"`, incluido `csrfmiddlewaretoken`, asi que
  **Django rechazaba cada peticion con 403**: no se probaba nada y el
  informe salia limpio. El spider guarda ahora los VALORES que el
  formulario ya trae y el barrido los conserva.
- **Los formularios se barrian DESPUES de corroborar.** Sus hallazgos
  llegaban al informe sin veredicto, que es justo lo que la regla dura
  prohibe. Reordenado.

Y otros tres al seguir el hilo del `INCONCLUSIVE` que quedaba:

- **`_enviar` se llamaba a si misma.** Al parametrizar el transporte,
  el reemplazo piso la propia definicion y dejo el camino GET en
  recursion infinita: **la bateria completa rota, y las 832 pruebas
  seguian pasando**. Solo se vio apuntando a un objetivo real. Ahora
  hay pruebas de humo que exigen que la bateria SALGA a la red —una
  suite que no comprueba eso no esta probando la herramienta—.
- **La corroboracion verificaba por GET lo hallado por POST.** No lo
  refuta: lo deja sin reproducir, y lo no corroborado no entra al
  informe. El hallazgo se pierde en silencio, que es el modo de fallo
  mas caro del proyecto. `Finding.form` recuerda el transporte y
  `_probe_for` lo respeta.
- **El prefijo `post/` rompio el despacho por tecnica.** Se puso para
  que el informe diga por donde se encontro, pero el sondeo compara la
  tecnica exacta: ninguna rama casaba, `probe` devolvia None y el
  hallazgo quedaba INCONCLUSIVE. El transporte lo decide `form`, no el
  nombre.

**Medicion (29/09/2026), la primera contra codigo ajeno:** 60 paginas,
2.760 parametros, 11.125 peticiones. **3 hallazgos: 2 CONFIRMED, 1
REFUTED, 0 INCONCLUSIVE.** Los dos confirmados son los laboratorios
XSS de PyGoat, vulnerabilidades reales y documentadas por el propio
proyecto: **2 verdaderos positivos y 0 falsos positivos sobre codigo
que no escribimos**. La demostracion sale `NOT_PROVEN` porque no hay
prueba automatica para XSS, y eso esta declarado.

**El recall NO esta medido**: PyGoat tiene mas laboratorios de los que
se encontraron, y el REFUTED de `/xssL2` puede ser un falso negativo.
Decir "2 de 2" seria contar solo lo que se acerto. Para una cifra de
recall hace falta el inventario de lo que PyGoat expone por HTTP, que
es el siguiente paso.

**La leccion, que es la del proyecto entero un nivel mas arriba:** un
arnes construido contra el objetivo propio mide lo que el objetivo
propio tiene. Los cinco bugs no eran sutiles —uno gastaba once mil
peticiones en una pagina— y ninguno se veia con FP=0 y FN=0 en las
tres matrices. **Medir bien no basta si se mide siempre contra lo
mismo.**

## Rendimiento: nunca usar `localhost` como target

En Windows `localhost` resuelve primero a `::1`; los targets bindean
`0.0.0.0` (solo IPv4), así que cada conexión intenta IPv6, espera a que
expire (~2 s) y recién entonces cae a `127.0.0.1`. Medido: **2.03 s vs
0.01 s por petición, 200x**, y lo paga CADA request del motor.

`lab.target_policy.normalize()` reescribe `localhost` a `127.0.0.1` y se
aplica en `CMSAttacker.__init__`, `run_recon`, `run_fuzzer`,
`run_all_chains`, `lab/reset.py`, `lab/validation.py` y el selector de
target del dashboard. Al agregar un punto de entrada nuevo, normaliza
ahí también. Efecto medido: e2e de 15 min a 80 s, ataque medio de 5.80 s
a 0.66 s (RNF-05 pasa de incumplirse a cumplirse con holgura).

## Convenciones

- Tema visual: neutro (negro + grises de sistema, severidades
  desaturadas) con un único acento azul `#0a84ff` reservado a lo
  interactivo. Cyan #00f0ff, magenta y demás neones quedaron fuera.
- Tipografía: SF donde exista y Inter en el resto (`--font-ui`),
  JetBrains Mono para código (`--font-mono`). Semibold en vez de bold
  e interletrado negativo en los tamaños grandes.
- Idioma de UI: español. Logs internos: inglés breve.
- Severidad: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`.
- OWASP: `A01:2021`. CWE: `CWE-89`.

## Compatibilidad de API

`AttackResult` y `SecurityAnalysis` son dataclasses con defaults — los
campos nuevos van al final.

API que usa el dashboard:

```
CMSAttacker(url, target_file=...)
    .run_all_attacks()
    .run_attack_by_name(key)
    .get_summary()
    .security_posture_score()
    .health_check()

LLMSecurityAnalyzer(api_key=None)   # alias: GPTSecurityAnalyzer
    .analyze_vulnerability(result)
    .apply_patch(file_path, vuln, fix, project_root=None)
    .generate_report(analyses, output_file=None)

lab.persistence
    init_db, save_run, list_runs, get_run, delete_run,
    posture_evolution, save_patch, list_patches,
    update_patch_verification, mitigation_rate,
    save_baseline, list_baselines, global_stats, reset_db

lab.exporters
    export_results_json/csv, export_analyses_json/csv, export_markdown
```

## Tests

```bash
pytest                       # unitarios (rápido, ~10s)
pytest -m slow               # e2e: levanta el CMS y verifica que los
                             # parches cierran los ataques (~80s)
python -m lab.validation --reps 3   # medición del Capítulo IV (~80s)
python -m lab.recon_validation      # matriz del recon de rutas
python -m lab.recon_validation --borde   # matriz tras plataforma/CDN
python -m lab.domain_validation     # matriz del recon de dominio
python -m lab.annex                 # anexo de trazabilidad + Sigma
python -m ai_patcher.llm_analyzer   # ¿la API sirve de verdad?
```

Los e2e y el arnés de validación mutan `cms/app.py` / `tienda_kirby/app.py`
mientras corren y los restauran al final. No lanzarlos en paralelo entre
sí ni con `pytest`: los tests que leen el archivo vivo
(`test_catalog`, `test_snapshots`, `test_patch_applies_catalog_fixes`)
fallarían con el target en fase parcheada.

El test `test_e2e_patch_closes.py` aplica los 12 fixes a una copia de
`cms/app.py`, valida el AST, levanta el CMS parcheado en :5051 y
verifica que los ataques CRITICAL/HIGH ya no funcionan. Restaura el
archivo original al final.

Si modificas `cms/app.py`, los patrones de `lab/vulns/*.py` pueden
quedar desincronizados. Regéneralos con el script de extracción
documentado en el README o re-corre el test e2e para detectarlo.

Si agregas una vulnerabilidad nueva: actualiza solo
`lab/catalog.py::VULNERABILITIES`. El attacker, el analyzer fallback,
el dashboard y los tests se derivan de ahí.

## Persistencia

DB del lab: `cybersec_cms_lab/database/lab_history.db`. Distinta de la
del CMS (`cms/database/cms.db`). Ambas se auto-crean.

```
runs(id, ts, target, total, hits, posture, duration_ms, summary_json)
hits(id, run_id, attack_type, severity, owasp, cwe, payload, evidence_json)
patches(id, ts, vuln_name, file_path, success, before, after,
        attack_key, owasp, cvss, source, backup_path, verified)
baselines(id, ts, target, posture, label)
```

En `patches`, `source` es `ai` | `fallback` (de dónde salió el fix),
`backup_path` es el respaldo que exige RNF-09, y `verified` es NULL
hasta que el re-ataque posterior cierra el ciclo (RF-07): 1 = mitigado,
0 = sigue abierta. `mitigation_rate()` solo cuenta parches aplicados y
verificados. `init_db()` migra bases viejas con ALTER TABLE.

## Ports

- 5000 — CMS Flask
- 8000 — Tienda Kirby
- 8501 — Streamlit dashboard

## Secretos

- La clave de la API vive en `.env` (gitignoreado) y la carga
  `lab/config.py`. Nunca se escribe a disco sin que el usuario lo pida
  explícitamente.
- **Nunca imprimir una clave entera**: ni en pantalla, ni en logs, ni
  en un informe. Para eso está `config.mask()`, que enseña prefijo y
  últimos cuatro. `tests/test_config_api.py` lo exige sobre
  `ApiHealth.to_dict()`.
- El estado de la API se COMPRUEBA, no se supone. `bool(api_key)` daba
  el LED en verde con una clave revocada, sin paquete `groq` o sin red,
  y el usuario se enteraba cuando el dossier salía del catálogo local
  sin explicación. Es el mismo error que ya costó caro en el recon.

## Cómo no ayudar

- No agregar vulnerabilidades fuera de OWASP Top 10.
- No quitar `apply_patch` el backup automático ni la validación AST.
- No relajar los criterios de éxito de los ataques (cuidan los falsos
  positivos).
- No reintroducir vocabulario tipo "kill chain", "AUTO-PWN",
  "FORENSICS", "NEON" ni emojis en logs/UI.
