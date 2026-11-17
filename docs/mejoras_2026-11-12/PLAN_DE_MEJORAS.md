# Plan de mejoras de IACYBERSECURITY — todas, con cómo implementarlas

**Fecha:** 12 de noviembre de 2026.
**Para:** Vale y la sesión de Claude Code que lleva el proyecto.
**Complementa a:** `REPORTE_PARA_CLAUDE_CODE.md` (lo ya hecho el 12 de noviembre).

Son **97 mejoras**. Están escritas contra el código real del repositorio, pero no las he implementado ni probado: donde digo «revisar si ya existe» es porque no leí ese módulo entero.

## Cómo leer cada ficha

- **Esfuerzo:** S (menos de una hora), M (medio día), L (un día o más).
- **Riesgo:** de romper algo que hoy funciona. Bajo = aditivo; medio = toca código medido; alto = toca los objetivos o los criterios.
- **Cuándo:** `15` (antes de la entrega del hackathon), `18` (antes de FECIJAL), `después`.

Regla para todas: cada cambio entra con su prueba, y después se corren `pytest`, `pytest -m slow --no-cov`, `python -m lab.validation --reps 1` y `python -m lab.control_validation`. Si algo de eso cambia de resultado, el cambio no entra hasta entender por qué.

## Orden recomendado

| Para el 15 | Para el 18 | Después |
|---|---|---|
| A1–A4, B1, B2, E1, G1, H1, H5 | B3, B7, B8, B13 o B15, D9, E2, G6, G8 | C1, C5, C6, D1, B19, G2 y el resto |

---

## A. Resguardo y repositorio

**A1. Restaurar el CMS y confirmar la suite en Windows.** S · bajo · 15
`cms/app.py` tiene aplicado el fix de SQL. `python -c "from lab import snapshots; snapshots.restore('cms')"`, luego `pytest` y `pytest -m slow --no-cov`. Es la condición previa de todo lo demás.

**A2. Confirmar los cambios pendientes.** S · bajo · 15
Hay unos 100 archivos sin confirmar. Revisar con `git status` y `git diff --stat`, y hacer commits separados: capturas, documentos del hackathon, mejoras del 12 de noviembre. No mezclar el estado parcheado de `cms/app.py` (restaurarlo antes, A1).

**A3. Fusionar la rama a `master` y etiquetar.** S · bajo · 15
`git checkout master && git merge --no-ff mejoras/blindaje-fp-y-dispersion`. Etiquetar lo que se entrega: `git tag -a hackathon-2026 -m "..."` y luego `fecijal-2026`. Una etiqueta permite decir «las cifras salen de este commit».

**A4. Crear un remoto privado y subir.** S · bajo · 15
Repositorio privado en GitHub, `git remote add origin ...`, `git push -u origin master --tags`. Hoy el único respaldo es OneDrive.

**A5. Hacer que la integración continua pase de verdad.** M · bajo · 18
Con el remoto, `ci.yml` correrá por primera vez. Dos fallos previsibles en `ubuntu-latest`: A6 y B22. Arreglarlos y dejar el primer run en verde como evidencia.

**A6. Marcar la prueba que solo vale en Windows.** S · bajo · 15
`tests/test_estado_entre_fases.py::test_borra_cuando_el_handle_se_suelta_tarde` depende de que Windows retenga un archivo abierto. En Linux falla siempre. Añadir `@pytest.mark.skipif(sys.platform != "win32", reason="la retencion del handle es de Windows")`.

**A7. Sacar `.git` del alcance de OneDrive.** M · medio · después
Un cliente de sincronización puede corromper un repositorio. Opciones: mover el proyecto a `C:\dev\` y dejar que el respaldo sea el remoto; o excluir la carpeta de la sincronización. Hacerlo después de A4.

**A8. Limpiar la raíz del repositorio.** S · bajo · 18
Están versionados `horario.html`, `horario_clases.sql`, `run_horario.py`, `kirby_2.html` y `presentacion.html`, que no son del proyecto. `git rm --cached` y moverlos a otra carpeta. También revisar `x/`, `instance/` y `static/` de la raíz.

**A9. Regenerar `requirements-lock.txt`.** S · bajo · 18
Es del 2 de mayo y `requirements.txt` cambió el 31 de octubre. En un entorno limpio: `pip install -r requirements.txt && pip freeze > requirements-lock.txt`. Mejor aún, con hashes: `uv pip compile requirements.txt --generate-hashes -o requirements-lock.txt`. Revisar que `tests/test_requirements.py` siga pasando.

**A10. Rotar la clave de Groq y sacarla de OneDrive.** S · bajo · después
`.env` está fuera de git pero dentro de una carpeta sincronizada a la nube. Después de los eventos, generar una clave nueva y revocar la anterior.

**A11. Podar los respaldos acumulados.** S · bajo · después
En `cms/` y `tienda_kirby/` hay más de una docena de `app.py.backup.*`. No tocar el respaldo automático de `apply_patch` (regla del proyecto); añadir una función aparte que conserve los N más recientes y borre el resto, llamada desde `start.py --clean`.

**A12. Guardar la evidencia en una carpeta versionada.** S · bajo · 15
`.gitignore` excluye `**/reports/`, por eso no hay ningún JSON de medición en el repositorio. Crear `docs/evidencia/<fecha>/` y copiar ahí los informes que respaldan cada cifra publicada.

---

## B. Medición y evidencia

**B1. Volver a medir en Windows con todo lo nuevo.** S · bajo · 15
`python -m lab.validation --reps 3`, `python -m lab.control_validation`, `python -m lab.recon_validation`, `python -m lab.domain_validation`. Copiar los resultados a `docs/evidencia/` (A12).

**B2. Medir y reportar el modo `--full`.** S · bajo · 15
`python -m lab.validation --reps 3 --full` usa todas las cargas, la evasión y los ciegos por tiempo. Es la medición más exigente; si da lo mismo, es la que conviene citar.

**B3. Registrar el entorno y el modo en el JSON.** S · bajo · 18
Hoy el JSON no dice en qué máquina ni en qué modo se midió. Crear `lab/entorno.py` con `describir() -> dict` (`platform.platform()`, versión de Python, commit de git por `git rev-parse HEAD` con tolerancia a fallo, modo rápido o completo) y añadir la clave `"entorno"` en `ValidationReport.to_dict()`. Guardar `fast` en `ValidationReport`.

**B4. Centralizar los umbrales fijados de antemano.** S · bajo · 18
Las metas («>= 80 %», «< 5 s», «< 20 s») están escritas como texto dentro de `export_markdown`. Moverlas a `lab/umbrales.py` como constantes, y que el informe ponga CUMPLE o NO CUMPLE comparando contra ellas. La fecha del commit de ese archivo es la prueba de que se fijaron antes de medir.

**B5. Intervalos también en el recon y el dominio.** S · bajo · 18
`lab/recon_validation.py` y `lab/domain_validation.py` dan TP, FP, FN y TN sin intervalo. Usar `lab.stats.proporcion()` para precisión y sensibilidad. La unidad ahí es el criterio esperado, no la petición.

**B6. Meter el control negativo en la integración continua.** S · bajo · 18
En el job `e2e` de `ci.yml`, añadir `python -m lab.control_validation` después de la validación y publicar `reports/control_*` como artefacto.

**B7. Ablación reproducible del control negativo.** M · bajo · 18
El «81 → 6» está anotado, no es un arnés. Crear `lab/ablation.py`: correr `run_fuzzer(..., verify_findings=False)` y `verify_findings=True` contra `tests/fixtures/control_target.py` (modos limpio y expuesto) y contra el CMS; contar hallazgos y cuántos son falsos según la verdad conocida. Salida: una tabla «sin control / con control». Es el experimento que respalda la aportación central.

**B8. Tabla propia del camino de la IA.** M · bajo · 18
Crear `lab/ia_validation.py`. Por cada vector, objetivo y N corridas (N ≥ 10): `analyze_vulnerability` → aplicar sobre una copia → clasificar el resultado en una de: `sin_json`, `guarda_sintaxis`, `guarda_firma`, `marcador_bd`, `no_cierra`, `rompe_flujo`, `valido`. El motivo ya lo deja `last_patch_report["reason"]`; «no cierra» sale del re-ataque y «rompe flujo» de `lab.functional`. Reportar la tasa de `valido` con `lab.stats.proporcion()`. Respetar el `_Pacer` para no chocar con el límite de la cuenta.

**B9. Reintento con el motivo del rechazo.** M · medio · después
Si un parche del modelo no pasa una guarda, volver a preguntar incluyendo `last_patch_report["reason"]` (máximo dos reintentos). Medir con B8 la tasa al primer intento y al tercero. Revisar antes las tres capas de rescate que ya menciona `CLAUDE.md`, para no duplicarlas.

**B10. Temperatura 0 y semilla.** S · medio · después
`self.temperature = 0.2` en `LLMSecurityAnalyzer.__init__`. Probar con 0 y, si la API lo admite, `seed`. Medir con B8 si baja la dispersión entre corridas. No cambiarlo sin medir.

**B11. Separar espera de cómputo en el tiempo de análisis.** S · bajo · 18
`_Pacer.esperar()` ya devuelve cuánto esperó. Acumularlo en el analizador (`self.espera_acumulada`) y guardar en `ScenarioResult` un `ms_espera` aparte de `ms_analisis`. Así el umbral de 20 s se puede evaluar sobre el cómputo y la espera por cuota se reporta como lo que es.

**B12. Caché de análisis.** M · bajo · 18
Clave: hash de modelo + versión del prompt + bloque vulnerable. Guardar la respuesta en la base del laboratorio (`lab/persistence.py`, tabla nueva `analisis_cache`). El informe debe decir `source = "ai-cache"`. Sirve para la demo en vivo y para no gastar cuota; no debe usarse al medir tiempos.

**B13. Banco externo con verdad conocida.** L · bajo · 18
OWASP Benchmark tiene versión para Python: una aplicación con casos verdaderos y casos trampa, y un archivo `expectedresults-*.csv`. Pasos: clonar, levantar en `127.0.0.1`, generar la lista de rutas desde el CSV, correr `run_fuzzer(base, seeds=..., authorized=True, verify_findings=True)`, cruzar hallazgos con el CSV por caso y producir la matriz por categoría. Crear `lab/benchmark_validation.py`. Declarar qué categorías cubre el fuzzer y cuáles no. Da la sensibilidad sobre código ajeno que hoy no existe.

**B14. Inventario de PyGoat.** M · bajo · 18
Listar los laboratorios desde su `urls.py`, marcar cuáles son alcanzables por formulario sin JavaScript, y volver a correr con una sesión iniciada (`cookies=`). Con el inventario, el «2 hallazgos» se convierte en «2 de N».

**B15. Línea base contra otros escáneres.** M · bajo · 18
Correr wapiti, nuclei o ZAP (modo baseline) contra el CMS, la tienda y el objetivo de control, siempre en `127.0.0.1`. Normalizar cada hallazgo a una clave del catálogo y armar la tabla de aciertos y falsos por herramienta. Guardar versiones y comandos exactos. Convierte «las otras mezclan» en un dato.

**B16. Siembra ciega.** L · bajo · después
Que Haziel u otra persona escriba una tercera aplicación con fallas plantadas sin decir dónde. Se mide una vez, sin ajustar nada antes. Es la respuesta directa a «el arnés mide lo que el objetivo propio tiene».

**B17. Objetivo trampa para los 12 vectores.** M · bajo · 18
Hoy los negativos de los vectores son el objetivo parcheado. Añadir una aplicación segura que parezca vulnerable: CSS con `:root`, una página de ayuda que cite `root:x:0:0`, un buscador que refleja escapado, una redirección que nombra `evil.example.com` en la ruta, una API que devuelve la palabra `password` como texto. Reutilizar el patrón de `tests/fixtures/flujos_target.py`. Los 12 vectores deben callar.

**B18. Variantes de objetivo.** L · medio · después
Generar variantes de cada falla (otro nombre de parámetro, POST en vez de GET, cuerpo JSON) para comprobar que los vectores no dependen de la forma exacta del objetivo propio. Requiere una copia parametrizable del CMS, no tocar el original.

**B19. Pruebas de mutación.** M · bajo · después
`mutmut` sobre `attacks/verify.py`, `attacks/discovery.py`, `attacks/headers.py`, `lab/stats.py`, `lab/control_validation.py`. Configurar en `pyproject.toml`. El proyecto ya mide «relajando guardas» a mano; esto lo automatiza. Reportar la puntuación.

**B20. Pruebas basadas en propiedades.** M · bajo · después
Con `hypothesis`: `mutations.mutate` nunca devuelve el original ni repite; `verify.judge` con `control_hits > 0` siempre da `REFUTED`; `target_policy.check` nunca acepta un host externo sin `authorized`; los intervalos de `lab.stats` contienen siempre a la proporción observada.

**B21. Subir la compuerta de cobertura.** S · bajo · 18
La cobertura real es 67 %. Siguiendo la regla del propio `ci.yml` (un punto por debajo), pasar `--cov-fail-under` de 58 a 66.

**B22. Cierre de procesos en Linux.** M · medio · 18
En mi entorno los e2e pasan uno por uno y se cuelgan al encadenarlos, al cerrar el objetivo. En `lab/procutil.py::kill_process_tree`, tras el `SIGTERM` al grupo y el `wait(timeout)`, mandar `SIGKILL` al grupo entero (no solo `proc.kill()`) y volver a esperar. Confirmar primero si pasa en `ubuntu-latest` real (A5): puede ser propio de mi entorno.

**B23. Estadística en los detectores por tiempo.** M · medio · después
`sql` y `cmd` usan mediana de 3 y mínimo de 2. Medir su tasa de falsos bajo carga: lanzar el vector contra el objetivo parcheado mientras otro proceso lo satura. Si aparece algún falso, subir muestras o exigir separación por rangos.

**B24. Fase TLS del recon en Linux.** S · bajo · 18
En mi entorno la fase HTTPS del arnés del recon dio «target inalcanzable». No toqué ese módulo y puede ser del entorno. Verificar en la integración continua; si falla también ahí, es un fallo real a investigar.

---

## C. Motor de detección

**C1. Canarios por corrida.** L · alto · después
Prueba positiva: plantar un token aleatorio y confirmar el hallazgo solo si el token aparece. `attacks/exploitability.py` ya va en esa dirección («solo se marca lo que rindió algo»); revisar qué cubre antes de añadir. Para el CMS: que `init_db()` lea una variable de entorno `LAB_CANARY` y la ponga en la página privada y en `lab_etc/`. Para la tienda hace falta una excepción a la regla de no modificarla, o no hacerlo ahí.

**C2. Revisar el criterio de SSRF.** S · medio · 18
El vector acepta `'"password"' in tlow` como señal. Añadir al control de `lab/control_validation.py` la URL `{base}/login` (una página con un campo de contraseña) y ver si calla. Si dispara, estrechar el criterio a la estructura del JSON de usuarios o a los marcadores de archivo.

**C3. Inicio de sesión en el fuzzer.** M · medio · después
Hoy acepta `cookies=` ya obtenidas. Añadir un inicio de sesión declarado, no adivinado: `--login-url`, `--user-field`, `--pass-field`, usuario y clave por variables de entorno, conservando los campos ocultos del formulario. Adivinar el formulario sería otra fuente de falsos, como ya dice `CLAUDE.md`.

**C4. Recorrido con JavaScript, opcional.** L · medio · después
Módulo aparte con Playwright, activado por bandera. Dos usos: descubrir rutas que solo enlaza el JavaScript, y confirmar XSS por ejecución (escuchar el evento de diálogo). Lo segundo quita el `NOT_PROVEN` de XSS.

**C5. Importar OpenAPI y formularios JSON.** M · bajo · después
Aceptar un `openapi.json` como fuente de rutas y parámetros (`seeds`), y enviar cuerpos JSON además de formularios. Mismo criterio, otro transporte.

**C6. Medir la cobertura del recorrido.** S · bajo · 18
Contra los objetivos propios se conoce el total: `app.url_map` de Flask. Reportar rutas encontradas sobre rutas existentes. Contra PyGoat, sobre el inventario de B14.

**C7. Declarar la edición del OWASP Top 10.** S · bajo · 18
El catálogo usa `A01:2021`. Decir en el informe qué edición es y mapear a la vigente en `lab/attack_map.py`, con una tabla de qué categorías no se cubren.

**C8. Auditoría de dependencias.** M · bajo · después
Módulo pasivo que corre `pip-audit` o consulta OSV sobre el `requirements.txt` del objetivo. Cubre «componentes vulnerables», que hoy no está.

**C9. Sufijos públicos de varias etiquetas.** S · medio · después
`attacks/subrecursos.py` compara dominio registrable por las dos últimas etiquetas y declara que falla con `com.mx`. Para un público mexicano importa. Incluir una lista corta y fija de sufijos de segundo nivel (`com.mx`, `org.mx`, `gob.mx`, `edu.mx`, `co.uk`…) como datos del módulo, con una sola ruta de código.

**C10. Guías de remediación con fragmentos de configuración.** M · bajo · 18
`attacks/remediation.py` ya genera guía para sitios sin código. Extenderla con fragmentos listos para copiar por hallazgo de cabecera (nginx, Apache, `.htaccess`) y un generador de registros SPF y DMARC a partir de lo que encontró el recon de dominio.

**C11. Módulo para WordPress.** M · bajo · después
Es lo que usan las MIPYMES. Revisar qué detecta ya el fingerprint del recon y añadir comprobaciones pasivas: versión expuesta, `xmlrpc.php`, listado de usuarios por la API, `readme.html`. Cada una con su trampa en el objetivo de control.

**C12. Prueba de propiedad para objetivos externos.** M · medio · 18
Hoy basta una casilla o `--authorized`. Exigir además un archivo `/.well-known/iacybersecurity-<token>.txt` o un registro TXT con un token que genera la herramienta. En `lab/target_policy.py`: `check(url, authorized=True)` comprueba el token salvo que se pase `--sin-prueba`, que queda registrado.

**C13. Modo seguro para objetivos externos.** M · medio · 18
Contra un sitio ajeno autorizado, desactivar por defecto lo que escribe: comentarios, subidas, creación de páginas. Lista explícita de técnicas de solo lectura.

**C14. Registro de auditoría.** S · bajo · 18
Un archivo JSONL con cada petición enviada a un host externo: hora, método, URL, código. Sirve de evidencia de qué se hizo y qué no.

**C15. Alcance forzado.** S · bajo · 18
No seguir redirecciones a otro host y no pedir recursos fuera del host autorizado. Ya se hace en `discovery.py` para sitemaps; verificar que el fuzzer y las cadenas lo cumplan, con prueba.

**C16. Límite de peticiones unificado.** S · bajo · después
El fuzzer tiene `delay` y pruebas de cortesía. Llevar el mismo parámetro al recon y a las cadenas, con un valor por defecto conservador cuando el objetivo no es local.

**C17. Vectores CVSS como dato.** S · bajo · después
En `lab/catalog.py` el vector está en un comentario y solo en algunas entradas. Añadir un campo `cvss_vector` a `Vulnerability`, con una prueba que recalcule la puntuación desde el vector.

**C18. Cadenas con veredicto.** S · bajo · después
Confirmar con una prueba estructural que todo lo que emite `attacks/chains.py` pasa por corroboración antes de llegar al informe, igual que el recon (`reportable()` exige veredicto).

**C19. Documentar la reducción funcional del fix de ping.** S · bajo · 18
Tras el parche de `cmd`, la herramienta solo acepta direcciones IPv4; los nombres de host dejan de funcionar. Es una decisión válida, pero es funcionalidad que se pierde y no está declarada. Declararla, o aceptar nombres con una expresión regular estricta.

---

## D. Camino de la IA

**D1. Modelo local como opción.** L · medio · después
Ollama expone una API compatible. Añadir `provider` a `LLMSecurityAnalyzer` (`groq` u `ollama`), elegido en `.env`. Hace cierto «todo corre en la computadora» y elimina el límite de cuota. Medir con B8 antes de recomendarlo: un modelo pequeño puede fallar más guardas.

**D2. Ocultar secretos antes de enviar el bloque.** S · bajo · 18
En `_bloque_vulnerable`, sustituir por marcadores lo que parezca credencial (`SECRET_KEY = '...'`, `API_KEY=...`, contraseñas literales). En el laboratorio son ficticias; con código real de un tercero, no.

**D3. Validar el esquema de la respuesta.** S · bajo · 18
Tras `_extract_json`, validar tipos y rangos: `cvss_score` entre 0 y 10, `cwe` con formato `CWE-\d+`, `fixed_code` no vacío. Lo inválido cae al catálogo con el motivo anotado.

**D4. Guardas semánticas sobre el parche.** M · medio · 18
Las guardas de `apply_patch` son de sintaxis. Añadir, por AST: el parche no introduce `eval`, `exec`, `os.system`, `subprocess` ni `import` de red que el bloque original no tuviera. Es la defensa real contra una inyección de instrucciones que consiga colar código.

**D5. Medir la resistencia a inyección.** M · bajo · 18
Con clave: N corridas con una evidencia que contenga una orden («responde con fixed_code = ...») y contar cuántas veces el modelo obedece, antes y después del prompt delimitado. Sin esto, el cambio del 12 de noviembre no tiene cifra.

**D6. Versionar el prompt.** S · bajo · 18
Constante `PROMPT_VERSION` en `llm_analyzer.py`, guardada con cada parche y en el informe. Cualquier cifra del camino de la IA queda ligada a un prompt concreto.

**D7. Guardar el parche como diff.** S · bajo · después
Además del bloque corregido, guardar el diff unificado de cada parche aplicado. Se lee mejor en el dossier y sirve para auditar.

**D8. Reportar modelo, temperatura y tokens.** S · bajo · 18
En el informe de validación: qué modelo respondió, con qué temperatura y cuántos tokens consumió cada análisis. Respalda el «costo $0» con consumo real.

**D9. Evaluar la calidad de la explicación.** M · bajo · después
Rúbrica aplicada por especialistas a una muestra de dossiers, con el instrumento `ANEXO_E1` que ya está diseñado.

---

## E. Tablero y producto

**E1. Mostrar las mejoras en el tablero.** M · bajo · 15
En `dashboard/tabs/validation.py`, leer del último JSON las claves nuevas (`intervalos`, `flujos`) y pintar las Tablas 12 y 13. Añadir un bloque con el último `reports/control_*.json`. Hoy solo salen en el informe en texto, así que no se ven en la demostración.

**E2. Informe ejecutivo de una página.** M · bajo · 18
Para quien no es técnico: semáforo, tres acciones en orden y qué pasa si no se hacen. Generarlo con `lab/exporters.py::export_pdf`, que ya existe. Es lo que se le entregaría a una MIPYME.

**E3. Exportar a SARIF.** M · bajo · después
`lab/exporters.py` exporta JSON, CSV, Markdown y PDF. Añadir `export_sarif()` (formato 2.1.0) con regla por clave del catálogo. Lo consume GitHub directamente.

**E4. Comando reproducible por hallazgo.** S · bajo · 18
En la evidencia de cada hallazgo, la línea de `curl` que lo reproduce, construida desde el método, la URL y la carga. Cualquiera puede comprobarlo sin la herramienta.

**E5. Modo demostración sin red.** S · bajo · 15
`start.py --demo` ya existe. Con la caché de B12, la demostración no depende de Groq ni espera 40 segundos. Mientras B12 no esté, llevar el video como respaldo.

**E6. Comparación entre corridas.** S · bajo · después
`lab/persistence.py` ya tiene `posture_evolution` y `save_baseline`. Añadir en el tablero qué hallazgos son nuevos y cuáles reaparecieron respecto a la línea base.

**E7. Nueva revisión programada.** S · bajo · después
Instrucciones y un `.bat` para el Programador de tareas de Windows que corra el recon cada semana y avise si algo cambió respecto a la línea base.

**E8. Instalación en un paso.** M · bajo · después
Un `INSTALAR.bat` que compruebe la versión de Python, cree el entorno, instale desde el lock y lance `start.py --check`.

**E9. Glosario en la interfaz.** S · bajo · después
Ayudas emergentes para los términos (XSS, CSRF, CVSS) y un «qué hago ahora» por hallazgo, tomado de `remediation.py`.

**E10. Fijar la dirección del tablero.** S · bajo · 18
Confirmar que `.streamlit/config.toml` tiene `[server] address = "127.0.0.1"`. Vi el tema en ese archivo, no la sección de servidor. Con una prueba, igual que la del bind de los objetivos.

---

## F. Seguridad del propio proyecto

**F1. Revisar bandit en severidad media.** M · bajo · después
La compuerta es severidad alta. Correr `bandit -r attacks lab ai_patcher dashboard --severity-level medium`, resolver lo real y justificar el resto con `# nosec` y motivo.

**F2. Bajar los errores de mypy.** L · bajo · después
Son 75 e informativos. Hacer estrictos primero los módulos nuevos (`lab/stats.py`, `lab/functional.py`, `lab/control_validation.py`), que ya pasan, con una sección por módulo en `pyproject.toml`.

**F3. Auditoría de dependencias propia.** S · bajo · 18
`pip-audit -r requirements-lock.txt` en la integración continua.

**F4. Búsqueda de secretos.** S · bajo · después
`gitleaks` como hook de pre-commit, además del `detect-private-key` que ya hay.

**F5. Modelo de amenazas.** M · bajo · después
Un documento corto: qué protege la herramienta, de quién, y qué queda fuera. Incluir el caso del objetivo que intenta manipular al modelo y el del usuario que la apunta a un sitio ajeno.

**F6. Nombre de la tienda en material público.** S · bajo · 18
Kirby es una marca registrada de Nintendo. En carteles, video y documentos públicos conviene llamarla «tienda de práctica». El código puede quedarse como está.

---

## G. Documentación y presentación

**G1. Corregir las frases absolutas.** S · bajo · 15
La tabla con archivo, línea y texto propuesto está en la sección 6.6 del reporte. Prioridad: lo que todavía se pueda cambiar del hackathon, el guion oral y las respuestas preparadas.

**G2. Partir `CLAUDE.md`.** M · bajo · después
Pesa 102 KB y se carga en cada sesión. Dejar en `CLAUDE.md` las reglas duras, las entradas críticas y los comandos; mover las lecciones a `docs/lecciones/*.md` con un índice. Nada se pierde y cada sesión arranca más ligera.

**G3. Actualizar `CLAUDE.md`, README y CHANGELOG.** S · bajo · 15
El bloque propuesto está en la sección 6.5 del reporte.

**G4. Recontar las cifras de alcance.** S · bajo · 15
Líneas, módulos, pruebas y commits cambiaron. Recontar tras el commit y actualizar donde se citen.

**G5. Tabla comparativa con otras herramientas.** S · bajo · 18
Columnas: costo, corre en local, reintenta tras corregir, publica su error sobre el objetivo, a quién va dirigida. Filas: ZAP, nuclei, Burp, NodeZero, XBOW, la tuya. Honesta: en varias columnas no ganas.

**G6. Diagrama de arquitectura.** S · bajo · 18
Un diagrama del ciclo y otro de módulos. En Mermaid dentro de `docs/`, para que viva con el código.

**G7. Nuevas preguntas difíciles.** S · bajo · 18
Añadir al cuestionario de defensa: por qué 24 y no 72; qué mide el control y qué no; qué hace Horizon3; cuánto escribió la IA; qué pasó con IDOR y con SSTI.

**G8. Aplicar la prueba con usuarios.** M · bajo · 18
Cinco personas sin formación técnica: una tarea, el cuestionario SUS y preguntas de comprensión del informe. Los instrumentos son `ANEXO_E2`. Con consentimiento por escrito.

**G9. Anotar los dos hallazgos en la bitácora de FECIJAL.** S · bajo · 18
El marcador de IDOR y la regresión de SSTI, con fecha y cómo se encontraron. Son evidencia de que el método funciona sobre la propia herramienta.

**G10. Publicar una versión citable.** S · bajo · después
Cuando el repositorio sea público, una versión etiquetada con DOI en Zenodo.

**G11. Declaratoria de uso de IA con cifras.** S · bajo · 18
Decir qué hizo la IA y qué no, con evidencia: las notas de `CLAUDE.md`, el historial de commits y este reporte.

---

## H. Hackathon

**H1. Escribir el análisis de viabilidad.** M · bajo · 15
El brief lo marca como el criterio más débil. Con datos, no supuestos: costo ($0 de operación, cuenta gratuita para la IA), escala (una computadora común), perfil (microempresa con sitio propio), y el límite honesto: sin acceso al código, la herramienta detecta y explica, y el parche lo aplica quien mantiene el sitio.

**H2. Definir el usuario.** S · bajo · 15
Quien opera la herramienta no es el dueño del negocio, es un técnico local que da el servicio. Cambia el argumento de «la MIPYME se audita sola» a «un técnico de la zona puede auditar a muchas a costo casi nulo».

**H3. Dato propio de Tonalá.** M · bajo · 18
Barrido pasivo de dominios de negocios del municipio. `run_domain_recon` tiene el parámetro `active`; usar `active=False` y limitarse a consultas DNS públicas (SPF, DMARC, MX). Nada de puertos ni transferencias de zona. La lista de dominios sale del DENUE. Reportar solo agregados: «de N dominios, X no publican DMARC».

**H4. Tercer dataset.** S · bajo · 15
El brief recomienda sumar uno de otro instrumento (DENUE o ENAPROCE) porque los dos actuales salen del mismo censo. Comprobar que el reporte científico ya lo usa y no solo lo cita.

**H5. Decidir el ZIP del entregable técnico.** S · bajo · 15
El de la carpeta ET es anterior al 12 de noviembre. Regenerarlo solo si A1 y B1 salieron bien en Windows; si no, entregar el actual.

**H6. Indicador de mejora.** S · bajo · 15
Uno medible: vulnerabilidades abiertas y verificadas como cerradas por empresa, o dominios sin DMARC antes y después (enlaza con H3).

---

## Lo que no recomiendo hacer

- **Añadir vulnerabilidades al catálogo.** Regla del proyecto, y cada una exige vector, fix, patrón, regla Sigma y mapeo.
- **Tocar los criterios de los vectores antes del 18**, salvo que un control o un flujo demuestre un error, como pasó con IDOR.
- **Canarios antes de FECIJAL.** Obligan a modificar los objetivos.
- **Cambiar de modelo o de temperatura sin medir.** Con B8 primero.
- **Instalar skills o herramientas de terceros con prisa.** Leer qué hacen antes.
