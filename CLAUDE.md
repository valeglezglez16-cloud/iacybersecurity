# CyberSec CMS Lab — notas para Claude Code

## Reglas duras

- No modificar `tienda_kirby/`. Es target deliberadamente vulnerable con
  temática propia. Solo se usa como backend para atacar.
- No generar payloads con propósito ofensivo real. El lab es educativo.
- No desplegar el sistema fuera de `localhost`.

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
- `lab/snapshots.py` — snapshots inmutables `<app>.py.pristine` del
  estado vulnerable. `restore(target)` repone el código vulnerable
  (Flask debug-reload lo recarga). Nunca sobreescribe el `.pristine`.
- `lab/reset.py` — `reset_lab()`: restaura código desde pristine +
  `POST /lab/reset` a cada target. Lo usa el botón del dashboard.
- `attacks/cms_attacker.py` — `CMSAttacker` consume el catálogo.
  `AttackResult.key` apunta al catálogo. Los vectores están en
  `attacks/vectors/<key>.py`.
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
  12→0→12. El tab "Avanzado" del dashboard exige gate de autorización
  para hosts externos.
- `ai_patcher/gpt_analyzer.py` — `GPTSecurityAnalyzer`. El fallback
  deriva el target del `AttackResult.target_file` y usa
  `patch_for(key, target)`. `apply_patch` valida `ast.parse` y que el
  path resuelto esté dentro de `project_root`.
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

## Ataques: deteccion blind time-based

`attacks/vectors/sql.py` y `cmd.py` tienen un refuerzo blind que mide
latencia (CTE recursivo SQLite / ping encadenado). Solo corre cuando
`attacker.fast` es False (la demo manual), nunca en e2e/fast, para no
ralentizar la suite. Tras el parche no hay delay (query parametrizada /
regex IP), asi que el time-based tampoco dispara: el cierre se mantiene.

## Convenciones

- Tema visual: paleta neutra (greys cálidos, severidades desaturadas).
  Cyan #00f0ff, magenta y demás neones quedaron fuera.
- Tipografía: Inter para UI, JetBrains Mono para código.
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

GPTSecurityAnalyzer(api_key=None)
    .analyze_vulnerability(result)
    .apply_patch(file_path, vuln, fix, project_root=None)
    .generate_report(analyses, output_file=None)

lab.persistence
    init_db, save_run, list_runs, get_run, delete_run,
    posture_evolution, save_patch, list_patches,
    save_baseline, list_baselines, global_stats, reset_db

lab.exporters
    export_results_json/csv, export_analyses_json/csv, export_markdown
```

## Tests

```bash
pytest                       # unitarios (rápido, ~10s)
pytest -m slow               # e2e: levanta el CMS y verifica que los
                             # parches cierran los ataques (~3-4 min)
```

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
patches(id, ts, vuln_name, file_path, success, before, after)
baselines(id, ts, target, posture, label)
```

## Ports

- 5000 — CMS Flask
- 8000 — Tienda Kirby
- 8501 — Streamlit dashboard

## Cómo no ayudar

- No agregar vulnerabilidades fuera de OWASP Top 10.
- No quitar `apply_patch` el backup automático ni la validación AST.
- No relajar los criterios de éxito de los ataques (cuidan los falsos
  positivos).
- No reintroducir vocabulario tipo "kill chain", "AUTO-PWN",
  "FORENSICS", "NEON" ni emojis en logs/UI.
