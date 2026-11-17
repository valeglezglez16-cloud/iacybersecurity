# Reporte de mejoras — 12 de noviembre de 2026

**Para:** la sesión de Claude Code que lleva el proyecto, y para Vale.
**De:** una sesión de Claude (app de escritorio) que trabajó sobre la carpeta `cybersec_cms_lab` a petición de Vale.
**Encargo:** mejorar el proyecto sin romper la lógica del código ni lo que se va a presentar.

Todo lo que este documento afirma como medido se midió en un entorno Linux aislado (Python 3.11.17), **no en la máquina Windows de Vale**. La sección 6 dice qué falta confirmar ahí.

---

## 1. Resumen

| # | Mejora | Tipo | Resultado |
|---|---|---|---|
| 1 | Intervalos de confianza por caso independiente | Módulo nuevo + Tabla 12 del informe | 24 de 24 → IC 95 %: 85.8 a 100 % |
| 2 | Control negativo sobre los vectores del catálogo | Arnés nuevo | 16 de 16 específicos; **encontró un falso positivo real en IDOR** |
| 3 | Batería de flujos funcionales antes y después del parche | Módulo nuevo + Tabla 13 | CMS 15 de 15, tienda 14 de 14; **encontró una regresión real en el fix de SSTI del CMS** |
| 4 | Evidencia del objetivo delimitada en el prompt del modelo | Cambio acotado en `llm_analyzer.py` | Sin medir con el modelo (no se usó la clave) |
| 5 | Corrección del marcador de IDOR | 1 línea en un vector | Impacto del CMS: 3 «recursos privados» → 1 (el real) |
| 6 | Corrección del orden en el fix de SSTI del CMS | 2 líneas en un fix | El saludo por defecto vuelve a funcionar tras el parche |

Pruebas rápidas: **981 → 1 102 en verde** (121 nuevas). Ruff y bandit limpios. Mypy: 75 errores antes, 75 después. Cobertura: 67 % (compuerta en 58 %). Detección y mitigación: 100 % antes y después.

**Lo primero que hay que hacer en Windows está en la sección 6.1**: el `cms/app.py` de la carpeta está parcheado y, mientras siga así, `pytest` falla.

---

## 2. Cómo se trabajó

1. Análisis en solo lectura de la carpeta real.
2. Copia del proyecto a un espacio aislado (sin `.git`, sin `.env`: no se usó la clave de Groq ni se gastó cuota).
3. Línea base antes de tocar nada: 981 pruebas rápidas en verde y 1 fallo propio de Linux (`test_borra_cuando_el_handle_se_suelta_tarde`, que depende de cómo Windows retiene un archivo abierto).
4. Cada cambio se hizo en la copia, con sus pruebas, y se volvió a correr todo.
5. Solo al final se copiaron a la carpeta real los 13 archivos verificados, comprobando byte a byte que son los probados.

No se ejecutó nada en la carpeta real: ni `pytest`, ni el arnés, ni git con escritura.

---

## 3. Qué se hizo, cambio por cambio

### 3.1 Intervalos de confianza (`lab/stats.py`, nuevo)

**Problema.** El informe decía «100 % (72 de 72)». Las tres repeticiones de un caso determinista no son tres ensayos independientes: miden estabilidad, no amplían la muestra. Contarlas como 72 sube el límite inferior del intervalo de 85.8 % a 95.0 % sin haber medido nada nuevo.

**Qué hace.**
- `clopper_pearson(k, n)`: intervalo exacto, sin scipy.
- `wilson(k, n)`: referencia.
- `cota_superior_cero(n)`: la «regla del tres» exacta.
- `intervalos_del_ciclo(escenarios)`: agrupa por caso (objetivo × vector); un caso cuenta como acierto solo si acertó en todas sus repeticiones.

**Dónde se ve.** `lab/validation.py` añade la **Tabla 12** al informe y la clave `intervalos` al JSON. Las Tablas 9 a 11 y la matriz de confusión no cambian.

**Cifras para citar** (2 objetivos × 12 vectores):

| Indicador | Casos | Tasa | IC 95 % |
|---|---|---|---|
| Detección | 24 de 24 | 100 % | 85.8 a 100 % |
| Mitigación verificada | 24 de 24 | 100 % | 85.8 a 100 % |
| Falsas alarmas tras el parche | 0 de 24 | 0 % | 0 a 14.2 % |

Con cero falsas alarmas observadas, la tasa real es menor que 11.7 % con 95 % de confianza. Cero observadas no es tasa cero.

**Pruebas:** `tests/test_stats.py` (27). Valores de referencia publicados y la propiedad que define a Clopper-Pearson (la cola en cada límite vale α/2).

### 3.2 Control negativo sobre los vectores del catálogo (`lab/control_validation.py`, nuevo)

**Problema.** El resumen del proyecto presenta el control negativo como la aportación central y los 72 escenarios como la cifra central, pero los 12 vectores del catálogo **no pasaban por el control**: `attacks/verify.py` solo lo usan el fuzzer y el recon. El «0 falsos positivos» de la matriz sale de atacar el objetivo parcheado (fase B). Eso mide que el vector deja de acertar cuando la falla se corrige; no mide si, con la falla presente, el criterio dispara por el ataque o con cualquier cosa.

**Qué hace.** Corre el mismo vector contra el mismo objetivo vulnerable dos veces: con una carga benigna de la misma forma (control) y con la carga del catálogo (ataque). No reimplementa ningún criterio: llama a `VECTORS[key].run` con un atacante que solo cambia de dónde salen las cargas. Veredictos: `ESPECIFICO`, `INESPECIFICO`, `NO_EJERCIDO`.

**Cobertura declarada.** 8 de 12 vectores admiten control por sustitución (`sql`, `rce`, `idor`, `path`, `cmd`, `ssrf`, `ssti`, `redirect`). Los otros 4 quedan en `NO_APLICA` con su motivo:
- `xss_reflected`, `xss_stored`: el criterio es de igualdad literal; con texto llano se cumple siempre.
- `info`, `csrf`: no llevan carga; no hay campo que sustituir.

Para esos cuatro el control sigue siendo la fase B.

**Uso:** `python -m lab.control_validation` (sale con código 1 si algún control dispara). Escribe `reports/control_<fecha>.md` y `.json`.

**Resultado:** 16 mediciones, **16 específicas**, 0 inespecíficas (después de la corrección de 3.5).

**Pruebas:** `tests/test_control_validation.py` (44). Incluye reglas estructurales: todo vector tiene control o motivo; cada control tiene la forma que su vector desempaqueta; ningún control es una carga del catálogo ni lleva metacaracteres.

### 3.3 Batería de flujos funcionales (`lab/functional.py`, nuevo)

**Problema.** «Preservación funcional 100 % (5 de 5 endpoints)» son cinco GET y su código de estado. El propio comentario del arnés lo acota: no es una batería de flujos. Un login que responde 200 y ya no deja entrar pasa esa comprobación.

**Qué hace.** 15 flujos que hace un usuario legítimo, comprobando el efecto y no el código: el administrador entra, una clave equivocada no entra, un comentario con `< > &` y apóstrofo se lee igual que se escribió, un `.txt` se sube y se descarga idéntico, el formulario de nueva página funciona enviado como lo envía un navegador. Cada flujo está emparejado con el parche que podría romperlo.

Se corre sobre el objetivo vulnerable y sobre el parcheado. Se reporta la **regresión**: lo que funcionaba antes y dejó de funcionar después. Lo que ya fallaba antes no se le atribuye al parche.

**Dónde se ve.** **Tabla 13** del informe y clave `flujos` del JSON. Es un indicador aparte: `preservacion_funcional` sigue midiendo lo mismo que medía. `--sin-flujos` deja el informe como era.

**Cobertura declarada.** 10 de 12 parches tienen contraprueba. `ssrf` y `path` están en `SIN_FLUJO` con su motivo.

**Resultado:** CMS 15 de 15 conservados; tienda 14 de 14 (el flujo `login-apostrofo` ya devolvía 500 en la tienda vulnerable, y el parche lo arregla).

**Pruebas:** `tests/test_functional.py` (21) y `tests/test_functional_e2e.py` (18). Las segundas levantan en un hilo una aplicación mínima bien hecha (`tests/fixtures/flujos_target.py`) y 14 variantes que rompen una función cada una; se exige que cada rotura tumbe su flujo y nada fuera del arrastre declarado. Tardan menos de 3 s.

### 3.4 Evidencia delimitada en el prompt (`ai_patcher/llm_analyzer.py`)

**Problema.** `response_snippet` es texto que devolvió el objetivo y entraba al prompt tal cual. Contra los dos objetivos del paquete no importa; con un host autorizado, ese texto es de un tercero y puede traer instrucciones.

**Qué hace.** `_dato_no_confiable()` envuelve la carga y la evidencia entre delimitadores, quita caracteres de control, impide que el contenido cierre su bloque y recorta a 600 caracteres. El prompt añade un párrafo que dice que lo delimitado es dato y no orden. El resto del prompt no cambia.

**Límite.** Esto reduce la superficie, no la elimina. La garantía sigue fuera del modelo: guardas de `apply_patch` y re-ataque. **No se midió con el modelo**: hay que confirmar que la tasa de parches válidos no empeora (sección 6.3).

**Pruebas:** `tests/test_prompt_no_confiable.py` (11).

### 3.5 Hallazgo del control negativo: marcador de IDOR

El primer control que se corrió disparó en `cms/idor`. Causa: `"Página Privada"` estaba en `INDICATORS` y es también la etiqueta de una casilla en `cms/templates/admin/page_form.html`, así que aparecía al abrir cualquier página.

El vector acertaba igual (la página privada trae además `API_KEY`, `DB_PASSWORD`, `admin-notes`). Lo que estaba mal era el impacto: `exploit.idor_impact` cuenta los ids cuyo cuerpo trae algún marcador.

| | Antes | Después |
|---|---|---|
| `ids_accesibles` en el CMS | [1, 2, 3] | [3] |
| Texto del informe | «se alcanzan 3 recursos privados» | 1, que es el único privado |
| Detección | sí | sí |

**Cambio:** se quitó ese marcador de `attacks/vectors/idor.py`. Se conserva `"Pagina Privada"` sin tilde, que es el título real de la página privada de la tienda y no aparece en ninguna plantilla.

**Prueba que lo fija:** ningún marcador de IDOR puede ser texto fijo de una plantilla de los objetivos. Comprobado por mutación: con el marcador antiguo, falla.

Este criterio se hace más estricto, no más laxo. Encaja con la lista de errores propios: es un falso positivo que el arnés no veía y que encontró el propio método del proyecto.

### 3.6 Hallazgo de los flujos: el fix de SSTI del CMS rompía el saludo

`lab/fixes/ssti.py` separaba las llaves **antes** de sustituir el marcador `{{ name }}`, así que la sustitución ya no lo encontraba. Con el parche puesto, `/preview?name=Ana` mostraba `Hola { { name } }` en vez de `Hola Ana`. El vector quedaba cerrado y los cinco endpoints respondían 200.

**Cambio:** se invirtió el orden de las dos sustituciones. Nada se evalúa como Jinja2 ni antes ni después; el fix de la tienda ya lo hacía bien.

**Verificado:** con el fix corregido, `ssti` sigue cerrado en los dos objetivos (0 de 12 explotables tras el parche) y la regresión desaparece. Comprobado por mutación: con el orden antiguo, la prueba falla.

### 3.7 Un tropiezo propio, y cómo se detectó

La primera versión de la batería hacía `POST /lab/reset` antes de correr los flujos. Eso rompió `test_sin_limpiar_entre_fases_la_medicion_miente`: el reset se llevaba el comentario en crudo que la fase A deja en la base, que es el residuo cuya supervivencia demuestra por qué hace falta `_clean_state`. El arnés normal daba las mismas cifras, pero la batería tapaba un fallo de limpieza.

Se quitó el reset. Los flujos solo añaden datos legítimos. Queda documentado en el docstring de `_medir_flujos`.

---

## 4. Archivos

**Nuevos (9):**
```
cybersec_cms_lab/lab/stats.py
cybersec_cms_lab/lab/functional.py
cybersec_cms_lab/lab/control_validation.py
cybersec_cms_lab/tests/test_stats.py
cybersec_cms_lab/tests/test_functional.py
cybersec_cms_lab/tests/test_functional_e2e.py
cybersec_cms_lab/tests/test_control_validation.py
cybersec_cms_lab/tests/test_prompt_no_confiable.py
cybersec_cms_lab/tests/fixtures/flujos_target.py
```

**Modificados (4), todos estaban limpios en git:**
```
cybersec_cms_lab/lab/validation.py          Tablas 12 y 13, --sin-flujos, campos nuevos al final
cybersec_cms_lab/lab/fixes/ssti.py          orden de las dos sustituciones
cybersec_cms_lab/attacks/vectors/idor.py    un marcador menos
cybersec_cms_lab/ai_patcher/llm_analyzer.py _dato_no_confiable y dos líneas del prompt
```

Se conservó el fin de línea de cada archivo (CRLF o LF). El diff completo está en `cambios.diff`, junto a este reporte.

**En esta carpeta además:** `evidencia_linux/` con el informe de validación de 3 repeticiones y el del control negativo, tal como salieron en el entorno Linux.

**Para deshacer todo:**
```
git checkout -- cybersec_cms_lab/lab/validation.py cybersec_cms_lab/lab/fixes/ssti.py cybersec_cms_lab/attacks/vectors/idor.py cybersec_cms_lab/ai_patcher/llm_analyzer.py
```
y borrar los 9 archivos nuevos y la carpeta `docs/mejoras_2026-11-12/`.

---

## 5. Verificación

| Comprobación | Antes | Después |
|---|---|---|
| Pruebas rápidas | 981 en verde, 1 fallo (propio de Linux) | 1 102 en verde, el mismo fallo |
| Ruff | limpio | limpio |
| Bandit (severidad alta) | limpio | limpio |
| Mypy (informativo) | 75 errores | 75 errores |
| Cobertura | — | 67.26 % (compuerta 58 %) |
| `lab.validation --reps 3`: detección / mitigación / funcional | 100 / 100 / 100 % | 100 / 100 / 100 % |
| `lab.domain_validation` | — | TP 48 · FP 0 · FN 0 · TN 506 |
| `lab.control_validation` | no existía | 16 de 16 específicos |
| E2E `test_e2e`, `test_e2e_patch_closes`, `test_e2e_kirby_patch_closes`, `test_estado_entre_fases` | en verde | en verde (8 pruebas) |

**Lo que no se pudo verificar en ese entorno:**

- **Windows.** Nada se corrió en Windows. Las pruebas nuevas no usan nada propio de una plataforma, pero no está comprobado.
- **Fase TLS del recon.** `lab.recon_validation` y `test_e2e_recon_fp` dan «target inalcanzable» por HTTPS en ese entorno, antes y después de los cambios. No se tocó el recon.
- **E2E en cadena.** Los archivos e2e pasan uno por uno; lanzados juntos se cuelgan al cerrar procesos en ese entorno (no reaprovecha procesos huérfanos). `test_e2e_reset_cycle`, `test_kirby_register` y `test_metrics_e2e` no llegaron a correr ahí.
- **El camino de la IA.** Sin clave, todo el análisis salió del catálogo.

---

## 6. Qué falta, en orden

### 6.1 Antes que nada: restaurar el CMS

`cybersec_cms_lab/cms/app.py` tiene aplicado el fix de SQL (quedó así el 10 de noviembre, probablemente de la sesión de capturas). Con el objetivo parcheado fallan `test_catalog`, `test_snapshots` y otras 15 pruebas. No lo toqué porque es estado de Vale.

```
cd cybersec_cms_lab
python -c "from lab import snapshots; snapshots.restore('cms')"
```
o el botón de restablecer del tablero. Después:

```
pytest
pytest -m slow --no-cov
```

### 6.2 Volver a medir en Windows y guardar los crudos

```
python -m lab.validation --reps 3
python -m lab.validation --reps 3 --full
python -m lab.control_validation
python -m lab.recon_validation
python -m lab.domain_validation
```

No encontré en el proyecto ningún `validacion_*.json` de la medición del 2 y 5 de noviembre. Copien los que salgan ahora a una carpeta versionada (por ejemplo `docs/evidencia/`): un juez puede pedir el archivo.

Si en Windows aparece una regresión en la Tabla 13 que aquí no salió, es un dato real, no un fallo de la batería: revisen el flujo que nombra.

### 6.3 Medir el camino de la IA con el prompt nuevo

Antes de presentar, una corrida con clave para confirmar que el modelo sigue devolviendo JSON válido y que la proporción IA / catálogo no empeora respecto a «entre 3 y 7 de 12 no pasan las guardas». Si empeora, el cambio del prompt se revierte solo con `git checkout` de `llm_analyzer.py` (y se borra `test_prompt_no_confiable.py`).

Pendiente aparte, no hecho: una tabla propia del camino de la IA con N corridas por vulnerabilidad, tasa de éxito con intervalo y causas de fallo. Hoy la cifra es una nota, sin número de corridas.

### 6.4 Resguardar el repositorio

No hice ningún commit. El repositorio no tiene remoto, la rama `mejoras/blindaje-fp-y-dispersion` lleva 72 commits sin fusionar a `master`, hay cambios sin confirmar y todo vive dentro de OneDrive.

1. Revisar y confirmar los cambios pendientes (incluidos los de este reporte).
2. Fusionar a `master`.
3. Crear un remoto privado y subir. Sin remoto, el `ci.yml` no se ha ejecutado nunca desde esta copia.

Mensaje sugerido para el commit de estas mejoras:
```
Intervalos por caso, control negativo del catalogo y flujos funcionales

- lab/stats.py: Clopper-Pearson por caso independiente (Tabla 12)
- lab/control_validation.py: control benigno sobre 8 de 12 vectores
- lab/functional.py: 15 flujos antes/despues del parche (Tabla 13)
- idor: "Página Privada" era etiqueta de plantilla; impacto 3 -> 1
- fixes/ssti (cms): el saludo por defecto se rompia tras el parche
- llm_analyzer: la evidencia del objetivo entra delimitada al prompt
```

### 6.5 Actualizar `CLAUDE.md`, README y CHANGELOG

No los edité. Bloque propuesto para la sección «Tests» de `CLAUDE.md`:

```
python -m lab.control_validation    # control negativo de los 12 vectores
                                    # (8 con control, 4 declarados); sale
                                    # con 1 si algun control dispara
python -m lab.validation --sin-flujos   # sin la Tabla 13
```

Y tres reglas nuevas para «Cómo no ayudar» o «Criterios de éxito»:

- Un marcador de `INDICATORS` solo vale si sale de los datos, nunca de una plantilla (`test_control_validation.py`).
- La batería de flujos no borra estado: una medición añadida no puede cambiar lo que las demás observan (`_medir_flujos`).
- Al añadir un vector al catálogo hay que clasificarlo en `CONTROLES` o `NO_APLICA`, y su fix en `FLUJOS` o `SIN_FLUJO`. Hay pruebas estructurales que lo exigen.

### 6.6 Textos que conviene corregir

No edité documentos de entrega. Varios ya están subidos; decidan cuáles se pueden cambiar todavía.

| Frase actual | Dónde | Problema | Propuesta |
|---|---|---|---|
| «ninguna publica su propia tasa de error» | `docs/fecijal/defensa.md:170`, `ANEXO2_protocolo.md:287`, `ANEXO2_LIMPIO.md:278`, `ANEXO2_plan_investigacion.md:95`, `ANEXO2_protocolo_corregido.md:59`, `PLATAFORMA_secciones_2_10.md:189`, `entrega/plataforma/03_meta_de_ingenieria.txt:1`, y los guiones y cuestionarios | Absoluta y refutable: existen bancos públicos con tasa de detección y de falsos positivos por escáner (OWASP Benchmark; el fork de ZeroPath del benchmark de XBOW) | «las herramientas de uso común no reportan su tasa de error sobre el objetivo que se audita; calcularla exige verdad conocida» |
| «ninguna vuelve a atacar para comprobar que la corrección sirvió» | `docs/fecijal/entrega/HOJA_TRABAJO_metodo_cientifico.md:15`, `entrega/llenar_hoja_taller.py:41` | Falso: NodeZero de Horizon3 (que el propio proyecto cita) tiene «1-Click Verify» | «ninguna herramienta gratuita y local al alcance de una MIPYME cierra el ciclo» |
| «sin servidor, sin cuentas» | `docs/hackathon/BRIEF_PARA_EL_MODELO.md:99`, `docs/fecijal/entrega/plataforma/04_justificacion.txt:19` | El análisis con IA usa una cuenta de Groq y envía el bloque de código | «la detección y la verificación corren enteras en el equipo; el análisis con IA es opcional y usa una cuenta gratuita de un tercero» |
| «corrige con inteligencia artificial» | `docs/fecijal/triptico/contenido.py:85`, pitch | Las cifras se midieron con el catálogo; entre 3 y 7 de 12 parches de la IA no pasan las guardas | «propone el parche con IA y, si no pasa las validaciones, aplica el del catálogo» |
| «100 % (72 de 72)» | brief 4.3 y derivados | Las repeticiones no son ensayos independientes | «24 de 24 casos, en 3 repeticiones cada uno (IC 95 %: 85.8 a 100 %)» |
| «0 falsos positivos» | varios | Convive con 9 que quedan en otros módulos (3 en subdominios, 6 en auditoría genérica) | «0 de 24 tras el parche (menos de 11.7 % con 95 % de confianza); en los módulos genéricos quedan 9 declarados» |
| «Preservación funcional 100 % (5 de 5 endpoints)» | `BRIEF_PARA_EL_MODELO.md:236` | Es disponibilidad | añadir «y 15 de 15 flujos funcionales conservados en el CMS, 14 de 14 en la tienda» una vez medido en Windows |
| «73 registros … en 16 días» | `BRIEF_PARA_EL_MODELO.md:267`, `entrega/GUIA_BITACORA.md:13`, `entrega/plataforma/LEEME.txt:84` | Hoy son 85 commits en 17 días | actualizar tras el commit de estas mejoras |
| «982 pruebas», «30 283 líneas, 170 módulos» | brief y derivados | Cambian con estas mejoras | recontar tras el commit |

**Cómo contar ahora el control negativo, en una frase:**

> Todo hallazgo de los módulos genéricos se repite con un valor inofensivo en el mismo campo. Lo mismo se hizo con los vectores del catálogo que lo admiten —8 de 12, 16 mediciones sobre los dos objetivos—: los 16 disparan con el ataque y callan con el control. En los otros 4 la sustitución no aplica y se declara por qué. Ese control encontró un falso positivo más en un criterio propio, que ya está corregido y fijado con una prueba.

### 6.7 El entregable técnico del hackathon

`docs/hackathon/entregables/ET/IACYBERSECURITY_codigo_fuente.zip` es anterior a estos cambios. Si quieren que el código entregado el 15 incluya las mejoras, hay que regenerarlo **después** de 6.1 y 6.2. Si no hay tiempo de medir en Windows, es legítimo entregar el zip actual y presentar estas mejoras como trabajo posterior.

### 6.8 Mejoras que siguen pendientes

Por valor para la defensa:

1. **Banco externo con verdad conocida.** OWASP Benchmark tiene versión para Python (v0.1): una aplicación con casos verdaderos y casos trampa, y su archivo de resultados esperados. Da una sensibilidad y una tasa de falsos positivos sobre código ajeno, que hoy no existe (en PyGoat el recall está sin medir).
2. **Línea base.** Correr ZAP o nuclei contra los dos objetivos y el objetivo de control, para que «las otras mezclan» sea un dato.
3. **Prueba con usuarios.** Los instrumentos están diseñados (`ANEXO_E1`, `ANEXO_E2`); falta aplicarlos. Cinco personas bastan para un piloto.
4. **Hackathon.** El análisis de viabilidad (criterio 5) y un dato propio de Tonalá. Un barrido pasivo de DNS público (SPF, DKIM, DMARC) de dominios de negocios del municipio, reportado en agregado, usaría un módulo que ya está medido.
5. **Canarios.** Prueba positiva con tokens únicos plantados en los objetivos.
6. **Menores.** `requirements-lock.txt` es de mayo y `requirements.txt` cambió en octubre; hay archivos ajenos versionados en la raíz (`horario.html`, `run_horario.py`, `horario_clases.sql`, `kirby_2.html`).

### 6.9 Skills de GitHub

Vale pidió buscar skills que ayuden. La que encaja es **`trailofbits/skills`**, un catálogo de skills de seguridad para Claude Code (revisión diferencial de cambios, análisis estático, verificación de correcciones). Se añade con `/plugin marketplace add trailofbits/skills`. Trail of Bits mantiene además `trailofbits/skills-curated`, con skills revisadas.

No instalé nada: una skill de terceros son instrucciones y código que se ejecutan en la máquina de Vale, y esa decisión es suya. Para este proyecto la más útil sería la de revisión diferencial, aplicada al diff de la rama antes de fusionar.

---

## 7. Lo que no se tocó

- `tienda_kirby/` (regla dura del proyecto).
- `cms/app.py` y su estado parcheado.
- Git: ningún commit, ninguna fusión.
- `CLAUDE.md`, `README.md`, `CHANGELOG.md`.
- Documentos de FECIJAL y del hackathon.
- Ningún criterio de éxito se relajó. El único que cambió (IDOR) quedó más estricto.
