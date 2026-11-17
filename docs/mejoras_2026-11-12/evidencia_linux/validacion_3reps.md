# Validacion del CyberSec CMS Lab

Generado: 2026-11-13T00:47:59  ·  Repeticiones por escenario: **3**  ·  Targets: cms, kirby

Metodologia: por cada target y repeticion se levanta una copia del objetivo en estado vulnerable y se lanzan los 12 vectores (fase A, positivos); despues se aplican los 12 parches del catalogo, se relanza exactamente el mismo conjunto de vectores (fase B, negativos) y se comprueba que el objetivo sigue sirviendo sus endpoints legitimos.

## Tabla 9. Matriz de resultados por escenario

| Target | ID | Escenario | OWASP | Explotable antes | Parche aplicado | Mitigado despues | Ataque (ms) | Verificacion (ms) |
|---|---|---|---|---|---|---|---|---|
| cms | sql | SQL Injection - Login Bypass | A03:2021 - Injection | Si | Si | Si | 631 | 35 |
| cms | xss_stored | XSS Almacenado | A03:2021 - Injection | Si | Si | Si | 116 | 277 |
| cms | xss_reflected | XSS Reflejado | A03:2021 - Injection | Si | Si | Si | 14 | 106 |
| cms | rce | File Upload RCE | A05:2021 - Security Misconfiguration | Si | Si | Si | 64 | 115 |
| cms | idor | IDOR - Acceso no autorizado | A01:2021 - Broken Access Control | Si | Si | Si | 21 | 23 |
| cms | path | Path Traversal | A01:2021 - Broken Access Control | Si | Si | Si | 78 | 130 |
| cms | cmd | Command Injection | A03:2021 - Injection | Si | Si | Si | 92 | 36 |
| cms | info | Information Disclosure | A01:2021 - Broken Access Control | Si | Si | Si | 31 | 8 |
| cms | ssrf | SSRF | A10:2021 - Server-Side Request Forgery | Si | Si | Si | 20 | 34 |
| cms | ssti | SSTI | A03:2021 - Injection | Si | Si | Si | 11 | 32 |
| cms | redirect | Open Redirect | A01:2021 - Broken Access Control | Si | Si | Si | 7 | 28 |
| cms | csrf | CSRF | A01:2021 - Broken Access Control | Si | Si | Si | 50 | 24 |
| kirby | sql | SQL Injection - Login Bypass | A03:2021 - Injection | Si | Si | Si | 281 | 27 |
| kirby | xss_stored | XSS Almacenado | A03:2021 - Injection | Si | Si | Si | 57 | 148 |
| kirby | xss_reflected | XSS Reflejado | A03:2021 - Injection | Si | Si | Si | 20 | 63 |
| kirby | rce | File Upload RCE | A05:2021 - Security Misconfiguration | Si | Si | Si | 33 | 30 |
| kirby | idor | IDOR - Acceso no autorizado | A01:2021 - Broken Access Control | Si | Si | Si | 12 | 25 |
| kirby | path | Path Traversal | A01:2021 - Broken Access Control | Si | Si | Si | 23 | 80 |
| kirby | cmd | Command Injection | A03:2021 - Injection | Si | Si | Si | 76 | 39 |
| kirby | info | Information Disclosure | A01:2021 - Broken Access Control | Si | Si | Si | 13 | 6 |
| kirby | ssrf | SSRF | A10:2021 - Server-Side Request Forgery | Si | Si | Si | 25 | 38 |
| kirby | ssti | SSTI | A03:2021 - Injection | Si | Si | Si | 25 | 39 |
| kirby | redirect | Open Redirect | A01:2021 - Broken Access Control | Si | Si | Si | 6 | 24 |
| kirby | csrf | CSRF | A01:2021 - Broken Access Control | Si | Si | Si | 32 | 14 |

Nota. "Parcial (n/N)" indica que el resultado no fue igual en todas las repeticiones.

## Tabla 10. Indicadores globales

| Indicador | Meta | Resultado |
|---|---|---|
| Tasa de deteccion de vulnerabilidades | >= 80 % | **100.0 %** (72 de 72) |
| Tasa de mitigacion tras aplicar el parche | >= 80 % | **100.0 %** (72 de 72) |
| Preservacion funcional del objetivo | 100 % | **100.0 %** |
| Parches provenientes del modelo | -- | 0.0 % |
| Parches del catalogo de respaldo | minimizar | 100.0 % |
| Tiempo medio de ataque (deteccion) | < 5 s | **0.07 s** (max 0.65 s) |
| Tiempo medio de verificacion del cierre | -- | **0.06 s** (max 0.34 s) |
| Tiempo medio de analisis | < 20 s | **0.00 s** (max 0.00 s) — sin clave de API: el analisis se resolvio integramente con el catalogo local |

Nota sobre los tiempos. El ataque termina en cuanto un payload confirma la vulnerabilidad; la verificacion posterior debe agotar todos los payloads del vector para poder afirmar que ninguno funciona. Por eso se reportan por separado: probar un negativo cuesta mas que encontrar un positivo, y el umbral de cinco segundos del RNF-05 aplica a la deteccion.

## Tabla 11. Dispersion entre corridas

Cada indicador recalculado por corrida individual (target x repeticion) y resumido con su desviacion tipica muestral, su rango y su coeficiente de variacion. La media de la Tabla 10 dice cuanto; esta tabla dice si ese cuanto se repite.

| Indicador | n | Media | Desv. tipica | Min | Max | CV |
|---|---:|---:|---:|---:|---:|---:|
| tasa_deteccion | 6 | 100.00 % | 0.00 % | 100.00 % | 100.00 % | 0.00 % |
| tasa_aplicacion_parche | 6 | 100.00 % | 0.00 % | 100.00 % | 100.00 % | 0.00 % |
| tasa_mitigacion | 6 | 100.00 % | 0.00 % | 100.00 % | 100.00 % | 0.00 % |
| preservacion_funcional | 6 | 100.00 % | 0.00 % | 100.00 % | 100.00 % | 0.00 % |
| ms_ataque_medio | 6 | 72.37 ms | 24.33 ms | 48.90 ms | 97.70 ms | 33.62 % |
| ms_verificacion_medio | 6 | 57.50 ms | 15.61 ms | 43.90 ms | 80.60 ms | 27.14 % |

## Matriz de confusion del detector

Ground-truth: los escenarios en estado vulnerable son los positivos; los mismos, ya parcheados, son los negativos.

```
                      | Realmente vuln | Realmente sano |
  detecta  (hit)      |   TP = 72      |   FP = 0       |
  no detecta (miss)   |   FN = 0       |   TN = 72      |
```

| Metrica | Valor |
|---|---|
| Precision | 1.000 |
| Recall (sensibilidad) | 1.000 |
| F1-score | 1.000 |
| Accuracy | 1.000 |

## Tabla 12. Intervalos de confianza por caso independiente

Las tablas anteriores cuentan escenarios (objetivo x vector x repeticion). Repetir un caso determinista no aporta ensayos independientes: mide estabilidad, no amplia la muestra. Aqui la unidad es el caso (objetivo x vector) y un caso solo cuenta como acierto si acerto en todas sus repeticiones. Intervalo exacto de Clopper-Pearson.

| Indicador | Casos | Tasa | IC 95 % |
|---|---|---|---|
| Deteccion | 24 de 24 | 100.0 % | 85.8 a 100.0 % |
| Mitigacion verificada | 24 de 24 | 100.0 % | 85.8 a 100.0 % |
| Falsas alarmas tras el parche | 0 de 24 | 0.0 % | 0.0 a 14.2 % |

Con cero falsas alarmas observadas, la tasa real es menor que **11.7 %** con 95 % de confianza (cota unilateral exacta). Cero observadas no es tasa cero.

## Tabla 13. Flujos funcionales antes y despues del parche

La preservacion funcional de la Tabla 10 es disponibilidad: cinco endpoints y su codigo de estado. Esta tabla mide otra cosa: flujos que hace un usuario legitimo, comprobando el efecto y no el codigo. Cada flujo se corre sobre el objetivo vulnerable y sobre el parcheado; una REGRESION es un flujo que funcionaba antes del parche y dejo de funcionar despues. Lo que ya fallaba antes no se le atribuye al parche.

| Target | Flujos | Funcionaban antes | Conservados tras el parche | Regresiones |
|---|---|---|---|---|
| cms | 15 | 15 | **15 de 15** | ninguna |
| kirby | 15 | 14 | **14 de 14** | ninguna |

- kirby: `login-apostrofo` ya fallaba en el objetivo vulnerable; no es atribuible al parche.

| Flujo | Que comprueba | Parche que podria romperlo |
|---|---|---|
| inicio | La pagina de inicio carga. | -- |
| login-valido | El administrador entra con sus credenciales. | sql |
| login-rechaza | Una clave equivocada no abre el panel. | sql |
| login-apostrofo | Un nombre con apostrofo recibe un rechazo normal, no un error. | sql |
| busqueda | Buscar un texto con apostrofo y & responde. | xss_reflected |
| comentario | Un comentario se publica y aparece en la pagina. | xss_stored |
| comentario-signos | Un comentario con < > & y apostrofo se lee igual que se escribio. | xss_stored |
| ping-ip | La herramienta de ping acepta una direccion IP. | cmd |
| vista-previa | La vista previa muestra un texto llano. | ssti |
| vista-previa-nombre | La plantilla por defecto saluda con el nombre recibido. | ssti |
| redireccion-interna | Una redireccion a una ruta del propio sitio sigue funcionando. | redirect |
| api-usuarios | Con sesion de administrador, la API lista los usuarios. | info |
| admin-edita | El administrador abre el editor de una pagina. | idor |
| admin-crea | El administrador crea una pagina enviando el formulario. | csrf |
| sube-descarga | Un .txt se sube y se descarga identico. | rce |
