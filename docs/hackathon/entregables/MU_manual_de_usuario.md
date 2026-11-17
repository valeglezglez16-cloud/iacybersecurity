# Manual de usuario

IACYBERSECURITY — cómo se usa y qué no hace
{: .sub}

Hackathon Jalisco Internacional 2026 · Reto 03, Industria 4.0 · Entregable **MU**
{: .meta}

## 1. Qué es esto

Una herramienta que revisa la seguridad de una aplicación web **cerrando el
ciclo completo**: la ataca, descarta sus propias falsas alarmas, propone la
corrección y **vuelve a atacar** para comprobar que la falla quedó cerrada y que
la página sigue funcionando.

Corre entera en la computadora de quien la usa. **No hay servidor, no hay
cuenta, no salen datos del equipo y no necesita privilegios de administrador.**

> **Lo primero, porque importa más que cualquier instrucción de uso.** La
> herramienta solo ataca objetivos locales. Apuntarla a un sitio que no es suyo,
> sin autorización escrita de quien lo opera, es un delito en México (Código
> Penal Federal, artículos 211 bis 1 y siguientes). El programa lo impide por
> diseño, y los módulos que sí pueden salir a internet exigen que quien los
> invoca declare tener permiso.

## 2. Qué necesita antes de empezar

| | |
|---|---|
| Sistema | Windows 10 u 11, o GNU/Linux |
| Python | 3.11 o superior |
| Espacio | Unos 500 MB |
| Internet | **Opcional.** Sin conexión funciona todo salvo la explicación en lenguaje natural, que entonces sale de un catálogo local |
| Permisos | **Ninguno especial.** No hace falta ser administrador |

Una clave de API de Groq es opcional y gratuita. Sin ella el sistema sigue
funcionando: las explicaciones y los parches salen del catálogo local en vez del
modelo de lenguaje, y el informe dice de dónde salió cada uno.

## 3. Instalación

```bash
git clone <url-del-repositorio>
cd cybersec_cms_lab
python -m venv .venv
.venv\Scripts\activate          # en Windows
source .venv/bin/activate        # en GNU/Linux
pip install -r requirements.txt
```

Si va a usar la inteligencia artificial, copie `.env.example` a `.env` y escriba
ahí su clave:

```
GROQ_API_KEY=su_clave_aqui
```

También puede pegarla en la barra lateral del tablero. La clave **nunca se
escribe en pantalla ni en los registros**: solo se muestran el prefijo y los
últimos cuatro caracteres.

## 4. Arranque

```bash
cd cybersec_cms_lab
python start.py
```

Eso levanta tres cosas y abre el navegador:

| Qué | Dónde |
|---|---|
| CMS de prueba (objetivo vulnerable) | `http://127.0.0.1:5000` |
| Tienda en línea de prueba (segundo objetivo) | `http://127.0.0.1:8000` |
| **Tablero de control** | `http://127.0.0.1:8501` |

Otras formas de arrancarlo:

| Orden | Qué hace |
|---|---|
| `python start.py --check` | Comprueba que los puertos estén libres y no levanta nada |
| `python start.py --demo` | Solo corre los ataques, sin tablero |
| `python start.py --self-test` | Prueba de humo del proyecto entero |
| `python start.py --no-kirby` | Sin la tienda, solo el CMS |
| `python start.py --no-browser` | No abre el navegador |
| `python start.py --clean` | Borra los datos de prueba y el historial |

`Ctrl+C` en la terminal apaga las tres cosas de forma limpia.

## 5. El tablero

Arriba hay cuatro secciones. Dentro de cada una, pestañas.

| Sección | Para qué |
|---|---|
| **Operación** | Donde se trabaja: Pipeline · Guiado · Ataques · Análisis IA · Parches |
| **Análisis** | Qué salió: Validación · Reporte · Postura · Comparar · Historial |
| **Pentest** | Herramientas sueltas: Recon externo · Avanzado · Playbook |
| **Config** | Ajustes finos |

Si va con prisa, **Operación → Pipeline** hace el ciclo completo con un botón.
Las otras pestañas de Operación son ese mismo ciclo, paso a paso, para poder
mirar cada etapa.

## 6. El ciclo completo, paso a paso {: .pb}

Esta es la ruta de la demostración. Toma unos cinco minutos.

### Paso 1 · Elegir el objetivo

En la barra lateral, escoja el CMS (`127.0.0.1:5000`) o la tienda
(`127.0.0.1:8000`).

> **No escriba `localhost`.** En Windows se resuelve primero como IPv6 y cada
> petición espera unos dos segundos a que ese intento caduque. Medido: 2.03
> segundos por petición contra 0.01. El programa lo corrige solo, pero conviene
> saberlo.

### Paso 2 · Atacar

**Operación → Ataques → «Ejecutar todos»**

Lanza las doce pruebas del catálogo, todas del OWASP Top 10: inyección SQL, XSS
reflejado y almacenado, ejecución remota por carga de archivos, referencia
directa insegura a objetos, recorrido de rutas, inyección de comandos,
divulgación de información, falsificación de petición del lado del servidor,
inyección de plantillas, redirección abierta y falsificación de petición entre
sitios.

**Son ataques reales**, no una simulación: peticiones HTTP de verdad contra la
aplicación de prueba. Cada hallazgo trae la carga útil que se envió y la
respuesta que volvió.

### Paso 3 · Corroborar

Esto ocurre solo, pero es lo que distingue a la herramienta, así que conviene
mirarlo.

Cada hallazgo se repite **con un valor inofensivo en el mismo campo**. Si el
criterio también se activa sin ataque, el hallazgo se descarta: no medía lo que
decía medir. En el informe esos aparecen como **refutados**, y se dejan a la
vista para que se vea qué se descartó y por qué.

### Paso 4 · Analizar

**Operación → Análisis IA → «Analizar»**

Por cada vulnerabilidad confirmada, el modelo devuelve una explicación en
español, la categoría OWASP, la puntuación CVSS y un parche propuesto.

Si no hay clave, no hay red, o la red responde pero no llega al destino, el
sistema **no se queda esperando**: lo detecta, usa el catálogo local y escribe en
el informe por qué. Un análisis completo sin red tarda unos 8 segundos.

### Paso 5 · Parchear

**Operación → Parches → «Aplicar»**

Antes de escribir nada, el sistema **guarda una copia del archivo original**. Un
parche no se aplica si: sale de la carpeta del proyecto, no compila, pierde una
firma de función del bloque que reemplaza, el respaldo releído no coincide con
el original, o el archivo completo resultante no compila.

El informe dice de cada parche si lo escribió la IA o el catálogo local.

### Paso 6 · Verificar

**Operación → Parches → «Verificar»**

Se limpian los datos de prueba, se vuelve a atacar y se ejecuta una batería de
cinco puntos que comprueba que la aplicación sigue respondiendo.

> **Por qué se limpian los datos antes.** El parche de XSS almacenado sanea lo
> que *entra*; no borra lo que ya estaba guardado. Si no se limpia, el
> comentario que guardó el ataque se sigue sirviendo y el sistema reporta
> «sigue abierta» cuando en realidad está cerrada. Es una medición sobre estado
> sucio, y darla por buena es peor que no tenerla.

## 7. Cómo leer los resultados

| Veredicto | Qué significa |
|---|---|
| **Confirmado** | Se reprodujo varias veces y su control negativo no se activó |
| **Probable** | Se reprodujo, pero no con la consistencia suficiente |
| **Refutado** | El control negativo también se activó: el criterio medía otra cosa |
| **No concluyente** | No se pudo medir. **No es lo mismo que descartado** |

Solo *confirmado* y *probable* entran al informe.

En **Análisis → Postura** aparece una calificación de 0 a 100 del estado del
objetivo, y en **Análisis → Comparar**, el antes y el después.

**Análisis → Validación** corre el arnés de medición completo y devuelve la
matriz de confusión: aciertos, falsos positivos, falsos negativos y aciertos
negativos.

## 8. Lo que esta herramienta NO hace {: .pb}

Esta sección es obligatoria y es la más honesta del manual.

**No ejecuta JavaScript.** El recorrido sigue enlaces `<a href>`. Lo que solo es
accesible navegando con JavaScript queda sin auditar.

**No inicia sesión por sí misma.** Si la aplicación tiene login, hay que
pasarle una sesión ya autenticada. Medido contra una aplicación ajena: sin
sesión gastó 11 001 peticiones para auditar **una sola página**, la del login.

**No sustituye una auditoría profesional.** Cubre doce clases de
vulnerabilidad. Un escáner comercial cubre cientos.

**No mide su propia sensibilidad frente a código ajeno.** Sobre OWASP PyGoat
reportó 2 hallazgos corroborados y 0 falsos, pero la aplicación expone más
laboratorios de los que se encontraron. **No se puede decir «2 de 2».**

**No garantiza que un parche sea correcto, solo que es seguro de aplicar.** Las
validaciones comprueban sintaxis, no eficacia. Por eso existe el paso 6.

**No aplica parches en un sitio que usted no controla.** Necesita acceso al
código. Para una MIPYME cuyo sitio lo mantiene un tercero, el sistema **detecta
y explica**; el parche lo aplica quien mantiene el sitio.

**El camino de la IA no es determinista.** Entre 3 y 7 de los 12 parches que
propone el modelo no pasan las validaciones, según la corrida. Por eso existe el
catálogo local, y por eso las cifras publicadas se miden con el catálogo.

## 9. Si algo sale mal

| Síntoma | Qué pasa |
|---|---|
| «Puerto ocupado» al arrancar | Ya hay algo en 5000, 8000 u 8501. `python start.py --check` lo dice |
| Todo va lentísimo | Está usando `localhost` en vez de `127.0.0.1` |
| Las explicaciones salen del catálogo | No hay clave, no hay red, o la red no llega. El informe dice cuál |
| El análisis tarda muchísimo | Red que acepta la petición y no la entrega. El sistema corta a los 8 segundos y sigue con el catálogo |
| La aplicación de prueba se cayó | **Reiniciar laboratorio** en el tablero, o `python start.py --clean` |
| Un parche dejó algo roto | El respaldo está guardado. «Restaurar» repone el código original |

## 10. Para terminar

`Ctrl+C` en la terminal apaga las tres cosas.

Para dejarlo como estaba: `python start.py --clean`. Borra los archivos subidos
durante las pruebas, la base de datos del CMS y el historial del laboratorio.
**No borra el código ni los respaldos de los parches.**
