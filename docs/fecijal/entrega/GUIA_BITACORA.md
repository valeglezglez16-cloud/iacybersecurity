# Guía para la bitácora

Qué copiar a mano en el cuaderno, sesión por sesión
{: .sub}

IACYBERSECURITY · FECIJAL 2026 · Ingenierías · Sistemas informáticos · Folio JAL-SI-2500
{: .meta}

## Antes de empezar: dos cosas

**Esto no es la bitácora.** La bitácora es el cuaderno, escrito **con pluma**, con una firma y una fecha por entrada. Este documento es lo que hay que copiar en él. El taller pide el cuaderno; un impreso no lo sustituye.

**De dónde salen estas fechas.** No se inventaron al final. Cada una es la fecha de un registro del control de versiones del proyecto, anotado el día que se hizo el trabajo, y **cualquiera puede comprobarlas** con `git log` en el repositorio. Son 73 registros en 16 días de trabajo entre el 29 de mayo y el 6 de noviembre de 2026. Las cifras de cada entrada son las que quedaron medidas ese día.

> **Cómo llenarlo.** Una entrada por sesión, en orden. Si te equivocas, tacha con una línea y sigue: no borres ni arranques hojas. Firma y fecha cada entrada. Al terminar cada una, anota el siguiente paso, que ya viene escrito aquí. Pega como evidencia las capturas del panel y las tablas de resultados, cada una con su fecha.

## Datos generales

| Campo | Qué anotar |
|---|---|
| Título del proyecto | IACYBERSECURITY — un escáner que ataca, corrige y comprueba, y mide sus propios errores |
| Tipo de proyecto | ☑ Ingenierías |
| Categoría / disciplina | Sistemas informáticos — seguridad de aplicaciones web |
| Asesor | Pedro Ulises Martínez Rangel |
| Institución | Centro de Enseñanza Técnica Industrial (CETI), plantel Río Santiago |
| Fecha de inicio | 29 de mayo de 2026 |
| Fecha de cierre | 6 de noviembre de 2026 |

*La institución sí va en la bitácora: el cuaderno la pide. En el tríptico no, porque ahí el checklist prohíbe las marcas de la institución de procedencia.*
{: .nota}

### Integrantes

| Nombre completo | Rol en el proyecto | Firma |
|---|---|---|
| Israel Valeriano González González | Líder. Motor de ataque, criterios de corroboración y medición | |
| Haziel González Casas | Integrante. Objetivos de prueba, tablero y documentación | |

## Índice de entradas

| Nº | Fecha | Actividad | Pág. |
|---|---|---|---|
| 1 | 29/05/2026 | Construcción del laboratorio y primer ciclo cerrado | |
| 2 | 31/08/2026 | Cada petición costaba 2 segundos: causa y corrección | |
| 3 | 18/09/2026 | El buscador de rutas daba 94 falsos positivos | |
| 4 | 20/09/2026 | Nada entra al informe sin corroborar | |
| 5 | 21/09/2026 | Trazabilidad adversaria y los tres límites de la cuenta de IA | |
| 6 | 22/09/2026 | Criptografía TLS y transporte de correo | |
| 7 | 02/10/2026 | Las cabeceras se miden por calidad, no por presencia | |
| 8 | 10/10/2026 | Un segundo lector que opina pero no decide | |
| 9 | 30/10/2026 | Auditoría propia: el laboratorio escuchaba en toda la red | |
| 10 | 31/10/2026 | La dependencia que ninguna matriz veía | |
| 11 | 01/11/2026 | Integridad de los recursos de terceros | |
| 12 | 02/11/2026 | El ciclo real, medido contra los dos objetivos | |
| 13 | 03/11/2026 | El tablero pesaba trece mil nodos | |
| 14 | 04/11/2026 | La API que no contesta costaba 35 minutos | |
| 15 | 05/11/2026 | Instrumentos de evaluación y repetición en equipo limpio | |
| 16 | 06/11/2026 | Tríptico sobre la plantilla oficial | |

## Las dieciséis entradas {: .pb}

<div class="entrada" markdown="1">
### Entrada 1 · 29 de mayo de 2026
**Actividad.** Construir el laboratorio completo y cerrar el ciclo por primera vez.
**Qué hice.** Escribí dos aplicaciones web propias con doce vulnerabilidades sembradas a propósito, un catálogo que es la única fuente de verdad de las doce, el motor que las ataca, el parcheador con respaldo automático y el tablero de control.
**Datos.** 12 registros. La función que vuelve a atacar después de parchear queda escrita ese mismo día.
**Próximo paso.** Medir cuánto tarda el ciclo completo.
</div>

<div class="entrada" markdown="1">
### Entrada 2 · 31 de agosto de 2026
**Actividad.** Averiguar por qué cada petición tardaba dos segundos.
**Qué hice.** Perfilé el motor. En Windows, `localhost` se resuelve primero como IPv6 y los objetivos solo escuchaban IPv4: cada conexión esperaba a que ese intento caducara antes de reintentar.
**Datos.** 2.03 s → 0.01 s por petición. La prueba de extremo a extremo bajó de 15 minutos a 80 s, y el ataque medio de 5.80 s a 0.66 s.
**Ajuste.** Usar siempre `127.0.0.1` en todos los puntos de entrada, nunca `localhost`.
**Próximo paso.** Medir cuántos de los hallazgos son falsos.
</div>

<div class="entrada" markdown="1">
### Entrada 3 · 18 de septiembre de 2026
**Actividad.** Medir los falsos positivos del reconocimiento con un objetivo de verdad conocida.
**Qué hice.** Monté un objetivo de control en dos modos: limpio, donde cualquier hallazgo es falso, y expuesto, donde lo que no se encuentre es un fallo de detección. Hacen falta los dos: un escáner que no reporte nada tendría cero falsos y sería inútil.
**Problema encontrado.** El buscador de rutas daba por existente todo lo que no fuera un error. Contra una página que responde a cualquier dirección, la lista entera «existía».
**Datos.** 94 falsos positivos → 0, sin perder ninguna detección real. La corrección fue calibrar primero con rutas inventadas al azar.
**Próximo paso.** Que ningún hallazgo entre al informe sin corroborarse.
</div>

<div class="entrada" markdown="1">
### Entrada 4 · 20 de septiembre de 2026
**Actividad.** Añadir un control negativo a cada tipo de hallazgo y extender el análisis al dominio.
**Qué hice.** Cada hallazgo se repite con un valor inofensivo; si el criterio también se activa sin ataque, se descarta. Añadí el análisis de dominio con su propio juego de zonas de control.
**Datos.** 7 falsos positivos → 0. Matriz del reconocimiento: VP 9 · FP 0 · FN 0 · VN 119.
**Próximo paso.** Relacionar cada ataque con el marco adversario MITRE ATT&CK.
</div>

<div class="entrada" markdown="1">
### Entrada 5 · 21 de septiembre de 2026
**Actividad.** Trazabilidad adversaria, reglas de detección y los límites de la cuenta de inteligencia artificial.
**Qué hice.** Mapeé cada vector a ATT&CK, CAPEC y D3FEND, escribí una regla de detección por vector y reduje lo que se le envía al modelo: el bloque vulnerable en vez del archivo completo.
**Datos.** 6 190 → 365 tokens por petición, un 94 % menos. De las 12 reglas, 6 se pueden detectar desde el registro de acceso del servidor; las otras 6 exigen instrumentar la aplicación, porque ese registro no guarda el cuerpo de la petición.
**Problema encontrado.** Dos errores distintos del servicio de IA —el límite por minuto y el límite por día— llegaban con el mismo código y se trataban igual. Separarlos evitó descartar un modelo que habría respondido seis segundos después.
**Próximo paso.** Probar las reglas contra el registro real, no contra líneas escritas a mano.
</div>

<div class="entrada" markdown="1">
### Entrada 6 · 22 de septiembre de 2026
**Actividad.** Criptografía del certificado y protección del transporte de correo.
**Qué hice.** Añadí los criterios de cifrado que salen del saludo TLS que ya se hacía, y los de MTA-STS y TLS-RPT. Fijé además una regla del motor: no hay hallazgo si en ese ataque no volvió ni una respuesta del objetivo.
**Problema encontrado.** El criterio de confidencialidad hacia adelante buscaba «ECDHE» en el nombre de la suite, y en TLS 1.3 ese nombre ya no lo lleva porque la propiedad es obligatoria: marcaba como débiles a los servidores mejor configurados.
**Próximo paso.** Medir las cabeceras por lo que protegen, no por si están.
</div>

<div class="entrada" markdown="1">
### Entrada 7 · 2 de octubre de 2026
**Actividad.** Calidad de las cabeceras de seguridad.
**Qué hice.** Una cabecera puede estar y no proteger: una política de contenido con comodines no detiene nada, y un HSTS con duración cero apaga la protección en vez de darla. Añadí el criterio de calidad y las guardas para no castigar a quien está bien configurado.
**Datos.** Con las guardas, 11 detecciones y 0 falsos; relajándolas, los mismos 11 y 2 falsos, sin ganar ni una detección.
**Próximo paso.** Comprobar si un modelo de lenguaje puede revisar el informe.
</div>

<div class="entrada" markdown="1">
### Entrada 8 · 10 de octubre de 2026
**Actividad.** Un segundo lector automático para el informe.
**Qué hice.** El encargo era que un modelo verificara la explotabilidad, y no puede: verificar es observar el efecto en el objetivo, y el modelo solo lee un texto. Lo dejé como revisor que **anota y no decide**: no puede cambiar un veredicto, ni quitar ni crear hallazgos.
**Datos.** De 9 hallazgos corroborados marcó 2. Uno señalaba un defecto real —un hallazgo llegaba sin evidencia— y se corrigió; tras eso bajó a 1. La matriz no se movió, que es la prueba de que anotar no es decidir.
**Próximo paso.** Auditar el propio laboratorio.
</div>

<div class="entrada" markdown="1">
### Entrada 9 · 30 de octubre de 2026
**Actividad.** Auditoría del propio proyecto.
**Problema encontrado.** Los dos objetivos vulnerables escuchaban en **todas** las interfaces de red, no solo en la máquina local: en una red compartida, cualquiera alcanzaba dos aplicaciones con doce fallas puestas a propósito. La regla estaba escrita para el motor, pero no para el arranque de los objetivos.
**Segundo hallazgo.** Al corregirlo, cinco pruebas pasaron de ejecutarse a **saltarse** sin fallar. La suite seguía en verde; el único síntoma era que el número de pruebas había bajado.
**Lección.** Al tocar algo transversal hay que comparar el conteo de pruebas, no solo el color.
**Próximo paso.** Revisar qué más da por bueno la medición sin comprobarlo.
</div>

<div class="entrada" markdown="1">
### Entrada 10 · 31 de octubre de 2026
**Actividad.** Revisión de dependencias y del fallo que aparecía una vez de cada dieciocho.
**Problema encontrado.** Una biblioteca estaba importada y sin declarar. En una máquina limpia faltaría, y la lectura del certificado devolvería «no medido» para todo certificado real.
**Dato que corrige lo que yo suponía.** Pensé que la matriz lo detectaría. No: da el mismo resultado con y sin la biblioteca, porque las zonas de control le inyectan el dato ya resuelto y **la llaman cero veces**. Una matriz no puede medir lo que sustituye por un valor inyectado.
**Segundo hallazgo.** El fallo intermitente no era un parche que fallara: era una medición tomada sobre datos sucios. El comentario que guardó la fase de ataque sobrevivía al parche.
**Próximo paso.** Correr el ciclo real, con la IA, contra los dos objetivos.
</div>

<div class="entrada" markdown="1">
### Entrada 11 · 1 de noviembre de 2026
**Actividad.** Integridad de los recursos que la página carga de terceros.
**Qué hice.** Ninguna cabecera detecta que el código que corre en el navegador del visitante lo sirva otro. Porté el criterio de dos fuentes que discrepan y seguí a la más estricta con los recursos propios.
**Datos.** Relajando la guarda al criterio de la fuente permisiva, 0 → 3 falsos positivos contra el objetivo bien configurado.
**Próximo paso.** Correr el ciclo completo de extremo a extremo.
</div>

<div class="entrada" markdown="1">
### Entrada 12 · 2 de noviembre de 2026
**Actividad.** El ciclo real —atacar, analizar con IA, parchear, verificar— contra los dos objetivos.
**Problema encontrado.** El parcheador vaciaba el archivo antes de rellenarlo, y el recargador del servidor lo leía justo en esa ventana: una de cada diez aplicaciones tumbaba el objetivo. Se corrigió escribiendo a un archivo temporal y renombrando.
**Segundo hallazgo.** Un parche puede cerrar su falla y dejar un punto del sitio sin servicio, y ninguna comprobación de sintaxis lo ve. Ahora se fotografía la salud antes de parchear y se compara después.
**Datos.** CMS: 0 de 12 siguen explotables, los 5 puntos funcionales responden. Tienda: 1 de 12 lo aplicó mal la IA y lo cerró el catálogo local. Caídas 1 → 0.
**Próximo paso.** Aligerar el tablero, que iba lento.
</div>

<div class="entrada" markdown="1">
### Entrada 13 · 3 de noviembre de 2026
**Actividad.** Rendimiento del tablero.
**Problema encontrado.** El tablero construye todas las pestañas en cada recarga, aunque estén ocultas, y un panel plegado también construye su contenido: el historial hacía cincuenta consultas a la base de datos cada vez, estuviera abierto o no.
**Datos.** 12 979 → 1 021 nodos en la sección de operación, un 92 % menos. El historial, de 10 203 a 1 791 nodos.
**Corrección propia.** La reducción de tokens de la entrada 5 estaba anotada como 95 % y es 94 %. Se corrigió en toda la documentación.
**Próximo paso.** Averiguar por qué la presentación tardó media hora.
</div>

<div class="entrada" markdown="1">
### Entrada 14 · 4 de noviembre de 2026
**Actividad.** El fallo de la presentación: el ciclo tardó más de media hora en vez de cinco minutos.
**Qué hice.** Reproduje la condición con una red que se traga las peticiones en vez de rechazarlas, que es lo que da una red ajena con portal cautivo. Una sola llamada tardaba 87.5 s, y el sistema la repetía: 175 s por vulnerabilidad, 35 minutos por las doce.
**Causa.** No era «sin internet» —ahí falla en milisegundos y el catálogo local entra enseguida—. Era el caso intermedio: la red responde pero no llega al destino. La comprobación de salud que lo resolvía en 8 s existía y nadie la llamaba antes de analizar.
**Datos.** 2 100 s → 8.2 s, 257 veces más rápido.
**Corrección propia.** Iba a bajar el tiempo de espera de 45 a 20 s. Medido, no sirve: lo que domina es la pausa entre reintentos, no la espera.
**Próximo paso.** Preparar los instrumentos de la evaluación con personas.
</div>

<div class="entrada" markdown="1">
### Entrada 15 · 5 de noviembre de 2026
**Actividad.** Instrumentos de evaluación y repetición del experimento en un equipo limpio.
**Qué hice.** Preparé los formularios para los tres especialistas y los cinco usuarios sin formación técnica. Instalé el sistema desde cero en un entorno nuevo, sin privilegios de administrador.
**Datos.** Las tres tasas se reprodujeron sin variación y el tiempo de ataque cambió 0.8 %. Contra OWASP PyGoat, que no escribimos, el barrido no devolvió hallazgos porque las rutas de septiembre ya no existen y todo redirige al inicio de sesión: **ese cero no es prueba de nada** y así se reporta.
**Próximo paso.** Hacer el tríptico con el formato del taller.
</div>

<div class="entrada" markdown="1">
### Entrada 16 · 6 de noviembre de 2026
**Actividad.** Tríptico sobre la plantilla oficial de ingenierías.
**Qué hice.** El formato no es un cartel sino un tríptico de 130 × 90 cm en tres cuerpos de 30 cm, con meta de ingeniería en lugar de hipótesis. Lo construí sobre la plantilla del taller y dibujé dos figuras: el ciclo de cuatro pasos y la matriz de confusión.
**Problema encontrado.** La propia plantilla traía el texto en gris claro y a 18 pt, dos cosas que su checklist prohíbe: sobre 90 cm impresos, 18 pt mide 6 mm y no se lee a dos metros.
**Segundo hallazgo.** Las figuras se dibujaron a un tamaño y se colocaron a otro: la letra de dentro quedó en 2.5 mm. El tamaño de letra de una figura no se puede elegir sin saber a qué tamaño se imprime.
**Datos.** Verificado sobre el PDF: 1 página, 900 × 1300 mm, solo Calibri, las 10 secciones, las 2 figuras con su acreditación.
**Próximo paso.** Imprimir una prueba en tamaño carta y aplicar los instrumentos de evaluación.
</div>

## Lo que todavía no tiene entrada

Estas tres cosas aún no se han hecho, así que **no** deben anotarse como hechas. Cuando se hagan, se escriben en el cuaderno el mismo día:

- **Prueba impresa del tríptico** en tamaño carta, revisada por otra persona. Lo pide el último punto del checklist.
- **Evaluación con tres especialistas** (E1) y **con cinco usuarios sin formación técnica** (E2), del 9 al 16 de noviembre.
- **Adenda de resultados** con lo que salga de esas evaluaciones, el 17 de noviembre.
