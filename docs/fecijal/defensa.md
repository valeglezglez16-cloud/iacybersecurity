# Guía de defensa

Para la fase presencial: 18 de noviembre de 2026, UNIVA Zapopan.
**Tres evaluadores especialistas** por proyecto (punto 7.3 de la convocatoria).

Este documento no es para leerse en voz alta. Es para estudiar hasta poder
contestar sin él.

---

## Parte 1 — Las cinco preguntas técnicas

Son las decisiones difíciles del proyecto. Si las contestas sin notas, la
autoría del proyecto queda establecida sin discusión. Cada respuesta incluye
la cifra, porque una respuesta con medición vale el doble.

### 1. ¿Por qué se descartó simhash para comparar páginas de error?

**Respuesta.** Necesitaba decidir si dos respuestas del servidor eran la misma
página de error o páginas distintas. feroxbuster resuelve eso con simhash y un
umbral de distancia de Hamming de 3 sobre 64 bits. Lo implementé y lo medí: dos
páginas de error idénticas salvo por la ruta solicitada me daban distancia 8,
casi el triple del umbral.

La causa es que simhash está diseñado para documentos grandes, donde un cambio
pequeño mueve pocos bits del resumen. Una página de error no es un documento
grande: la ruta es una fracción significativa de su contenido, así que cambiarla
mueve muchos bits.

Lo sustituí por dos pasos: primero normalizo el texto variable —la ruta probada,
los números largos, el hexadecimal—, y después comparo con similitud de Jaccard,
que es estable a cualquier longitud de documento.

**La lección.** Un umbral publicado por una herramienta reconocida es válido
para su contexto, no para todos. Hay que medirlo contra el caso propio.

---

### 2. ¿Por qué hay que calibrar con nombres aleatorios antes de contar subdominios?

**Respuesta.** Porque un dominio puede tener configurado un comodín DNS
(`*.dominio`), y entonces **cualquier** nombre resuelve. Si pruebo una lista de
70 subdominios contra una zona con comodín, los 70 "existen" y ninguno es real.

Medido contra la zona de control: **82 subdominios reportados contra 3 que
existen de verdad.** 79 falsos positivos.

La solución es pedir primero nombres aleatorios —que por definición no deberían
existir— y aprender qué responde esa zona a lo inexistente. Después, solo cuento
como real el nombre que se distingue de esa respuesta: IP propia o CNAME propio.

**La conexión.** Es exactamente el mismo problema del dir-busting contra un sitio
con ruta catch-all, trasladado al DNS. Ahí me costó 94 falsos positivos. El
patrón es el mismo: **nunca concluir de una respuesta sin saber primero qué
responde el servidor cuando no hay nada.**

---

### 3. ¿Por qué un 429 "por minuto" y un 429 "por día" no se tratan igual?

**Respuesta.** Los dos llegan como el mismo código de error HTTP 429, pero
significan cosas opuestas.

- *Por minuto* (límite de tokens por minuto): fui demasiado rápido. El remedio
  es esperar unos segundos y reintentar **con el mismo modelo**.
- *Por día* (cuota diaria del modelo): ese modelo ya no responde hoy. El remedio
  es **cambiar de modelo**.

La diferencia está en el mensaje: uno dice `try again in 5.3s`, el otro dice
`per day`.

**Por qué importa.** Tratar un límite por minuto como cuota agotada descartó un
modelo que habría respondido seis segundos después, y sirvió el resto de la
corrida desde un modelo peor. Al revés también es malo: insistir contra un modelo
sin cuota diaria consume toda la corrida sin obtener nada.

El criterio que apliqué: un 429 sin detalle se lee como transitorio. Reintentar
cuesta una espera; degradar cuesta toda la medición.

---

### 4. ¿Por qué una regla de detección que lee el registro de acceso no puede detectar una inyección enviada por POST?

**Respuesta.** Porque el registro de acceso del servidor web solo guarda la
línea de petición: método, ruta y versión. **No guarda el cuerpo.**

Si el ataque va en el cuerpo de un POST, lo único que queda escrito es
`POST /tools/ping`, que es idéntico a lo que escribe un uso legítimo de esa
misma herramienta. La regla no tendría con qué distinguirlos.

Yo tenía una regla que declaraba detectar inyección de comandos en el registro
de acceso. **Nunca habría funcionado en producción**, y mis pruebas no lo veían
porque le pasaba un GET que el atacante real no envía.

Lo corregí de dos formas: cada regla declara ahora de qué registro sale su
señal, y **6 de las 12 requieren instrumentar la aplicación**. Además, una regla
que dice salir del registro de la aplicación tiene que apoyarse en un campo que
el servidor web no escribe —el cuerpo, o algo que solo la aplicación sabe, como
si el recurso pedido era de otro usuario o si faltaba el token CSRF—.

**La lección.** Una regla que no se prueba contra el registro que va a leer no
está probada. Es el mismo error de concluir a partir de datos que uno fabricó.

---

### 5. ¿Por qué el control negativo se evalúa antes que la reproducibilidad?

**Respuesta.** Porque miden cosas distintas y una invalida a la otra.

La reproducibilidad dice si la observación se repite. El control negativo dice
si el criterio mide lo que afirma medir: repito la misma prueba con un valor
inofensivo y observo si el criterio también se activa.

Si evalúo primero la reproducibilidad, un hallazgo que se repite 3 de 3 veces
pasa como sólido. Pero si su control también se activa 3 de 3, ese hallazgo no
es reproducible: es un criterio defectuoso que se activa con cualquier cosa.
La repetición de un criterio roto es tan estable como la de uno bueno.

Por eso el orden es: control negativo primero, y solo si lo supera tiene sentido
preguntar si se repite.

**Y una distinción relacionada.** Los veredictos son cuatro: confirmado,
probable, refutado y no concluyente. Refutado y no concluyente no son lo mismo:
**no haber podido medir no es haber descartado.** Un hallazgo que no pude
comprobar no entra al informe, pero tampoco se declara falso.

---

## Parte 2 — Las preguntas incómodas

Estas no son técnicas. Son las que ponen a prueba si el proyecto es tuyo y si
entiendes sus límites. **Contestarlas bien vale más que las cinco anteriores.**

### «Tú construiste los objetivos y el detector. ¿No es circular que los encuentre todos?»

**No lo niegues. Tiene razón, y en parte.** La respuesta honesta separa dos cosas:

> Es una observación correcta, y la declaro como limitación en el plan. Lo que
> el diseño demuestra es que el ciclo cierra: la vulnerabilidad está, se
> detecta, se corrige, y el reataque confirma que ya no funciona, con el
> objetivo aún operativo. Eso es una transición de estado y es válida
> independientemente de quién escribió el objetivo.
>
> Lo que no demuestra es que el detector generalice a código ajeno. La tasa de
> detección del 100 % no debe leerse como generalización, y así está escrito.
>
> Donde la medición sí es exigente es en los falsos positivos. El objetivo de
> control está construido para engañar a un escáner: responde 200 a cualquier
> ruta, anuncia métodos que luego rechaza, publica un banner con CVE, tiene un
> formulario de acceso en todas las páginas y cita un traceback en su
> contenido. Versiones anteriores de mi propio sistema sacaron 94 y 81 falsos
> positivos ahí. Que hoy saque cero es un resultado, no una comodidad.
>
> El siguiente paso que tengo identificado es medir contra Juice Shop y DVWA,
> que no escribí yo.

### «¿Qué hiciste tú y qué hizo la inteligencia artificial?»

Está declarado en el Anexo 3 y en el historial del repositorio: 40 de las 42
revisiones registran la asistencia. No lo ocultes — está a la vista con
`git log`, y que lo declares primero es lo que lo vuelve un no-problema.

La respuesta se sostiene sola si puedes contestar las cinco preguntas de la
Parte 1. **No argumentes tu autoría: demuéstrala contestando.**

### «¿En qué eres distinto de ZAP, Burp o Nuclei?»

> Esas herramientas detectan. Ninguna somete el hallazgo a un control negativo
> antes de reportarlo, ninguna verifica que la corrección cerró la
> vulnerabilidad, y ninguna publica su propia tasa de error. Mi aportación no
> es el escáner, es el método: corroborar antes de afirmar, y medirse contra
> verdad conocida.

### «¿Esto no sirve para atacar sistemas ajenos?»

> El motor aplica la restricción, no solo la interfaz: los doce vectores
> funcionan únicamente contra un objetivo local, sin excepción. Los módulos de
> reconocimiento exigen autorización explícita del operador para un host
> externo. Y las 12 reglas de detección que genera son para el lado defensivo:
> permiten a un administrador reconocer estos ataques en sus propios registros.

---

## Parte 3 — Estructura de la exposición

Los evaluadores ven decenas de proyectos. La primera frase decide si te
escuchan.

**No abras con «hice un sistema de ciberseguridad».** Abre con el problema:

> Un escáner de seguridad gratuito le entrega a una empresa pequeña un informe
> con ochenta hallazgos. Seis son reales. Nadie en esa empresa puede saber
> cuáles. Mi proyecto atacó ese problema y lo midió.

Después, en orden:

| Momento | Qué mostrar |
|---|---|
| El problema | El informe inutilizable. Por qué los falsos positivos lo causan |
| Que el problema es real | ffuf, feroxbuster y Nuclei tienen funciones dedicadas a contenerlo |
| Tu método | Control negativo: repetir con un valor inofensivo. Explícalo con un ejemplo concreto |
| Cómo lo mediste | Verdad conocida y matriz de confusión. Aquí van las tablas |
| **La demo** | 12 → 0 → 12 en vivo |
| Tus errores | Los 255 falsos positivos corregidos. Esta parte es la que te distingue |
| Límites | La circularidad y el benchmark pendiente. Dilo tú primero |

**Sobre la demo.** El ciclo completo corre en unos 80 segundos sin IA. Es
verificable frente a ellos y casi ningún proyecto de feria puede decir eso.
Ensáyalo con el equipo desconectado de internet, porque el aula puede no tener
red.

**Sobre los errores.** Contra la intuición, la sección más fuerte de tu
exposición es la de tus propios fallos. Un proyecto que presenta solo lo que
funcionó parece un producto; uno que presenta lo que falló, cómo lo detectó y
cuánto bajó el error, parece ciencia. La rúbrica del punto 7.5 califica
«pensamiento crítico» y esto es exactamente eso.

---

## Parte 4 — Antes de subir

- [ ] Contesto las cinco preguntas de la Parte 1 sin notas
- [ ] Tengo la respuesta a la circularidad preparada y la digo yo primero
- [ ] La demo corre sin internet
- [ ] El tríptico está hecho (taller el 30 de octubre)
- [ ] Llevo los informes de `reports/` impresos, por si piden ver el respaldo
- [ ] Llevo la bitácora y el historial de revisiones
- [ ] Las cifras que digo coinciden con las del plan entregado
