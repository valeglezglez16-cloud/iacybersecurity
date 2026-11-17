# Diálogo de la presentación

Dos voces, cinco puntos, seis minutos y medio
{: .sub}

IACYBERSECURITY · Reparto 70 / 30 · Israel y compañero
{: .meta}

## Antes de nada

**Esto es una guía, no un guion para leer.** Cada bloque trae la **idea** (lo
único que hay que memorizar), las **frases que sí conviene decir tal cual**
—están en cita, son las que cargan un número o un remate— y lo demás es tuyo.

Si te quedas en blanco: **vuelve a la imagen**. El cerrajero y la vacuna son
las dos anclas de toda la presentación. Desde cualquiera de las dos se puede
retomar.

| | |
|---|---|
| Duración | **6 min 30 s** con las pausas |
| Reparto | Israel **240 s (70 %)** · Compañero **105 s (30 %)** |
| Cambios de voz | 4, todos marcados |
| Si solo hay 5 minutos | Recortar el punto 5 a tres momentos. Está indicado abajo |

Donde dice **COMPAÑERO**, pon su nombre antes de ensayar. Oírse el nombre
propio en el papel ayuda a memorizarlo.

---

## Punto 1 · La problemática {: .pb}

**ISRAEL · 55 segundos**

**La idea:** las herramientas de seguridad *reportan* y se van. El agujero
sigue ahí. Y en Jalisco hay cien mil negocios en esa situación.

Abre con la imagen, no con «buenos días, hoy les vamos a presentar». Eso
regala los primeros diez segundos, que son los únicos que están garantizados.

> Imaginen que contratan a un cerrajero para revisar su casa. Toca cada
> puerta, prueba cada ventana. Al final les entrega una hoja: «la ventana del
> patio abre». Y se va.
>
> La ventana sigue abierta.

Pausa de un segundo. Deja que caiga.

> Eso es lo que hace hoy una herramienta de seguridad. Encuentra la falla,
> la anota en un informe, y ahí se queda. Alguien tiene que entender ese
> informe, saber programar y tener acceso al código para cerrarla.

Ahora el tamaño del problema:

> En Jalisco hay **ciento seis mil ochocientos dieciséis** negocios que ya
> usan internet para operar, según los Censos Económicos del INEGI de dos mil
> veinticuatro. El **noventa y cuatro por ciento** son microempresas.
>
> Ninguno de ellos tiene cómo comprobar que esa conexión no es una ventana
> abierta.

**Cierra pasando la voz:**

> Y para explicar cómo lo resolvimos, hay un ejemplo que funciona mejor que
> cualquier diagrama.

→ **cambio de voz**

---

## Punto 2 · Cómo funciona, con la vacuna {: .pb}

**COMPAÑERO · 65 segundos**

**La idea:** una vacuna no se da por buena porque el paciente diga que se
siente protegido. Se comprueba exponiéndolo otra vez, y se compara contra un
grupo placebo. Nuestro sistema hace las dos cosas.

Este bloque es cerrado: ni números que se puedan equivocar ni nada que haya
que improvisar. Apréndelo completo y dilo con calma.

> ¿Cómo se comprueba que una vacuna sirve?
>
> No se le pregunta al paciente si se siente protegido. Se le **inyecta el
> virus**, controlado y debilitado, se deja que el cuerpo responda, y después
> se lo **vuelve a exponer** para ver si de verdad hay inmunidad.

Marca los tres pasos con la mano, uno por uno. Es lo que los hace recordables.

> Nuestro sistema hace exactamente eso. **Primero ataca**: lanza doce ataques
> reales del OWASP Top Diez contra una copia que escribimos nosotros, con
> datos inventados. **Después corrige.** Y **vuelve a atacar**, para
> comprobar que la falla quedó cerrada de verdad.

Y ahora la pieza que distingue al proyecto. Baja un poco la velocidad:

> Pero en un estudio de verdad hay algo más: el **grupo placebo**. Si el
> grupo que no recibió nada también mejora, el resultado no valía nada. No
> estabas midiendo la vacuna, estabas midiendo otra cosa.
>
> Eso es nuestro **control negativo**. Cada hallazgo se repite con un valor
> inofensivo en el mismo campo. Si el criterio también se activa **sin
> ataque**, el hallazgo se descarta: no medía lo que decía medir.

**El remate, con los números. Esta frase va tal cual:**

> Gracias a eso descartamos **doscientas cincuenta y cinco** falsas alarmas
> de nuestra propia herramienta. El buscador de rutas, solo él, daba
> **noventa y cuatro**. Hoy da **cero**.

→ **cambio de voz**

---

## Punto 3 · En qué nos diferenciamos {: .pb}

**ISRAEL · 70 segundos**

**La idea:** tres diferencias, y las tres son medibles. No digas «somos
diferentes»; di qué hacemos que el resto no hace.

Enúncialas como tres, en voz alta. «Son tres cosas» obliga al jurado a contar
contigo y hace que se acuerden de las tres.

> Frente a las herramientas que ya existen, son tres diferencias.

**Una · cerramos el ciclo.**

> La primera: casi todo escáner entrega la hoja del cerrajero. Nosotros
> corregimos y **volvemos a atacar**. Nadie tiene que creernos: la prueba es
> que el mismo ataque ya no funciona.

**Dos · medimos nuestros propios errores y los publicamos.**

> La segunda: medimos nuestras propias falsas alarmas y las publicamos.
>
> Sobre **veinticuatro casos** —dos objetivos por doce vulnerabilidades, con
> tres repeticiones cada uno— detectamos el cien por ciento y verificamos el
> cien por ciento de las correcciones. Con intervalo de confianza del noventa
> y cinco por ciento, eso es entre **ochenta y cinco punto ocho y cien por
> ciento**.
>
> Y **cero falsas alarmas observadas**. Cero observado no es cero real: con
> veinticuatro casos, lo honesto es decir que la tasa verdadera está **por
> debajo del once punto siete por ciento**.

Esa última frase vale más que el 100 %. Dice que sabes qué significa tu
propio número, y es lo que separa una medición de una afirmación.

**Tres · comprobamos que el sitio siga funcionando.**

> La tercera: comprobamos que la aplicación siga funcionando después del
> parche. **Mitigar rompiendo la aplicación no es mitigar**, y un informe que
> dice «vulnerabilidad cerrada» con la página caída está mintiendo. Son cinco
> puntos funcionales, y los cinco tienen que seguir respondiendo.

**Y el papel de la inteligencia artificial.** Guárdalo para aquí, después de
las tres, para que no parezca que el proyecto se sostiene en eso:

> La inteligencia artificial explica en español qué pasó y propone la
> corrección. Pero **no decide**. Nunca cambia un veredicto.
>
> Verificar es observar el efecto en el objetivo, y el modelo no toca el
> objetivo: lee un texto y opina. Si su parche no pasa las validaciones,
> entra el del catálogo local, y el informe dice cuál de los dos se aplicó.

**El cierre honesto. No te lo saltes:**

> Y un criterio nuestro **no se cumplió**: el análisis con inteligencia
> artificial tarda entre veinticinco y cuarenta segundos, y nos habíamos
> puesto veinte. La causa está medida: es el límite de la cuenta gratuita,
> no el cómputo.
>
> Lo decimos porque el umbral lo fijamos **antes** de medir.

→ **cambio de voz**

---

## Punto 4 · Nuestro nicho {: .pb}

**COMPAÑERO · 40 segundos · luego ISRAEL · 15 segundos**

**La idea:** el nicho se define por los dos lados. Decir para quién **no** es
lo que hace creíble para quién sí.

**COMPAÑERO:**

> Esto no es para una empresa grande. Una empresa grande ya tiene herramientas
> comerciales y un equipo que las entiende.
>
> Es para la **micro y pequeña empresa de Tonalá** que ya vende por internet,
> no tiene área de sistemas y no puede pagar una auditoría.

Y por qué puede usarlo justamente ese negocio:

> Corre en una computadora común. **No hace falta instalar un servidor, no
> hace falta crear una cuenta, no hace falta ser administrador, y el análisis
> de seguridad no sale del equipo.**
>
> Lo único que sale a internet es la consulta al modelo de lenguaje para que
> escriba la explicación. Y **sin internet funciona igual**: las explicaciones
> salen de un catálogo local y el informe dice de dónde salió cada una.

→ **cambio de voz**

**ISRAEL — y para quién no es. Sin adornos:**

> Y queremos ser claros con lo que **no** hace. No sustituye una auditoría
> profesional: cubre doce clases de vulnerabilidad y un escáner comercial
> cubre cientos.
>
> Y si el sitio lo mantiene un tercero, nosotros **detectamos y explicamos**;
> el parche lo aplica quien tiene el código.

---

## Punto 5 · Mostrar el proyecto {: .pb}

**ISRAEL · 100 segundos**

**La idea:** seis momentos, en orden. No narres la interfaz —«aquí está el
menú, aquí la pestaña»—, narra lo que está pasando.

Antes de tocar nada, la frase de encuadre. Va primero **siempre**, en vivo o
en video:

> Antes de mostrarlo: este sitio es **nuestro**. Lo escribimos para esto, los
> datos son inventados, y la dirección es ciento veintisiete punto cero punto
> cero punto uno. **Nunca sale de esta computadora.**

**Uno · el sitio.**
> Un sitio con cuentas de usuario. Guarda correos y contraseñas, como
> cualquier tienda en línea.

**Dos · atacar.** *(pulsar el botón)*
> Doce ataques del OWASP Top Diez. No son simulados: son peticiones reales.

**Tres · lo que se sale.** *(señalar el hallazgo de inyección SQL)*
> Aquí están los correos y las contraseñas. Así de fácil se salen.

Este es el momento que convence. Cállate dos segundos y déjalos mirar.

**Cuatro · el control negativo.** *(señalar un hallazgo descartado)*
> Y este lo **descartamos nosotros mismos**. El criterio también se activó sin
> ataque, así que no medía lo que decía medir. Es el grupo placebo.

**Cinco · corregir.** *(aplicar)*
> La explicación, el parche propuesto, y antes de escribir nada, una copia del
> archivo original.

**Seis · volver a atacar.** *(verificar)*
> Y esto es lo que ninguna herramienta hace. **Las doce quedaron cerradas. Y
> los cinco puntos funcionales siguen respondiendo.** El sitio sigue vivo.

**El cierre de toda la presentación. Cierra el círculo del cerrajero:**

> Volvemos al principio. La diferencia con el cerrajero es que nosotros no
> entregamos la hoja.
>
> Cerramos la ventana. Y después volvemos a intentar abrirla, delante de
> ustedes.

---

## El reparto, en números

| Bloque | Voz | Segundos |
|---|---|---|
| 1 · Problemática | Israel | 55 |
| 2 · La vacuna | Compañero | 65 |
| 3 · Diferencias | Israel | 70 |
| 4 · Nicho (para quién sí) | Compañero | 40 |
| 4 · Nicho (para quién no) | Israel | 15 |
| 5 · Demostración | Israel | 100 |
| | **Israel** | **240 s · 70 %** |
| | **Compañero** | **105 s · 30 %** |

**Si solo hay 5 minutos:** del punto 5 deja los momentos **1, 3 y 6** —el
sitio, las contraseñas saliendo, y el reataque—. Son 45 segundos y conservan
la demostración. Lo que **no** se recorta nunca: el control negativo del punto
2, los intervalos del punto 3 y el criterio que no se cumplió.

## Cómo ensayarlo

1. **Cada uno aprende solo su parte.** Nadie tiene que saber la del otro de
   memoria, pero los dos tienen que saber **con qué frase les toca entrar**.
   Esas cuatro frases de cambio son lo único que hay que tener clavado.
2. **Tres pasadas sin pantalla**, solo hablando, con reloj. Si se pasan de
   siete minutos, no habléis más rápido: quitad frases.
3. **Una pasada con la pantalla**, para que el punto 5 vaya al ritmo de lo
   que se ve y no al revés.
4. **La última, de pie y en voz alta.** Sentados no se nota que una frase no
   se puede decir de corrido.

## Si preguntan {: .pb}

Las cinco que más probablemente caigan, con la respuesta corta. Contesta
**breve** y para. Rellenar es lo que mete el error.

**«¿Esto se puede usar para atacar un sitio ajeno?»**
> No. El motor rechaza cualquier objetivo que no sea local, sin excepción. Los
> módulos que sí pueden salir a internet exigen que quien los invoca declare
> por escrito que tiene permiso. Apuntarlo a un sitio ajeno sin autorización es
> delito en México, y el programa lo impide por diseño.

**«¿Cómo sé que el cien por ciento no es casualidad?»**
> No lo sabe, y por eso publicamos el intervalo. Con veinticuatro casos el
> cien por ciento significa, con noventa y cinco por ciento de confianza, algo
> entre ochenta y cinco punto ocho y cien. Es la cifra honesta.

**«¿Qué pasa si la inteligencia artificial se equivoca?»**
> Entra el catálogo local. El parche del modelo pasa por las mismas
> validaciones que cualquier otro, y si no las pasa, no se aplica. Entre tres
> y siete de sus doce parches no pasan, según la corrida — por eso las cifras
> que publicamos se miden con el catálogo, que sí es determinista.

**«¿Funciona contra código que ustedes no escribieron?»**
> Lo probamos contra OWASP PyGoat, que es de terceros: dos hallazgos
> corroborados y cero falsos. Pero **no podemos decir «dos de dos»**: esa
> aplicación expone más laboratorios de los que encontramos, así que nuestra
> sensibilidad frente a código ajeno **no está medida**. Es un límite que
> declaramos.

**«¿Y si el negocio no tiene el código de su sitio?»**
> Entonces detectamos y explicamos, y el parche lo aplica quien mantiene el
> sitio. El informe está escrito para que lo entienda alguien que no programa.

## Lo que no se dice {: .pb}

Cinco frases prohibidas. Las cinco son refutables en el acto y cualquiera de
ellas cuesta más que todo lo que se gana diciéndolas.

| No decir | Decir |
|---|---|
| «Sin servidor, sin internet, nada sale del equipo» | «El **análisis de seguridad** no sale del equipo. Lo único que sale es la consulta al modelo, y sin internet funciona con el catálogo local» |
| «Setenta y dos de setenta y dos» | «**Veinticuatro casos**, con tres repeticiones cada uno» — las repeticiones no son pruebas independientes |
| «Cero falsos positivos» a secas | «Cero **observados** sobre veinticuatro casos; la tasa real está por debajo del once punto siete por ciento» |
| «Una auditoría cuesta X pesos» | «Está fuera del presupuesto de una microempresa» — **no digas una cifra que no hayas verificado** |
| «Deja el sitio seguro» / «hackear» | «Cierra estas doce clases de vulnerabilidad y lo comprueba volviendo a atacar» |

Y la regla de fondo, que es la del proyecto entero: **si no lo midieron, no lo
digan.** Un número sin medición detrás es el único error que un jurado no
perdona, porque es el único que los descalifica en todo lo demás.
