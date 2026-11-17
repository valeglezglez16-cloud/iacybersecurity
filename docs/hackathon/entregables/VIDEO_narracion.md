# Narración del video, toma por toma

Para pegar en el generador de voz
{: .sub}

IACYBERSECURITY · Hackathon Jalisco 2026 · Entregable **VIDEO**
{: .meta}

## Cómo usar esto

Cada toma trae **la captura que le corresponde**, **cuánto dura** y **el texto
exacto** que hay que convertir a voz. Los textos están escritos para ser
leídos en voz alta: frases cortas, sin paréntesis, sin siglas sin explicar.

Genera cada bloque por separado, no todo de corrido: así puedes ajustar la
duración de una toma sin rehacer el resto.

**Ajustes recomendados para la voz:** español de México, velocidad normal o
ligeramente lenta. Si el generador lo permite, pausa larga entre tomas.

**Duración total: 3 minutos 50 segundos.** El margen hasta los 4 minutos es
para las transiciones.

---

## Toma 1 — El problema · 25 s

**Imagen:** `01_sitio_funcionando.png`, y a los 12 segundos
`02_sitio_login.png`

> Este es un sitio web con cuentas de usuario. Guarda los correos y las
> contraseñas de quienes se registran.
>
> Es nuestro. Lo escribimos para esta demostración y todos sus datos son
> inventados.
>
> En Jalisco hay ciento seis mil ochocientos dieciséis negocios que ya usan
> internet para su operación, según los Censos Económicos de dos mil
> veinticuatro. El noventa y cuatro por ciento son microempresas. Ninguno
> tiene cómo comprobar que esa conexión no es una puerta abierta.

---

## Toma 2 — El tablero · 15 s

**Imagen:** `03_tablero_inicio.png`

> Este es el panel de control. Todo corre en la computadora de quien lo usa.
> No hay servidor, no hay cuenta y los datos no salen del equipo.

---

## Toma 3 — Atacar · 25 s

**Imagen:** `04_ataques_antes.png`, y a los 10 segundos
`05_ataques_resultado.png`

> El sistema lanza doce ataques del OWASP Top Diez. No son simulados: son
> peticiones reales contra nuestro sitio.
>
> Inyección SQL, scripting entre sitios, ejecución remota por carga de
> archivos, recorrido de rutas y ocho más.

---

## Toma 4 — Lo que se sale · 20 s

**Imagen:** `07_hallazgo_sql.png` (o `05_ataques_resultado.png` ampliada sobre
el hallazgo de inyección SQL)

> Aquí están los correos y las contraseñas de los clientes.
>
> Así de fácil se pueden salir.

---

## Toma 5 — El control negativo · 35 s

**Imagen:** `05_ataques_resultado.png`, señalando un hallazgo descartado

> Esta es la parte que nos distingue.
>
> Cada hallazgo se repite con un valor inofensivo en el mismo campo. Si el
> criterio también se activa sin ataque, el hallazgo se descarta: no medía lo
> que decía medir.
>
> Es el control de un experimento, aplicado a un criterio de software.
>
> Gracias a eso corregimos doscientos cincuenta y cinco falsos positivos de
> nuestra propia herramienta durante el desarrollo. El buscador de rutas daba
> noventa y cuatro. Ahora da cero.

---

## Toma 6 — La inteligencia artificial explica · 35 s

**Imagen:** `11_dossiers.png`

> La inteligencia artificial explica en español qué pasó y propone la
> corrección.
>
> Pero no decide. Nunca cambia un veredicto.
>
> Verificar es observar el efecto en el objetivo, y el modelo no toca el
> objetivo. Si su corrección no pasa las validaciones, entra la del catálogo
> local, y el informe dice cuál de las dos se aplicó.

---

## Toma 7 — Aplicar · 20 s

**Imagen:** `14_parches_aplicados.png`

> Antes de escribir nada, guarda una copia del archivo original.
>
> Y no aplica una corrección que no compile, que pierda una función o cuyo
> respaldo no coincida.

---

## Toma 8 — Volver a atacar · 40 s

**Imagen:** `15_verificacion.png`, y a los 25 segundos
`19_sitio_despues.png`

> Y aquí está lo que ninguna herramienta hace: volver a atacar.
>
> Las doce quedaron cerradas.
>
> Y los cinco puntos de la prueba funcional siguen respondiendo. Cerrar la
> falla no costó el servicio. Eso también se mide, porque mitigar rompiendo la
> aplicación no es mitigar.
>
> El sitio sigue funcionando.

---

## Toma 9 — Las cifras · 30 s

**Imagen:** `17_postura.png` o `18_reporte.png`

> Sobre setenta y dos escenarios: dos objetivos, doce vectores, tres
> repeticiones.
>
> Detección cien por ciento. Mitigación verificada cien por ciento.
> Funcionalidad preservada cien por ciento. Y cero falsos positivos.

---

## Toma 10 — Lo que no se cumplió · 25 s

**Imagen:** `18_reporte.png`

> Un criterio no se cumplió. El análisis con inteligencia artificial tarda
> entre veinticinco y cuarenta segundos, frente a un umbral de veinte.
>
> La causa está medida: es el límite de la cuenta gratuita, no el cómputo. La
> detección, que no llama al modelo, tarda menos de un segundo.
>
> Lo decimos porque el umbral lo fijamos antes de medir.

---

## Toma 11 — Cierre · 15 s

**Imagen:** `03_tablero_inicio.png`

> Todo esto corre en una computadora común. Sin servidor, sin cuenta, sin
> permisos de administrador y con costo cero.
>
> Para los negocios de Tonalá que ya están conectados y no pueden pagar una
> auditoría.

---

## Antes de subirlo

- [ ] Las cifras habladas coinciden con las que se ven en pantalla.
- [ ] En ningún momento se ve una dirección que no sea `127.0.0.1`.
- [ ] Se dice en voz alta que los objetivos son propios.
- [ ] Se dice el criterio que no se cumplió.
- [ ] Dura cuatro minutos o menos.
- [ ] En YouTube queda **no listado** o **público**, nunca privado.
