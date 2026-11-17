# Los 6 apartados que faltan — guion pregunta por pregunta

No es texto para copiar. Son **preguntas concretas con tu dato al
lado**. Cada respuesta son 2 o 3 frases. Si contestas las 23 preguntas
de este archivo, los 6 apartados quedan escritos.

Calcula: **una hora**, si no te detienes a pulir. Pulir viene después
— para eso me mandas el borrador.

---

## §2 — ¿Producto, proceso o servicio?

Es **un párrafo**. Tres preguntas:

1. Si alguien te pide "dame IACIBERSECURITY", ¿qué le entregas?
   ¿Software que instala? ¿Un método que sigue? ¿Algo a lo que se
   conecta?
2. De los otros dos, ¿por qué no? *(Ejemplo del tipo de respuesta que
   buscas: "no es servicio porque no hay nada hospedado a lo que el
   usuario se conecte; corre en su propia máquina".)*
3. ¿Qué es lo que entrega, en una frase?

---

## §4.1 — El problema, en términos técnicos

Tu reporte lo plantea desde lo educativo: *"los estudiantes egresan sin
conocimiento de seguridad"*. Eso es un problema **formativo**. El anexo
pide el **técnico**.

Cuatro preguntas:

1. ¿Qué hace mal, técnicamente, una herramienta de auditoría
   automatizada? *(Dato tuyo: produce falsos positivos.)*
2. ¿Qué consecuencia técnica tiene eso en el informe que entrega?
3. ¿Qué otra cosa no hace? *(Dato tuyo: no verifica que la corrección
   cierre la vulnerabilidad.)*
4. ¿Por qué ninguna publica su tasa de error? *(Dato tuyo: medirla
   exige un objetivo de verdad conocida, y los sistemas reales no la
   ofrecen.)*

> Truco: si en tu párrafo aparecen las palabras "estudiante",
> "aprendizaje" o "formación", todavía no es el problema técnico.

---

## §5 — La utilidad metodológica

Tu justificación ya cubre lo práctico y lo social. Falta esto, que es
lo más fuerte que tienes.

Tres preguntas:

1. El control negativo —repetir la prueba con un valor inofensivo—
   ¿sirve solo para tu sistema, o lo podría aplicar cualquiera que
   construya un detector de lo que sea?
2. ¿Por qué construir un objetivo de verdad conocida es una idea
   reutilizable, aparte de tu proyecto?
3. Alguien que nunca use tu código, ¿qué se puede llevar de aquí?

> Ahí está el argumento: **no aportas un escáner, aportas un método.**
> Pero dilo tú.

---

## §8.3 — Las condiciones de prueba

Cuatro escenarios, cuatro preguntas. Una o dos frases cada uno:

| Escenario | Pregunta |
|---|---|
| **Objetivos del laboratorio** | ¿Por qué construiste dos y no uno? ¿Qué te permite saber que un objetivo real no te permitiría? |
| **Objetivo de control, 2 modos** | ¿Por qué hacen falta los dos modos? *(Pista: con solo el limpio, un detector que no reporte nada saca puntuación perfecta.)* |
| **4 zonas DNS inyectadas** | ¿Por qué inyectadas y no un dominio real? *(Pista: no puedes registrar un dominio con comodín y AXFR abierto solo para medir.)* |
| **OWASP PyGoat** | ¿Por qué hacía falta un objetivo que tú no escribiste? |

---

## §8.4 — Las habilidades de ingeniería

**El apartado más importante del documento.** Es el único que nadie más
puede escribir, y el que un evaluador usa para saber si el proyecto es
tuyo.

Cinco preguntas. Contéstalas **en primera persona**, como se lo
contarías a un amigo:

1. ¿Qué sabías hacer en mayo que no sabías antes de empezar?
2. ¿Qué sabes hacer hoy que no sabías en mayo?
3. ¿Cuál fue la parte más difícil? No la más larga — la que te tuvo
   atorado.
4. ¿Cómo saliste de ahí?
5. ¿Qué cosa creíste que era cierta y resultó que no?

> La 5 es la mejor. Tienes al menos tres candidatas reales: el umbral
> de simhash, el comodín del DNS, y los seis defectos que salieron al
> medir contra PyGoat. **Elige una y cuéntala completa.** Un evaluador
> recuerda una historia; no recuerda una lista de logros.

---

## §9.1 — Interpretación de los resultados

Las cifras ya están en las tablas. Esto es qué significan.

Cuatro preguntas:

1. Un informe con FP = 0, ¿qué le cambia a quien lo recibe? ¿Qué podía
   hacer antes y qué puede hacer ahora?
2. La IA generó el 98.6 % de los parches y la mitigación siguió en
   100 %. ¿Qué demuestra eso exactamente? *(Cuidado: demuestra algo
   más preciso que "la IA sirve".)*
3. El tiempo de análisis **no cumplió** el umbral de 20 s. ¿Por qué
   pasó y por qué no lo maquillaste?
4. Los 255 falsos positivos que corregiste durante el desarrollo, ¿por
   qué los reportas si te hacen quedar mal?

> La 4 es la que distingue tu trabajo. Contéstala en serio.

---

## §9.2 — Comparación con lo existente

El anexo la pide "documentada". Ya tienes la documentación en tu §3.

Tres preguntas:

1. ZAP y Burp detectan. Tú detectas, corroboras, corriges y verificas.
   ¿Cuál de esos cuatro pasos es el que de verdad te distingue, y por
   qué?
2. Ninguna de esas herramientas publica su tasa de error. ¿Por qué tú
   sí puedes?
3. ¿En qué son mejores ellas que tú? *(Contéstala. Un apartado
   comparativo donde tu proyecto gana en todo no se lo cree nadie.)*

---

## §10 — Conclusiones

Dos partes: **impacto** y **aprendizaje**.

### Impacto

1. De las áreas que lista el anexo —ciencia, salud, sociedad, economía,
   ambiente— ¿en cuál cae tu proyecto? Elige **una** y defiéndela.
2. ¿A quién le cambia algo, concretamente?

### Aprendizaje

3. Tus tres matrices dan precisión y sensibilidad de 1.000. Medir
   contra PyGoat reveló seis defectos que ninguna detectaba. **¿Qué
   aprendiste de eso?**
4. ¿Qué harías distinto si empezaras de nuevo?
5. ¿Qué queda pendiente? *(Ya lo sabes: la tasa de recall contra código
   ajeno sigue sin medirse.)*

> La 3 es tu mejor conclusión y no es sobre seguridad informática. Es
> sobre método: **medir con rigor no basta si mides siempre contra lo
> mismo.** Escríbela con tus palabras.

---

# Cómo trabajarlo

1. Contesta en un archivo aparte, sin formato, sin cuidar la redacción.
   Frases sueltas valen.
2. Empieza por **§8.4** — es el que sale solo.
3. Cuando tengas dos o tres apartados en borrador, **mándamelos**.
4. Te los devuelvo corregidos de ortografía, gramática y estilo, y con
   sugerencias de orden. Eso es el punto **2.1** de la declaratoria que
   vas a firmar, y lo puedo hacer las veces que haga falta.

**No busques que salga bien a la primera.** Saca el borrador feo
primero; arreglarlo es rápido y eso sí lo hacemos juntos.
