# CUESTIONARIO — todo lo que falta del Anexo 2

Contesta debajo de cada pregunta. **Frases sueltas valen.** No ordenes
las ideas, no cuides la ortografía, no busques que suene bonito — de
eso me encargo yo después.

Si una pregunta no la sabes o no te acuerdas, escribe `paso` y
seguimos.

**Tiempo estimado: 45–60 minutos** si no te detienes a pulir.

---

# BLOQUE 0 — Tres decisiones rápidas

**0.1** El proyecto se llamaba *Kirby AI Security* y ahora es
**IACIBERSECURITY**. ¿Cambio definitivo, o en el documento conviene
explicar que evolucionó de uno a otro?

> 

**0.2** Tu reporte dice "seis tipos de vulnerabilidades"; el catálogo
tiene **12**. ¿Las 12 estuvieron desde el principio o se fueron
agregando? *(Importa para no decir algo que no fue.)*

> 

**0.3** Tu objetivo 6 fija la meta en "mitigación superior al 80 %".
Lo medido es 100 %. ¿Dejamos la meta original en el objetivo (así se
ve que la superaste) o la actualizas?

> 

**0.4 — IMPORTANTE.** Dijiste que probaste "también en producción
real". ¿Producción **tuya**, del **plantel con permiso**, o de
**alguien más**? Si fue con autorización se puede contar y suma; si
no, lo dejamos fuera del documento.

> 

---

# BLOQUE 1 — §2 Introducción *(3 preguntas, 5 min)*

**1.1** Si alguien te dice "dame IACIBERSECURITY", ¿qué le entregas?
¿Software que instala? ¿Un método que sigue? ¿Algo a lo que se
conecta?

> 

**1.2** De las otras dos opciones (producto / proceso / servicio), ¿por
qué no? Una razón para cada una basta.

> 

**1.3** En una frase: ¿qué entrega tu sistema al final?

> 

---

# BLOQUE 2 — §3.4 Patentes *(2 preguntas, 10 min)*

> Antes de contestar, abre `busqueda_patentes.md` y échale ojo a las
> dos más cercanas a tu tema: **US 11,803,646** y **US 11,568,057**.

**2.1** ¿Encontraste alguna patente que haga lo mismo que tu ciclo
completo —detectar, corroborar con control negativo, corregir y
verificar el cierre— o están separadas por líneas?

> 

**2.2** ¿Consultaste IMPI? Si sí, ¿con qué términos y qué salió? Si no
aún, dilo y lo dejamos como pendiente honesto.

> 

---

# BLOQUE 3 — §4.1 El problema técnico *(4 preguntas, 10 min)*

> Regla: si en tus respuestas aparecen "estudiante", "aprendizaje" o
> "formación", todavía no es el problema **técnico**.

**3.1** ¿Qué hace mal, técnicamente, una herramienta de auditoría
automatizada?

> 

**3.2** ¿Qué consecuencia tiene eso en el informe que entrega? ¿Qué
tiene que hacer quien lo recibe?

> 

**3.3** ¿Qué otra cosa no hace ninguna, después de reportar?

> 

**3.4** ¿Por qué ninguna publica su propia tasa de error?

> 

---

# BLOQUE 4 — §5 Utilidad metodológica *(3 preguntas, 10 min)*

**4.1** El control negativo —repetir la prueba con un valor
inofensivo— ¿sirve solo para tu sistema, o lo podría usar cualquiera
que construya un detector de lo que sea?

> 

**4.2** Construir un objetivo de verdad conocida para medirte: ¿por qué
es una idea reutilizable fuera de tu proyecto?

> 

**4.3** Alguien que nunca use tu código, ¿qué se lleva de aquí?

> 

---

# BLOQUE 5 — §8.3 Condiciones de prueba *(4 preguntas, 10 min)*

**5.1** **Objetivos del laboratorio.** ¿Por qué construiste dos y no
uno? ¿Qué te permite saber un objetivo que hiciste tú, que uno real no?

> 

**5.2** **Objetivo de control, dos modos.** ¿Por qué hacen falta los
dos? *(Pista: con solo el limpio, un detector que no reporte nada saca
puntuación perfecta.)*

> 

**5.3** **Cuatro zonas DNS inyectadas.** ¿Por qué inventadas y no un
dominio real? *(Pista: no puedes registrar un dominio con comodín y
AXFR abierto solo para medir.)*

> 

**5.4** **OWASP PyGoat.** ¿Por qué hacía falta un objetivo que tú no
escribiste?

> 

---

# BLOQUE 6 — §8.4 Habilidades de ingeniería *(el más importante, 15 min)*

> Este es el apartado donde tu voz más se nota. Contesta en primera
> persona, como se lo contarías a un amigo.

**6.1** Marca las que sean ciertas y añade las que falten:

```
□ Escribir código que otros puedan leer y mantener
□ Probar mi propio código en serio (no solo "funciona")
□ Medir en vez de suponer
□ Leer documentación técnica en inglés (RFC, normas)
□ Usar Git de verdad, no solo guardar
□ Depurar algo que falla sin saber por qué
□ Diseñar en módulos en vez de un archivo enorme
□ Darme cuenta de cuándo mi propio resultado está mal
□ ___________________
□ ___________________
```

**6.2** Acuérdate de un día en que te quedaste **trabado** — no que
fuera largo, sino que ya no sabías qué probar. ¿Qué estabas
intentando hacer?

> 

**6.3** ¿Cómo saliste de ahí? ¿Se te ocurrió, lo buscaste, lo probaste
a ciegas, alguien te dijo algo?

> 

**6.4** Dijiste que creías que "era muy difícil vulnerar sistemas".
¿De dónde te venía esa idea? ¿Películas, clases, lo que se dice?

> 

**6.5** ¿Cuál fue el momento exacto en que se te cayó esa idea? ¿Qué
estabas haciendo cuando pensaste *"espérate, esto no era tan
difícil"*?

> 

**6.6** Y ahora que lo sabes: ¿te asustó, te motivó, te cambió cómo
programas?

> 

---

# BLOQUE 7 — §9.1 Interpretación de resultados *(4 preguntas, 10 min)*

**7.1** Un informe con **cero falsos positivos**: ¿qué le cambia a
quien lo recibe? ¿Qué podía hacer antes y qué puede hacer ahora?

> 

**7.2** La IA generó el **98.6 %** de los parches y la mitigación
siguió en **100 %**. ¿Qué demuestra eso exactamente? *(Cuidado:
demuestra algo más preciso que "la IA sirve".)*

> 

**7.3** El tiempo de análisis **no cumplió** el umbral de 20 s (dio
24.74 s). ¿Por qué pasó, y por qué lo reportas en vez de esconderlo?

> 

**7.4** Los **255 falsos positivos** que corregiste durante el
desarrollo: ¿por qué los reportas si te hacen quedar mal?

> 

---

# BLOQUE 8 — §9.2 Comparación con lo existente *(3 preguntas, 10 min)*

**8.1** ZAP y Burp **detectan**. Tú detectas, corroboras, corriges y
verificas. De esos cuatro pasos, ¿cuál es el que de verdad te
distingue, y por qué?

> 

**8.2** Ninguna de esas herramientas publica su tasa de error. ¿Por
qué tú sí puedes?

> 

**8.3** ¿En qué son **mejores ellas** que tú? *(Contéstala en serio.
Un apartado comparativo donde ganas en todo no se lo cree nadie.)*

> 

---

# BLOQUE 9 — §10 Conclusiones *(5 preguntas, 10 min)*

**9.1** De las áreas que lista el anexo —ciencia, salud, sociedad,
economía, ambiente— ¿en cuál cae tu proyecto? Elige **una** y
defiéndela.

> 

**9.2** ¿A quién le cambia algo, concretamente?

> 

**9.3** Tus tres matrices dan precisión y sensibilidad de 1.000. Medir
contra PyGoat reveló **seis defectos** que ninguna detectaba. ¿Qué
aprendiste de eso?

> 

**9.4** ¿Qué harías distinto si empezaras de nuevo?

> 

**9.5** ¿Qué queda pendiente? *(Ya lo sabes: la tasa de recall contra
código ajeno sigue sin medirse.)*

> 

---

# BLOQUE 10 — §1 Resumen *(al final, 5 min)*

> Este se escribe **al último**, cuando ya contestaste todo lo demás.

**10.1** Si tuvieras que contarle el proyecto completo a alguien en el
tiempo que dura un elevador, ¿qué le dices?

> 

---

# Cuando termines

Mándamelo y te devuelvo:

- Los **6 apartados redactados** con tus respuestas, en el formato del
  anexo
- Ortografía, gramática y estilo corregidos
- El orden de las ideas acomodado
- Todo integrado en `ANEXO2_protocolo.md`, listo para PDF

Y si te atoras en un bloque, mándame los que sí tengas. No hace falta
que llegue completo de una vez.
