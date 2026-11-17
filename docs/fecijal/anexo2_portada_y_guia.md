# Anexo 2 — Portada y guion de redacción

**IACIBERSECURITY** · FECIJal 2026

> Cómo usar este documento: la **portada** está lista para copiar. El
> resto **no es texto para entregar** — son las preguntas que cada
> apartado te hace, con el dato tuyo que las contesta. Tú escribes las
> respuestas con tus palabras. Eso es lo que el Anexo 3 permite en 2.1
> y 2.3 (organización preliminar de ideas y estructura validada por
> ti) y lo que la sección 3 prohíbe que haga yo.

---

## PORTADA (lista)

```
FERIA ESTATAL DE CIENCIAS E INGENIERÍAS DEL ESTADO DE JALISCO 2026

                        IACIBERSECURITY

Núm. de ID: [lo da la plataforma app.femeci.mx al registrar]

Tipo de proyecto: Ingenierías
Categoría: Educación media superior
Área de Conocimiento: Sistemas Informáticos

Nombre de los participantes:
    Israel Valeriano González González
    Haziel González Casas

Nombre del asesor:
    Pedro Ulises Martínez Rangel

[día] de [mes] de 2026
```

**Ojo con dos cosas que el anexo dice explícitamente:**

- *"no se incluye el nombre de la institución educativa ni su
  logotipo"* — la portada NO lleva CETI por ningún lado.
- Sí lleva *"el nombre del evento, sede y el logotipo de la Feria"*.
  El logotipo de FECIJal lo tienes que conseguir de la convocatoria o
  del sitio de COECYTJAL.

## FORMATO (obligatorio, del anexo)

| | |
|---|---|
| Tipo de letra | Arial o Times New Roman |
| Tamaño | 12 puntos |
| Interlineado | 1.5 |
| Alineación | Justificado completo |
| Espacio entre párrafos | 2 puntos |
| Márgenes | Normal, 2.54 cm por lado |
| Hojas | Sin logotipos institucionales, **numeradas** |
| Se sugiere | Índice, y pie de página con el nombre del proyecto |

---

# GUION POR APARTADO

Cada bloque trae: qué pide el anexo · qué dato tuyo lo contesta.
Las **preguntas** son para que las respondas escribiendo.

---

## 1. Resumen del proyecto

**Pide:** descripción concisa que permita entender la naturaleza y el
alcance, utilizable como ficha técnica.

**Tienes:** las cifras de `reports/`.

**Contesta escribiendo:**
- ¿Qué hace tu sistema, en dos frases, para alguien que no sabe de
  seguridad?
- ¿Qué problema concreto resuelve?
- ¿Cuál es el resultado que más te enorgullece y por qué?

---

## 2. Introducción

**Pide:** propósito y relevancia · impacto · si es producto, proceso o
servicio · en qué consiste el desarrollo tecnológico.

**Contesta escribiendo:**
- ¿Por qué te metiste en esto? (la respuesta honesta, no la de folleto)
- ¿IACIBERSECURITY es un producto, un proceso o un servicio? Justifica
  cuál de los tres y por qué no los otros dos.
- Si tuvieras que explicarle a tu abuela qué construiste, ¿qué dirías?

---

## 3. Antecedentes

**Pide:** revisión de publicaciones **con máximo 5 años de
antigüedad** · búsqueda en bases de **patentes y diseños
industriales** · diferencias de tu desarrollo frente a lo que ya
existe, en funcionamiento y componentes.

**Tienes:** ZAP, Burp, Nuclei, ffuf, feroxbuster, SSLyze, testssl.sh,
DVWA, Juice Shop, PyGoat.

**Pendiente tuyo:** este apartado es el que más te falta. Pide fuentes
**arbitradas**, y tu bibliografía son RFCs y repositorios. Además pide
una búsqueda de **patentes** que no has hecho.

**Contesta escribiendo:**
- ¿En qué se parece tu sistema a ZAP o Nuclei, y en qué NO?
- De las herramientas que estudiaste, ¿cuál se acerca más y qué le
  falta exactamente?
- ¿Por qué el ciclo cerrado (detectar → corregir → verificar) no lo
  hace ninguna?

---

## 4. Definición de la meta de ingeniería

**Pide:** el problema **técnico** (solo cuestiones técnicas) ·
criterios de solución · la solución identificada y sus restricciones.

**Tienes:** la tabla de criterios de éxito con sus umbrales, y las
restricciones reales (solo objetivo local, cuota de la API, alcance
del fuzzer).

**Contesta escribiendo:**
- En una frase técnica: ¿qué problema resuelve tu sistema?
- ¿Cómo sabes que lo resolviste? (ahí van tus umbrales)
- ¿Qué NO puede hacer tu sistema, y por qué lo dejaste fuera?

---

## 5. Justificación

**Pide:** relevancia, impacto e innovación · al menos uno de:
relevancia social, implicaciones prácticas, valor teórico, utilidad
metodológica.

**Sugerencia de cuál elegir:** el tuyo más fuerte es **utilidad
metodológica** — el control negativo aplicado a hallazgos de
seguridad. Eso es aportación de método, no de producto.

**Contesta escribiendo:**
- ¿A quién le sirve esto y por qué hoy no lo tiene?
- ¿Qué aprendiste que otro podría reutilizar aunque no use tu código?

---

## 6. Objetivos

**Pide:** general (realista, medible, congruente con la meta) ·
específicos, **mínimo 3 y máximo 7**, enfocados a alcanzarla.

**Contesta escribiendo:** redacta el general en una sola oración, y
luego lista las actividades concretas que hiciste para lograrlo. Si te
salen más de 7, agrupa.

---

## 7. Diseño y metodología

**Pide:** qué componentes y materiales se necesitan · **imágenes,
diagramas o dibujos** que describan la metodología.

**Tienes:** la arquitectura en módulos, y el diagrama de flujo del
ciclo que hicimos para la ficha SOLACYT.

**Pendiente tuyo:** el anexo pide imágenes explícitamente. Necesitas
al menos el diagrama del ciclo y una captura del panel.

---

## 8. Ejecución y construcción

**Pide:** **las condiciones en las que probaste el prototipo** · qué
habilidades de ingeniería obtuviste.

**Tienes:** los tres arneses, los cuatro escenarios de zona, el
objetivo de control en dos modos, y la prueba contra PyGoat.

**Contesta escribiendo:**
- ¿Qué sabías de ingeniería en mayo y qué sabes ahora?
- ¿Cuál fue la parte más difícil y cómo la resolviste?
- El segundo es importante: **ese apartado es donde tu voz se nota
  más**, y es el que un evaluador usa para saber si el proyecto es
  tuyo.

---

## 9. Resultados

**Pide:** que el resultado sea una solución innovadora · **comparación
documentada con lo que existe** · que presente una solución viable.

**Tienes:** las tablas de `reports/`, las tres matrices de confusión,
y los 255 falsos positivos corregidos.

**Contesta escribiendo:** las cifras ya existen; lo que falta es que
tú digas **qué significan**. ¿Por qué importa un FP = 0? ¿Qué cambia
para quien recibe el informe?

---

## 10. Conclusiones

**Pide:** impacto en ciencia, salud, sociedad, economía o ambiente ·
**cuál fue el aprendizaje del proceso**.

**Contesta escribiendo:**
- ¿Qué te llevas de haber medido contra PyGoat y encontrar seis bugs
  que tus tres matrices no veían?
- Si empezaras de nuevo, ¿qué harías distinto?

---

## 11. Referencias bibliográficas

**Pide:** **al menos 5 fuentes actuales, arbitradas y pertinentes** ·
preferentemente formato APA.

**Estado:** tienes ~30 fuentes verificables (RFCs, OWASP, MITRE,
repositorios) pero **casi ninguna arbitrada**. Solo veo un artículo
académico: Happe y Cito (2023).

**Faltan al menos 4 fuentes arbitradas de los últimos 5 años.**
Buscarlas y darles formato APA sí lo puedo hacer contigo (Anexo 3,
punto 2.4). Leerlas y decidir cuáles citas es tuyo.

---

## Orden sugerido para escribir

No empieces por la introducción. Empieza por donde más sabes y menos
te cuesta, y deja el resumen para el final:

1. **Ejecución y construcción** — es tu historia, sale sola
2. **Resultados** — las cifras ya están, solo interpreta
3. **Meta de ingeniería** y **Objetivos** — cortos y concretos
4. **Diseño y metodología** — apóyate en los diagramas
5. **Conclusiones** — lo de PyGoat es material de primera
6. **Antecedentes** — el que más investigación pide
7. **Justificación** e **Introducción**
8. **Resumen** — al final, cuando ya sabes qué resumir
