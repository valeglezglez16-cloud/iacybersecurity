# -*- coding: utf-8 -*-
"""Genera el PDF del dialogo del hackathon: 15 minutos, tres voces.

PDF por Chrome y no por Word porque el exportador de Word esta fallando
en esta maquina (error 25727), y un PDF que no sale no es una opcion.

Sin rayas largas en el cuerpo: las pausas van con comas, dos puntos y
parentesis.
"""
from __future__ import annotations

import html as H
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

SALIDA = Path(r"C:\Users\ISRAE\OneDrive\Documentos\cybersec_cms_lab"
              r"\docs\hackathon\entregables")
BASE = "DIALOGO_pitch_hackathon_IACYBERSECURITY"

A, B, C = "ISRAEL", "HAZIEL", "TERCERA VOZ"

CSS = """
@page { size: Letter; margin: 15mm 16mm 13mm 16mm; }
* { box-sizing: border-box; }
body { font-family: Calibri, Arial, sans-serif; font-size: 10.3pt;
       color: #141416; line-height: 1.34; margin: 0; }
h1 { font-size: 23pt; margin: 0 0 1px 0; letter-spacing: -.3px; }
.sub { font-size: 11.5pt; color: #5b5b63; margin: 0 0 6px 0; }
.meta { font-size: 8.8pt; font-weight: bold; color: #0a6ed1;
        letter-spacing: .4px; border-bottom: 1.6pt solid #0a84ff;
        padding-bottom: 5px; margin: 0 0 13px 0; }
h2 { font-size: 13pt; color: #0a6ed1; margin: 17px 0 5px 0;
     border-bottom: 1pt solid #0a84ff; padding-bottom: 3px;
     page-break-after: avoid; }
h3 { font-size: 10.6pt; margin: 11px 0 4px 0; page-break-after: avoid; }
p { margin: 0 0 5px 0; }
.voz { border-bottom: .8pt solid #d6d6db; padding-bottom: 3px;
       margin: 3px 0 8px 0; display: flex; justify-content: space-between;
       page-break-after: avoid; }
.voz b { color: #0a6ed1; font-size: 10.3pt; letter-spacing: .3px; }
.voz span { color: #6e6e73; font-size: 9.3pt; }
.d { border-left: 3pt solid #0a84ff; padding: 1px 0 1px 9px;
     margin: 6px 0 6px 2px; font-size: 11.6pt; line-height: 1.26;
     page-break-inside: avoid; }
.nota { font-size: 9.1pt; color: #5b5b63; font-style: italic;
        margin: 2px 0 6px 11px; }
.cambio { text-align: right; font-size: 8.3pt; font-weight: bold;
          color: #0a6ed1; letter-spacing: .6px; margin: 8px 0 3px 0; }
table { width: 100%; border-collapse: collapse; margin: 6px 0;
        font-size: 9.6pt; page-break-inside: avoid; }
th { background: #eef4fc; text-align: left; font-weight: bold;
     border-bottom: 1pt solid #b9c6d6; padding: 4px 6px; }
td { border-bottom: .6pt solid #dcdce1; padding: 4px 6px;
     vertical-align: top; }
td.c { text-align: center; white-space: nowrap; }
ol, ul { margin: 4px 0 6px 0; padding-left: 19px; }
li { margin-bottom: 4px; }
.preg { font-weight: bold; margin: 9px 0 2px 0; page-break-after: avoid; }
.caja { background: #f4f8fd; border-left: 3pt solid #0a84ff;
        padding: 7px 11px; margin: 10px 0; page-break-inside: avoid; }
.pb { page-break-before: always; }
"""


def esc(t):
    out, resto = "", t
    while "**" in resto:
        antes, _, resto = resto.partition("**")
        out += H.escape(antes)
        fuerte, _, resto = resto.partition("**")
        out += "<b>" + H.escape(fuerte) + "</b>"
    return out + H.escape(resto)


P = []
def h2(t): P.append(f"<h2>{esc(t)}</h2>")
def h3(t): P.append(f"<h3>{esc(t)}</h3>")
def p(t): P.append(f"<p>{esc(t)}</p>")
def d(t): P.append(f"<div class='d'>{esc(t)}</div>")
def nota(t): P.append(f"<div class='nota'>{esc(t)}</div>")
def cambio(): P.append("<div class='cambio'>CAMBIO DE VOZ</div>")
def voz(n, s): P.append(f"<div class='voz'><b>{esc(n)}</b>"
                        f"<span>{esc(s)}</span></div>")
def caja(t): P.append(f"<div class='caja'>{esc(t)}</div>")
def salto(): P.append("<div class='pb'></div>")
def tabla(filas, cab=True, clases=None):
    f = ["<table>"]
    for i, fila in enumerate(filas):
        et = "th" if (i == 0 and cab) else "td"
        celdas = ""
        for j, c in enumerate(fila):
            cl = " class='c'" if clases and j in clases and et == "td" else ""
            celdas += f"<{et}{cl}>{esc(str(c))}</{et}>"
        f.append(f"<tr>{celdas}</tr>")
    f.append("</table>")
    P.append("".join(f))
def lista(items, num=False):
    t = "ol" if num else "ul"
    P.append(f"<{t}>" + "".join(f"<li>{esc(i)}</li>" for i in items)
             + f"</{t}>")


# =========================================================================
P.append("<h1>Diálogo del pitch</h1>")
P.append("<p class='sub'>Tres voces, siete tramos, doce minutos y tres "
         "para preguntas</p>")
P.append("<p class='meta'>IACYBERSECURITY &nbsp;·&nbsp; Hackathon Jalisco "
         "Internacional 2026 &nbsp;·&nbsp; Reto 03, Industria 4.0</p>")

h2("Antes de nada")
p("**Esto es una guía, no un guion para leer.** Cada tramo trae la **idea** "
  "(lo único que hay que memorizar) y las **frases que conviene decir tal "
  "cual**, marcadas con barra azul: son las que cargan un número o un "
  "remate. Lo demás es suyo.")
p("**El cambio respecto a la presentación del miércoles está en el tramo 1.** "
  "Allí perdieron porque lo bueno del proyecto no se alcanzaba a ver en seis "
  "minutos. Aquí tienen quince y una demostración que corre en dieciséis "
  "segundos, así que lo primero que hace el jurado es **ver** el ataque "
  "funcionando. Las cifras vienen después, cuando ya les importa.")
tabla([
    ["Duración", "**12 minutos** de contenido, 3 para preguntas"],
    ["Reparto", f"{A} 4:00 · {B} 4:30 · {C} 3:30"],
    ["Cambios de voz", "4, marcados en el margen derecho"],
    ["Apoyo", "Las ocho láminas del pitch ya entregado"],
], cab=False)
p(f"Donde dice **{C}**, pongan el nombre antes de ensayar. Y comprueben el "
  "reparto: que los tres hablen de verdad es algo que los jurados miran.")

# ---------------------------------------------------------------- 1
h2("Tramo 1 · El ataque, sin explicar nada")
voz(A, "1:00  ·  lámina 1")
p("**La idea:** enseñar antes de contar. Ni una cifra todavía.")
p("Con la tienda ya abierta en pantalla y el tablero listo en la otra "
  "ventana. Pulsan **Ejecutar ciclo completo** mientras hablan.")
d("Esto es una tienda en línea. Vende peluches, tiene clientes registrados, "
  "y guarda sus correos y sus contraseñas. Es nuestra: la escribimos para "
  "esto y todos sus datos son inventados.")
d("Lo que está corriendo ahora mismo son doce ataques reales contra ella. No "
  "una simulación: peticiones de verdad.")
nota("Señalar la pantalla cuando salgan los hallazgos. Pausa de dos segundos.")
d("Aquí están los correos y las contraseñas de sus clientes. Tardó siete "
  "segundos.")
d("Buenos días. Somos IACYBERSECURITY y venimos al Reto 03.")
nota("El saludo va AQUÍ, no al principio. Los primeros diez segundos son los "
     "únicos que están garantizados y no se regalan a una presentación.")

# ---------------------------------------------------------------- 2
h2("Tramo 2 · El problema, y por qué Tonalá")
voz(A, "2:00  ·  láminas 2 y 3")
p("**La idea:** miles de negocios de Jalisco ya operan por internet y nadie "
  "les revisa la puerta. Y hay un municipio donde eso aprieta más.")
d("En Jalisco hay **ciento seis mil ochocientas dieciséis** unidades "
  "económicas que usaron internet para su operación. El dato es de los "
  "Censos Económicos de dos mil veinticuatro, y es **la primera vez que el "
  "censo lo pregunta**.")
d("El **noventa y cuatro coma dos por ciento** de las unidades económicas "
  "del estado son microempresas, de diez personas o menos. No tienen área "
  "de sistemas.")
d("Y la proporción que vende por internet casi se duplicó entre dos mil "
  "dieciocho y dos mil veintitrés: del dos coma siete al cuatro coma siete "
  "por ciento.")
p("**Ahora el salto a Tonalá.** Es lo que convierte un dato estatal en un "
  "objetivo concreto.")
d("Elegimos Tonalá porque es donde hay **muchos negocios muy pequeños**. "
  "Diecinueve mil quinientos veintitrés establecimientos, y el noventa y "
  "cinco coma siete por ciento ocupa a diez personas o menos.")
d("Por valor agregado, Tonalá aporta **cero coma treinta y cinco** puntos "
  "por cada punto de unidades económicas. Zapopan aporta uno coma ochenta. "
  "Son negocios pequeños, muchos, y con poco margen para pagar una "
  "auditoría.")
d("Estimamos unas **cinco mil doscientas** unidades conectadas. Ninguna "
  "tiene cómo comprobar que esa conexión no es una puerta abierta.")
cambio()

# ---------------------------------------------------------------- 3
h2("Tramo 3 · Qué hace, y la idea que lo distingue")
voz(B, "2:00  ·  lámina 4")
p("**La idea:** el ciclo cerrado, y el control negativo explicado con la "
  "vacuna. Este bloque es cerrado: apréndelo completo.")
d("Un escáner de seguridad encuentra la falla, la anota en un informe y ahí "
  "se queda. Nosotros cerramos el ciclo: **atacar, corroborar, corregir y "
  "volver a atacar.**")
nota("Marcar los cuatro pasos con la mano. Es lo que los hace recordables.")
p("**Y ahora la parte que nos distingue.** Bajar la velocidad aquí.")
d("¿Cómo se comprueba que una vacuna sirve? No se le pregunta al paciente si "
  "se siente protegido. Se le inyecta el virus controlado, se deja que el "
  "cuerpo responda, y **se lo vuelve a exponer** para ver si de verdad hay "
  "inmunidad.")
d("Pero en un estudio de verdad hay algo más: el **grupo placebo**. Si el "
  "grupo que no recibió nada también mejora, el resultado no valía nada.")
d("Eso es nuestro **control negativo**. Cada hallazgo se repite con un valor "
  "inofensivo en el mismo campo. Si el criterio también se activa **sin "
  "ataque**, el hallazgo se descarta: no medía lo que decía medir.")
d("Gracias a eso corregimos **doscientas cincuenta y cinco** falsas alarmas "
  "de nuestra propia herramienta. El buscador de rutas, solo él, daba "
  "**noventa y cuatro**. Hoy da **cero**.")
p("**Y el dato de la búsqueda de patentes**, que es el que sostiene que la "
  "idea es nuestra:")
d("Revisamos Google Patents, Justia, USPTO, Espacenet y WIPO. Hay patentes "
  "de remediación automática, pero **en ninguna ficha aparece un sistema que "
  "compruebe que su propio criterio no se activa sin ataque.**")

# ---------------------------------------------------------------- 4
h2("Tramo 4 · La demostración completa")
voz(B, "2:30  ·  en el tablero")
p("**La idea:** que lo vean correr entero. Es la carta más fuerte y ningún "
  "proyecto de hardware puede hacer esto delante del jurado.")
p("Antes de tocar nada, la frase de encuadre. Va **siempre**.")
d("Todo esto corre en esta computadora. La dirección es ciento veintisiete "
  "punto cero punto cero punto uno: **nunca sale de aquí**. Y el objetivo es "
  "nuestro.")
p("**Lanzan el ciclo y narran mientras corre.** Son dieciséis segundos.")
d("Doce ataques, los doce aciertan. Las correcciones se aplican, se limpia "
  "el estado, y **vuelve a atacar**. Las doce quedaron cerradas.")
d("Y los catorce flujos de usuario legítimo siguen funcionando. **Mitigar "
  "rompiendo la aplicación no es mitigar**, así que eso también se mide.")
p("**Ahora recorren las tres pestañas**, que quedaron cargadas solas:")
tabla([
    ["Pestaña", "Qué enseñar"],
    ["Ataques", "Los doce hallazgos, con su severidad"],
    ["Análisis IA", "Las doce fichas: OWASP, CWE, ATT&CK y CVSS"],
    ["Parches", "El diff real: la consulta insegura y la parametrizada"],
])
p("**Y el detalle que vale la pena señalar**, porque contesta antes de que "
  "lo pregunten:")
d("Fíjense en que cada ficha dice **catálogo local**, y arriba la conexión "
  "con el modelo está activa. No la usamos: **esto funciona sin internet**, "
  "y es la misma remediación con la que medimos todo lo que les vamos a "
  "enseñar ahora.")
cambio()

# ---------------------------------------------------------------- 5
h2("Tramo 5 · Lo que medimos")
voz(C, "1:30  ·  lámina 5")
p("**La idea:** las cifras, con su intervalo y con el criterio que falló. "
  "Decir lo segundo es lo que hace creíble lo primero.")
d("Montamos un banco de verdad conocida: **dos objetivos, doce "
  "vulnerabilidades y tres repeticiones**. Setenta y dos corridas.")
caja("Esta frase va tal cual, y es la que les quita de encima la única "
     "pregunta que les puede doler:")
d("Son setenta y dos corridas, pero **veinticuatro casos** independientes. "
  "Como las tres repeticiones de un mismo caso no son pruebas "
  "independientes, el intervalo de confianza lo calculamos sobre los "
  "veinticuatro: del **ochenta y cinco coma ocho al cien por ciento**, con "
  "noventa y cinco por ciento de confianza.")
d("Detección: **cien por ciento**. Mitigación verificada al volver a atacar: "
  "**cien por ciento**. Preservación funcional: **cien por ciento**.")
d("Falsas alarmas: **cero observadas**. Y cero observado no es tasa cero: "
  "con veinticuatro casos, lo honesto es decir que la tasa real está **por "
  "debajo del once coma siete por ciento**.")
p("**Y el criterio que no se cumplió. No se lo salten.**")
d("Nos pusimos seis umbrales y **uno no se cumplió**: el análisis con "
  "inteligencia artificial tarda entre veinticuatro coma siete y cuarenta "
  "coma siete segundos, y el umbral era veinte. La causa está medida: es el "
  "límite de la cuenta gratuita, no el cómputo. La detección, que no llama "
  "al modelo, tarda **cero coma sesenta y siete segundos**.")
d("Lo decimos porque los umbrales los fijamos **antes** de medir.")

# ---------------------------------------------------------------- 6
h2("Tramo 6 · Datos, disciplinas y viabilidad")
voz(C, "2:00  ·  láminas 6 y 7")
p("**La idea:** los tres criterios del reto que se comprueban con una lista. "
  "Rápido y sin adornos.")
d("Usamos **tres conjuntos de datos oficiales** del catálogo del reto, todos "
  "del INEGI.")
tabla([
    ["Dataset", "Qué tomamos"],
    ["20 · Censo Económico 2023, municipal",
     "La participación de cada municipio. Con eso elegimos Tonalá."],
    ["27 · Uso de tecnología digital en los negocios",
     "Las 106 816 unidades con internet y las ventas por tamaño."],
    ["09 · DENUE, mayo 2024",
     "Los 19 523 establecimientos de Tonalá por sector y tamaño."],
])
d("Y **tres áreas de conocimiento**: ingeniería de software, seguridad "
  "informática, y estadística con diseño experimental, que es de donde sale "
  "el banco de verdad conocida y el control negativo.")
p("**Ahora viabilidad**, que es el criterio donde más aprietan en Industria "
  "4.0.")
d("**Escala:** una computadora común con Python. Sin servidor, sin cuentas y "
  "sin permisos de administrador. Una sola persona puede revisar varios "
  "negocios desde el mismo equipo.")
d("**Costo:** cero pesos en licencias y en operación. El costo real es el "
  "tiempo de una persona capacitada, y el ciclo completo son minutos.")
d("**Empresa objetivo:** microempresa o pequeña empresa de Tonalá, de "
  "comercio, servicios o manufactura, con una aplicación web propia y sin "
  "área de sistemas.")
cambio()

# ---------------------------------------------------------------- 7
h2("Tramo 7 · Los límites, y el cierre")
voz(A, "1:00  ·  lámina 8")
p("**La idea:** decir lo que falta, en voz alta y sin que se lo saquen. Es "
  "lo que separa un proyecto medido de uno que solo se presenta bien.")
d("Queremos ser claros con lo que todavía no hace.")
d("El umbral de veinte segundos no se cumplió. El parche automático funciona "
  "hoy sobre nuestras aplicaciones de prueba: en un sitio real, **nosotros "
  "detectamos y explicamos, y el parche lo aplica quien mantiene el sitio**.")
d("Nuestra sensibilidad frente a código que no escribimos **no está "
  "medida**. Lo probamos contra OWASP PyGoat, que es de terceros: dos "
  "hallazgos corroborados y cero falsos. Pero esa aplicación expone más "
  "laboratorios de los que encontramos, así que **no podemos decir dos de "
  "dos**.")
d("Y falta lo más importante: probarlo en negocios reales de Tonalá.")
p("**El cierre.** Vuelve al principio y cierra el círculo.")
d("Empezamos enseñándoles las contraseñas de una tienda saliendo en "
  "pantalla. La diferencia con un escáner es que nosotros no les entregamos "
  "el informe y nos vamos: **cerramos la falla y volvemos a atacarla delante "
  "de ustedes.**")
d("Gracias.")

# ---------------------------------------------------------------- reparto
salto()
h2("El reparto, en números")
tabla([
    ["Tramo", "Voz", "Min"],
    ["1 · El ataque, sin explicar", A, "1:00"],
    ["2 · El problema y Tonalá", A, "2:00"],
    ["3 · Qué hace y el control negativo", B, "2:00"],
    ["4 · La demostración completa", B, "2:30"],
    ["5 · Lo que medimos", C, "1:30"],
    ["6 · Datos, disciplinas y viabilidad", C, "2:00"],
    ["7 · Límites y cierre", A, "1:00"],
    ["**Total**", "", "**12:00**"],
], clases={2})
p("**Si los cortan a diez minutos:** quiten del tramo 2 lo de valor agregado "
  "y del tramo 6 la tabla de datasets (déjenla en pantalla y dígala en una "
  "frase). **Lo que no se recorta nunca:** el tramo 1, el control negativo "
  "del 3, el intervalo del 5 y el criterio que falló del 7.")

h2("Cómo ensayarlo")
lista([
    "**Cada uno aprende solo su parte**, pero los tres tienen que saber con "
    "qué frase les toca entrar. Esas cuatro frases de cambio son lo único "
    "que hay que tener clavado.",
    "**Dos pasadas sin pantalla**, con reloj. Si se pasan de trece minutos, "
    "no hablen más rápido: quiten frases.",
    "**Una pasada con el tablero**, para que el tramo 4 vaya al ritmo de lo "
    "que se ve y no al revés.",
    "**Arranquen el laboratorio veinte minutos antes** y corran el ciclo una "
    "vez completo. Si algo falla, les sobra tiempo para reiniciar.",
    "**La última de pie y en voz alta.** Sentados no se nota que una frase "
    "no se puede decir de corrido.",
], num=True)

# ---------------------------------------------------------------- no decir
salto()
h2("Lo que no se dice")
p("Ocho frases prohibidas. Todas son refutables en el acto, y cualquiera de "
  "ellas cuesta más que todo lo que se gana diciéndolas.")
tabla([
    ["No decir", "Decir"],
    ["«Sin servidor, sin internet, nada sale del equipo»",
     "El **análisis de seguridad** no sale del equipo. Lo único que puede "
     "salir es la consulta al modelo, y sin internet funciona con el "
     "catálogo local"],
    ["«Setenta y dos de setenta y dos»",
     "Setenta y dos corridas, **veinticuatro casos**. El intervalo se "
     "calcula sobre los veinticuatro"],
    ["«Cero falsos positivos» a secas",
     "Cero **observados** sobre veinticuatro casos; la tasa real está por "
     "debajo del once coma siete por ciento"],
    ["«Lo probamos en negocios de Tonalá»",
     "Falta probarlo en negocios reales. **Es un límite declarado**, no se "
     "insinúa lo contrario"],
    ["«La inteligencia artificial parchea cualquier sitio»",
     "El parche automático funciona hoy sobre nuestras aplicaciones de "
     "prueba. En un sitio real detectamos y explicamos"],
    ["«Dos de dos contra código ajeno»",
     "Dos corroborados y cero falsos, pero **la sensibilidad no está "
     "medida**"],
    ["«Una auditoría cuesta X pesos»",
     "Está fuera del presupuesto de una microempresa. **No digan una cifra "
     "que no hayan verificado**"],
    ["«Deja el sitio seguro» · «hackear»",
     "Cierra estas doce clases de vulnerabilidad y lo comprueba volviendo a "
     "atacar"],
])
caja("Y la regla de fondo, que es la del proyecto entero: **si no lo "
     "midieron, no lo digan.** Un número sin medición detrás es el único "
     "error que un jurado técnico no perdona, porque es el que los "
     "descalifica en todo lo demás.")

# ---------------------------------------------------------------- preguntas
salto()
h2("Si preguntan")
p("Las diez más probables, con la respuesta corta. **Contesten breve y "
  "paren.** Rellenar es lo que mete el error.")

PREGS = [
    ("¿Por qué esto es Industria 4.0 y no solo software?",
     "Porque automatiza un proceso productivo que hoy es manual, caro y "
     "escaso: la revisión de seguridad. El reto pide soluciones adaptadas a "
     "la escala y el presupuesto de las MIPYMES, y una auditoría "
     "profesional no lo está. Nosotros convertimos ese proceso en un ciclo "
     "que corre en dieciséis segundos en una computadora común."),
    ("¿Cómo sé que el cien por ciento no es casualidad?",
     "No lo sabe, y por eso publicamos el intervalo. Con veinticuatro casos, "
     "el cien por ciento significa, con noventa y cinco por ciento de "
     "confianza, algo entre ochenta y cinco coma ocho y cien."),
    ("¿Qué los diferencia de un escáner comercial?",
     "Dos cosas. Un escáner reporta y se va; nosotros corregimos y volvemos "
     "a atacar. Y nosotros medimos nuestras propias falsas alarmas y las "
     "publicamos: corregimos doscientas cincuenta y cinco de nuestra propia "
     "herramienta antes de llegar a cero."),
    ("¿Esto se puede usar para atacar un sitio ajeno?",
     "No. El motor rechaza cualquier objetivo que no sea local, sin "
     "excepción, y los módulos que pueden salir a internet exigen que quien "
     "los invoca declare que tiene permiso. Apuntarlo a un sitio ajeno sin "
     "autorización es delito en México, y el programa lo impide por diseño."),
    ("¿Y si el negocio no tiene el código de su sitio?",
     "Entonces detectamos y explicamos, y el parche lo aplica quien mantiene "
     "el sitio. El informe está escrito para que lo entienda alguien que no "
     "programa. Es un límite que declaramos en la lámina de límites."),
    ("¿Cuál es el modelo de negocio?",
     "Revisión de seguridad verificada, con autorización por escrito. El "
     "costo en licencias es cero, así que lo que se cobra es el tiempo de "
     "una persona capacitada. Una sola persona puede revisar varios "
     "negocios desde el mismo equipo."),
    ("¿Qué pasa si la inteligencia artificial se equivoca?",
     "Entra el catálogo local. El parche del modelo pasa por las mismas "
     "validaciones que cualquier otro, y si no las pasa, no se aplica. "
     "Entre tres y siete de sus doce parches no pasan según la corrida, y "
     "por eso las cifras que publicamos se miden con el catálogo, que sí es "
     "determinista."),
    ("¿La inteligencia artificial decide qué es vulnerable?",
     "No. El modelo explica y propone, nunca cambia un veredicto. Verificar "
     "es observar el efecto en el objetivo, y el modelo no toca el objetivo: "
     "lee un texto y opina. De hecho nos pasó: le pedimos a un modelo que "
     "verificara unos hallazgos y devolvió evidencia técnica detallada de un "
     "servidor que no existe. Por eso en nuestra arquitectura solo anota."),
    ("¿Por qué Tonalá y no Guadalajara?",
     "Porque Tonalá tiene muchos negocios muy pequeños: noventa y cinco coma "
     "siete por ciento ocupa a diez personas o menos, y aporta cero coma "
     "treinta y cinco puntos de valor agregado por punto de unidades frente "
     "al uno coma ochenta de Zapopan. Es donde el presupuesto para "
     "seguridad es más escaso."),
    ("¿Funciona contra código que ustedes no escribieron?",
     "Lo probamos contra OWASP PyGoat, que es de terceros: dos hallazgos "
     "corroborados y cero falsos. Pero no podemos decir dos de dos, porque "
     "esa aplicación expone más laboratorios de los que encontramos. Nuestra "
     "sensibilidad frente a código ajeno no está medida."),
]
for q, a in PREGS:
    P.append(f"<div class='preg'>«{esc(q)}»</div>")
    d(a)

h2("Antes de entrar")
lista([
    "El laboratorio arrancado y el ciclo corrido **una vez completo**.",
    "El tablero en la pestaña **Pipeline**, con la tienda como objetivo (ya "
    "arranca así).",
    "La tienda abierta en otra ventana, para el tramo 1.",
    "El modo **Demostración (sin internet)** seleccionado. No dependan de la "
    "red de la sede.",
    "Las ocho láminas abiertas y en pantalla completa.",
    "Batería al cien y cargador puesto.",
])

# =========================================================================
doc = (f"<!doctype html><html lang='es'><head><meta charset='utf-8'>"
       f"<title>Diálogo del pitch · IACYBERSECURITY</title>"
       f"<style>{CSS}</style></head><body>" + "".join(P) + "</body></html>")

tmp = Path(os.environ["LOCALAPPDATA"]) / "Temp" / "dlg_hack"
tmp.mkdir(parents=True, exist_ok=True)
fuente = tmp / "d.html"
fuente.write_text(doc, "utf-8")
SALIDA.mkdir(parents=True, exist_ok=True)
destino = SALIDA / (BASE + ".pdf")

chromes = [r"C:\Program Files\Google\Chrome\Application\chrome.exe",
           r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
           r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"]
exe = next((c for c in chromes if Path(c).exists()), None)
if not exe:
    sys.exit("no hay Chrome ni Edge")
perfil = tmp / "perfil"
subprocess.run([exe, "--headless=new", "--disable-gpu",
                "--no-pdf-header-footer", f"--user-data-dir={perfil}",
                f"--print-to-pdf={destino}", fuente.as_uri()],
               check=True, timeout=120,
               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(0.5)
shutil.rmtree(perfil, ignore_errors=True)
print("pdf:", destino, destino.stat().st_size, "bytes")
