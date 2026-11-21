# -*- coding: utf-8 -*-
"""Dialogo del pitch, version de CUATRO puntos. 10 minutos, Zoom, tres voces.

Estructura pedida: presentarse, la problematica, como funciona, el nicho,
y mostrar el proyecto.

PDF por Chrome: el exportador de Word falla en esta maquina (error 25727).
Sin rayas largas en el cuerpo.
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
BASE = "DIALOGO_pitch_4puntos_IACYBERSECURITY"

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
P.append("<p class='sub'>Cuatro puntos, tres voces, nueve minutos y cuarto</p>")
P.append("<p class='meta'>IACYBERSECURITY &nbsp;·&nbsp; Equipo 46 "
         "&nbsp;·&nbsp; Reto 03, Industria 4.0 &nbsp;·&nbsp; "
         "Exposición virtual por Zoom</p>")

h2("Antes de nada")
p("**Esto es una guía, no un guion para leer.** Cada punto trae la **idea** "
  "(lo único que hay que memorizar) y las **frases que conviene decir tal "
  "cual**, marcadas con barra azul: son las que cargan un número o un "
  "remate. Lo demás es suyo.")
tabla([
    ["Estructura", "Presentarse, la problemática, cómo funciona, el nicho, "
                   "y mostrar el proyecto"],
    ["Duración", "**9:15**, sobre un máximo de 10. El margen es a propósito"],
    ["Reparto", f"{A} 3:40 · {B} 2:35 · {C} 3:00"],
    ["Formato", "**Virtual por Zoom**, con pantalla compartida"],
    ["Apoyo", "Las ocho láminas del pitch ya entregado"],
], cab=False)
p(f"Donde dice **{C}**, pongan el nombre antes de ensayar.")
caja("**Diez minutos es un máximo, no una meta.** Terminar en nueve y cuarto "
     "deja aire para que alguien tosa, para que el tablero tarde un segundo "
     "de más, y para no acabar atropellados. Pasarse cuesta puntos: el "
     "tiempo es parte de la rúbrica.")

# ---------------------------------------------------------------- 0
h2("Presentación")
voz("LOS TRES", "0:45  ·  lámina 1")
p("**La idea:** que el jurado vea a los tres desde el primer minuto. "
  "**Aportación de todo el equipo es un criterio de la rúbrica**, y aquí se "
  "empieza a ganar.")
p("Cada uno dice su nombre y **qué hizo**, en una frase. No el currículum: "
  "qué parte del proyecto es suya.")
d("Buenos días. Somos el equipo cuarenta y seis y presentamos "
  "IACYBERSECURITY al Reto Tres, de Industria cuatro punto cero.")
d(f"Yo soy Israel Valeriano. Escribí el motor de ataque y el sistema de "
  f"medición.")
d("Yo soy Haziel González, y me encargué de [SU PARTE].")
d("Yo soy [NOMBRE], y me encargué de [SU PARTE].")
nota("Rellenen esas dos partes antes de ensayar. Una frase basta: «del "
     "análisis de datos del INEGI», «de la interfaz», «de la documentación "
     "y las pruebas». Que sea verdad y que sea distinto.")
d("Nuestro proyecto revisa la seguridad de una página web, corrige lo que "
  "encuentra, y lo comprueba volviendo a atacar.")
nota("Esa última frase es la promesa. Todo lo que sigue la desarrolla.")

# ---------------------------------------------------------------- 1
h2("1 · La problemática")
voz(A, "1:50  ·  láminas 2 y 3")
p("**La idea:** miles de negocios de Jalisco ya operan por internet y nadie "
  "les revisa la puerta. Y las herramientas que existen solo avisan.")
p("Abran con la imagen. Es lo que hace que las cifras signifiquen algo.")
d("Imaginen que contratan a un cerrajero para revisar su casa. Prueba cada "
  "puerta, cada ventana, y al final les entrega una hoja: «la ventana del "
  "patio abre». Y se va. La ventana sigue abierta.")
d("Eso es lo que hace hoy una herramienta de seguridad. Encuentra la falla, "
  "la anota en un informe, y ahí se queda. Alguien tiene que entender ese "
  "informe, saber programar y tener acceso al código para cerrarla.")
p("**Ahora el tamaño del problema.** Estas tres cifras van tal cual:")
d("En Jalisco hay **ciento seis mil ochocientas dieciséis** unidades "
  "económicas que usaron internet para su operación. Es de los Censos "
  "Económicos de dos mil veinticuatro, y es **la primera vez que el censo lo "
  "pregunta**.")
d("El **noventa y cuatro coma dos por ciento** de las unidades económicas "
  "del estado son microempresas, de diez personas o menos. No tienen área "
  "de sistemas.")
d("Y la proporción que vende por internet casi se duplicó entre dos mil "
  "dieciocho y dos mil veintitrés.")
d("Digitalizarse les abre una puerta nueva, y ninguno tiene cómo comprobar "
  "que esa puerta está cerrada.")
cambio()

# ---------------------------------------------------------------- 2
h2("2 · Cómo funciona el programa")
voz(B, "2:20  ·  lámina 4")
p("**La idea:** el ciclo cerrado, y el control negativo explicado con la "
  "vacuna. Este bloque es cerrado: apréndelo completo y dilo con calma.")
d("Nuestro sistema hace cuatro cosas: **atacar, corroborar, corregir y "
  "volver a atacar.**")
nota("Marcar los cuatro pasos con la mano. Es lo que los hace recordables.")
d("Primero ataca: doce vulnerabilidades del OWASP Top Diez, con peticiones "
  "reales contra la aplicación. Después corrige. Y vuelve a atacar, para "
  "comprobar que la falla quedó cerrada.")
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
p("**Y el papel de la inteligencia artificial**, que conviene dejar claro "
  "antes de que lo pregunten:")
d("La inteligencia artificial explica en español qué pasó y propone la "
  "corrección. Pero **no decide**: nunca cambia un veredicto. Verificar es "
  "observar el efecto en el objetivo, y el modelo no toca el objetivo.")
d("Revisamos Google Patents, Justia, USPTO, Espacenet y WIPO. Hay patentes "
  "de remediación automática, pero **en ninguna ficha aparece un sistema que "
  "compruebe que su propio criterio no se activa sin ataque**.")
cambio()

# ---------------------------------------------------------------- 3
h2("3 · En qué nicho estamos enfocados")
voz(C, "1:30  ·  láminas 3 y 7")
p("**La idea:** para quién es, por qué Tonalá, y para quién **no** es. Decir "
  "lo último es lo que hace creíble lo primero.")
d("Esto no es para una empresa grande. Una empresa grande ya tiene "
  "herramientas comerciales y un equipo que las entiende.")
d("Es para la **micro y pequeña empresa de Tonalá** que ya vende por "
  "internet, no tiene área de sistemas y no puede pagar una auditoría.")
p("**Por qué Tonalá**, con los datos:")
d("Tonalá tiene **diecinueve mil quinientos veintitrés** establecimientos, y "
  "el **noventa y cinco coma siete por ciento** ocupa a diez personas o "
  "menos. Estimamos unas **cinco mil doscientas** unidades conectadas.")
d("Son negocios pequeños, muchos, y con poco margen. Por eso ahí el "
  "presupuesto para seguridad es el más escaso del área metropolitana.")
p("**Y la viabilidad**, que es lo que un jurado de Industria 4.0 pregunta:")
d("Corre en una computadora común. Sin servidor, sin cuentas y sin permisos "
  "de administrador. **Cero pesos en licencias y en operación**: el costo "
  "real es el tiempo de una persona capacitada.")
d("Y lo que **no** hace: no sustituye una auditoría profesional, y si el "
  "sitio lo mantiene un tercero, nosotros **detectamos y explicamos**, y el "
  "parche lo aplica quien tiene el código.")
cambio()

# ---------------------------------------------------------------- 4
h2("4 · Mostrar el proyecto")
voz(f"{A} conduce  ·  {C} lee las cifras", "2:50  ·  pantalla compartida")
p("**La idea:** que lo vean correr entero. **Demostración en vivo es un "
  "criterio propio de la rúbrica**, así que esto no es el cierre decorativo: "
  "es donde más se suma.")
p("Antes de tocar nada, la frase de encuadre. Va **siempre**.")
d("Esto que ven es una tienda en línea con clientes registrados. Es "
  "**nuestra**: la escribimos para esto y todos sus datos son inventados. "
  "La dirección es ciento veintisiete punto cero punto cero punto uno, o "
  "sea que **nunca sale de esta computadora**.")
p("**Lanzan el ciclo y narran mientras corre.** Son dieciséis segundos.")
d("Doce ataques reales. Los doce aciertan.")
nota("Cuando salgan los hallazgos, pausa de dos segundos y señalar.")
d("Aquí están los correos y las contraseñas de los clientes. Así de fácil se "
  "salen.")
d("Ahora se aplican las correcciones, se limpia el estado, y **vuelve a "
  "atacar**. Las doce quedaron cerradas. Y los catorce flujos de usuario "
  "legítimo siguen funcionando: **mitigar rompiendo la aplicación no es "
  "mitigar**, así que eso también se mide.")
p("**Recorren las tres pestañas**, que quedaron cargadas solas:")
tabla([
    ["Pestaña", "Qué enseñar"],
    ["Ataques", "Los doce hallazgos con su severidad"],
    ["Análisis IA", "Las doce fichas: OWASP, CWE, ATT&CK y CVSS"],
    ["Parches", "El diff real: la consulta insegura y la parametrizada"],
])
d("Y fíjense en que cada ficha dice **catálogo local**, con la conexión al "
  "modelo activa arriba. No la usamos: **esto funciona sin internet**.")
cambio()
p(f"**{C} cierra con las cifras.** Sin la pantalla, mirando a la cámara.")
d("Todo esto está medido sobre un banco de verdad conocida: dos objetivos, "
  "doce vulnerabilidades, tres repeticiones.")
caja("Esta frase va tal cual. Es la que les quita de encima la única "
     "pregunta que les puede doler:")
d("Son setenta y dos corridas, pero **veinticuatro casos** independientes. "
  "Como las repeticiones de un mismo caso no son pruebas independientes, el "
  "intervalo de confianza lo calculamos sobre los veinticuatro: del "
  "**ochenta y cinco coma ocho al cien por ciento**.")
d("Detección, mitigación y preservación funcional: **cien por ciento**. "
  "Falsas alarmas: **cero observadas**, y la tasa real está por debajo del "
  "once coma siete por ciento.")
p("**Y el criterio que no se cumplió. No se lo salten.**")
d("Nos pusimos seis umbrales y **uno no se cumplió**: el análisis con "
  "inteligencia artificial tarda entre veinticinco y cuarenta segundos, y el "
  "umbral era veinte. La causa está medida: el límite de la cuenta gratuita, "
  "no el cómputo.")
d("Lo decimos porque los umbrales los fijamos **antes** de medir. Gracias.")

# ---------------------------------------------------------------- reparto
salto()
h2("El reparto, en números")
tabla([
    ["Punto", "Voz", "Min"],
    ["Presentación", "Los tres", "0:45"],
    ["1 · La problemática", A, "1:50"],
    ["2 · Cómo funciona el programa", B, "2:20"],
    ["3 · En qué nicho estamos enfocados", C, "1:30"],
    ["4 · Mostrar el proyecto (demostración)", A, "1:45"],
    ["4 · Mostrar el proyecto (las cifras)", C, "1:05"],
    ["**Total**", "", "**9:15**"],
], clases={2})
tabla([
    ["Voz", "Tiempo total"],
    [A, "3:40"],
    [B, "2:35"],
    [C, "3:00"],
], clases={1})
p("**Si van cortos de tiempo en vivo**, lo primero que se quita es el dato "
  "de los cinco mil doscientos conectados del punto 3, y después la frase de "
  "las patentes del punto 2.")
caja("**Lo que no se recorta nunca:** el control negativo del punto 2, la "
     "demostración del punto 4 y el criterio que no se cumplió del final. "
     "Son los tres que los distinguen de cualquier otro proyecto, y dos de "
     "ellos son criterios de la rúbrica.")

h2("La rúbrica, y dónde se gana cada criterio")
tabla([
    ["Criterio", "Dónde se gana"],
    ["Estructura y calidad",
     "Cuatro puntos en orden, cada uno con una sola idea"],
    ["Propuesta de valor",
     "Punto 1 (el problema con datos del INEGI) y punto 3 (nicho, escala, "
     "costo y empresa objetivo)"],
    ["**Demostración en vivo**",
     "Punto 4. **Es criterio propio**: el ciclo corre entero en dieciséis "
     "segundos delante del jurado"],
    ["Manejo de preguntas",
     "La hoja de diez preguntas de este documento"],
    ["**Aportación de todo el equipo**",
     "La presentación inicial a tres voces, y ninguno baja de dos y medio. "
     "**Es criterio propio**: que uno solo lleve el peso cuesta puntos"],
    ["Apoyo visual y tiempo",
     "Las ocho láminas, y terminar en 9:15 sobre un máximo de 10"],
])

h2("Lo específico de Zoom")
lista([
    "**Conéctense quince minutos antes.** Si hay otra exposición en curso, "
    "micrófono silenciado y esperar.",
    "**Nómbrense con el número de equipo**: `46_Israel`, `46_Haziel`, "
    "`46_<tercero>`. Los tres igual.",
    "**Usen varias conexiones**, que el comité lo permite: **una comparte "
    "las láminas y otra comparte el tablero**. Así el punto 4 no pierde "
    "veinte segundos cambiando de pantalla.",
    "**Compartan la VENTANA, no el escritorio.** Una notificación a mitad de "
    "la demostración se ve.",
    "**Silencien todos los micrófonos menos el de quien habla.** Con tres "
    "conexiones en la misma sala el acople es inmediato.",
    "**Prueben audio y pantalla compartida antes de entrar**, no al entrar.",
    "El asesor **puede estar pero no interviene**, salvo problema técnico.",
])
caja("**El riesgo propio de este formato:** el jurado ve su pantalla "
     "comprimida y por videollamada. Antes de entrar, **suban el zoom del "
     "navegador a 125 o 150 %** en el tablero y comprueben que los números "
     "grandes (0 abiertas, 12/12 cerradas) se distinguen.")
p("**Y el plan por si se cae la red:** tienen el video de demostración ya "
  "grabado. Si el tablero no responde, se dice en voz alta, se comparte el "
  "video y se sigue. Lo que no se hace es callar y pelear con la máquina "
  "mientras corre el reloj.")

h2("Cómo ensayarlo")
lista([
    "**Cada uno aprende solo su parte**, pero los tres tienen que saber con "
    "qué frase les toca entrar. Esas tres frases de cambio son lo único que "
    "hay que tener clavado.",
    "**Dos pasadas sin pantalla**, con reloj. El corte es a los **diez "
    "minutos** y la meta es 9:15. Si se pasan, no hablen más rápido: quiten "
    "frases.",
    "**Una pasada con el tablero**, para que el punto 4 vaya al ritmo de lo "
    "que se ve y no al revés.",
    "**Arranquen el laboratorio veinte minutos antes** y corran el ciclo una "
    "vez completo. Si algo falla, les sobra tiempo para reiniciar.",
])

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
     "Falta probarlo en negocios reales. **Es un límite declarado**"],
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
     "error que un jurado técnico no perdona.")

# ---------------------------------------------------------------- preguntas
salto()
h2("Si preguntan")
p("Las diez más probables, con la respuesta corta. **Contesten breve y "
  "paren.** Rellenar es lo que mete el error.")

PREGS = [
    ("¿Por qué esto es Industria 4.0 y no solo software?",
     "Porque automatiza un proceso productivo que hoy es manual, caro y "
     "escaso: la revisión de seguridad. El reto pide soluciones adaptadas a "
     "la escala y el presupuesto de las MIPYMES, y una auditoría profesional "
     "no lo está. Nosotros convertimos ese proceso en un ciclo que corre en "
     "dieciséis segundos en una computadora común."),
    ("¿Cómo sé que el cien por ciento no es casualidad?",
     "No lo sabe, y por eso publicamos el intervalo. Con veinticuatro casos, "
     "el cien por ciento significa, con noventa y cinco por ciento de "
     "confianza, algo entre ochenta y cinco coma ocho y cien."),
    ("¿Qué los diferencia de un escáner comercial?",
     "Dos cosas. Un escáner reporta y se va; nosotros corregimos y volvemos "
     "a atacar. Y medimos nuestras propias falsas alarmas y las publicamos: "
     "corregimos doscientas cincuenta y cinco de nuestra propia herramienta "
     "antes de llegar a cero."),
    ("¿Esto se puede usar para atacar un sitio ajeno?",
     "No. El motor rechaza cualquier objetivo que no sea local, sin "
     "excepción, y los módulos que pueden salir a internet exigen que quien "
     "los invoca declare que tiene permiso. Apuntarlo a un sitio ajeno sin "
     "autorización es delito en México, y el programa lo impide por diseño."),
    ("¿Y si el negocio no tiene el código de su sitio?",
     "Entonces detectamos y explicamos, y el parche lo aplica quien mantiene "
     "el sitio. El informe está escrito para que lo entienda alguien que no "
     "programa. Es un límite que declaramos."),
    ("¿Cuál es el modelo de negocio?",
     "Revisión de seguridad verificada, con autorización por escrito. El "
     "costo en licencias es cero, así que lo que se cobra es el tiempo de "
     "una persona capacitada. Una sola persona puede revisar varios negocios "
     "desde el mismo equipo."),
    ("¿Qué pasa si la inteligencia artificial se equivoca?",
     "Entra el catálogo local. El parche del modelo pasa por las mismas "
     "validaciones que cualquier otro, y si no las pasa, no se aplica. Por "
     "eso las cifras que publicamos se miden con el catálogo, que sí es "
     "determinista."),
    ("¿La inteligencia artificial decide qué es vulnerable?",
     "No. El modelo explica y propone, nunca cambia un veredicto. Verificar "
     "es observar el efecto en el objetivo, y el modelo no toca el objetivo: "
     "lee un texto y opina. De hecho nos pasó: le pedimos a un modelo que "
     "verificara unos hallazgos y devolvió evidencia técnica detallada de un "
     "servidor que no existe. Por eso en nuestra arquitectura solo anota."),
    ("¿Por qué Tonalá y no Guadalajara?",
     "Porque Tonalá tiene muchos negocios muy pequeños: noventa y cinco coma "
     "siete por ciento ocupa a diez personas o menos, y es donde el "
     "presupuesto para seguridad es más escaso del área metropolitana."),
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
    "Revisar **el horario del equipo** en la hoja del comité.",
    "Laboratorio arrancado y el ciclo corrido **una vez completo**.",
    "Tablero en la pestaña **Pipeline**, con la tienda como objetivo (ya "
    "arranca así) y el modo **Demostración (sin internet)**.",
    "Zoom del navegador al **125 o 150 %**.",
    "Las ocho láminas abiertas, en pantalla completa.",
    "Audio y pantalla compartida **probados**.",
    "Los tres nombrados `46_Nombre` en Zoom.",
    "Batería al cien y cargador puesto.",
])

# =========================================================================
doc = (f"<!doctype html><html lang='es'><head><meta charset='utf-8'>"
       f"<title>Diálogo del pitch · IACYBERSECURITY</title>"
       f"<style>{CSS}</style></head><body>" + "".join(P) + "</body></html>")

tmp = Path(os.environ["LOCALAPPDATA"]) / "Temp" / "dlg_v2"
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
