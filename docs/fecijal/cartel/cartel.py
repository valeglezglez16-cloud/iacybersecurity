# -*- coding: utf-8 -*-
"""Genera el cartel cientifico (triptico) de 90 x 130 cm en HTML y lo imprime
a PDF con Chrome.

De donde sale este diseno. La version v2 que llego de fuera estaba mejor
compuesta que la mia —figuras vectoriales, secciones numeradas, distintivos
de CUMPLIDO/NO CUMPLIDO— pero no pasaba el checklist del taller en dos
puntos: usaba Inter y DejaVu Sans Mono, y el checklist solo admite Arial,
Calibri, Tahoma o Times New Roman; y apoyaba el titulo y el pie sobre
bandas oscuras, cuando pide "sin fuentes claras ni fondos oscuros o
estridentes". Ademas bajaba el cuerpo a 23.5 pt, que deja la altura de la x
en 4.3 mm: justo en el limite de lo que se lee a dos metros.

Aqui se conserva su reparto y se corrigen esas tres cosas.

Por que se genera desde contenido.py y no se escribe a mano: el texto del
triptico ya vive ahi y es la fuente unica. Tener el mismo parrafo en dos
archivos es la deriva que este proyecto ya pago una vez.

Por que HTML y no PowerPoint: las dos figuras se dibujan con CSS, asi que
salen vectoriales y la letra de dentro escala con la del resto. En la
version anterior eran imagenes pegadas, y elegir su tamano de letra sin
saber a que tamano se imprimian costo una vuelta entera.

Uso:  python cartel.py              genera HTML y PDF
      python cartel.py --solo-html  para medir desbordes en el navegador
"""
from __future__ import annotations

import html as _html
import subprocess
import sys
from pathlib import Path

AQUI = Path(__file__).parent
sys.path.insert(0, str(AQUI.parent / "triptico"))
import contenido as C  # noqa: E402

HTML = AQUI / "cartel_cientifico.html"
PDF = AQUI / "cartel_cientifico_IACYBERSECURITY_JAL-SI-2500.pdf"
NAVEGADORES = [
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
]

# Cuerpo del texto. 27 pt deja la altura de la x en ~4.9 mm; a 23.5 pt,
# que es lo que traia la v2, quedaba en 4.3 mm.
CUERPO_PT = 27
REFS_PT = 20.5

ORDEN = [
    # (numero, titulo, clave en contenido.py, figura)
    ("01", "INTRODUCCIÓN", "INTRODUCCIÓN", None),
    ("02", "ANTECEDENTES", "ANTECEDENTES", "cobertura"),
    ("03", "META DE INGENIERÍA", "META DE INGENIERÍA", None),
    ("04", "JUSTIFICACIÓN", "JUSTIFICACIÓN", None),
    ("05", "OBJETIVOS", "OBJETIVOS", "vectores"),
    ("06", "METODOLOGÍA", "METODOLOGÍA", "fig1"),
    ("07", "CREATIVIDAD E INNOVACIÓN", "CREATIVIDAD E INNOVACIÓN", "propios"),
    ("08", "RESULTADOS", "RESULTADOS", "fig2"),
    ("09", "CONCLUSIONES", "CONCLUSIONES", None),
    ("10", "REFERENCIAS BIBLIOGRÁFICAS", "REFERENCIAS BIBLIOGRÁFICAS", None),
]
# Las tres columnas son los tres cuerpos de 30 cm en que se pliega.
PANELES = [("01", "02", "03", "04"), ("05", "06", "07"), ("08", "09", "10")]


def e(t: str) -> str:
    return _html.escape(t)


def parrafos(texto: str, clase: str = "") -> str:
    """Traduce las marcas de contenido.py a HTML."""
    out, lista = [], None
    for linea in texto.split("\n"):
        s = linea.rstrip()
        if s.strip() == "~":
            continue
        marca, resto = s[:1], s[1:]
        if s.startswith(">>"):
            cuerpo = s[2:]
            corte = cuerpo.find(". ")
            if corte > 0:
                out.append(f'<p class="{clase}"><b>{e(cuerpo[:corte + 1])}</b> '
                           f'{e(cuerpo[corte + 2:])}</p>')
            else:
                out.append(f'<p class="{clase}"><b>{e(cuerpo)}</b></p>')
        elif marca == "*":
            if lista != "ul":
                out.append("</ol>" if lista == "ol" else "")
                out.append('<ul class="vinetas">'); lista = "ul"
            out.append(f"<li>{e(resto)}</li>")
            continue
        elif marca.isdigit():
            if lista != "ol":
                out.append("</ul>" if lista == "ul" else "")
                out.append('<ol class="numerada">'); lista = "ol"
            out.append(f'<li><span class="n">{marca}</span>{e(resto)}</li>')
            continue
        elif marca == ".":
            out.append(f'<p class="ref">{e(resto)}</p>')
        else:
            out.append(f'<p class="{clase}">{e(s)}</p>')
        if lista:
            out.insert(len(out) - 1, "</ul>" if lista == "ul" else "</ol>")
            lista = None
    if lista:
        out.append("</ul>" if lista == "ul" else "</ol>")
    return "\n".join(x for x in out if x)


# --------------------------------------------------------------------------
# Las dos figuras, dibujadas con CSS: salen vectoriales y su letra escala
# igual que la del resto del cartel.
# --------------------------------------------------------------------------
FIG1 = """
<div class="fig">
  <div class="ciclo">
    <div class="paso"><div class="ph">1 · ATACAR</div>
      <div class="pb">12 vectores reales del OWASP Top 10</div></div>
    <div class="flecha"></div>
    <div class="paso"><div class="ph">2 · CORROBORAR</div>
      <div class="pb">se repite con un valor inofensivo</div></div>
    <div class="flecha"></div>
    <div class="paso"><div class="ph">3 · CORREGIR</div>
      <div class="pb">la IA propone; el catálogo valida</div></div>
    <div class="flecha"></div>
    <div class="paso"><div class="ph">4 · VERIFICAR</div>
      <div class="pb">se vuelve a atacar y se prueba la web</div></div>
  </div>
  <div class="retorno">si la falla sigue abierta, el ciclo se repite</div>
  <p class="piefig">Figura {n}. Ciclo de trabajo del sistema.
     Fuente: elaboración propia.</p>
</div>
"""

FIG2 = """
<div class="fig">
  <div class="resultados">
    <div>
      <div class="figtit">Matriz de confusión del ciclo</div>
      <div class="figsub">72 escenarios · 2 objetivos × 12 vectores × 3 repeticiones</div>
      <div class="encab"><span>objetivo vulnerable</span><span>objetivo corregido</span></div>
      <div class="matriz">
        <div class="celda bien"><b>72</b><span class="sig">VP</span>
          <span class="det">acierta donde hay falla</span></div>
        <div class="celda cero"><b>0</b><span class="sig">FP</span>
          <span class="det">no inventa ninguna</span></div>
        <div class="celda cero"><b>0</b><span class="sig">FN</span>
          <span class="det">no se le escapa ninguna</span></div>
        <div class="celda bien"><b>72</b><span class="sig">VN</span>
          <span class="det">acierta donde ya no hay</span></div>
      </div>
    </div>
    <div>
      <div class="figtit">Criterios de éxito frente al umbral</div>
      {barras}
      <div class="tiempos">
        <div class="t ok"><span>Detección por vector <b>0.67&nbsp;s</b>
          (umbral&nbsp;&lt;&nbsp;5&nbsp;s)</span><em>CUMPLIDO</em></div>
        <div class="t no"><span>Análisis con IA <b>24.7 a 40.7&nbsp;s</b>
          (umbral&nbsp;&lt;&nbsp;20&nbsp;s)</span><em>NO CUMPLIDO</em></div>
      </div>
    </div>
  </div>
  <p class="piefig">Figura {n}. Matriz de confusión y criterios de éxito,
     sobre 72 escenarios. Fuente: elaboración propia.</p>
</div>
"""


def barras() -> str:
    filas = [("Detección", 100, 80), ("Mitigación verificada", 100, 80),
             ("Funcionalidad preservada", 100, 100)]
    out = []
    for etq, obt, umb in filas:
        out.append(f"""
        <div class="barra">
          <div class="bl"><span>{etq}</span><b>{obt} %</b></div>
          <div class="pista"><div class="relleno" style="width:{obt}%"></div>
            <div class="umbral" style="left:{umb}%"></div></div>
          <div class="bu">umbral {umb} %</div>
        </div>""")
    return "\n".join(out)


# --------------------------------------------------------------------------
# Las graficas que sustituyen a la prosa que se recorto. Cada una esta donde
# estaba el texto que reemplaza: la rejilla de vectores donde habia una frase
# con doce nombres separados por comas, la tabla de cobertura donde habia un
# parrafo sobre lo que hacen las herramientas, y las barras de falsos propios
# donde habia una cifra suelta.
# --------------------------------------------------------------------------
def fig_cobertura(n: int) -> str:
    cab = "".join(f"<span>{e(c)}</span>" for c in C.COBERTURA["columnas"])
    filas = []
    for etq, vals in C.COBERTURA["filas"]:
        propio = " propio" if etq == C.TITULO else ""
        celdas = "".join(
            f'<span class="p {v}">{"sí" if v == "si" else v}</span>'
            for v in vals)
        filas.append(f'<div class="cfila{propio}">'
                     f'<span class="cetq">{e(etq)}</span>{celdas}</div>')
    return f'''<div class="fig">
  <div class="cob">
    <div class="ccab"><span class="cetq"></span>{cab}</div>
    {"".join(filas)}
  </div>
  <p class="piefig">Figura {n}. Qué paso del ciclo cubre cada familia de
     herramientas, según los trabajos revisados en el protocolo.
     Fuente: elaboración propia.</p>
</div>'''


def fig_vectores(n: int) -> str:
    chips = "".join(
        f'<div class="vec"><span class="vn">{i:02d}</span>{e(v)}</div>'
        for i, v in enumerate(C.VECTORES, 1))
    return f'''<div class="fig">
  <div class="vecs">{chips}</div>
  <p class="piefig">Figura {n}. Las doce vulnerabilidades del catálogo,
     todas del OWASP Top 10. Fuente: elaboración propia.</p>
</div>'''


def fig_propios(n: int) -> str:
    tope = max(a for _, a, _ in C.FALSOS_PROPIOS)
    filas = []
    for etq, antes, desp in C.FALSOS_PROPIOS:
        filas.append(f'''<div class="fp">
      <div class="fpe">{e(etq)}</div>
      <div class="fpb"><div class="fpa" style="width:{antes / tope * 100:.0f}%">
        {antes}</div><span class="fpf">→</span>
        <span class="fpd">{desp}</span></div>
    </div>''')
    return f'''<div class="fig">
  <div class="fptotal"><b>255</b><span>falsos positivos de la propia
    herramienta, encontrados y corregidos</span></div>
  {"".join(filas)}
  <p class="piefig">Figura {n}. Falsos positivos propios antes y después de
     endurecer cada criterio. Fuente: elaboración propia.</p>
</div>'''


FIGURAS_EXTRA = {"cobertura": fig_cobertura, "vectores": fig_vectores,
                 "propios": fig_propios}


def banda_cifras() -> str:
    tiles = "".join(f'<div class="tile"><b>{e(d)}</b><span>{e(q)}</span></div>'
                    for d, q in C.CIFRAS)
    return f'<div class="banda">{tiles}</div>'


ESTILO = f"""
@page {{ size: 900mm 1300mm; margin: 0; }}
* {{ box-sizing: border-box; margin: 0; padding: 0; }}
:root {{
  --navy:#1F3864; --teal:#0E7C7B; --amber:#C97E12; --verde:#1D6F42;
  --tinta:#1b2634; --suave:#5A6370; --linea:#C4CCD6;
  --tint:#EEF3F9; --tint2:#F6F8FB;
}}
/* Solo Calibri: es una de las cuatro que admite el checklist. La v2 usaba
   Inter y DejaVu Sans Mono, que no estan en la lista. */
body {{ width:900mm; height:1300mm; overflow:hidden; background:#fff;
  font-family:Calibri,"Segoe UI",Arial,sans-serif; color:var(--tinta);
  font-size:{CUERPO_PT}pt; line-height:1.30;
  padding:20mm 16mm 12mm; display:flex; flex-direction:column; }}

/* Cabecera sobre tinte CLARO, no sobre banda oscura. */
header {{ background:var(--tint); border:1px solid var(--linea);
  border-top:4mm solid var(--navy); border-radius:3mm;
  padding:11mm 14mm 9mm; margin-bottom:11mm; }}
.kicker {{ font-size:22pt; letter-spacing:3.2pt; color:var(--teal);
  font-weight:700; margin-bottom:3mm; }}
h1 {{ font-size:104pt; line-height:.92; color:var(--navy);
  letter-spacing:-1.6pt; font-weight:700; }}
h1 .ia {{ color:var(--teal); }}
.lema {{ font-size:38pt; color:var(--navy); margin-top:4mm; font-weight:400; }}
.lema b {{ color:var(--amber); font-weight:700; }}
.chips {{ display:flex; flex-wrap:wrap; gap:4mm; margin-top:7mm; }}
.chip {{ background:#fff; border:1px solid var(--linea); border-radius:2mm;
  padding:2mm 5mm; font-size:20.5pt; color:var(--navy); }}
.chip.fuerte {{ border-color:var(--navy); font-weight:700; }}

.cuerpo {{ display:grid; grid-template-columns:repeat(3,1fr); gap:11mm;
  flex:1; min-height:0; }}
.panel {{ display:flex; flex-direction:column; gap:9mm; min-height:0; }}
/* El taller fija que secciones van en cada cuerpo, asi que una columna con
   menos texto no se rellena moviendo secciones. Repartir el hueco entre las
   cajas (space-between) las dejaba flotando y rompia el hilo de lectura; lo
   que si funciona es subir la letra de esa columna: llena el hueco Y se lee
   mejor, que es lo que pide el checklist. Los valores salen de medir.py, no
   de mirar la pagina. */
.panel:nth-child(1) {{ font-size:30.5pt; }}
.panel:nth-child(3) {{ font-size:29.5pt; }}

section {{ background:var(--tint2); border:1px solid var(--linea);
  border-radius:3mm; padding:8mm 9mm 8mm; }}
.sh {{ display:flex; align-items:center; gap:4mm; margin-bottom:5mm;
  border-bottom:1px solid var(--linea); padding-bottom:3mm; }}
.num {{ background:#fff; border:1.4pt solid var(--navy); border-radius:1.6mm;
  color:var(--navy); font-size:20pt; font-weight:700; padding:1mm 3mm; }}
h2 {{ font-size:35pt; color:var(--navy); font-weight:700; letter-spacing:.2pt; }}

p {{ margin-bottom:4mm; }}
p:last-child {{ margin-bottom:0; }}
p b {{ color:var(--teal); }}
.ref {{ font-size:{REFS_PT}pt; line-height:1.24; margin-bottom:2.6mm;
  padding-left:6mm; text-indent:-6mm; }}
ul.vinetas {{ list-style:none; margin:0 0 4mm; }}
ul.vinetas li {{ padding-left:6mm; position:relative; margin-bottom:2mm; }}
ul.vinetas li::before {{ content:"•"; position:absolute; left:0;
  color:var(--teal); font-weight:700; }}
ol.numerada {{ list-style:none; margin:0 0 4mm; }}
ol.numerada li {{ padding-left:9mm; position:relative; margin-bottom:3mm; }}
ol.numerada .n {{ position:absolute; left:0; width:6.5mm; height:6.5mm;
  background:var(--teal); color:#fff; border-radius:50%; font-size:17pt;
  font-weight:700; display:flex; align-items:center; justify-content:center;
  top:1.2mm; }}

/* ---- figuras, dibujadas con CSS: vectoriales ---- */
.fig {{ margin:2mm 0 5mm; }}
.piefig {{ font-size:17pt; color:var(--suave); text-align:center;
  margin-top:3mm; line-height:1.25; }}
.ciclo {{ display:flex; align-items:stretch; gap:2.6mm; }}
.paso {{ flex:1; border:1.2pt solid var(--teal); border-radius:2mm;
  overflow:hidden; background:#fff; }}
.ph {{ background:var(--teal); color:#fff; font-size:18.5pt; font-weight:700;
  text-align:center; padding:2mm 1mm; }}
.pb {{ font-size:18.5pt; color:var(--navy); text-align:center;
  padding:3mm 2mm; line-height:1.25; }}
.flecha {{ align-self:center; width:0; height:0; flex:0 0 auto;
  border-top:4.2mm solid transparent; border-bottom:4.2mm solid transparent;
  border-left:5.4mm solid var(--amber); }}
.retorno {{ text-align:center; font-size:18.5pt; font-style:italic;
  color:var(--navy); margin-top:3mm; border-top:1px dashed var(--navy);
  padding-top:2.5mm; }}

.resultados {{ display:grid; grid-template-columns:1fr 1.05fr; gap:7mm; }}
.figtit {{ font-size:22pt; font-weight:700; color:var(--navy);
  margin-bottom:1.5mm; }}
.figsub {{ font-size:18pt; color:var(--suave); margin-bottom:3mm; }}
.encab {{ display:grid; grid-template-columns:1fr 1fr; gap:2.5mm;
  font-size:18pt; font-weight:700; color:var(--navy); text-align:center;
  margin-bottom:1.5mm; }}
.matriz {{ display:grid; grid-template-columns:1fr 1fr; gap:2.5mm; }}
.celda {{ border:1.4pt solid var(--linea); border-radius:2mm; background:#fff;
  text-align:center; padding:3mm 1mm 2.5mm; }}
.celda.bien {{ border-color:var(--teal); background:var(--tint); }}
.celda b {{ display:block; font-size:44pt; line-height:1; color:var(--navy); }}
.celda .sig {{ display:block; font-size:19.5pt; font-weight:700;
  color:var(--teal); margin-top:1mm; }}
.celda.cero .sig {{ color:var(--suave); }}
.celda .det {{ display:block; font-size:17pt; color:var(--suave);
  margin-top:.8mm; line-height:1.18; }}

.barra {{ margin-bottom:4mm; }}
.bl {{ display:flex; justify-content:space-between; align-items:baseline;
  font-size:19.5pt; color:var(--navy); }}
.bl b {{ font-size:23pt; }}
.pista {{ position:relative; height:6mm; background:#fff;
  border:1px solid var(--linea); border-radius:1mm; margin-top:1.2mm; }}
.relleno {{ height:100%; background:var(--teal); }}
.umbral {{ position:absolute; top:-1.4mm; bottom:-1.4mm; width:1.4mm;
  background:var(--amber); transform:translateX(-50%); }}
.bu {{ font-size:17pt; color:var(--amber); text-align:right;
  margin-top:.8mm; }}
.tiempos {{ margin-top:5mm; }}
.t {{ display:flex; justify-content:space-between; align-items:center;
  gap:3mm; font-size:18.5pt; color:var(--navy); border-radius:1.6mm;
  padding:2.5mm 3mm; margin-bottom:2mm; line-height:1.2; }}
.t em {{ font-style:normal; font-weight:700; font-size:17pt;
  white-space:nowrap; }}
.t.ok {{ background:#EAF4EE; border:1px solid #BFD9C8; }}
.t.ok em {{ color:var(--verde); }}
.t.no {{ background:#FBF3E4; border:1px solid #E6D2A8; }}
.t.no em {{ color:var(--amber); }}


/* ---- banda de cifras bajo el encabezado ---- */
.banda {{ display:grid; grid-template-columns:repeat(5,1fr); gap:6mm;
  margin-bottom:10mm; }}
.tile {{ background:#fff; border:1px solid var(--linea);
  border-top:2.4mm solid var(--teal); border-radius:3mm;
  padding:6mm 5mm 5mm; text-align:center; }}
.tile b {{ display:block; font-size:62pt; line-height:1; color:var(--navy);
  letter-spacing:-1pt; }}
.tile span {{ display:block; font-size:20pt; color:var(--suave);
  margin-top:2.5mm; line-height:1.2; }}

/* ---- tabla de cobertura del ciclo ---- */
.cob {{ border:1px solid var(--linea); border-radius:2mm; overflow:hidden;
  background:#fff; }}
.ccab, .cfila {{ display:grid; grid-template-columns:1.5fr repeat(4,1fr);
  align-items:center; gap:1.5mm; padding:2.2mm 3mm; }}
.ccab {{ background:var(--tint); font-size:18.5pt; font-weight:700;
  color:var(--navy); text-align:center; }}
.cfila {{ border-top:1px solid var(--linea); }}
.cfila.propio {{ background:var(--tint); }}
.cetq {{ font-size:19pt; color:var(--navy); text-align:left; }}
.cfila.propio .cetq {{ font-weight:700; }}
.p {{ font-size:18.5pt; text-align:center; border-radius:1.2mm;
  padding:1mm 0; font-weight:700; }}
.p.si {{ background:var(--teal); color:#fff; }}
.p.no {{ background:#fff; border:1px solid var(--linea); color:var(--suave); }}
.p.parcial {{ background:#FBF3E4; border:1px solid #E6D2A8; color:var(--amber);
  font-size:18pt; }}

/* ---- rejilla de los doce vectores ---- */
.vecs {{ display:grid; grid-template-columns:1fr 1fr; gap:2mm; }}
.vec {{ display:flex; align-items:center; gap:2.5mm; background:#fff;
  border:1px solid var(--linea); border-left:1.8mm solid var(--teal);
  border-radius:1.6mm; padding:2.2mm 2.5mm; font-size:18.5pt;
  color:var(--navy); line-height:1.15; }}
.vn {{ font-size:18pt; font-weight:700; color:var(--teal); }}

/* ---- falsos positivos propios ---- */
.fptotal {{ display:flex; align-items:center; gap:4mm; background:var(--tint);
  border:1px solid var(--linea); border-radius:2mm; padding:3mm 4mm;
  margin-bottom:3mm; }}
.fptotal b {{ font-size:50pt; line-height:1; color:var(--navy); }}
.fptotal span {{ font-size:19pt; color:var(--navy); line-height:1.2; }}
.fp {{ margin-bottom:2.4mm; }}
.fpe {{ font-size:18.5pt; color:var(--navy); }}
.fpb {{ display:flex; align-items:center; gap:2.5mm; margin-top:.8mm; }}
.fpa {{ background:var(--amber); color:#fff; font-size:17pt; font-weight:700;
  text-align:right; padding:.6mm 2mm; border-radius:1mm; min-width:9mm; }}
.fpf {{ color:var(--suave); font-size:18pt; }}
.fpd {{ background:var(--teal); color:#fff; font-size:17pt; font-weight:700;
  padding:.6mm 3mm; border-radius:1mm; }}

footer {{ margin-top:10mm; border-top:2.4mm solid var(--navy);
  padding-top:5mm; display:flex; justify-content:space-between;
  font-size:19pt; color:var(--navy); }}
"""


def construir() -> str:
    seccion, nfig = {}, 0
    for num, titulo, clave, fig in ORDEN:
        # Las figuras se numeran en orden de lectura, que en un triptico es
        # columna por columna; ORDEN ya va en ese orden.
        extra = ""
        if fig in FIGURAS_EXTRA:
            nfig += 1
            extra = FIGURAS_EXTRA[fig](nfig)
        if clave == "METODOLOGÍA":
            nfig += 1
            cuerpo = (parrafos(C.SECCIONES["METODOLOGÍA_1"])
                      + FIG1.replace("{n}", str(nfig))
                      + parrafos(C.SECCIONES["METODOLOGÍA_2"]))
        elif clave == "RESULTADOS":
            nfig += 1
            cuerpo = (FIG2.replace("{barras}", barras()).replace("{n}", str(nfig))
                      + parrafos(C.SECCIONES["RESULTADOS"]))
        else:
            cuerpo = parrafos(C.SECCIONES[clave]) + extra
        seccion[num] = (f'<section><div class="sh"><span class="num">{num}'
                        f'</span><h2>{e(titulo)}</h2></div>{cuerpo}</section>')

    columnas = "\n".join(
        '<div class="panel">' + "\n".join(seccion[n] for n in panel) + "</div>"
        for panel in PANELES)

    autores, asesor = C.CREDITOS.split("\n")[1].split("  ·  ")
    banda = banda_cifras()
    return f"""<!doctype html><html lang="es"><head><meta charset="utf-8">
<title>Cartel científico — IACYBERSECURITY</title>
<style>{ESTILO}</style></head><body>
<header>
  <div class="kicker">ATACAR · CORROBORAR · CORREGIR · VERIFICAR</div>
  <h1><span class="ia">IA</span>CYBERSECURITY</h1>
  <p class="lema">Un escáner que ataca, corrige y comprueba —
     <b>y mide sus propios errores</b></p>
  <div class="chips">
    <span class="chip fuerte">FECIJAL 2026</span>
    <span class="chip">Ingenierías · Sistemas informáticos</span>
    <span class="chip fuerte">Folio JAL-SI-2500</span>
    <span class="chip">{e(autores)}</span>
    <span class="chip">{e(asesor)}</span>
  </div>
</header>
{banda}
<div class="cuerpo">{columnas}</div>
<footer><span>IACYBERSECURITY</span>
  <span>72 escenarios · 982 pruebas automatizadas · 0 falsos positivos</span>
  <span>Folio JAL-SI-2500</span></footer>
</body></html>"""


def imprimir() -> None:
    for nav in NAVEGADORES:
        if not Path(nav).exists():
            continue
        subprocess.run([nav, "--headless=new", "--disable-gpu",
                        "--no-pdf-header-footer", f"--print-to-pdf={PDF}",
                        HTML.as_uri()], check=True, capture_output=True,
                       timeout=180)
        return
    raise SystemExit("no se encontro Chrome ni Edge")


if __name__ == "__main__":
    HTML.write_text(construir(), encoding="utf-8")
    print(f"html -> {HTML}")
    if "--solo-html" not in sys.argv:
        imprimir()
        print(f"pdf  -> {PDF}  ({PDF.stat().st_size / 1024 / 1024:.2f} MB)")
