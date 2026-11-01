"""Integridad de los subrecursos que la pagina carga de terceros.

El recon miraba CABECERAS y RUTAS. Esto mira el CUERPO: que scripts y
hojas de estilo trae la pagina, de donde, y si se verifican. Es la
dimension que faltaba, y la que cubre un riesgo que ninguna cabecera
detecta — que el codigo que se ejecuta en el navegador del visitante lo
sirva un tercero.

Portado de dos fuentes que DISCREPAN, y la discrepancia es la leccion:

· **Mozilla HTTP Observatory** (`httpobs/scanner/analyzer/content.py`,
  `subresource_integrity`) excluye los scripts del MISMO dominio
  registrable: son tuyos, los controlas, y exigirles SRI seria
  reprochar una configuracion correcta.
· **nuclei** (`http/misconfiguration/missing-sri.yaml`) marca cualquier
  `src` que contenga `//`, sin mirar el origen. Eso incluye los
  scripts propios escritos con URL absoluta — y por eso el propio
  template se clasifica `severity: info`, no como vulnerabilidad.

Se sigue a Mozilla, que es la regla ya pagada de este proyecto: al
anadir un criterio, preguntarse primero a quien marcaria el que esta
BIEN configurado. De nuclei se toma lo que Mozilla no hace: validar el
VALOR del atributo, no solo su presencia.

MODULO PURO, sin red: recibe el HTML que el recon ya descargo. No
cuesta ni una peticion mas ni abre superficie nueva de sondeo.

Lo que se reporta y lo que NO, con el motivo:

  `sri-ausente`      recurso de OTRO dominio registrable, por HTTPS,
                     sin `integrity`. Si ese tercero es comprometido,
                     su codigo corre con los permisos de tu pagina.
  `sri-invalida`     `integrity` presente y mal formado. El navegador
                     lo IGNORA, asi que la etiqueta esta y no protege
                     — la cuarta vez que aparece este patron, despues
                     de `max-age=0`, la CSP en modo informe y los
                     prefijos de cookie. Es peor que no ponerlo,
                     porque quien lo escribio se cree cubierto.
  `subrecurso-http`  recurso por `http://` en una pagina `https://`.
                     Contenido mixto ACTIVO: quien este en la ruta
                     reemplaza el codigo. Los navegadores lo bloquean,
                     asi que el sintoma visible es que la pagina se
                     rompe; el fallo de seguridad es de autoria.

  NO se reporta un recurso del mismo dominio registrable — es la
  guarda de Mozilla.
  NO se reporta una URL relativa (`/app.js`): es el propio origen.
  NO se reporta un `data:` URI: no se descarga de ningun sitio.
  NO se reporta nada si la respuesta no es HTML — no hay etiquetas que
  mirar, y es la misma guarda que `_parsed_as_html` del fuzzer.
  NO se reporta `subrecurso-http` si la pagina ya va por HTTP: ahi el
  hallazgo correcto es `no-https` y contarlo dos veces es el error que
  `https_findings` ya documenta («un hecho, un hallazgo»).

LIMITE DECLARADO del dominio registrable: se comparan las dos ultimas
etiquetas. Es correcto para `cdn.ejemplo.com` frente a
`www.ejemplo.com` (mismo dueno, no se reporta) y para `evil.com`
frente a `ejemplo.com` (distinto, se reporta). Con sufijos publicos de
varias etiquetas —`co.uk`, `com.mx`— dos dominios de DUENOS DISTINTOS
se toman por el mismo y el hallazgo se PIERDE. Es un falso negativo,
no un falso positivo, y se elige a conciencia: la alternativa era una
lista de sufijos publicos a medias o una dependencia con dos caminos
segun este instalada, que es justo el fallo que costo caro en el fix
de XSS almacenado.
"""
from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

# `integrity` solo cuenta si el navegador sabe leerlo. Los algoritmos
# admitidos son esos tres (W3C SRI); cualquier otra cosa se ignora.
#
# No basta con el prefijo: el digest tiene LONGITUD FIJA, y un valor
# con el prefijo correcto y la longitud equivocada el navegador lo
# descarta igual. Lo encontro una prueba propia — `sha384-tiene` pasaba
# la primera version, porque "tiene" son caracteres base64 legitimos.
# Comprobar solo la forma y no la medida es la version laxa del mismo
# criterio, que es como se cuelan los falsos negativos.
_INTEGRIDAD_RE = re.compile(
    r"^sha(256|384|512)-([A-Za-z0-9+/_-]+={0,2})$")

# base64 de N bytes ocupa 4*ceil(N/3) caracteres, con relleno.
_LARGO_DIGEST = {"256": 44, "384": 64, "512": 88}

# Etiquetas con su atributo de origen. `<link>` solo cuando es una hoja
# de estilo: un `<link rel="icon">` de un CDN no ejecuta nada.
_SCRIPT_RE = re.compile(r"<script\b([^>]*)>", re.I)
_LINK_RE = re.compile(r"<link\b([^>]*)>", re.I)
_ATTR_RE = re.compile(
    r"""([a-zA-Z-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""")

_TIPOS_HTML = ("text/html", "application/xhtml+xml")


def _atributos(crudo: str) -> Dict[str, str]:
    fuera: Dict[str, str] = {}
    for m in _ATTR_RE.finditer(crudo):
        valor = m.group(2) or m.group(3) or m.group(4) or ""
        fuera[m.group(1).lower()] = valor
    return fuera


def es_html(content_type: str) -> bool:
    """Sin cabecera se asume HTML, como hace el fuzzer: conservador."""
    if not content_type:
        return True
    return content_type.split(";")[0].strip().lower() in _TIPOS_HTML


def integridad_valida(valor: Optional[str]) -> bool:
    """True solo si el navegador va a USAR el atributo.

    Un `integrity` con varios tokens separados por espacio es legal
    (el navegador acepta el que entienda), asi que basta con que UNO
    sea valido.
    """
    if not valor:
        return False
    for token in valor.split():
        m = _INTEGRIDAD_RE.match(token)
        if m and len(m.group(2)) == _LARGO_DIGEST[m.group(1)]:
            return True
    return False


def dominio_registrable(host: str) -> str:
    """Las dos ultimas etiquetas. Ver el LIMITE DECLARADO de arriba."""
    partes = [p for p in (host or "").strip().lower().strip(".").split(".")
              if p]
    if len(partes) <= 2:
        return ".".join(partes)
    return ".".join(partes[-2:])


def mismo_dueno(host_a: str, host_b: str) -> bool:
    da, db = dominio_registrable(host_a), dominio_registrable(host_b)
    return bool(da) and da == db


def recursos_de(html: str) -> List[Tuple[str, Dict[str, str]]]:
    """[(tipo, atributos)] de los subrecursos que la pagina declara.

    Un `<script>` sin `src` es codigo en linea: no se descarga de
    ningun sitio, asi que SRI no le aplica. Un `<link>` que no sea
    `rel="stylesheet"` tampoco ejecuta nada.
    """
    fuera: List[Tuple[str, Dict[str, str]]] = []
    for m in _SCRIPT_RE.finditer(html or ""):
        at = _atributos(m.group(1))
        if at.get("src"):
            fuera.append(("script", at))
    for m in _LINK_RE.finditer(html or ""):
        at = _atributos(m.group(1))
        rels = (at.get("rel") or "").lower().split()
        if "stylesheet" in rels and at.get("href"):
            fuera.append(("stylesheet", at))
    return fuera


def _url_del(tipo: str, at: Dict[str, str]) -> str:
    return at.get("src", "") if tipo == "script" else at.get("href", "")


def sri_findings(html: str, url_base: str,
                 content_type: str = "") -> List[Dict[str, str]]:
    """Hallazgos de integridad de subrecursos. Puro, sin red."""
    if not es_html(content_type):
        return []

    base = urlparse(url_base or "")
    host_base = (base.hostname or "").lower()
    pagina_https = (base.scheme or "").lower() == "https"

    fuera: List[Dict[str, str]] = []
    for tipo, at in recursos_de(html):
        crudo = _url_del(tipo, at).strip()
        if not crudo or crudo.lower().startswith("data:"):
            continue

        u = urlparse(crudo)
        # Relativa sin host: es el propio origen.
        if not u.netloc:
            continue

        host = (u.hostname or "").lower()
        propio = mismo_dueno(host, host_base)

        # Protocolo relativo (`//host/x.js`): hereda el esquema de la
        # pagina. Si la pagina va por HTTPS y el host es propio, no hay
        # nada que reprochar. Mozilla lo marca igualmente; aqui no,
        # porque marcaria a un sitio correcto — y si la pagina fuera
        # HTTP, el hallazgo que toca es `no-https`, no este.
        esquema = (u.scheme or "").lower()
        if not esquema:
            esquema = "https" if pagina_https else "http"

        if esquema == "http" and pagina_https:
            fuera.append({
                "kind": "subrecurso-http",
                "severity": "HIGH",
                "detail": (
                    f"La pagina se sirve por HTTPS y carga un {tipo} por "
                    f"HTTP: {crudo}. Es contenido mixto ACTIVO — quien "
                    f"este en la ruta de red puede reemplazar ese codigo, "
                    f"y se ejecuta con los permisos de la pagina. Los "
                    f"navegadores lo bloquean, asi que ademas rompe el "
                    f"sitio."),
                "evidence": crudo[:300],
            })
            continue

        # A partir de aqui, recurso por HTTPS (o pagina HTTP, donde el
        # hallazgo es `no-https` y no se cuenta dos veces).
        if propio:
            continue

        integridad = at.get("integrity")
        if integridad is None or not integridad.strip():
            fuera.append({
                "kind": "sri-ausente",
                "severity": "LOW",
                "detail": (
                    f"La pagina carga un {tipo} de un tercero "
                    f"({host}) sin atributo `integrity`: {crudo}. Si "
                    f"ese tercero es comprometido, su codigo corre con "
                    f"los permisos de tu sitio y el navegador no tiene "
                    f"forma de notarlo."),
                "evidence": crudo[:300],
            })
        elif not integridad_valida(integridad):
            fuera.append({
                "kind": "sri-invalida",
                "severity": "MEDIUM",
                "detail": (
                    f"El {tipo} de {host} lleva `integrity` y el "
                    f"navegador lo IGNORA, porque no es un digest "
                    f"sha256/384/512 valido: {integridad[:80]!r}. La "
                    f"etiqueta esta puesta y no protege, asi que quien "
                    f"la escribio se cree cubierto."),
                "evidence": f"{crudo[:200]} integrity={integridad[:80]}",
            })
    return fuera


def tipos_de_hallazgo() -> Tuple[str, ...]:
    """Los `kind` que este modulo puede emitir.

    Se publica para que el arnes de validacion pueda exigir por
    estructura que cada uno tenga su trampa en el objetivo de control:
    un criterio sin trampa no esta medido, aunque este en el universo.
    """
    return ("sri-ausente", "sri-invalida", "subrecurso-http")
