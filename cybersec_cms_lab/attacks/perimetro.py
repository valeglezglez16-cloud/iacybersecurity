"""Conciencia de BORDE: que respuesta estoy auditando, y de quien es.

Los tres agujeros que este modulo cierra son los que midio la revision
externa del recon. Contra un servidor tradicional el acierto era del
80-90 %; contra un sitio detras de una plataforma administrada bajo al
22 % (2 hallazgos reales de 9). Las tres causas, y lo que se hace aqui:

  1. REDIRECCIONES 301 LEIDAS COMO EXISTENCIA. Shopify y cualquier CDN
     canonicalizan: `/.env` responde 301 a `/.env/`, a `https://`, a
     `www.` o a la portada. Eso no prueba que el archivo exista --
     prueba que el borde reescribe URLs. `redireccion_canonica` nombra
     cada forma y la descarta. Es la regla de feroxbuster ("un 3XX cuyo
     Location es la misma URL + '/' es un directorio, no un hallazgo")
     generalizada a las otras cuatro formas de canonicalizacion.

  2. CABECERAS QUE VARIAN POR RUTA. Una plataforma inyecta
     `X-Frame-Options` en el documento HTML y no en un 301, un
     `/api/*` o un archivo estatico. Auditar UNA ruta y afirmar la
     ausencia en el sitio es generalizar desde una muestra de uno.
     `consistencia_cabecera` obliga a decidir sobre la MATRIZ de rutas
     y separa tres casos distintos: ausente en todas, presente en
     todas, e inconsistente -- que es un hallazgo propio, no la
     ausencia.

  3. BLOQUEO POR WAF / IP DE DATACENTER. Si el borde devuelve un reto
     anti-bot, lo que se audita es la pagina del reto: sin CSP, sin
     HSTS, sin X-Frame-Options, tres hallazgos falsos de una sentada.
     `clasificar_respuesta` distingue la pagina del objetivo de un
     reto, un bloqueo o un limite de tasa, y lo NO auditable no se
     audita: queda inconcluso con el motivo.

Y una cuarta, que es de atribucion y no de deteccion: cuando hay un CDN
delante, las cabeceras, el TLS y las paginas de error que se observan
pueden ser del BORDE y no del origen. El informe tiene que decirlo en
vez de atribuirle al cliente la configuracion de su proveedor.

Criterios tomados de herramientas que ya resolvieron esto:

  · projectdiscovery/cdncheck -- el CDN se deduce de cabeceras
    DOCUMENTADAS por el proveedor y del CNAME, nunca de `Server`:
    `Server` nombra software de servidor y no promete nombrar un CDN
    (bbc.com sale por Fastly y su `Server` dice BBC-GTM).
  · ffuf (-ac) -- la calibracion compara tamano, palabras y lineas, en
    ese orden; y la estrategia `advanced` anade sondas de DIRECTORIO,
    porque el servidor trata distinto la barra final.
  · feroxbuster -- sondas por extension y filtro de similitud como
    respaldo del filtro por tamano/palabras/lineas.
  · dirsearch (--exclude-redirect) -- el destino de la redireccion es
    un criterio de exclusion por si mismo.
  · Mozilla HTTP Observatory -- la prueba de redireccion evalua la
    RUTA entera: el primer salto tiene que ser http -> https en el
    MISMO host para que el HSTS pueda aplicarse.
  · Documentacion de Cloudflare -- `cf-mitigated: challenge` es la
    senal fiable de un reto, presente en todos sus tipos.

Nada de esto habla HTTP: son funciones puras sobre (status, cabeceras,
cuerpo, cookies). Se prueban sin red, como el resto del proyecto.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urljoin, urlparse

from attacks.subrecursos import dominio_registrable

# ===============================================================
# 1. Confianza: esta respuesta es la pagina del objetivo?
# ===============================================================
AUDITABLE = "AUDITABLE"      # es la pagina del objetivo: se puede auditar
RETO = "RETO"                # interstitial anti-bot (hay que resolverlo)
BLOQUEADA = "BLOQUEADA"      # el borde rechazo la peticion
LIMITADA = "LIMITADA"        # limite de tasa
REDIRECCION = "REDIRECCION"  # 30x: el contenido esta en otro sitio
ERROR_BORDE = "ERROR_BORDE"  # 5xx u otro estado sin pagina util

# Estados en los que NO se puede afirmar nada sobre la configuracion
# del objetivo. Afirmarlo seria describir la pagina de otro.
NO_AUDITABLES = frozenset({RETO, BLOQUEADA, LIMITADA, REDIRECCION,
                           ERROR_BORDE})


@dataclass
class Confianza:
    """Veredicto sobre QUE es esta respuesta."""

    estado: str = AUDITABLE
    proveedor: str = ""
    evidencia: List[str] = field(default_factory=list)
    motivo: str = ""

    @property
    def auditable(self) -> bool:
        return self.estado == AUDITABLE

    def to_dict(self) -> dict:
        return {"estado": self.estado, "proveedor": self.proveedor,
                "evidencia": list(self.evidencia), "motivo": self.motivo,
                "auditable": self.auditable}


# Cabecera que DOCUMENTA el proveedor como marca de reto. Es la unica
# senal que decide por si sola: Cloudflare publica que esta presente en
# todos los tipos de reto y que es la forma fiable de reconocerlo.
_RETO_CABECERAS = (
    ("cf-mitigated", "challenge", "cloudflare"),
    ("x-amzn-waf-action", "challenge", "aws-waf"),
    ("x-amzn-waf-action", "captcha", "aws-waf"),
)

# Frases que SOLO aparecen en una pagina de bloqueo, con el proveedor
# que las emite. Una frase NUNCA decide sola (ver `_ESTRUCTURAL`): un
# articulo que cite "Just a moment..." no es un reto, y keyear sobre
# `challenge-platform` marca como reto 14 de 19 respuestas normales
# porque ese script se inyecta tambien en paginas 200.
_BLOQUEO_FRASES = (
    ("this error was generated by mod_security", "mod_security"),
    ("generated by wordfence", "wordfence"),
    ("access denied - sucuri", "sucuri"),
    ("incapsula incident id", "imperva-incapsula"),
    ("the requested url was rejected", "f5-bigip"),
    ("attention required! | cloudflare", "cloudflare"),
    ("sorry, you have been blocked", "cloudflare"),
    ("error code: 1020", "cloudflare"),
    ("error code: 1010", "cloudflare"),
    ("error code: 1015", "cloudflare"),
    ("you don't have permission to access", "akamai"),
    ("captcha-delivery.com", "datadome"),
)

# Marcas de RETO en el cuerpo. Tampoco deciden solas.
_RETO_FRASES = (
    ("window._cf_chl_opt", "cloudflare"),
    ("just a moment...", "cloudflare"),
    ("challenges.cloudflare.com/turnstile", "cloudflare"),
    ("enable javascript and cookies to continue", "cloudflare"),
    ("checking your browser before accessing", "cloudflare"),
    ("/cdn-cgi/l/chk_jschl", "cloudflare"),
    ("_imp_apg_r_", "imperva-incapsula"),
    ("/_incapsula_resource", "imperva-incapsula"),
)

# Senales ESTRUCTURALES: cabeceras y cookies que el proveedor pone. Una
# marca de texto solo cuenta si hay ademas una de estas, o un status de
# bloqueo. Es la guarda que evita el falso positivo de clasificar como
# reto cualquier pagina que MENCIONE un reto.
_ESTRUCTURAL_CABECERAS = {
    "cf-ray": "cloudflare",
    "cf-cache-status": "cloudflare",
    "cf-mitigated": "cloudflare",
    "x-iinfo": "imperva-incapsula",
    "x-cdn": "",                     # el valor dice el proveedor
    "x-sucuri-id": "sucuri",
    "x-sucuri-block": "sucuri",
    "x-datadome": "datadome",
    "x-amzn-waf-action": "aws-waf",
    "x-akamai-request-id": "akamai",
    "akamai-grn": "akamai",
    "x-amz-cf-id": "cloudfront",
    "x-azure-ref": "azure-front-door",
    "x-waf-status": "f5-bigip",
}
_ESTRUCTURAL_COOKIES = {
    "__cf_bm": "cloudflare",
    "cf_clearance": "cloudflare",
    "__cflb": "cloudflare",
    "visid_incap": "imperva-incapsula",
    "incap_ses": "imperva-incapsula",
    "datadome": "datadome",
    "_abck": "akamai",
    "bm_sz": "akamai",
    "ak_bmsc": "akamai",
    "ts01": "f5-bigip",
}

_STATUS_BLOQUEO = frozenset({403, 406, 419})
_STATUS_LIMITE = frozenset({429})


def es_cookie_de_borde(nombre: str) -> Tuple[bool, str]:
    """(es_del_borde, proveedor) para el nombre de una cookie.

    Un objetivo detras de un CDN emite cookies que no son suyas:
    `__cf_bm`, `incap_ses`, `_abck`, `bm_sz`. Acaban en el mismo tarro
    que las del sitio, asi que el recon las auditaba como propias y le
    habria reprochado al cliente los atributos de las cookies de su
    proveedor -- que ademas no puede cambiar.

    Es la misma regla de atribucion que la de las cabeceras, un nivel
    mas abajo: antes de afirmar algo, saber de quien es.
    """
    n = (nombre or "").strip().lower()
    for prefijo, prov in _ESTRUCTURAL_COOKIES.items():
        if n.startswith(prefijo):
            return True, prov
    return False, ""


def _bajar(cabeceras) -> Dict[str, str]:
    try:
        return {str(k).lower(): str(v)
                for k, v in (cabeceras or {}).items()}
    except Exception:
        return {}


def _nombres_cookie(cookies: Iterable) -> List[str]:
    fuera = []
    for c in cookies or ():
        nombre = getattr(c, "name", None)
        if nombre is None:
            nombre = c if isinstance(c, str) else ""
        if nombre:
            fuera.append(str(nombre).lower())
    return fuera


def _estructural(H: Dict[str, str], cookies: Sequence[str]) -> Tuple[str, str]:
    """(proveedor, evidencia) de la senal estructural, o ("", "")."""
    for cab, prov in _ESTRUCTURAL_CABECERAS.items():
        if cab not in H:
            continue
        valor = H[cab]
        if not prov:                       # x-cdn: el valor nombra
            prov = re.sub(r"[^a-z0-9-]", "", valor.lower())[:24] or "cdn"
        return prov, f"{cab}: {valor[:60]}"
    for nombre in cookies:
        for prefijo, prov in _ESTRUCTURAL_COOKIES.items():
            if nombre.startswith(prefijo):
                return prov, f"cookie {nombre}"
    return "", ""


# Un reto es casi todo script en linea: el texto visible cabe en una
# linea ("Enable JavaScript and cookies to continue") mientras el
# documento pesa decenas de kB. Es refuerzo, nunca criterio unico.
_ETIQUETAS_RE = re.compile(r"<(script|style)\b.*?</\1>|<[^>]+>",
                           re.IGNORECASE | re.DOTALL)


def texto_visible(cuerpo: str) -> str:
    """El cuerpo sin etiquetas, scripts ni estilos."""
    return re.sub(r"\s+", " ", _ETIQUETAS_RE.sub(" ", cuerpo or "")).strip()


def clasificar_respuesta(status: int, cabeceras=None, cuerpo: str = "",
                         cookies: Iterable = ()) -> Confianza:
    """Decide si esta respuesta es la pagina del objetivo.

    El orden va de la senal mas fiable a la mas debil:

      1. Cabecera de reto documentada por el proveedor. Decide sola.
      2. Status de bloqueo o de limite, con el proveedor si se puede
         nombrar.
      3. Redireccion: el contenido esta en otra URL, no aqui.
      4. Un 200 que en realidad es un reto -- el caso peligroso, porque
         un 200 pasa cualquier guarda por status. Exige frase de reto Y
         senal estructural, o frase Y texto visible minimo.
      5. 5xx y lo demas.
    """
    H = _bajar(cabeceras)
    cuerpo = cuerpo or ""
    blob = cuerpo[:8000].lower()
    galletas = _nombres_cookie(cookies)
    # Las cookies tambien llegan por Set-Cookie cuando no hay jar.
    if "set-cookie" in H:
        galletas += [t.split("=")[0].strip().lower()
                     for t in H["set-cookie"].split(",") if "=" in t]
    prov_est, ev_est = _estructural(H, galletas)

    try:
        status = int(status)
    except (TypeError, ValueError):
        status = 0

    # --- 1. Cabecera de reto: la unica que decide sola ---
    for cab, valor, prov in _RETO_CABECERAS:
        if valor in H.get(cab, "").lower():
            return Confianza(
                RETO, prov, [f"{cab}: {H[cab][:60]}"],
                "el borde devolvio un reto anti-bot: la pagina que se "
                "recibio no es la del objetivo")

    # --- 2. Bloqueo y limite de tasa ---
    frase_bloqueo = next(((f, p) for f, p in _BLOQUEO_FRASES if f in blob),
                         None)
    if status in _STATUS_LIMITE:
        prov = (frase_bloqueo[1] if frase_bloqueo else prov_est)
        ev = [f"HTTP {status}"] + ([ev_est] if ev_est else [])
        if "retry-after" in H:
            ev.append(f"retry-after: {H['retry-after'][:20]}")
        return Confianza(LIMITADA, prov, ev,
                         "limite de tasa: hay que bajar el ritmo antes "
                         "de poder medir nada")
    # La frase de bloqueo exige ESTADO DE ERROR. Un 200 con contenido
    # real que CITE una frase de bloqueo -- una pagina de ayuda, un
    # articulo sobre WAFs, este mismo modulo servido como texto -- no
    # es un bloqueo, y clasificarlo asi dejaria el sitio sin auditar.
    if status >= 400 and frase_bloqueo:
        return Confianza(BLOQUEADA, frase_bloqueo[1],
                         [f"HTTP {status}", f"cuerpo: {frase_bloqueo[0]}"],
                         "el borde rechazo la peticion: lo que se "
                         "recibio es su pagina de bloqueo")
    if status in _STATUS_BLOQUEO and prov_est:
        return Confianza(BLOQUEADA, prov_est, [f"HTTP {status}", ev_est],
                         "el borde rechazo la peticion: lo que se "
                         "recibio es su pagina de bloqueo")

    # --- 3. Redireccion ---
    if 300 <= status < 400:
        return Confianza(REDIRECCION, prov_est,
                         [f"HTTP {status}",
                          f"location: {H.get('location', '')[:80]}"],
                         "redireccion: el contenido que habria que "
                         "auditar esta en la URL de destino")

    # --- 4. El reto que no trae la cabecera que lo delata ---
    # Aqui esta el caso peligroso: un reto servido con estado 200 pasa
    # cualquier guarda que mire solo el status, y auditarlo produce de
    # golpe "sin CSP, sin HSTS, sin X-Frame-Options".
    #
    # Y aqui esta tambien el falso positivo simetrico, que es la razon
    # de la guarda por texto visible: un sitio puede usar Turnstile en
    # SU PROPIO formulario de acceso. Eso es un widget dentro de una
    # pagina normal -- 200, con contenido real --, no un interstitial.
    # Marcarlo como reto dejaria sin auditar justo al sitio que puso
    # una proteccion de mas. Un interstitial no tiene contenido: su
    # texto visible cabe en una linea y el resto del documento es
    # script.
    frases_reto = [f for f, _ in _RETO_FRASES if f in blob]
    if frases_reto:
        prov = next(p for f, p in _RETO_FRASES if f == frases_reto[0])
        visible = texto_visible(cuerpo)
        sin_contenido = len(visible) < 400
        if sin_contenido and (prov_est or status >= 400):
            return Confianza(
                RETO, prov_est or prov,
                [f"HTTP {status}", f"cuerpo: {frases_reto[0]}",
                 ev_est or f"texto visible: {len(visible)} chars en "
                           f"{len(cuerpo)} de documento"],
                "reto anti-bot: la pagina que se recibio no es la del "
                "objetivo, asi que sus cabeceras no son las del sitio")
        if sin_contenido and len(cuerpo) > 4000:
            return Confianza(
                RETO, prov,
                [f"cuerpo: {frases_reto[0]}",
                 f"texto visible: {len(visible)} chars en "
                 f"{len(cuerpo)} de documento"],
                "reto anti-bot: casi todo el documento es script y no "
                "hay contenido que auditar")

    # --- 5. Resto ---
    if status in (200, 203, 206):
        return Confianza(AUDITABLE, prov_est, [ev_est] if ev_est else [],
                         "")
    if status >= 500:
        return Confianza(ERROR_BORDE, prov_est, [f"HTTP {status}"],
                         f"el servidor respondio {status}: no hay pagina "
                         f"que auditar")
    if status == 0:
        return Confianza(ERROR_BORDE, "", [],
                         "no hubo respuesta")
    return Confianza(ERROR_BORDE, prov_est, [f"HTTP {status}"],
                     f"estado {status}: no es la pagina del sitio")


# ===============================================================
# 2. Quien sirve esto: CDN / WAF, y a quien se le atribuye
# ===============================================================
# Cabeceras que el PROPIO proveedor documenta. `Server` no esta aqui a
# proposito: nombra software de servidor y no promete nombrar un CDN,
# ni en un sentido ni en el otro.
_CDN_CABECERAS = {
    "cf-ray": "cloudflare",
    "cf-cache-status": "cloudflare",
    "x-amz-cf-id": "cloudfront",
    "x-amz-cf-pop": "cloudfront",
    "x-served-by": "fastly",
    "x-fastly-request-id": "fastly",
    "fastly-debug-digest": "fastly",
    "x-akamai-transformed": "akamai",
    "x-akamai-request-id": "akamai",
    "akamai-grn": "akamai",
    "x-azure-ref": "azure-front-door",
    "x-msedge-ref": "azure-front-door",
    "x-iinfo": "imperva-incapsula",
    "x-sucuri-id": "sucuri",
    "x-vercel-id": "vercel",
    "x-nf-request-id": "netlify",
    "x-shopify-stage": "shopify",
    "x-sorting-hat-shopid": "shopify",
    "x-shopid": "shopify",
    "x-shardid": "shopify",
    "x-litespeed-cache": "litespeed",
    "x-litespeed-cache-control": "litespeed",
    "x-qc-pop": "quantil",
    "x-cache-handler": "litespeed",
    "x-github-request-id": "github-pages",
    "x-goog-generation": "google-cloud-storage",
}
# Sufijos de CNAME. Un CNAME es evidencia publica de como esta cableado
# el dominio; las respuestas A pueden variar por resolutor, asi que son
# evidencia y no prueba.
_CDN_CNAME = (
    (".cdn.cloudflare.net", "cloudflare"),
    (".cloudfront.net", "cloudfront"),
    (".fastly.net", "fastly"),
    (".fastlylb.net", "fastly"),
    (".akamaiedge.net", "akamai"),
    (".akamai.net", "akamai"),
    (".akadns.net", "akamai"),
    (".edgekey.net", "akamai"),
    (".edgesuite.net", "akamai"),
    (".azureedge.net", "azure-cdn"),
    (".azurefd.net", "azure-front-door"),
    (".incapdns.net", "imperva-incapsula"),
    (".sucuri.net", "sucuri"),
    (".myshopify.com", "shopify"),
    (".shops.shopify.com", "shopify"),
    (".vercel-dns.com", "vercel"),
    (".netlify.app", "netlify"),
    (".github.io", "github-pages"),
    (".wpengine.com", "wpengine"),
    (".cloudflare.net", "cloudflare"),
)
# Proveedores cuyo producto ES un filtro: su presencia cambia la
# metodologia, no solo la atribucion.
_ES_WAF = frozenset({"cloudflare", "imperva-incapsula", "sucuri",
                     "akamai", "aws-waf", "datadome", "f5-bigip",
                     "azure-front-door"})


def cdn_por_cabeceras(cabeceras) -> Tuple[str, str]:
    """(proveedor, evidencia) por cabecera documentada, o ("", "").

    `Server` nunca produce una etiqueta de CDN. Puede ir al informe
    como dato crudo, pero no como deteccion.
    """
    H = _bajar(cabeceras)
    for cab, prov in _CDN_CABECERAS.items():
        if cab in H:
            return prov, f"{cab}: {H[cab][:60]}"
    via = H.get("via", "").lower()
    for token, prov in (("varnish", "varnish"), ("cloudfront", "cloudfront"),
                        ("fastly", "fastly")):
        if token in via:
            return prov, f"via: {H['via'][:60]}"
    xcdn = H.get("x-cdn", "")
    if xcdn:
        return re.sub(r"[^a-z0-9-]", "", xcdn.lower())[:24] or "cdn", \
               f"x-cdn: {xcdn[:40]}"
    return "", ""


def cdn_por_cname(cnames: Iterable[str]) -> Tuple[str, str]:
    """(proveedor, evidencia) por sufijo de CNAME, o ("", "")."""
    for bruto in cnames or ():
        host = str(bruto or "").strip().lower().rstrip(".")
        if not host:
            continue
        for sufijo, prov in _CDN_CNAME:
            if host.endswith(sufijo) or host.endswith(sufijo.lstrip(".")):
                return prov, f"CNAME {host}"
    return "", ""


@dataclass
class Borde:
    """Quien sirve el objetivo, y que se le puede atribuir."""

    proveedor: str = ""
    es_waf: bool = False
    evidencia: List[str] = field(default_factory=list)
    atribucion: str = "origen"     # origen | borde | indeterminado
    salvedad: str = ""

    def to_dict(self) -> dict:
        return {"proveedor": self.proveedor, "es_waf": self.es_waf,
                "evidencia": list(self.evidencia),
                "atribucion": self.atribucion, "salvedad": self.salvedad}


_SALVEDAD_BORDE = (
    "Hay un {prov} delante. Las cabeceras, el TLS y las paginas de error "
    "observadas pueden ser del BORDE y no del origen: lo que este "
    "informe describe es la configuracion efectiva que ve un visitante, "
    "no necesariamente la del servidor del cliente."
)
_SALVEDAD_WAF = (
    " Ademas, la prueba se hizo A TRAVES de un filtro ({prov}), asi que "
    "la cobertura es menor de la que tendria contra el origen: hay que "
    "decirlo en el informe en vez de presentarlo como alcance completo."
)


def describir_borde(cabeceras=None, cnames: Iterable[str] = (),
                    confianza: Optional[Confianza] = None) -> Borde:
    """Reune las senales de borde y fija la atribucion del informe.

    La salvedad no es cortesia: un informe que le atribuye al cliente
    la cabecera que pone su CDN -- o que no avisa de que midio a traves
    de un filtro -- esta describiendo un alcance que la prueba no tuvo.
    """
    b = Borde()
    prov, ev = cdn_por_cabeceras(cabeceras)
    if prov:
        b.proveedor, b.evidencia = prov, [ev]
    prov_dns, ev_dns = cdn_por_cname(cnames)
    if prov_dns:
        b.proveedor = b.proveedor or prov_dns
        b.evidencia.append(ev_dns)
    if confianza is not None and confianza.proveedor and not b.proveedor:
        b.proveedor = confianza.proveedor
        if confianza.evidencia:
            b.evidencia.extend(e for e in confianza.evidencia if e)
    if not b.proveedor:
        return b
    b.es_waf = b.proveedor in _ES_WAF
    b.atribucion = "borde"
    b.salvedad = _SALVEDAD_BORDE.format(prov=b.proveedor)
    if b.es_waf:
        b.salvedad += _SALVEDAD_WAF.format(prov=b.proveedor)
    return b


# ===============================================================
# 3. Redirecciones: que prueban y que no
# ===============================================================
def _partes(url: str) -> Tuple[str, str, str]:
    p = urlparse(url or "")
    return (p.scheme or "").lower(), (p.hostname or "").lower(), p.path or "/"


def _sin_www(host: str) -> str:
    return host[4:] if host.startswith("www.") else host


def _norm_path(path: str) -> str:
    """Ruta comparable: con barra inicial y sin barra final."""
    path = "/" + (path or "").lstrip("/")
    return path.rstrip("/") or "/"


CANONICA_BARRA = "barra-final"
CANONICA_ESQUEMA = "canonicalizacion-de-esquema"
CANONICA_HOST = "canonicalizacion-de-host"
CANONICA_PORTADA = "redireccion-generica-a-la-portada"
CANONICA_FUERA = "redireccion-fuera-del-sitio"


def redireccion_canonica(ruta_pedida: str, location: str,
                         url_base: str) -> Tuple[str, str]:
    """(forma, motivo) si el 30x NO prueba que la ruta exista.

    Devuelve ("", "") cuando la redireccion apunta a OTRA ruta del
    mismo sitio: ese caso si puede ser informativo (un /admin que manda
    a /admin/login existe). La que sale del sitio se descarta aunque
    apunte a otra ruta -- es el criterio de `--exclude-redirect` de
    dirsearch, cuyo ejemplo es justo un redirect a un proveedor de
    identidad --, y la ruta queda registrada como no confirmada, que es
    donde se ve que se probo y por que se descarto.

    Las cinco formas son las que convirtieron 7 de 9 comprobaciones en
    falsos positivos contra un sitio con plataforma administrada:

      · barra final:   /.env  -> /.env/            (feroxbuster)
      · esquema:       http://x/.env -> https://x/.env
      · host:          x.com/.env -> www.x.com/.env
      · portada:       /.env  -> /                 (catch-all del borde)
      · fuera:         /.env  -> otrodominio.com/..

    En las cuatro primeras el borde esta reescribiendo la MISMA ruta y
    no ha dicho nada sobre si existe. En la quinta ni siquiera queda en
    el sitio.
    """
    location = (location or "").strip()
    if not location:
        return "", ""
    destino = urljoin(url_base.rstrip("/") + "/" +
                      (ruta_pedida or "").lstrip("/"), location)
    esq_d, host_d, path_d = _partes(destino)
    esq_b, host_b, _ = _partes(url_base)
    pedida = _norm_path(ruta_pedida)
    destino_path = _norm_path(path_d)

    fuera_del_sitio = (host_d and host_b
                       and dominio_registrable(host_d)
                       != dominio_registrable(host_b))
    if fuera_del_sitio:
        return (CANONICA_FUERA,
                f"la redireccion sale del sitio ({host_d}): no dice nada "
                f"sobre si {pedida} existe en el objetivo")

    misma_ruta = destino_path == pedida
    if misma_ruta:
        # Barra final: el path solo cambia en la barra.
        if (path_d or "").rstrip("/") != (path_d or "") \
                and not (ruta_pedida or "").endswith("/"):
            return (CANONICA_BARRA,
                    f"301 a la misma ruta con barra final "
                    f"({destino_path}/): es canonicalizacion de "
                    f"directorio, no existencia")
        if esq_d != esq_b and esq_d == "https":
            return (CANONICA_ESQUEMA,
                    "301 a la misma ruta por https: es canonicalizacion "
                    "de esquema, no existencia")
        if _sin_www(host_d) == _sin_www(host_b) and host_d != host_b:
            return (CANONICA_HOST,
                    f"301 a la misma ruta en {host_d}: es "
                    f"canonicalizacion de host, no existencia")
        return (CANONICA_BARRA,
                "301 a la misma ruta: el borde reescribe la URL, no "
                "confirma que exista")

    if destino_path == "/" and pedida != "/":
        return (CANONICA_PORTADA,
                "301 a la portada: es la respuesta generica del borde "
                "para cualquier ruta, no una senal de que exista")
    return "", ""


# --- Cadena de redirecciones, criterio del HTTP Observatory ---
CADENA_SIN = "sin-redireccion"
CADENA_OK = "redireccion-a-https"
CADENA_FUERA_DE_HOST = "primer-salto-fuera-del-host"
CADENA_NO_HTTPS_INICIAL = "primer-salto-no-a-https"
CADENA_DESTINO_NO_HTTPS = "destino-no-https"


def veredicto_cadena(ruta: Sequence[str]) -> dict:
    """Evalua la RUTA de redirecciones, no solo el destino.

    Criterio del HTTP Observatory: el primer salto tiene que ser
    http -> https en el MISMO host, porque si el primer salto se va a
    otro host el HSTS del dominio original nunca llega a aplicarse. Y
    toda respuesta https de la cadena deberia llevar HSTS, tambien las
    que son redirecciones.

    Guardar la cadena no es decorativo: es lo que permite decir DE QUE
    URL son las cabeceras que se auditaron. Sin ella, auditar la raiz
    de un sitio que redirige es describir la pagina de otro y no
    enterarse.
    """
    urls = [u for u in (ruta or ()) if u]
    out = {"ruta": list(urls), "destino": urls[-1] if urls else "",
           "saltos": max(0, len(urls) - 1), "resultado": CADENA_SIN,
           "mismo_host": True, "nota": ""}
    if len(urls) < 2:
        if urls:
            esq, _, _ = _partes(urls[0])
            if esq and esq != "https":
                out["resultado"] = CADENA_DESTINO_NO_HTTPS
                out["nota"] = ("el objetivo no redirige a https: todo "
                               "viaja en claro")
        return out

    esq0, host0, _ = _partes(urls[0])
    esq1, host1, _ = _partes(urls[1])
    esq_f, host_f, _ = _partes(urls[-1])
    out["mismo_host"] = _sin_www(host0) == _sin_www(host_f)

    if esq_f != "https":
        out["resultado"] = CADENA_DESTINO_NO_HTTPS
        out["nota"] = ("la cadena termina en http: el destino final no "
                       "esta cifrado")
        return out
    if esq0 == "http" and esq1 == "http":
        out["resultado"] = CADENA_NO_HTTPS_INICIAL
        out["nota"] = ("llega a https, pero el primer salto es otra URL "
                       "http: ese tramo viaja en claro")
        return out
    if esq0 == "http" and host1 and host0 and host1 != host0:
        out["resultado"] = CADENA_FUERA_DE_HOST
        out["nota"] = (f"el primer salto desde http va a otro host "
                       f"({host1}): el HSTS de {host0} no puede "
                       f"aplicarse")
        return out
    out["resultado"] = CADENA_OK
    return out


# ===============================================================
# 4. Cabeceras por ruta: decidir sobre la matriz, no sobre una muestra
# ===============================================================
AUSENTE_EN_TODAS = "ausente-en-todas"
PRESENTE_EN_TODAS = "presente-en-todas"
INCONSISTENTE = "inconsistente"
SIN_MUESTRA = "sin-muestra"


def consistencia_cabecera(matriz: Dict[str, Dict[str, str]],
                          cabecera: str) -> Tuple[str, str]:
    """(estado, evidencia) de una cabecera a lo largo de varias rutas.

    `matriz` es {url: {cabecera: valor}} con SOLO respuestas auditables
    (quien la construye filtra con `clasificar_respuesta`).

    Tres estados, y el tercero es el que faltaba:

      · ausente en todas  -> se puede afirmar la ausencia.
      · presente en todas -> no hay nada que afirmar.
      · INCONSISTENTE     -> esta en unas rutas y no en otras. Eso NO
        es la ausencia, y reportarlo como tal fue la discrepancia que
        encontro la revision externa al evaluar una ruta secundaria.
        Es un hallazgo distinto, con su propia severidad: la proteccion
        existe pero no cubre todo el sitio.

    Generalizar desde una sola ruta es la version por cabeceras del
    mismo error que el dir-busting ingenuo comete con el status.
    """
    cab = (cabecera or "").lower()
    if not matriz:
        return SIN_MUESTRA, "no se pudo auditar ninguna ruta"
    con, sin = [], []
    for url, H in matriz.items():
        if cab in {k.lower() for k in (H or {})}:
            con.append(url)
        else:
            sin.append(url)
    if con and sin:
        return (INCONSISTENTE,
                f"presente en {len(con)} de {len(con) + len(sin)} rutas "
                f"auditadas; falta en: {', '.join(sorted(sin)[:3])}")
    if con:
        return PRESENTE_EN_TODAS, f"presente en las {len(con)} rutas"
    return (AUSENTE_EN_TODAS,
            f"ausente en las {len(sin)} rutas auditadas: "
            f"{', '.join(sorted(sin)[:3])}")
