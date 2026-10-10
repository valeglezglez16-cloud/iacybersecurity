"""Descubrimiento de rutas sin falsos positivos.

El dir-busting ingenuo —"si no es 404, existe"— es la mayor fuente de
falsos positivos de cualquier recon. Contra un SPA, un framework con
ruta catch-all o un WAF que responde 200 a todo, las 40 entradas de la
wordlist "existen" y cada archivo critico sale como exposicion grave.

Las cuatro tecnicas de aqui son las que usan las herramientas
establecidas del sector:

  1. AUTO-CALIBRACION (ffuf `-ac`). Antes de probar nada se piden varias
     rutas ALEATORIAS que no pueden existir. Lo que devuelva el servidor
     para esas es, por definicion, su respuesta de "no encontrado".

  2. SIMILITUD DE PAGINA (feroxbuster). Comparar solo el tamano no basta
     porque la pagina de error puede incluir la ruta pedida, un token
     CSRF o un timestamp. Se compara la HUELLA del contenido: se
     normaliza fuera lo que varia y se mide similitud de Jaccard. Ver
     la nota sobre simhash mas abajo: el umbral de feroxbuster asume
     paginas grandes y aqui no discriminaba.

  3. MATCHERS COMPUESTOS (nuclei, `matchers-condition: and`). Nunca
     concluir por el status code solo. Un hallazgo exige status
     aceptable Y que el contenido case con lo que ese artefacto tiene
     que contener.

  4. FIRMAS DE CONTENIDO. Un `.env` real tiene lineas `CLAVE=valor`;
     `.git/HEAD` empieza por `ref: refs/`; `.git/config` trae `[core]`.
     Si el cuerpo es HTML, es la pagina de la aplicacion, no el archivo.

El modulo no habla HTTP: recibe respuestas ya obtenidas. Asi la logica
se prueba entera sin red (ver tests/test_discovery.py).
"""
from __future__ import annotations

import json
import random
import re
import string
from dataclasses import asdict, dataclass, field
from typing import Callable, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urljoin, urlparse

# ---------------------------------------------------------------
# Huella de contenido
# ---------------------------------------------------------------
# feroxbuster compara paginas con simhash y distancia de Hamming <= 3.
# Ese umbral asume paginas grandes: medido aqui, dos paginas de error
# identicas salvo la ruta pedida dieron hamming = 8 sobre 64 bits, o
# sea que simhash no discrimina en cuerpos cortos (cada token que
# cambia voltea muchos bits).
#
# Pero la fuente de la diferencia se conoce de antemano: la pagina de
# error incluye la ruta que pediste, y a veces un timestamp o un token.
# Normalizar eso ANTES de comparar hace el problema trivial, y la
# similitud de Jaccard sobre el conjunto de tokens es estable tanto en
# cuerpos de 20 palabras como de 20.000.

_TOKEN_RE = re.compile(r"[a-z0-9_]+")
_LONG_DIGITS = re.compile(r"\d{3,}")
_HEXISH = re.compile(r"\b[0-9a-f]{8,}\b")


def normalize_body(body: str, probe: str = "") -> str:
    """Quita del cuerpo lo que cambia entre peticiones equivalentes.

    - la ruta probada (la pagina de error suele repetirla)
    - numeros largos (timestamps, contadores, tamanos)
    - cadenas hexadecimales largas (tokens CSRF, ids de peticion)
    """
    text = (body or "").lower()
    probe = (probe or "").strip().lower().lstrip("/")
    if probe:
        text = text.replace(probe, " ")
        # tambien sus segmentos, por si la pagina la parte
        for seg in probe.split("/"):
            if len(seg) >= 4:
                text = text.replace(seg, " ")
    text = _LONG_DIGITS.sub(" ", text)
    text = _HEXISH.sub(" ", text)
    return text


def fingerprint(body: str, probe: str = "") -> frozenset:
    """Conjunto de tokens del cuerpo ya normalizado."""
    return frozenset(_TOKEN_RE.findall(normalize_body(body, probe)))


def similarity(a: frozenset, b: frozenset) -> float:
    """Jaccard entre dos huellas: 1.0 = mismo contenido."""
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    union = len(a | b)
    return len(a & b) / union if union else 1.0


# Dos cuerpos con >= 92 % de tokens en comun son la misma pagina con
# otro relleno. Mas bajo empieza a fusionar paginas distintas de un
# mismo sitio (comparten cabecera, menu y pie).
SIMILARITY_THRESHOLD = 0.92


def similar(a: frozenset, b: frozenset,
            threshold: float = SIMILARITY_THRESHOLD) -> bool:
    return similarity(a, b) >= threshold


# ---------------------------------------------------------------
# Calibracion
# ---------------------------------------------------------------
_RANDOM_LEN = 24


def _random_path() -> str:
    alfabeto = string.ascii_lowercase + string.digits
    return "".join(random.choice(alfabeto) for _ in range(_RANDOM_LEN))


@dataclass
class Calibration:
    """Como responde este servidor a algo que NO existe."""

    # Status devueltos a rutas inexistentes. Si el servidor es sano es
    # {404}; si tiene catch-all puede ser {200} o {302}.
    statuses: set = field(default_factory=set)
    sizes: List[int] = field(default_factory=list)
    fingerprints: List[frozenset] = field(default_factory=list)
    # Location de la redireccion, si el catch-all redirige siempre igual
    locations: List[str] = field(default_factory=list)
    samples: int = 0

    @property
    def catch_all(self) -> bool:
        """El servidor responde algo distinto de 404 a rutas que no existen."""
        return bool(self.statuses) and not self.statuses <= {404, 410}

    @property
    def size_range(self) -> Tuple[int, int]:
        if not self.sizes:
            return (0, 0)
        return (min(self.sizes), max(self.sizes))

    def to_dict(self) -> dict:
        return {"statuses": sorted(self.statuses),
                "sizes": list(self.sizes),
                "locations": list(self.locations),
                "samples": self.samples,
                "catch_all": self.catch_all}


def calibrate(fetch: Callable[[str], Optional[object]],
              samples: int = 3) -> Calibration:
    """Aprende la respuesta de "no encontrado" de este servidor.

    `fetch(path)` recibe una ruta relativa y devuelve la respuesta (con
    `.status_code`, `.text`, `.headers`) o None si fallo.

    Se piden varias rutas aleatorias, no una: un servidor puede devolver
    tamanos distintos cada vez (timestamps, anuncios), y con una sola
    muestra no habria forma de saberlo.
    """
    cal = Calibration()
    for _ in range(max(1, samples)):
        probe = _random_path()
        r = fetch(probe)
        if r is None:
            continue
        cal.samples += 1
        cal.statuses.add(int(getattr(r, "status_code", 0)))
        body = getattr(r, "text", "") or ""
        cal.sizes.append(len(body))
        cal.fingerprints.append(fingerprint(body, probe))
        try:
            loc = (r.headers or {}).get("Location", "")
        except Exception:
            loc = ""
        cal.locations.append(loc or "")
    return cal


def looks_like_not_found(resp, cal: Calibration, probe: str = "",
                         size_tolerance: float = 0.10) -> bool:
    """True si esta respuesta es la de "no existe" de este servidor.

    Tres senales, en orden de fiabilidad:

      1. Status 404/410: no hay nada que discutir.
      2. El status esta entre los de la calibracion Y la huella del
         cuerpo se parece a alguna calibrada -> es la pagina catch-all.
      3. Redireccion siempre al mismo sitio que las rutas aleatorias.

    El tamano solo se usa como refuerzo, nunca como criterio unico: la
    pagina de error suele incluir la ruta pedida, asi que su longitud
    varia con el largo de la palabra probada.
    """
    if resp is None:
        return False
    status = int(getattr(resp, "status_code", 0))
    if status in (404, 410):
        return True
    if not cal.samples:
        return False
    if status not in cal.statuses:
        return False

    body = getattr(resp, "text", "") or ""
    fp = fingerprint(body, probe)
    if any(similar(fp, known) for known in cal.fingerprints):
        return True

    # Redireccion identica a la de una ruta inexistente.
    if 300 <= status < 400:
        try:
            loc = (resp.headers or {}).get("Location", "")
        except Exception:
            loc = ""
        if loc and loc in cal.locations:
            return True

    # Refuerzo por tamano: mismo status y longitud dentro de la
    # tolerancia respecto al rango calibrado.
    lo, hi = cal.size_range
    if lo or hi:
        margen = max(64, int(hi * size_tolerance))
        if lo - margen <= len(body) <= hi + margen:
            return True
    return False


# ---------------------------------------------------------------
# Firmas de contenido por artefacto
# ---------------------------------------------------------------
# Un 200 no prueba que el archivo este expuesto: prueba que el servidor
# respondio algo. Lo que prueba la exposicion es que el CUERPO sea lo
# que ese archivo contiene. Cada firma se escribe contra el formato
# real del artefacto, no contra su nombre.

@dataclass
class Signature:
    pattern: re.Pattern
    descripcion: str
    # Si el cuerpo es HTML, casi siempre es la pagina de la aplicacion
    # y no el archivo. Solo los artefactos que SON html lo permiten.
    permite_html: bool = False


_SIGNATURES: Dict[str, Signature] = {
    ".env": Signature(
        re.compile(r"^\s*(?:export\s+)?[A-Z][A-Z0-9_]{2,}\s*=", re.M),
        "lineas CLAVE=valor"),
    ".env.bak": Signature(
        re.compile(r"^\s*(?:export\s+)?[A-Z][A-Z0-9_]{2,}\s*=", re.M),
        "lineas CLAVE=valor"),
    ".git/HEAD": Signature(
        re.compile(r"^ref:\s+refs/"),
        "referencia git (ref: refs/...)"),
    ".git/config": Signature(
        re.compile(r"\[core\]|\[remote\s+\"", re.I),
        "secciones de configuracion git"),
    ".gitignore": Signature(
        re.compile(r"^[^<\s][^<\n]*$", re.M),
        "patrones de exclusion, no markup"),
    ".htpasswd": Signature(
        re.compile(r"^[A-Za-z0-9._-]+:[$A-Za-z0-9./]{8,}", re.M),
        "usuario:hash"),
    ".htaccess": Signature(
        re.compile(r"RewriteEngine|<Directory|AuthType|Options\s", re.I),
        "directivas de Apache"),
    "web.config": Signature(
        re.compile(r"<configuration\b", re.I),
        "XML de configuracion .NET", permite_html=True),
    "wp-config.php": Signature(
        re.compile(r"DB_(?:NAME|USER|PASSWORD)|AUTH_KEY", re.I),
        "constantes de WordPress"),
    "config.php": Signature(
        re.compile(r"<\?php|define\s*\(|\$config\b", re.I),
        "codigo PHP servido en crudo"),
    "settings.py": Signature(
        re.compile(r"SECRET_KEY\s*=|INSTALLED_APPS\s*=|DATABASES\s*=", ),
        "ajustes de Django"),
    "docker-compose.yml": Signature(
        re.compile(r"^\s*(?:services|version)\s*:", re.M),
        "YAML de compose"),
    "Dockerfile": Signature(
        re.compile(r"^\s*FROM\s+\S+", re.M | re.I),
        "instrucciones de Docker"),
    ".DS_Store": Signature(
        re.compile(r"Bud1|\x00\x00\x00\x01Bud1", re.S),
        "cabecera Bud1"),
    "backup.zip": Signature(
        re.compile(r"^PK\x03\x04|^PK\x05\x06"),
        "cabecera ZIP (PK)"),
    "backup.sql": Signature(
        re.compile(r"CREATE TABLE|INSERT INTO|-- MySQL dump", re.I),
        "volcado SQL"),
    "db.sql": Signature(
        re.compile(r"CREATE TABLE|INSERT INTO|-- MySQL dump", re.I),
        "volcado SQL"),
    "dump.sql": Signature(
        re.compile(r"CREATE TABLE|INSERT INTO|-- MySQL dump", re.I),
        "volcado SQL"),
    "database.sqlite": Signature(
        re.compile(r"^SQLite format 3"),
        "cabecera SQLite"),
    "phpinfo.php": Signature(
        re.compile(r"phpinfo\(\)|PHP Version\s*</td>", re.I),
        "salida de phpinfo", permite_html=True),
    "info.php": Signature(
        re.compile(r"phpinfo\(\)|PHP Version\s*</td>", re.I),
        "salida de phpinfo", permite_html=True),
    "server-status": Signature(
        re.compile(r"Apache Server Status|Server Version:", re.I),
        "mod_status de Apache", permite_html=True),
    "swagger.json": Signature(
        re.compile(r'"swagger"\s*:|"openapi"\s*:'),
        "documento OpenAPI"),
    "openapi.json": Signature(
        re.compile(r'"swagger"\s*:|"openapi"\s*:'),
        "documento OpenAPI"),
    "robots.txt": Signature(
        re.compile(r"^\s*(?:user-agent|disallow|allow|sitemap)\s*:", re.I | re.M),
        "directivas de robots"),
    "sitemap.xml": Signature(
        re.compile(r"<urlset\b|<sitemapindex\b", re.I),
        "XML de sitemap", permite_html=True),
    ".well-known/security.txt": Signature(
        re.compile(r"^\s*(?:contact|expires)\s*:", re.I | re.M),
        "campos de security.txt"),
    "actuator/health": Signature(
        re.compile(r'"status"\s*:\s*"(?:UP|DOWN)"'),
        "respuesta de Spring Actuator"),
}

_HTML_RE = re.compile(r"<!doctype html|<html[\s>]|<head[\s>]|<body[\s>]", re.I)


def looks_like_html(body: str) -> bool:
    return bool(_HTML_RE.search(body or ""))


# ---------------------------------------------------------------
# Mapas de codigo fuente
# ---------------------------------------------------------------
# Un `.js.map` publicado devuelve el codigo ORIGINAL: nombres de
# variables, comentarios, rutas internas y, si trae `sourcesContent`,
# los archivos enteros antes de empaquetar. Es de lo mas valioso que
# un auditor encuentra sin autenticarse.
#
# Dos etapas, como lo hace Escape, y es lo que mata los falsos
# positivos: primero se comprueba que el bundle REFERENCIE su mapa, y
# solo entonces se pide. Pedir `/app.js.map` a ciegas contra un SPA con
# ruta catch-all da 200 siempre -- el mismo desastre del dir-busting
# sin calibrar--, y ademas hay proyectos que generan el mapa en
# desarrollo y no lo publican: reportarlo por el nombre seria afirmar
# algo del despliegue que no se midio.
_SOURCEMAP_REF = re.compile(
    r"//[#@]\s*sourceMappingURL\s*=\s*([^\s*]+)", re.I)
_SOURCEMAP_SUFIJOS = (".js.map", ".css.map", ".mjs.map")


def _es_sourcemap(path: str) -> bool:
    p = (path or "").split("?")[0].split("#")[0].lower()
    return p.endswith(_SOURCEMAP_SUFIJOS)


def sourcemap_confirma(body: str) -> Tuple[bool, str]:
    """Un cuerpo es un mapa de fuentes solo si lo PARECE por dentro.

    No basta el nombre ni el 200. La norma de Source Map exige un
    objeto JSON con `version`, `mappings` y `sources`; se exigen los
    tres. Si ademas trae `sourcesContent`, lo expuesto no son los
    nombres de los archivos sino su CONTENIDO, y eso se dice aparte
    porque cambia la gravedad del hallazgo.
    """
    body = (body or "").strip()
    if not body or looks_like_html(body):
        return False, "el cuerpo no es un mapa de fuentes"
    try:
        datos = json.loads(body)
    except Exception:
        return False, "el cuerpo no es JSON"
    if not isinstance(datos, dict):
        return False, "el JSON no es un objeto"
    if not all(k in datos for k in ("version", "mappings", "sources")):
        return False, "al JSON le faltan version/mappings/sources"
    fuentes = datos.get("sources") or []
    contenido = datos.get("sourcesContent") or []
    if contenido and any(c for c in contenido):
        return True, (f"mapa de fuentes con el CODIGO de {len(contenido)} "
                      f"archivos incrustado (sourcesContent)")
    return True, f"mapa de fuentes que lista {len(fuentes)} archivos"


_SCRIPT_SRC = re.compile(
    r"""<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']""", re.I)


def scripts_de(html: str, pagina_url: str, base_url: str) -> List[str]:
    """Rutas de los `<script src>` del PROPIO objetivo.

    Los de otro host se descartan: un bundle de un CDN no es del sitio
    que se audita, y pedirle su mapa seria escanear a un tercero. Es la
    misma guarda que el `<loc>` ajeno del sitemap.
    """
    base_host = urlparse(base_url).netloc.lower()
    salida: List[str] = []
    for src in _SCRIPT_SRC.findall(html or ""):
        src = src.strip()
        if not src or src.lower().startswith("data:"):
            continue
        absoluta = urljoin(pagina_url, src)
        u = urlparse(absoluta)
        if u.netloc.lower() != base_host:
            continue
        ruta = u.path + (("?" + u.query) if u.query else "")
        if ruta and ruta not in salida:
            salida.append(ruta)
    return salida


def sourcemaps_referenciados(js_body: str, js_url: str,
                             base_url: str) -> Tuple[List[str], List[str]]:
    """Mapas que un bundle declara: `(rutas_a_pedir, incrustados)`.

    Los `data:` no se piden porque no hay nada que pedir: el mapa viaja
    DENTRO del javascript que el objetivo ya esta sirviendo, asi que la
    exposicion ya ocurrio y se reporta sin gastar una peticion.

    Un mapa alojado en otro host no se toca, por la misma razon que un
    `<loc>` ajeno en el sitemap: seria escanear a un tercero, y eso lo
    prohibe RNF-02 antes que cualquier criterio.
    """
    pedir: List[str] = []
    incrustados: List[str] = []
    base_host = urlparse(base_url).netloc.lower()
    for ref in _SOURCEMAP_REF.findall(js_body or ""):
        ref = ref.strip().strip('"\'')
        if not ref:
            continue
        if ref.lower().startswith("data:"):
            incrustados.append(js_url)
            continue
        absoluta = urljoin(js_url, ref)
        if urlparse(absoluta).netloc.lower() != base_host:
            continue
        ruta = urlparse(absoluta).path
        if ruta and ruta not in pedir:
            pedir.append(ruta)
    return pedir, incrustados


def signature_for(path: str) -> Optional[Signature]:
    """Firma esperada para esa ruta, o None si no hay uno definida."""
    return _SIGNATURES.get((path or "").lstrip("/"))


def content_confirms(path: str, body: str) -> Tuple[bool, str]:
    """Comprueba que el cuerpo sea REALMENTE el de ese artefacto.

    Devuelve `(confirmado, motivo)`. Sin firma definida devuelve
    `(False, ...)`: un artefacto que no sabemos reconocer no se reporta
    como expuesto, porque no tenemos con que probarlo.
    """
    sig = signature_for(path)
    if sig is None:
        return False, "sin firma de contenido para este artefacto"
    body = body or ""
    if not body.strip():
        return False, "cuerpo vacio"
    if not sig.permite_html and looks_like_html(body):
        return False, ("el cuerpo es HTML: es la pagina de la aplicacion, "
                       "no el archivo")
    if sig.pattern.search(body):
        return True, sig.descripcion
    return False, f"el cuerpo no contiene {sig.descripcion}"


# ---------------------------------------------------------------
# Paneles de administracion
# ---------------------------------------------------------------
# Que /admin devuelva 200 no prueba que haya un panel: en un SPA lo
# devuelve todo. Lo que lo prueba es que la respuesta SEA un formulario
# de acceso o una consola conocida.

_PANEL_SIGNS = (
    re.compile(r"""<input[^>]+type=["']?password""", re.I),
    re.compile(r"name=[\"']?(?:password|passwd|pwd)[\"']?", re.I),
    re.compile(r"wp-login|phpmyadmin|adminer|django administration", re.I),
    re.compile(r"<form[^>]+(?:action=[\"']?[^\"'>]*(?:login|signin|auth))",
               re.I),
)


def looks_like_admin_panel(body: str) -> bool:
    """True si el cuerpo es de verdad una pantalla de acceso/panel."""
    text = body or ""
    return any(rx.search(text) for rx in _PANEL_SIGNS)


# ---------------------------------------------------------------
# Veredicto de una ruta
# ---------------------------------------------------------------
# Status que, por si solos, NO prueban nada. 401/403 si dicen algo
# (existe pero esta protegido), y eso es un hallazgo informativo, no una
# exposicion.
_EXISTS_PROTECTED = (401, 403)
_EXISTS_OK = (200, 201, 204)

FOUND = "FOUND"              # existe y el contenido lo confirma
PROTECTED = "PROTECTED"      # existe pero pide autenticacion
NOT_FOUND = "NOT_FOUND"      # no existe (o es la pagina catch-all)
UNCONFIRMED = "UNCONFIRMED"  # responde, pero el contenido no confirma


@dataclass
class PathVerdict:
    path: str
    status: int
    state: str
    reason: str = ""
    size: int = 0
    ctype: str = ""
    evidence: str = ""
    # True solo si el CUERPO confirmo el artefacto. Existir y estar
    # expuesto no son lo mismo: /admin puede existir sin que eso sea
    # un hallazgo, pero un .env con lineas CLAVE=valor si lo es.
    content_verified: bool = False

    @property
    def exposed(self) -> bool:
        """Existe y difiere de la respuesta de 'no encontrado'."""
        return self.state == FOUND

    @property
    def critical_ready(self) -> bool:
        """Apto para reclamar EXPOSICION CRITICA.

        Exige que el contenido lo confirme: un 200 en /.env que
        devuelve HTML es la pagina de la aplicacion, no el archivo.
        """
        return self.state == FOUND and self.content_verified

    def to_dict(self) -> dict:
        d = asdict(self)
        d["exposed"] = self.exposed
        return d


def classify_path(path: str, resp, cal: Calibration) -> PathVerdict:
    """Decide si una ruta esta realmente expuesta.

    Regla compuesta (el `matchers-condition: and` de nuclei): hace falta
    que NO sea la respuesta de "no encontrado" del servidor Y que el
    status sea de existencia Y, cuando la ruta tiene firma conocida, que
    el contenido la cumpla.
    """
    if resp is None:
        return PathVerdict(path=path, status=0, state=NOT_FOUND,
                           reason="sin respuesta")

    status = int(getattr(resp, "status_code", 0))
    body = getattr(resp, "text", "") or ""
    try:
        ctype = ((resp.headers or {}).get("Content-Type", "") or "")[:60]
    except Exception:
        ctype = ""
    base = PathVerdict(path=path, status=status, state=NOT_FOUND,
                       size=len(body), ctype=ctype)

    if looks_like_not_found(resp, cal, probe=path):
        base.reason = ("coincide con la respuesta de 'no encontrado' del "
                       "servidor (calibrada)")
        return base

    if status in _EXISTS_PROTECTED:
        base.state = PROTECTED
        base.reason = f"existe pero responde {status}"
        return base

    if status not in _EXISTS_OK:
        base.reason = f"status {status} no prueba existencia"
        return base

    sig = signature_for(path)
    if sig is None:
        # Sin firma definida no hay nada mas que comprobar, pero la
        # calibracion ya demostro que esta ruta NO es la respuesta de
        # "no encontrado" del servidor: existe de verdad.
        base.state = FOUND
        base.content_verified = False
        base.reason = ("difiere de la respuesta calibrada de "
                       "'no encontrado'")
        base.evidence = body[:160]
        return base

    confirmado, motivo = content_confirms(path, body)
    if confirmado:
        base.state = FOUND
        base.content_verified = True
        base.reason = motivo
        base.evidence = body[:160]
    else:
        # Tiene firma conocida y el cuerpo no la cumple: responde algo,
        # pero nada prueba que sea el artefacto. Es el caso que inflaba
        # el informe contra cualquier SPA.
        base.state = UNCONFIRMED
        base.reason = motivo
    return base


def classify_all(responses: Sequence[Tuple[str, object]],
                 cal: Calibration) -> List[PathVerdict]:
    """Clasifica un lote de (ruta, respuesta)."""
    return [classify_path(path, resp, cal) for path, resp in responses]


def summarize(verdicts: Sequence[PathVerdict]) -> Dict[str, int]:
    out = {FOUND: 0, PROTECTED: 0, UNCONFIRMED: 0, NOT_FOUND: 0}
    for v in verdicts:
        out[v.state] = out.get(v.state, 0) + 1
    return out


# ---------------------------------------------------------------
# Rutas que el propio objetivo declara
# ---------------------------------------------------------------
# `robots.txt` y `sitemap.xml` son la fuente mas autorizada que existe
# sobre que rutas tiene un sitio: las escribio quien lo monto. El recon
# ya las leia... y las dejaba en el informe sin probarlas. Es recall
# tirado a la basura, y la regla del proyecto es explicita: medir solo
# los falsos positivos premia a un escaner ciego.
#
# Es lo que hace `--extract-links` de feroxbuster, que pide
# `/robots.txt` y mete sus entradas `Allow` y `Disallow` en el barrido.
# Aqui van por la MISMA tuberia calibrada que la wordlist: que el sitio
# declare una ruta no prueba que exista -un `Disallow` puede llevar
# anos apuntando a algo que se borro-, asi que sigue teniendo que
# distinguirse de la respuesta de "no encontrado".
#
# Tres guardias, y los tres son el mismo error con distinta cara:
# tomar por ruta algo que no lo es.
# `[ \t]*` y no `\s*`: `\s` incluye el salto de linea, asi que un
# `Disallow:` VACIO -legal y comun: significa "permite todo"- se
# comia la directiva de la linea siguiente y se quedaba con su
# nombre como si fuera una ruta. Lo destapo la trampa del fixture.
_ROBOTS_RUTA = re.compile(
    r"(?:Disallow|Allow)[ \t]*:[ \t]*(\S+)", re.I)
_SITEMAP_LOC = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.I)


def declared_paths(robots: str = "", sitemap: str = "",
                   base_url: str = "", limite: int = 40) -> List[str]:
    """Rutas declaradas por el objetivo, listas para probar.

    Devuelve rutas SIN barra inicial, como las de la wordlist, para
    que entren por el mismo camino.

    Los guardias:

      · **`Disallow: /` no es una ruta.** Es la forma estandar de decir
        "no indexes nada", y es comunisima. Probarla reporta la raiz
        del sitio como hallazgo, que es el falso positivo mas tonto
        posible: la pagina principal siempre existe.
      · **Un `<loc>` de otro host no se toca.** Los sitemaps apuntan a
        CDNs, a subdominios y a dominios de terceros. Seguirlos seria
        escanear a alguien que no es el objetivo, y eso lo prohibe
        RNF-02 antes incluso que el criterio.
      · **Los comodines de robots no son literales.** `/admin/*.php` y
        `/tmp/$` usan la sintaxis de robots, no una ruta real; se
        recorta en el comodin y se prueba el prefijo, que si es una
        ruta.
    """
    host = ""
    if base_url:
        try:
            host = (urlparse(base_url).hostname or "").lower()
        except ValueError:
            host = ""

    fuera: List[str] = []
    for bruto in _ROBOTS_RUTA.findall(robots or ""):
        fuera.append(bruto)
    for bruto in _SITEMAP_LOC.findall(sitemap or ""):
        # Un <loc> es una URL absoluta. Solo se conserva si es del
        # MISMO host: lo de fuera no es el objetivo.
        try:
            u = urlparse(bruto)
        except ValueError:
            continue
        if u.scheme and u.hostname and host and u.hostname.lower() != host:
            continue
        fuera.append(u.path if u.scheme else bruto)

    vistas, salida = set(), []
    for bruto in fuera:
        ruta = _normalizar_declarada(bruto)
        if not ruta or ruta in vistas:
            continue
        vistas.add(ruta)
        salida.append(ruta)
        if len(salida) >= limite:
            break
    return salida


def _normalizar_declarada(bruto: str) -> str:
    """Pasa una entrada de robots/sitemap a ruta probable, o "" ."""
    ruta = (bruto or "").strip()
    if not ruta:
        return ""
    # Comodines de la sintaxis de robots: se prueba el prefijo literal.
    for marca in ("*", "$", "?", "#"):
        if marca in ruta:
            ruta = ruta.split(marca, 1)[0]
    ruta = ruta.strip().lstrip("/").rstrip("/")
    # Vacia = era "/" o solo comodines: la raiz no es un hallazgo.
    if not ruta:
        return ""
    # Una ruta declarada no deberia salirse del sitio ni traer esquema.
    if "://" in ruta or ruta.startswith(".."):
        return ""
    return ruta
