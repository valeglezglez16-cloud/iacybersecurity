"""Deteccion: que se ve en el log cuando el ataque ocurre.

El laboratorio cerraba el ciclo atacar -> parchear -> verificar. Faltaba
el eslabon que un equipo de seguridad usa a diario: DETECTAR. Un
parche arregla una vulnerabilidad; una regla de deteccion avisa de que
alguien la esta intentando, tambien cuando todavia no esta parcheada.

Cada regla se expresa en el formato Sigma —el estandar abierto para
reglas de deteccion, portable a cualquier SIEM— y lleva su etiqueta
ATT&CK, que sale de `lab/attack_map.py`. La severidad sale del
catalogo. Aqui no se duplica ninguno de los dos.

LA REGLA MAS IMPORTANTE DE ESTE ARCHIVO: cada regla declara DE QUE LOG
sale su senal.

El servidor de desarrollo escribe un log de acceso que solo contiene
la linea de peticion: metodo, ruta y query. No contiene el CUERPO. Por
eso un ataque que viaja en un POST —el bypass de login, el XSS
almacenado, la subida de archivo— NO es detectable ahi, por mucho que
uno quiera. Escribir una regla que diga lo contrario seria el mismo
error que ya costo caro en el recon: afirmar sin poder comprobar.

Las reglas que necesitan instrumentar la aplicacion lo dicen
(`requiere_instrumentacion`), y el informe lo dice tambien. Es una
limitacion real y medida, no una excusa.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Pattern, Sequence, Tuple
from urllib.parse import unquote_plus

from lab import attack_map
from lab.catalog import VULNERABILITIES
from lab.config import PRODUCTO

# De donde sale la senal.
LOG_ACCESO = "access-log"      # linea de peticion del servidor web
LOG_APP = "app-log"            # exige que la aplicacion registre mas


@dataclass(frozen=True)
class Signal:
    """Un patron observable, con el campo donde se busca."""

    campo: str                 # request_line | path | query | body | status
    patron: Pattern
    descripcion: str


@dataclass
class DetectionRule:
    """Regla de deteccion de un vector del catalogo."""

    rule_id: str
    vuln_key: str
    titulo: str
    fuente: str                       # LOG_ACCESO | LOG_APP
    senales: Tuple[Signal, ...]
    falsos_positivos: Tuple[str, ...] = ()
    descripcion: str = ""

    @property
    def requiere_instrumentacion(self) -> bool:
        return self.fuente == LOG_APP

    # -- datos que NO se duplican: vienen del catalogo y del mapeo --
    @property
    def _vuln(self):
        for v in VULNERABILITIES:
            if v.key == self.vuln_key:
                return v
        return None

    @property
    def level(self) -> str:
        """Severidad Sigma, derivada de la del catalogo."""
        sev = getattr(self._vuln, "severity", "MEDIUM")
        return {"CRITICAL": "critical", "HIGH": "high",
                "MEDIUM": "medium", "LOW": "low"}.get(sev, "medium")

    @property
    def techniques(self) -> List[str]:
        m = attack_map.for_vuln(self.vuln_key)
        return list(m.techniques) if m else []

    @property
    def tags(self) -> List[str]:
        """Etiquetas Sigma: tactica y tecnica ATT&CK."""
        etiquetas = []
        for tid in self.techniques:
            tec = attack_map.technique(tid)
            if not tec:
                continue
            etiquetas.append(f"attack.{tec.tactic.lower().replace(' ', '_')}")
            etiquetas.append(f"attack.{tid.lower()}")
        # dedup conservando orden
        vistas, out = set(), []
        for e in etiquetas:
            if e not in vistas:
                vistas.add(e)
                out.append(e)
        return out

    def matches(self, evento: Dict[str, object]) -> bool:
        """True si el evento dispara TODAS las senales de la regla.

        Es el `matchers-condition: and` que el proyecto ya usa en el
        descubrimiento de rutas: una sola senal es una coincidencia,
        varias son una deteccion.
        """
        for s in self.senales:
            valor = str(evento.get(s.campo, "") or "")
            if s.campo in ("request_line", "path", "query", "body"):
                # Se prueba en crudo y decodificado: el payload viaja
                # URL-encodeado y la regla tiene que verlo igual.
                if not (s.patron.search(valor)
                        or s.patron.search(unquote_plus(valor))):
                    return False
            elif not s.patron.search(valor):
                return False
        return True

    def to_dict(self) -> dict:
        return {
            "id": self.rule_id, "vuln": self.vuln_key,
            "titulo": self.titulo, "nivel": self.level,
            "fuente": self.fuente,
            "requiere_instrumentacion": self.requiere_instrumentacion,
            "tecnicas": self.techniques, "tags": self.tags,
            "senales": [s.descripcion for s in self.senales],
            "falsos_positivos": list(self.falsos_positivos),
        }


def _p(expr: str) -> Pattern:
    return re.compile(expr, re.IGNORECASE)


# ---------------------------------------------------------------
# Las reglas
# ---------------------------------------------------------------
# Cada patron se escribe contra lo que el ATAQUE deja, no contra lo
# que la vulnerabilidad es. Y cada uno lleva anotado el falso positivo
# que hay que vigilar: una regla que salta con trafico normal no la
# usa nadie dos dias seguidos.
RULES: Tuple[DetectionRule, ...] = (
    DetectionRule(
        rule_id="lab-sqli-login",
        vuln_key="sql",
        titulo="Intento de inyeccion SQL en el formulario de acceso",
        fuente=LOG_APP,
        senales=(
            Signal("path", _p(r"/login"), "peticion a /login"),
            Signal("body", _p(r"('|%27)\s*(or|and)\s|--|/\*|\bunion\b\s+"
                              r"\bselect\b"),
                   "comilla con operador logico, comentario SQL o UNION "
                   "SELECT en el cuerpo"),
        ),
        falsos_positivos=(
            "Contrasenas que contienen comillas o guiones dobles de "
            "forma legitima.",
        ),
        descripcion="El payload viaja en el cuerpo del POST, que el log "
                    "de acceso no registra: exige instrumentar el "
                    "formulario."),
    DetectionRule(
        rule_id="lab-xss-reflected",
        vuln_key="xss_reflected",
        titulo="Markup ejecutable en un parametro de busqueda",
        fuente=LOG_ACCESO,
        senales=(
            Signal("request_line",
                   _p(r"<\s*script|onerror\s*=|onload\s*=|javascript:"),
                   "etiqueta script, manejador on* o javascript: en la "
                   "linea de peticion"),
        ),
        falsos_positivos=(
            "Un buscador del propio sitio sobre documentacion de "
            "desarrollo puede recibir estas cadenas de forma legitima.",
        )),
    DetectionRule(
        rule_id="lab-xss-stored",
        vuln_key="xss_stored",
        titulo="Markup ejecutable persistido en un comentario",
        fuente=LOG_APP,
        senales=(
            Signal("path", _p(r"/comment"), "peticion al endpoint de "
                                            "comentarios"),
            Signal("body", _p(r"<\s*script|onerror\s*=|javascript:"),
                   "markup ejecutable en el cuerpo"),
        ),
        falsos_positivos=(
            "Comentarios que citan codigo HTML como ejemplo.",
        )),
    DetectionRule(
        rule_id="lab-path-traversal",
        vuln_key="path",
        titulo="Recorrido de directorios en la ruta de descarga",
        fuente=LOG_ACCESO,
        senales=(
            Signal("request_line",
                   _p(r"\.\./|\.\.%2f|%2e%2e/|%2e%2e%2f|\.\.\\|\.\.%5c"),
                   "secuencia ../ en cualquiera de sus codificaciones"),
        ),
        falsos_positivos=(
            "Rutas relativas mal construidas por un cliente propio.",
        )),
    DetectionRule(
        rule_id="lab-cmd-injection",
        vuln_key="cmd",
        titulo="Separador de comandos en el parametro de la herramienta",
        # Medido contra el log real del CMS bajo ataque: la herramienta
        # se invoca por POST, asi que el payload va en el CUERPO y el
        # log de acceso solo registra "POST /tools/ping". La regla
        # estaba clasificada como detectable ahi y nunca habria
        # disparado. Si la aplicacion expusiera la misma herramienta
        # por GET el separador si seria visible en la linea de
        # peticion, pero eso es otra aplicacion, no esta.
        fuente=LOG_APP,
        senales=(
            Signal("path", _p(r"/tools/ping"),
                   "peticion a la herramienta de diagnostico"),
            Signal("body",
                   _p(r"[;|&]\s*\w+|\$\(|`|%3b|%7c|%26\w"),
                   "separador de comandos (; | & $() ``) en el parametro"),
        ),
        falsos_positivos=(
            "Un `&` legitimo separando parametros: por eso la regla "
            "exige ademas el endpoint concreto.",
        )),
    DetectionRule(
        rule_id="lab-ssti",
        vuln_key="ssti",
        titulo="Sintaxis de plantilla en un parametro",
        fuente=LOG_ACCESO,
        senales=(
            Signal("request_line", _p(r"\{\{.{1,40}\}\}|\{%.{1,40}%\}|"
                                      r"%7b%7b"),
                   "llaves dobles o bloque de plantilla"),
        ),
        falsos_positivos=(
            "Plantillas de cliente (Vue, Angular) que viajan en una URL.",
        )),
    DetectionRule(
        rule_id="lab-ssrf",
        vuln_key="ssrf",
        titulo="URL hacia red interna o metadatos en un parametro",
        fuente=LOG_ACCESO,
        senales=(
            Signal("request_line",
                   _p(r"(url|uri|target|dest)=.{0,10}(127\.0\.0\.1|"
                      r"localhost|169\.254\.169\.254|10\.\d+\.|"
                      r"192\.168\.|file://|gopher://)"),
                   "parametro con destino interno, loopback, metadatos "
                   "o esquema no HTTP"),
        ),
        falsos_positivos=(
            "Herramientas internas que piden recursos del propio host "
            "de forma legitima.",
        )),
    DetectionRule(
        rule_id="lab-open-redirect",
        vuln_key="redirect",
        titulo="Redireccion hacia un host externo desde un parametro",
        fuente=LOG_ACCESO,
        senales=(
            Signal("path", _p(r"/redirect"), "endpoint de redireccion"),
            Signal("request_line",
                   _p(r"=\s*(https?:)?(//|%2f%2f)[^&\s]+"),
                   "destino absoluto en el parametro"),
        ),
        falsos_positivos=(
            "Redirecciones legitimas a dominios propios: la regla no "
            "distingue el host, eso lo hace el motor de ataque.",
        )),
    DetectionRule(
        rule_id="lab-info-disclosure",
        vuln_key="info",
        titulo="Acceso sin autenticar al listado de usuarios",
        fuente=LOG_ACCESO,
        senales=(
            Signal("path", _p(r"^/api/users/?$"), "endpoint de usuarios"),
            Signal("status", _p(r"^2\d\d$"), "respondio con exito"),
        ),
        falsos_positivos=(
            "El propio panel consumiendo su API: la regla deberia "
            "cruzarse con la sesion para distinguirlo.",
        )),
    DetectionRule(
        rule_id="lab-idor",
        vuln_key="idor",
        titulo="Recorrido de identificadores en recursos de otro usuario",
        fuente=LOG_APP,
        senales=(
            Signal("path", _p(r"/admin/pages/edit/\d+"),
                   "edicion de una pagina por identificador"),
            # Sin esta senal la regla dispara con CUALQUIER visita
            # legitima al endpoint: medido contra el log real, 16
            # coincidencias en una corrida. La ruta dice que se uso
            # la funcion; solo la aplicacion sabe si el recurso era
            # de otro. Por eso el campo lo emite ella.
            Signal("recurso_ajeno", _p(r"^si$"),
                   "el recurso pedido no pertenece al usuario de la "
                   "sesion (lo determina la aplicacion)"),
        ),
        falsos_positivos=(
            "Un administrador legitimo navegando sus paginas. Sin "
            "correlacionar la sesion con el propietario del recurso, "
            "esta regla sola NO distingue el abuso.",
        ),
        descripcion="Solo es deteccion real si el log incluye quien "
                    "pide y de quien es el recurso."),
    DetectionRule(
        rule_id="lab-upload-webshell",
        vuln_key="rce",
        titulo="Subida de archivo con extension ejecutable",
        fuente=LOG_APP,
        senales=(
            Signal("path", _p(r"/admin/upload"), "endpoint de subida"),
            Signal("body", _p(r"filename=.{0,80}\.(php\d?|phtml|jsp|jspx|"
                              r"asp|aspx|cgi|pl|py|sh)\b"),
                   "nombre de archivo con extension ejecutable"),
        ),
        falsos_positivos=(
            "Un gestor de plantillas legitimo que acepte .php.",
        ),
        descripcion="El nombre del archivo viaja en el cuerpo "
                    "multipart, que el log de acceso no registra."),
    DetectionRule(
        rule_id="lab-csrf",
        vuln_key="csrf",
        titulo="Escritura con sesion valida y origen de otro dominio",
        fuente=LOG_APP,
        senales=(
            Signal("path", _p(r"/admin/pages/new"),
                   "endpoint de creacion"),
            # Mismo caso que IDOR: el endpoint lo usa el administrador
            # todos los dias. Lo que distingue el abuso es que la
            # peticion llego sin token valido, y eso solo lo sabe la
            # aplicacion que lo valida.
            Signal("token_csrf", _p(r"^(ausente|invalido)$"),
                   "la peticion de escritura llego sin token valido"),
        ),
        falsos_positivos=(
            "Clientes propios que no envian Referer.",
        ),
        descripcion="Exige registrar Origin/Referer y la presencia del "
                    "token; nada de eso esta en el log de acceso."),
)


def rules_for(vuln_key: str) -> List[DetectionRule]:
    return [r for r in RULES if r.vuln_key == vuln_key]


def rule(rule_id: str) -> Optional[DetectionRule]:
    for r in RULES:
        if r.rule_id == rule_id:
            return r
    return None


# ---------------------------------------------------------------
# Lectura del log de acceso
# ---------------------------------------------------------------
# Formato de Werkzeug (y comun a muchos servidores):
#   127.0.0.1 - - [21/Sep/2026 17:00:00] "GET /a?b=c HTTP/1.1" 200 -
_ACCESO_RE = re.compile(
    r'"(?P<method>[A-Z]+)\s+(?P<target>\S+)\s+HTTP/[\d.]+"\s+'
    r'(?P<status>\d{3})')


def parse_access_line(linea: str) -> Optional[Dict[str, str]]:
    """Convierte una linea de log de acceso en un evento.

    Devuelve None si la linea no es una peticion (arranque del
    servidor, avisos, recargas del depurador).
    """
    m = _ACCESO_RE.search(linea or "")
    if not m:
        return None
    destino = m.group("target")
    ruta, _, query = destino.partition("?")
    return {
        "method": m.group("method"),
        "path": ruta,
        "query": query,
        "status": m.group("status"),
        "request_line": f'{m.group("method")} {destino}',
        "body": "",
    }


def evaluate(evento: Dict[str, object],
             reglas: Sequence[DetectionRule] = RULES) -> List[str]:
    """Identificadores de las reglas que dispara un evento."""
    return [r.rule_id for r in reglas if r.matches(evento)]


def scan_log(lineas: Sequence[str],
             reglas: Sequence[DetectionRule] = RULES) -> Dict[str, int]:
    """Cuenta cuantas veces dispara cada regla en un log completo."""
    conteo: Dict[str, int] = {}
    for linea in lineas:
        ev = parse_access_line(linea)
        if ev is None:
            continue
        for rid in evaluate(ev, reglas):
            conteo[rid] = conteo.get(rid, 0) + 1
    return conteo


# ---------------------------------------------------------------
# Exportacion a Sigma
# ---------------------------------------------------------------
_CAMPO_SIGMA = {
    "request_line": "cs-uri-query",
    "path": "cs-uri-stem",
    "query": "cs-uri-query",
    "status": "sc-status",
    "body": "cs-body",
    # Campos que NO existen en un log de servidor web: los emite la
    # aplicacion instrumentada. Se nombran tal cual para que en el
    # SIEM quede claro que hay que producirlos.
    "recurso_ajeno": "app-recurso-ajeno",
    "token_csrf": "app-token-csrf",
}


def _yaml_str(texto: str) -> str:
    """Escalar YAML seguro.

    Un `: ` dentro de un escalar plano convierte la linea en un mapa y
    el documento deja de parsear —la descripcion de la regla de SQLi lo
    hacia—. Se entrecomilla siempre: cuesta dos caracteres y evita que
    una descripcion rompa una regla.
    """
    limpio = str(texto or "").replace("\\", "\\\\").replace('"', '\\"')
    limpio = limpio.replace("\n", " ").strip()
    return f'"{limpio}"'


def to_sigma(r: DetectionRule) -> str:
    """Regla en formato Sigma, listo para un SIEM.

    Se escribe a mano y no con una libreria a proposito: el formato es
    YAML plano y anadir una dependencia para generar doce reglas seria
    peor negocio que estas veinte lineas.
    """
    lineas = [
        f"title: {_yaml_str(r.titulo)}",
        f"id: {r.rule_id}",
        "status: experimental",
        f"description: {_yaml_str(r.descripcion or r.titulo)}",
        "references:",
    ]
    for tid in r.techniques:
        tec = attack_map.technique(tid)
        if tec:
            lineas.append(f"    - {tec.url}")
    lineas += [
        f"author: {PRODUCTO}",
        "tags:",
    ]
    lineas += [f"    - {t}" for t in r.tags]
    lineas += [
        "logsource:",
        "    category: webserver",
        "detection:",
        "    seleccion:",
    ]
    for s in r.senales:
        campo = _CAMPO_SIGMA.get(s.campo, s.campo)
        # En YAML, una comilla simple dentro de un escalar entre
        # comillas simples se escribe doblada. Sin esto, el patron de
        # SQLi —que empieza justo por una comilla— rompia el documento.
        patron = s.patron.pattern.replace("'", "''")
        lineas.append(f"        {campo}|re: '{patron}'")
    lineas += [
        "    condition: seleccion",
        "falsepositives:",
    ]
    lineas += [f"    - {_yaml_str(fp)}"
               for fp in (r.falsos_positivos or ("Desconocidos",))]
    lineas.append(f"level: {r.level}")
    if r.requiere_instrumentacion:
        lineas.append("# NOTA: esta regla necesita registro a nivel de "
                      "aplicacion (cuerpo de la peticion); el log de "
                      "acceso no lo contiene.")
    return "\n".join(lineas) + "\n"


def all_sigma() -> str:
    """Todas las reglas en un solo documento YAML multiparte."""
    return "\n---\n".join(to_sigma(r) for r in RULES)


def coverage() -> dict:
    """Cuantos vectores tienen regla, y cuantas son aplicables ya."""
    claves = {v.key for v in VULNERABILITIES}
    con_regla = {r.vuln_key for r in RULES}
    desde_acceso = {r.vuln_key for r in RULES if r.fuente == LOG_ACCESO}
    return {
        "vectores": len(claves),
        "con_regla": len(con_regla & claves),
        "detectables_en_log_de_acceso": sorted(desde_acceso),
        "requieren_instrumentacion": sorted(
            {r.vuln_key for r in RULES if r.requiere_instrumentacion}),
        "sin_regla": sorted(claves - con_regla),
    }


if __name__ == "__main__":       # pragma: no cover
    print(all_sigma())
