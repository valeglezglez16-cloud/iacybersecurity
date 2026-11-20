"""Trazabilidad: del vector del laboratorio al marco adversario.

El laboratorio sabia decir QUE vulnerabilidad encontraba (OWASP, CWE,
CVSS) pero no A QUE SE PARECE eso en un ataque real. Un jurado —y un
cliente— preguntan lo segundo: "esto que reproduces, ¿que tecnica
adversaria es?". Aqui vive esa respuesta.

Cada vector y cada tipo de hallazgo se mapea a:

  · ATT&CK   — tecnica y tactica del adversario (attack.mitre.org)
  · CAPEC    — patron de ataque (capec.mitre.org, via la ficha CWE)
  · D3FEND   — contramedida defensiva (d3fend.mitre.org)
  · deteccion — que se observa en NUESTRO target cuando ocurre

Tres reglas que gobiernan este archivo:

1. NO SE DUPLICA EL CATALOGO. Severidad, CVSS, OWASP y CWE siguen
   viviendo en `lab/catalog.py`; aqui solo se anade la capa adversaria.
   `traceability_rows()` une las dos fuentes al vuelo.

2. NO SE INVENTA UN IDENTIFICADOR. Cada tecnica, CAPEC y contramedida
   de este archivo se leyo de su ficha oficial. Donde la fuente no
   lista nada —CWE-639 y CWE-1336 no tienen CAPEC publicado, CSRF no
   tiene tecnica ATT&CK— queda vacio y se dice por que en `nota`. Un
   mapeo inventado es peor que un hueco: el hueco se ve.

3. SE DISTINGUE LO LEIDO A FONDO DE LO SOLO CONFIRMADO. `completa`
   marca las tecnicas de las que se leyo la ficha entera (mitigaciones
   y estrategia de deteccion); en las demas solo se confirmo ID,
   nombre y tactica contra la pagina de su tactica.

Fuentes consultadas el 21/09/2026. ATT&CK v18 presenta la deteccion
como "estrategias" (DET####) con analiticas (AN####) en lugar de los
antiguos data sources DS####; se recoge lo que la ficha dice hoy.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

FUENTES = {
    "attack": "https://attack.mitre.org/",
    "cwe": "https://cwe.mitre.org/",
    "capec": "https://capec.mitre.org/",
    "d3fend": "https://d3fend.mitre.org/",
}
CONSULTADO = "2026-09-21"
ATTACK_VERSION = "ATT&CK Enterprise (consultado 2026-09-21)"


# ---------------------------------------------------------------
# Tecnicas ATT&CK
# ---------------------------------------------------------------
@dataclass(frozen=True)
class Technique:
    """Una tecnica ATT&CK, tal y como la publica su ficha."""

    tid: str
    name: str
    tactic: str
    tactic_id: str
    mitigations: Tuple[str, ...] = ()
    detection: str = ""
    # True solo si se leyo la ficha completa (mitigaciones y deteccion).
    # False = se confirmo ID, nombre y tactica en la pagina de la tactica.
    completa: bool = False

    @property
    def url(self) -> str:
        partes = self.tid.split(".")
        if len(partes) == 2:
            return f"https://attack.mitre.org/techniques/{partes[0]}/{partes[1]}/"
        return f"https://attack.mitre.org/techniques/{self.tid}/"

    def to_dict(self) -> dict:
        from dataclasses import asdict
        d = asdict(self)
        d["url"] = self.url
        return d


TECHNIQUES: Dict[str, Technique] = {
    # --- Reconnaissance (TA0043) ---
    "T1595.001": Technique(
        "T1595.001", "Active Scanning: Scanning IP Blocks",
        "Reconnaissance", "TA0043"),
    "T1595.002": Technique(
        "T1595.002", "Active Scanning: Vulnerability Scanning",
        "Reconnaissance", "TA0043"),
    "T1595.003": Technique(
        "T1595.003", "Active Scanning: Wordlist Scanning",
        "Reconnaissance", "TA0043",
        mitigations=("M1042 Disable or Remove Feature or Program",
                     "M1056 Pre-compromise"),
        detection="DET0868: trafico de sondeo en cantidad anomala desde "
                  "un mismo origen. La propia ficha advierte de que es "
                  "dificil de detectar sin falsos positivos.",
        completa=True),
    "T1592.002": Technique(
        "T1592.002", "Gather Victim Host Information: Software",
        "Reconnaissance", "TA0043"),
    "T1589": Technique(
        "T1589", "Gather Victim Identity Information",
        "Reconnaissance", "TA0043"),
    "T1589.002": Technique(
        "T1589.002", "Gather Victim Identity Information: Email Addresses",
        "Reconnaissance", "TA0043"),
    "T1590.002": Technique(
        "T1590.002", "Gather Victim Network Information: DNS",
        "Reconnaissance", "TA0043",
        mitigations=("M1054 Software Configuration",),
        detection="DET0843. La ficha nombra explicitamente la "
                  "transferencia de zona (AXFR) como forma de recolectar "
                  "todos los registros de un servidor mal configurado, y "
                  "avisa de que la actividad suele quedar fuera de la "
                  "visibilidad del objetivo.",
        completa=True),
    "T1590.001": Technique(
        "T1590.001", "Gather Victim Network Information: Domain Properties",
        "Reconnaissance", "TA0043"),
    "T1590.005": Technique(
        "T1590.005", "Gather Victim Network Information: IP Addresses",
        "Reconnaissance", "TA0043"),
    "T1590.006": Technique(
        "T1590.006",
        "Gather Victim Network Information: Network Security Appliances",
        "Reconnaissance", "TA0043"),
    "T1596.002": Technique(
        "T1596.002", "Search Open Technical Databases: WHOIS",
        "Reconnaissance", "TA0043"),
    "T1596.001": Technique(
        "T1596.001", "Search Open Technical Databases: DNS/Passive DNS",
        "Reconnaissance", "TA0043"),
    "T1596.003": Technique(
        "T1596.003", "Search Open Technical Databases: Digital Certificates",
        "Reconnaissance", "TA0043"),
    "T1594": Technique(
        "T1594", "Search Victim-Owned Websites",
        "Reconnaissance", "TA0043"),

    # --- Resource Development (TA0042) ---
    "T1584.001": Technique(
        "T1584.001", "Compromise Infrastructure: Domains",
        "Resource Development", "TA0042",
        mitigations=("M1056 Pre-compromise",),
        detection="La ficha cubre el secuestro de subdominios por "
                  "registros DNS que apuntan a recursos inexistentes o "
                  "dados de baja (dangling DNS), y recomienda vigilar "
                  "cambios anomalos en los datos de registro.",
        completa=True),
    "T1583.001": Technique(
        "T1583.001", "Acquire Infrastructure: Domains",
        "Resource Development", "TA0042"),

    # --- Initial Access / Execution / Persistence ---
    "T1190": Technique(
        "T1190", "Exploit Public-Facing Application",
        "Initial Access", "TA0001",
        mitigations=("M1048 Application Isolation and Sandboxing",
                     "M1050 Exploit Protection",
                     "M1037 Filter Network Traffic",
                     "M1035 Limit Access to Resource Over Network",
                     "M1030 Network Segmentation",
                     "M1026 Privileged Account Management",
                     "M1051 Update Software",
                     "M1016 Vulnerability Scanning"),
        detection="DET0080: peticiones sospechosas a endpoints publicos, "
                  "subida de respuestas de error, procesos inesperados "
                  "lanzados por el servidor web y conexiones salientes "
                  "anomalas.",
        completa=True),
    "T1059": Technique(
        "T1059", "Command and Scripting Interpreter",
        "Execution", "TA0002"),
    "T1059.004": Technique(
        "T1059.004", "Command and Scripting Interpreter: Unix Shell",
        "Execution", "TA0002"),
    "T1059.006": Technique(
        "T1059.006", "Command and Scripting Interpreter: Python",
        "Execution", "TA0002"),
    "T1059.007": Technique(
        "T1059.007", "Command and Scripting Interpreter: JavaScript",
        "Execution", "TA0002"),
    "T1505.003": Technique(
        "T1505.003", "Server Software Component: Web Shell",
        "Persistence", "TA0003",
        mitigations=("M1042 Disable or Remove Feature or Program",
                     "M1018 User Account Management"),
        detection="DET0394: creacion inesperada de archivos en "
                  "directorios web seguida de que el servidor lance una "
                  "shell o un interprete; scripts .php/.sh nuevos "
                  "ejecutando utilidades como curl, bash o nc.",
        completa=True),
    "T1078": Technique(
        "T1078", "Valid Accounts", "Defense Evasion", "TA0005"),
    "T1552.001": Technique(
        "T1552.001", "Unsecured Credentials: Credentials In Files",
        "Credential Access", "TA0006",
        mitigations=("M1047 Audit", "M1027 Password Policies",
                     "M1022 Restrict File and Directory Permissions",
                     "M1017 User Training"),
        detection="DET0307: acceso a archivos de credenciales (.env y "
                  "similares) seguido de intentos de autenticacion o de "
                  "uso de esas credenciales.",
        completa=True),
    "T1087": Technique(
        "T1087", "Account Discovery", "Discovery", "TA0007"),
    "T1083": Technique(
        "T1083", "File and Directory Discovery", "Discovery", "TA0007"),
    "T1204.001": Technique(
        "T1204.001", "User Execution: Malicious Link",
        "Execution", "TA0002"),
    "T1552.005": Technique(
        "T1552.005", "Unsecured Credentials: Cloud Instance Metadata API",
        "Credential Access", "TA0006"),
}


def technique(tid: str) -> Optional[Technique]:
    return TECHNIQUES.get(tid)


# ---------------------------------------------------------------
# Quien usa esto de verdad
# ---------------------------------------------------------------
# ATT&CK cataloga tambien a los adversarios (G####) y al software
# ofensivo (S####) que emplean cada tecnica. Sirve para lo que un
# jurado pregunta: "esto que reproduce el laboratorio, ¿quien lo usa?".
#
# Es MAPEO Y CITA, no implementacion: aqui no se escribe ni se
# distribuye ninguna de estas herramientas. Se listan pocos y bien
# citados —de la tabla "Procedure Examples" de la propia ficha,
# consultada el 21/09/2026— en vez de una lista larga sin respaldo.
@dataclass(frozen=True)
class Adversario:
    aid: str            # G#### (grupo) o S#### (software)
    nombre: str
    nota: str

    @property
    def es_grupo(self) -> bool:
        return self.aid.startswith("G")

    @property
    def url(self) -> str:
        carpeta = "groups" if self.es_grupo else "software"
        return f"https://attack.mitre.org/{carpeta}/{self.aid}/"


ADVERSARIOS: Dict[str, Tuple[Adversario, ...]] = {
    "T1190": (
        Adversario("G0007", "APT28",
                   "explota vulnerabilidades de Exchange y lanza "
                   "inyeccion SQL contra sitios web externos"),
        Adversario("G0096", "APT41",
                   "accede por ProxyLogon o por inyeccion SQL"),
        Adversario("G1017", "Volt Typhoon",
                   "entra explotando software y dispositivos expuestos "
                   "a internet"),
        Adversario("G0125", "HAFNIUM",
                   "compromete servidores Exchange en las instalaciones"),
        Adversario("S0225", "sqlmap",
                   "automatiza la explotacion de inyeccion SQL"),
        Adversario("S0224", "Havij",
                   "automatiza la inyeccion SQL"),
    ),
}


def adversarios_de(tid: str) -> Tuple[Adversario, ...]:
    """Grupos y software que ATT&CK asocia a esa tecnica."""
    return ADVERSARIOS.get(tid, ())


def adversarios_de_vuln(key: str) -> List[Adversario]:
    """Quien usa las tecnicas que reproduce este vector, sin repetir."""
    vistos, out = set(), []
    m = for_vuln(key)
    for tid in (m.techniques if m else ()):
        for a in adversarios_de(tid):
            if a.aid not in vistos:
                vistos.add(a.aid)
                out.append(a)
    return out


# ---------------------------------------------------------------
# Mapeo
# ---------------------------------------------------------------
@dataclass(frozen=True)
class Mapping:
    """Capa adversaria de un vector o de un tipo de hallazgo."""

    techniques: Tuple[str, ...] = ()
    capec: Tuple[str, ...] = ()
    d3fend: Tuple[str, ...] = ()
    # Que se observa en el target cuando esto ocurre. Es lo que
    # alimenta las reglas de deteccion del laboratorio.
    deteccion: str = ""
    nota: str = ""

    def to_dict(self) -> dict:
        from dataclasses import asdict
        return asdict(self)


# Contramedidas D3FEND verificadas en d3fend.mitre.org. Solo se citan
# las comprobadas: el catalogo tiene 267 tecnicas y poner un
# identificador de memoria seria justo lo que este archivo prohibe.
D3_ITF = "D3-ITF Inbound Traffic Filtering"
D3_MFA = "D3-MFA Multi-factor Authentication"
D3_MA = "D3-MA Message Analysis"


# --- Los 12 vectores del catalogo ---
VULN_MAP: Dict[str, Mapping] = {
    "sql": Mapping(
        techniques=("T1190", "T1078"),
        capec=("CAPEC-66 SQL Injection", "CAPEC-7 Blind SQL Injection",
               "CAPEC-108 Command Line Execution through SQL Injection"),
        d3fend=(D3_ITF, D3_MFA),
        deteccion="Comillas, UNION, OR 1=1 o comentarios SQL en un "
                  "parametro, y login concedido sin password valida.",
        nota="El bypass de login produce ademas una sesion valida: por "
             "eso T1078, que es como el adversario la usa despues."),
    "xss_stored": Mapping(
        techniques=("T1059.007", "T1190"),
        capec=("CAPEC-592 Stored XSS", "CAPEC-63 Cross-Site Scripting"),
        d3fend=(D3_ITF,),
        deteccion="Etiquetas <script>, manejadores on* o javascript: "
                  "persistidos en un campo que luego se re-sirve."),
    "xss_reflected": Mapping(
        techniques=("T1059.007", "T1190"),
        capec=("CAPEC-591 Reflected XSS", "CAPEC-63 Cross-Site Scripting"),
        d3fend=(D3_ITF,),
        deteccion="Markup ejecutable en un parametro que vuelve intacto "
                  "en la respuesta."),
    "rce": Mapping(
        techniques=("T1505.003", "T1190"),
        capec=("CAPEC-1 Accessing Functionality Not Properly Constrained "
               "by ACLs",),
        d3fend=(D3_ITF,),
        deteccion="Subida cuyo nombre servido conserva extension "
                  "ejecutable (.php/.jsp/.aspx) en un directorio web.",
        nota="La ficha de CWE-434 solo lista CAPEC-1; el patron que "
             "describe mejor la explotacion (subir una web shell) es el "
             "propio T1505.003."),
    "idor": Mapping(
        techniques=("T1190",),
        capec=(),
        d3fend=(D3_MFA,),
        deteccion="Mismo usuario accediendo a identificadores "
                  "correlativos que no le pertenecen.",
        nota="CWE-639 no publica CAPEC relacionados, y ATT&CK no tiene "
             "tecnica para fallos de autorizacion en aplicaciones web: "
             "colapsan en T1190. Es un hueco del marco, no del mapeo."),
    "path": Mapping(
        techniques=("T1190", "T1083"),
        capec=("CAPEC-126 Path Traversal",
               "CAPEC-64 Using Slashes and URL Encoding Combined to "
               "Bypass Validation Logic",
               "CAPEC-76 Manipulating Web Input to File System Calls"),
        d3fend=(D3_ITF,),
        deteccion="Secuencias ../ o sus codificaciones en un parametro "
                  "de ruta, y lectura de archivos fuera del directorio "
                  "servido."),
    "cmd": Mapping(
        techniques=("T1059", "T1059.004", "T1190"),
        capec=("CAPEC-88 OS Command Injection", "CAPEC-15 Command "
               "Delimiters", "CAPEC-6 Argument Injection"),
        d3fend=(D3_ITF,),
        deteccion="Separadores de comando (; | & $() ``) en un parametro "
                  "y el servidor web lanzando un proceso hijo."),
    "info": Mapping(
        techniques=("T1087", "T1589", "T1592.002"),
        capec=("CAPEC-116 Excavation", "CAPEC-575 Account Footprinting",
               "CAPEC-169 Footprinting"),
        d3fend=(),
        deteccion="Endpoint que devuelve usuarios, correos o hashes sin "
                  "autenticacion."),
    "ssrf": Mapping(
        techniques=("T1190", "T1552.005"),
        capec=("CAPEC-664 Server Side Request Forgery",),
        d3fend=(D3_ITF,),
        deteccion="Parametro con URL hacia red interna, loopback o el "
                  "servicio de metadatos (169.254.169.254).",
        nota="T1552.005 es el caso concreto de SSRF contra el endpoint "
             "de metadatos de una nube, que es como se convierte en "
             "robo de credenciales."),
    "ssti": Mapping(
        techniques=("T1059", "T1059.006", "T1190"),
        capec=(),
        d3fend=(D3_ITF,),
        deteccion="Sintaxis de plantilla ({{...}}) en un parametro y una "
                  "expresion evaluada en la respuesta.",
        nota="CWE-1336 no publica CAPEC relacionados."),
    "redirect": Mapping(
        techniques=("T1204.001",),
        capec=("CAPEC-178 Cross-Site Flashing",),
        d3fend=(D3_MA,),
        deteccion="Location hacia un host externo construido con un "
                  "parametro de la peticion.",
        nota="Su valor para el adversario es de infraestructura de "
             "phishing: presta el dominio legitimo a un enlace propio."),
    "csrf": Mapping(
        techniques=(),
        capec=("CAPEC-62 Cross Site Request Forgery",),
        d3fend=(),
        deteccion="Peticion de escritura sin token, con sesion valida y "
                  "Referer/Origin de otro dominio.",
        nota="ATT&CK NO tiene tecnica para CSRF: su modelo describe al "
             "adversario sobre la infraestructura, no al navegador de la "
             "victima abusado por un tercero. CAPEC-62 si lo cubre. Es "
             "el hueco mas claro del marco para una aplicacion web."),
}


# --- Tipos de hallazgo del recon (rutas y dominio) ---
# La clave es la misma que usa el motor, para que el informe pueda
# resolver el mapeo sin traducciones intermedias.
FINDING_MAP: Dict[str, Mapping] = {
    # Recon de rutas
    "sensitive-file": Mapping(
        techniques=("T1595.003", "T1552.001"),
        capec=("CAPEC-497 File Discovery", "CAPEC-116 Excavation"),
        deteccion="Peticiones a .env, .git/HEAD o backups desde un "
                  "mismo origen, en rafaga."),
    "path-found": Mapping(
        techniques=("T1595.003",),
        capec=("CAPEC-497 File Discovery",),
        deteccion="Rafaga de 404/403 con rutas de diccionario."),
    "header-missing": Mapping(
        techniques=("T1595.002",),
        capec=("CAPEC-224 Fingerprinting",),
        deteccion="No deja rastro en el objetivo: se observa leyendo la "
                  "respuesta, no atacandola."),
    "header-inconsistente": Mapping(
        techniques=("T1595.002",),
        capec=("CAPEC-224 Fingerprinting",),
        deteccion="Varias peticiones a rutas distintas del mismo sitio, "
                  "comparando sus cabeceras de respuesta. Igual que la "
                  "anterior, no deja rastro: se lee la respuesta.",
        nota="Misma tecnica que `header-missing` porque es la misma "
             "observacion pasiva, hecha sobre varias rutas en vez de "
             "una. Lo que cambia no es como se obtiene el dato, es la "
             "conclusion: la cabecera esta y no cubre el sitio entero. "
             "No se le asigna tecnica propia porque ATT&CK describe lo "
             "que hace el adversario, y aqui el adversario no hace nada "
             "distinto."),
    "method": Mapping(
        techniques=("T1595.002",),
        capec=("CAPEC-224 Fingerprinting",),
        deteccion="Peticiones OPTIONS/PUT/DELETE/TRACE contra la raiz."),
    "leak": Mapping(
        techniques=("T1592.002",),
        capec=("CAPEC-116 Excavation",),
        deteccion="Errores 500 con traza en la respuesta."),
    "waf-block": Mapping(
        techniques=("T1590.006",),
        capec=("CAPEC-224 Fingerprinting",),
        deteccion="Payload de prueba seguido de 403 del filtro."),
    "cors": Mapping(
        techniques=("T1595.002",),
        capec=("CAPEC-224 Fingerprinting",),
        deteccion="Peticiones con Origin arbitrario."),
    "cors-wildcard": Mapping(
        techniques=("T1595.002",),
        capec=("CAPEC-224 Fingerprinting",)),
    "panel": Mapping(
        techniques=("T1595.003", "T1594"),
        capec=("CAPEC-497 File Discovery",),
        deteccion="Peticiones a /admin, /panel, /phpmyadmin."),
    "banner": Mapping(
        techniques=("T1592.002",),
        capec=("CAPEC-224 Fingerprinting", "CAPEC-310 Scanning for "
               "Vulnerable Software"),
        nota="El banner sugiere version, no vulnerabilidad: el backport "
             "de parches no cambia el numero. Por eso los CVE del "
             "informe son hipotesis, no hallazgos."),

    # Recon de dominio
    "subdomain": Mapping(
        techniques=("T1595.003", "T1590.002", "T1596.003"),
        capec=("CAPEC-309 Network Topology Mapping",),
        deteccion="Consultas DNS masivas contra la zona."),
    "takeover": Mapping(
        techniques=("T1584.001", "T1583.001"),
        capec=(),
        deteccion="CNAME hacia un proveedor cuyo recurso ya no esta "
                  "reclamado.",
        nota="La ficha de T1584.001 nombra el caso exacto: entradas DNS "
             "que apuntan a recursos inexistentes o dados de baja."),
    "dangling-cname": Mapping(
        techniques=("T1584.001",),
        capec=(),
        deteccion="CNAME cuyo destino devuelve NXDOMAIN."),
    "zone-transfer": Mapping(
        techniques=("T1590.002",),
        capec=("CAPEC-291 DNS Zone Transfers",),
        deteccion="Consulta AXFR aceptada por el servidor de nombres.",
        nota="Tanto ATT&CK como CAPEC nombran la transferencia de zona "
             "de forma explicita."),
    "spf-missing": Mapping(
        techniques=("T1590.002",),
        capec=("CAPEC-290 Enumerate Mail Exchange (MX) Records",),
        d3fend=(D3_MA,),
        deteccion="Sin rastro en el objetivo: se consulta el DNS "
                  "publico."),
    "dmarc-missing": Mapping(
        techniques=("T1590.002",),
        capec=("CAPEC-290 Enumerate Mail Exchange (MX) Records",),
        d3fend=(D3_MA,)),
    # Registro del dominio (RDAP). Cubre las dos tecnicas que faltaban.
    "domain-expiring": Mapping(
        techniques=("T1596.002", "T1590.001"),
        capec=("CAPEC-169 Footprinting",),
        deteccion="Sin rastro en el objetivo: el registro es publico.",
        nota="Un dominio que caduca es el paso previo al T1583.001: si "
             "expira, el adversario lo registra y hereda correo, web y "
             "certificados."),
    "domain-expired": Mapping(
        techniques=("T1596.002", "T1590.001", "T1583.001"),
        capec=("CAPEC-169 Footprinting",),
        deteccion="Sin rastro: el registro es publico."),
    "domain-unlocked": Mapping(
        techniques=("T1596.002", "T1590.001", "T1584.001"),
        capec=("CAPEC-169 Footprinting",),
        deteccion="Sin rastro: el estado EPP es publico.",
        nota="La ficha de T1584.001 describe el secuestro de dominios "
             "por cambio de registrador; el candado EPP es justo la "
             "defensa que lo estorba."),
    "domain-pending-delete": Mapping(
        techniques=("T1596.002", "T1583.001"),
        capec=("CAPEC-169 Footprinting",)),

    "port-exposed": Mapping(
        techniques=("T1595.001",),
        capec=("CAPEC-300 Port Scanning", "CAPEC-301 TCP Connect Scan"),
        d3fend=(D3_ITF,),
        deteccion="Conexiones TCP a puertos cerrados en secuencia."),
    "tls-expired": Mapping(
        techniques=("T1592.002",),
        capec=("CAPEC-224 Fingerprinting",)),
    "tls-hostname": Mapping(
        techniques=("T1592.002",),
        capec=("CAPEC-224 Fingerprinting",)),
    "no-https-redirect": Mapping(
        techniques=("T1595.002",),
        capec=("CAPEC-224 Fingerprinting",)),
}

# Alias: los tipos que comparten mapeo con otro ya definido.
_ALIAS = {
    "spf-permissive": "spf-missing",
    "spf-multiple": "spf-missing",
    "spf-no-all": "spf-missing",
    "spf-lookups": "spf-missing",
    "dmarc-none": "dmarc-missing",
    "dmarc-sp-none": "dmarc-missing",
    "dmarc-pct": "dmarc-missing",
    "dmarc-no-rua": "dmarc-missing",
    "caa-missing": "dmarc-missing",
    "dnssec-missing": "subdomain",
    "tls-expiring": "tls-expired",
    "tls-untrusted": "tls-expired",
    "tls-weak-protocol": "tls-expired",
    "no-https": "no-https-redirect",
}


def for_vuln(key: str) -> Optional[Mapping]:
    """Capa adversaria de un vector del catalogo."""
    return VULN_MAP.get((key or "").strip().lower())


def for_finding(kind: str) -> Optional[Mapping]:
    """Capa adversaria de un tipo de hallazgo del recon."""
    k = (kind or "").strip().lower()
    if k in FINDING_MAP:
        return FINDING_MAP[k]
    if k in _ALIAS:
        return FINDING_MAP.get(_ALIAS[k])
    return None


def techniques_for(key: str) -> List[Technique]:
    """Tecnicas de un vector o de un hallazgo, ya resueltas."""
    m = for_vuln(key) or for_finding(key)
    if not m:
        return []
    return [TECHNIQUES[t] for t in m.techniques if t in TECHNIQUES]


# ---------------------------------------------------------------
# Cobertura
# ---------------------------------------------------------------
# Tecnicas de Reconnaissance que un escaner web/dominio AUTORIZADO
# puede ejercer. El resto de TA0043 (phishing, compra de datos, redes
# sociales) queda fuera de alcance por definicion, no por falta de
# implementacion: son actividades humanas o de terceros.
#
# La lista incluye a proposito tecnicas que el laboratorio NO cubre.
# Una tabla de cobertura donde todo sale cubierto no mide nada: mide
# la generosidad de quien la escribio.
RECON_APLICABLES: Tuple[str, ...] = (
    "T1595.001", "T1595.002", "T1595.003",
    "T1592.002",
    "T1590.001", "T1590.002", "T1590.005", "T1590.006",
    "T1596.002", "T1596.003",
    "T1594",
)

# Cubiertas solo en parte, con el motivo. Contarlas como completas
# seria inflar la cifra.
PARCIALES: Dict[str, str] = {
    "T1595.001": "Se comprueban los puertos de UN host resuelto, no "
                 "bloques de red: el barrido de rangos queda fuera.",
    "T1590.005": "Se resuelven los registros A/AAAA del dominio y sus "
                 "subdominios, pero no se enumera el espacio de "
                 "direcciones de la organizacion.",
}

FUERA_DE_ALCANCE = {
    "T1598": "Phishing for Information: exige interaccion con personas.",
    "T1597": "Search Closed Sources: datos de pago de terceros.",
    "T1593": "Search Open Websites/Domains: OSINT manual (redes "
             "sociales, buscadores, repositorios).",
    "T1591": "Gather Victim Org Information: informacion corporativa, "
             "no tecnica.",
    "T1682": "Query Public AI Services: fuera del alcance del lab.",
    "T1681": "Search Threat Vendor Data: fuentes comerciales.",
    "T1596.001": "Search Open Technical Databases: DNS/Passive DNS. "
                 "Exige un proveedor de DNS pasivo de pago; el lab "
                 "consulta el DNS activo y los registros de "
                 "certificados, que son publicos.",
}


def covered_techniques(solo_recon: bool = False) -> Dict[str, List[str]]:
    """Tecnica -> claves del lab que la ejercen.

    `solo_recon=True` cuenta unicamente los tipos de hallazgo del
    modulo de reconocimiento. Es el criterio ESTRICTO: un vector del
    catalogo demuestra que el lab reproduce esa tecnica, no que el
    recon sepa descubrirla.
    """
    fuera: Dict[str, List[str]] = {}
    origenes = (FINDING_MAP,) if solo_recon else (VULN_MAP, FINDING_MAP)
    for origen in origenes:
        for clave, m in origen.items():
            for t in m.techniques:
                fuera.setdefault(t, []).append(clave)
    return {t: sorted(v) for t, v in sorted(fuera.items())}


def coverage() -> dict:
    """Cobertura de Reconnaissance, con criterio estricto.

    Cuenta solo lo que ejerce el MODULO DE RECON, y separa lo cubierto
    a medias de lo cubierto entero. El porcentaje se calcula sobre las
    completas: una tecnica a medias no es una tecnica cubierta.
    """
    cubiertas = covered_techniques(solo_recon=True)
    completas = [t for t in RECON_APLICABLES
                 if t in cubiertas and t not in PARCIALES]
    parciales = [t for t in RECON_APLICABLES
                 if t in cubiertas and t in PARCIALES]
    faltan = [t for t in RECON_APLICABLES if t not in cubiertas]
    return {
        "aplicables": list(RECON_APLICABLES),
        "cubiertas": completas,
        "parciales": parciales,
        "no_cubiertas": faltan,
        "porcentaje": round(100 * len(completas)
                            / max(1, len(RECON_APLICABLES)), 1),
        "fuera_de_alcance": dict(FUERA_DE_ALCANCE),
        "total_tecnicas_usadas": len(covered_techniques()),
    }


# ---------------------------------------------------------------
# Anexo de trazabilidad
# ---------------------------------------------------------------
def traceability_rows() -> List[dict]:
    """Une catalogo (OWASP/CWE/CVSS) y marco adversario.

    El catalogo sigue siendo la fuente de la severidad y la
    clasificacion; aqui no se copia ninguno de esos valores.
    """
    from lab.catalog import VULNERABILITIES

    filas = []
    for v in VULNERABILITIES:
        m = for_vuln(v.key) or Mapping()
        tecnicas = [TECHNIQUES[t] for t in m.techniques if t in TECHNIQUES]
        filas.append({
            "clave": v.key,
            "vulnerabilidad": v.name,
            "severidad": v.severity,
            "cvss": getattr(v, "cvss", ""),
            "owasp": v.owasp,
            "cwe": v.cwe,
            "capec": "; ".join(m.capec) or "—",
            "attack_ids": "; ".join(t.tid for t in tecnicas) or "—",
            "attack_nombres": "; ".join(f"{t.tid} {t.name}"
                                        for t in tecnicas) or "—",
            "tacticas": "; ".join(sorted({t.tactic for t in tecnicas})) or "—",
            "mitigaciones_attack": "; ".join(
                sorted({mi for t in tecnicas for mi in t.mitigations})) or "—",
            "d3fend": "; ".join(m.d3fend) or "—",
            "deteccion": m.deteccion or "—",
            "nota": m.nota or "",
        })
    return filas


_COLUMNAS = ("clave", "vulnerabilidad", "severidad", "owasp", "cwe",
             "capec", "attack_ids", "tacticas", "d3fend", "deteccion")


def to_markdown() -> str:
    """Anexo listo para pegar en el reporte."""
    filas = traceability_rows()
    out = [
        "# Anexo: trazabilidad vulnerabilidad ↔ marco adversario",
        "",
        f"Fuentes: ATT&CK, CWE, CAPEC y D3FEND de MITRE, consultadas el "
        f"{CONSULTADO}. Severidad, OWASP y CWE provienen del catalogo "
        f"del laboratorio (`lab/catalog.py`); esta tabla no los duplica, "
        f"los une.",
        "",
        "| Vector | Sev. | OWASP | CWE | CAPEC | ATT&CK | Tactica | Deteccion |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for f in filas:
        out.append(
            f"| {f['vulnerabilidad']} | {f['severidad']} | {f['owasp']} | "
            f"{f['cwe']} | {f['capec']} | {f['attack_ids']} | "
            f"{f['tacticas']} | {f['deteccion']} |")

    out += ["", "## Huecos del marco", ""]
    for f in filas:
        if f["nota"]:
            out.append(f"- **{f['vulnerabilidad']}**: {f['nota']}")

    cob = coverage()
    quien = covered_techniques(solo_recon=True)
    out += ["", "## Cobertura de Reconnaissance (TA0043)", "",
            f"{len(cob['cubiertas'])} de {len(cob['aplicables'])} tecnicas "
            f"aplicables cubiertas por completo ({cob['porcentaje']} %), "
            f"{len(cob['parciales'])} a medias y "
            f"{len(cob['no_cubiertas'])} sin cubrir. Solo cuenta lo que "
            f"ejerce el modulo de reconocimiento: que un vector del "
            f"catalogo reproduzca una tecnica no significa que el recon "
            f"sepa descubrirla.", ""]
    for t in cob["cubiertas"]:
        out.append(f"- {t} {TECHNIQUES[t].name} — lo ejerce: "
                   f"{', '.join(quien.get(t, []))}")
    if cob["parciales"]:
        out += ["", "Cubiertas a medias:", ""]
        out += [f"- {t} {TECHNIQUES[t].name}: {PARCIALES[t]}"
                for t in cob["parciales"]]
    if cob["no_cubiertas"]:
        out += ["", "No cubiertas (trabajo futuro):", ""]
        out += [f"- {t} {TECHNIQUES[t].name}" for t in cob["no_cubiertas"]]
    out += ["", "Fuera de alcance por definicion:", ""]
    out += [f"- {t}: {motivo}"
            for t, motivo in sorted(cob["fuera_de_alcance"].items())]
    return "\n".join(out) + "\n"


def to_csv() -> str:
    import csv
    import io
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=list(_COLUMNAS),
                       extrasaction="ignore", lineterminator="\n")
    w.writeheader()
    for fila in traceability_rows():
        w.writerow(fila)
    return buf.getvalue()


if __name__ == "__main__":       # pragma: no cover
    print(to_markdown())
