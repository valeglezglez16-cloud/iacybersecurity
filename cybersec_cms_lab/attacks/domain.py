"""Criterios de reconocimiento a nivel DOMINIO (puros, sin red).

`attacks/recon.py` audita UNA URL: sus cabeceras, sus cookies, sus
rutas. Contra un dominio real la superficie es otra y casi toda vive
en el DNS: subdominios olvidados, registros que apuntan a servicios
dados de baja, correo sin SPF ni DMARC, certificados vencidos,
transferencias de zona abiertas, puertos de base de datos escuchando.
Nada de eso se ve pidiendo `/` al servidor web.

El riesgo de falsos positivos tambien es otro, y viene de tres sitios.
Los tres estan cerrados aqui:

  1. WILDCARD DNS. Si la zona tiene `*.dominio.com`, CUALQUIER nombre
     inventado resuelve y la lista entera de subdominios "existe". Es
     el mismo problema que la ruta catch-all en `attacks/discovery.py`
     y se resuelve igual: primero se piden nombres ALEATORIOS y se
     aprende a que resuelve la zona cuando no hay nada. Es lo que hace
     shuffledns antes de dar por bueno un subdominio.

  2. HUELLAS GENERICAS. Buena parte de las firmas publicas de subdomain
     takeover (can-i-take-over-xyz) son cadenas como "404 Not Found" o
     "page not found", que devuelve medio internet. Aqui solo entran
     firmas inequivocas del proveedor; las genericas se descartan a
     proposito y queda escrito cual y por que.

  3. RESOLVER CAIDO. Si el DNS no contesta, TODO parece ausente: sin
     SPF, sin DMARC, sin CAA. Una ausencia solo cuenta cuando el mismo
     resolver responde bien por el apex de la zona. No haber podido
     preguntar no es haber comprobado que no existe.

El modulo no habla DNS ni HTTP: recibe respuestas ya obtenidas. Asi la
logica se prueba entera sin red (tests/test_domain_recon.py). El I/O
vive en `attacks/domain_recon.py` y la corroboracion de cada hallazgo
en `attacks/domain_verify.py`.
"""
from __future__ import annotations

import random
import re
import string
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

# Severidades del proyecto (lab/catalog.py usa el mismo vocabulario).
CRITICAL = "CRITICAL"
HIGH = "HIGH"
MEDIUM = "MEDIUM"
LOW = "LOW"


# ---------------------------------------------------------------
# Respuestas DNS
# ---------------------------------------------------------------
NOERROR = "NOERROR"        # el resolver contesto y hay registros
NOANSWER = "NOANSWER"      # el nombre existe, pero no con ese tipo
NXDOMAIN = "NXDOMAIN"      # el nombre no existe
SERVFAIL = "SERVFAIL"      # el resolver fallo
TIMEOUT = "TIMEOUT"        # no contesto a tiempo
ERROR = "ERROR"            # cualquier otro fallo del lado nuestro

# Estados en los que el resolver AFIRMO que no hay registro. Son los
# unicos que permiten hablar de ausencia.
_ABSENT = (NXDOMAIN, NOANSWER)
# Estados en los que no se pudo medir. Ausencia y no-medido son cosas
# distintas: confundirlas convierte una caida de red en un informe
# lleno de "falta SPF, falta DMARC, falta CAA".
_UNMEASURED = (SERVFAIL, TIMEOUT, ERROR)


@dataclass
class DnsAnswer:
    """Respuesta a una consulta DNS, ya normalizada."""

    name: str = ""
    rdtype: str = "A"
    status: str = ERROR
    records: List[str] = field(default_factory=list)

    @property
    def answered(self) -> bool:
        return self.status == NOERROR and bool(self.records)

    @property
    def absent(self) -> bool:
        """El resolver contesto que ese registro no existe."""
        return self.status in _ABSENT

    @property
    def unmeasured(self) -> bool:
        """No se pudo preguntar: ni presencia ni ausencia."""
        return self.status in _UNMEASURED

    def to_dict(self) -> dict:
        return asdict(self)


def random_label(n: int = 16) -> str:
    """Etiqueta DNS aleatoria, para calibrar y para los controles."""
    alfabeto = string.ascii_lowercase + string.digits
    return "".join(random.choice(alfabeto) for _ in range(n))


# ---------------------------------------------------------------
# Calibracion: que responde la zona a un nombre que no existe
# ---------------------------------------------------------------
@dataclass
class DnsCalibration:
    """Comportamiento de la zona ante nombres inventados."""

    samples: int = 0
    resolved: int = 0
    addresses: set = field(default_factory=set)
    cnames: set = field(default_factory=set)

    @property
    def wildcard(self) -> bool:
        """La zona resuelve nombres que no pueden existir."""
        return self.resolved > 0

    def to_dict(self) -> dict:
        return {"samples": self.samples, "resolved": self.resolved,
                "addresses": sorted(self.addresses),
                "cnames": sorted(self.cnames),
                "wildcard": self.wildcard}


def calibrate_zone(answers: Sequence[DnsAnswer],
                   cnames: Sequence[str] = ()) -> DnsCalibration:
    """Aprende la respuesta de la zona a nombres aleatorios.

    `answers` son las respuestas A de varios nombres que NO pueden
    existir. Si alguna resuelve, la zona tiene comodin y cualquier
    subdominio de la wordlist "existiria".
    """
    cal = DnsCalibration()
    for a in answers:
        if a is None:
            continue
        cal.samples += 1
        if a.answered:
            cal.resolved += 1
            cal.addresses.update(r.strip().lower() for r in a.records)
    for c in cnames:
        if c:
            cal.cnames.add(c.strip().lower().rstrip("."))
    return cal


# ---------------------------------------------------------------
# Veredicto de un subdominio
# ---------------------------------------------------------------
ALIVE = "ALIVE"            # existe de verdad
WILDCARD = "WILDCARD"      # resuelve solo porque la zona resuelve todo
DEAD = "DEAD"              # no existe
UNMEASURED_SUB = "UNMEASURED"


@dataclass
class SubdomainVerdict:
    name: str
    state: str = DEAD
    addresses: List[str] = field(default_factory=list)
    cname: str = ""
    reason: str = ""

    @property
    def alive(self) -> bool:
        return self.state == ALIVE

    def to_dict(self) -> dict:
        d = asdict(self)
        d["alive"] = self.alive
        return d


def subdomain_verdict(name: str, answer: Optional[DnsAnswer],
                      cal: DnsCalibration,
                      cname: str = "") -> SubdomainVerdict:
    """Decide si un subdominio existe de verdad.

    Bajo comodin, un nombre que resuelve a las MISMAS direcciones que
    los nombres aleatorios no prueba nada: se marca WILDCARD y no se
    reporta. Puede ser un falso negativo a proposito — un host real
    puede compartir IP con el comodin — y se prefiere perder ese
    subdominio antes que inventar los mil de la wordlist.
    """
    cname = (cname or "").strip().lower().rstrip(".")
    v = SubdomainVerdict(name=name, cname=cname)
    if answer is None or answer.unmeasured:
        v.state = UNMEASURED_SUB
        v.reason = "no se pudo resolver"
        return v
    v.addresses = [r.strip().lower() for r in answer.records]
    if not answer.answered and not cname:
        v.state = DEAD
        v.reason = "no resuelve"
        return v

    if not cal.wildcard:
        v.state = ALIVE
        v.reason = ("resuelve y la zona no tiene comodin" if answer.answered
                    else "tiene CNAME en la zona aunque el destino no "
                         "resuelve")
        return v

    # La zona resuelve cualquier cosa: hace falta algo que distinga
    # este nombre de un nombre inventado.
    if cname and cname not in cal.cnames:
        v.state = ALIVE
        v.reason = f"CNAME propio ({cname}), distinto del comodin"
        return v
    propias = set(v.addresses) - cal.addresses
    if propias:
        v.state = ALIVE
        v.reason = ("resuelve a direcciones distintas de las del "
                    "comodin")
        return v
    v.state = WILDCARD
    v.reason = ("la zona resuelve cualquier nombre a esta direccion: "
                "responder no prueba que exista")
    return v


# ---------------------------------------------------------------
# Subdomain takeover
# ---------------------------------------------------------------
# Firmas tomadas de can-i-take-over-xyz (EdOverflow), solo las marcadas
# como vulnerables Y con una huella inequivoca.
#
# Se descartan a proposito las genericas, que son la principal fuente
# de falsos positivos de cualquier escaner de takeover:
#   · Cargo Collective  -> "404 Not Found"   (la mitad de internet)
#   · Uptimerobot       -> "page not found"  (idem)
#   · Smugmug           -> cuerpo vacio      (un 200 vacio no prueba nada)
#   · Helprace/LaunchRock -> solo un status code
#   · GitHub Pages, Heroku, Shopify, Zendesk -> el proyecto los marca
#     como "edge case": reclamarlos exige verificacion previa del
#     dominio, asi que un CNAME colgando NO implica takeover.
#
# Tampoco entran las entradas sin patron de CNAME: sin nombre al que
# engancharse no hay forma de saber que el hallazgo es de ese servicio.


@dataclass(frozen=True)
class TakeoverSign:
    service: str
    cnames: Tuple[str, ...]
    fingerprint: Optional[re.Pattern] = None
    # True cuando la senal NO es una pagina sino que el destino del
    # CNAME haya dejado de existir (Azure, Elastic Beanstalk...).
    nxdomain: bool = False


_TAKEOVER_SIGNS: Tuple[TakeoverSign, ...] = (
    TakeoverSign("AWS/S3", ("s3.amazonaws.com", "s3-website"),
                 re.compile(r"The specified bucket does not exist", re.I)),
    TakeoverSign("AWS/Elastic Beanstalk", ("elasticbeanstalk.com",),
                 nxdomain=True),
    TakeoverSign("Microsoft Azure",
                 ("cloudapp.net", "cloudapp.azure.com", "azurewebsites.net",
                  "blob.core.windows.net", "azure-api.net", "azureedge.net",
                  "azurehdinsight.net", "trafficmanager.net",
                  "azurecontainer.io", "azurefd.net"),
                 nxdomain=True),
    TakeoverSign("Discourse", ("trydiscourse.com",), nxdomain=True),
    TakeoverSign("Bitbucket", ("bitbucket.io",),
                 re.compile(r"Repository not found", re.I)),
    TakeoverSign("Ghost", ("ghost.io",),
                 re.compile(r"Site unavailable|Failed to resolve DNS path "
                            r"for this host", re.I)),
    TakeoverSign("Surge.sh", ("surge.sh",),
                 re.compile(r"project not found", re.I)),
    TakeoverSign("Pantheon", ("pantheonsite.io",),
                 re.compile(r"404 error unknown site!", re.I)),
    TakeoverSign("JetBrains YouTrack",
                 ("myjetbrains.com", "youtrack.cloud"),
                 re.compile(r"is not a registered InCloud YouTrack", re.I)),
    TakeoverSign("Readme.io", ("readme.io",),
                 re.compile(r"The creators of this project are still "
                            r"working on making everything perfect", re.I)),
    TakeoverSign("Help Scout", ("helpscoutdocs.com",),
                 re.compile(r"No settings were found for this company",
                            re.I)),
    TakeoverSign("HelpJuice", ("helpjuice.com",),
                 re.compile(r"We could not find what you.{0,3}re looking "
                            r"for", re.I)),
    TakeoverSign("WordPress.com", ("wordpress.com",),
                 re.compile(r"Do you want to register .*\.wordpress\.com\?",
                            re.I)),
    TakeoverSign("Ngrok", ("ngrok.io",),
                 re.compile(r"Tunnel .*\.ngrok\.io not found", re.I)),
    TakeoverSign("Strikingly", ("s.strikinglydns.com",),
                 re.compile(r"PAGE NOT FOUND\.", re.I)),
    TakeoverSign("SurveySparrow", ("surveysparrow.com",),
                 re.compile(r"Account not found\.", re.I)),
    TakeoverSign("Uberflip", ("read.uberflip.com",),
                 re.compile(r"The URL you.{0,3}ve accessed does not provide "
                            r"a hub", re.I)),
    TakeoverSign("Gemfury", ("furyns.com",),
                 re.compile(r"404: This page could not be found", re.I)),
    TakeoverSign("Agile CRM", ("agilecrm.com",),
                 re.compile(r"Sorry, this page is no longer available",
                            re.I)),
    TakeoverSign("Anima", ("animaapp.io",),
                 re.compile(r"The page you were looking for does not exist",
                            re.I)),
    TakeoverSign("HatenaBlog", ("hatenablog.com",),
                 re.compile(r"404 Blog is not found", re.I)),
    TakeoverSign("SmartJobBoard", ("smartjobboard.com",),
                 re.compile(r"This job board website is either expired or "
                            r"its domain name is invalid", re.I)),
)

# Estados del analisis de takeover.
TAKEOVER = "TAKEOVER"    # el proveedor sirve su pagina de "sin reclamar"
DANGLING = "DANGLING"    # el CNAME apunta a un destino que ya no existe
CLAIMED = "CLAIMED"      # el proveedor responde: el recurso esta asignado
NO_SIGN = "NO_SIGN"      # el CNAME no es de ningun proveedor con firma
UNMEASURED_TK = "UNMEASURED"


def sign_for_cname(cname: str) -> Optional[TakeoverSign]:
    """Proveedor al que apunta ese CNAME, si tiene firma conocida."""
    host = (cname or "").strip().lower().rstrip(".")
    if not host:
        return None
    for sign in _TAKEOVER_SIGNS:
        for pat in sign.cnames:
            if host == pat or host.endswith("." + pat) or pat in host:
                return sign
    return None


def provider_apex(cname: str) -> str:
    """Nombre base del proveedor al que engancha ese CNAME.

    Lo usa la corroboracion como control: `azurewebsites.net` existe
    siempre, asi que si tampoco resuelve, el NXDOMAIN del destino no
    prueba nada.
    """
    host = (cname or "").strip().lower().rstrip(".")
    if not host:
        return ""
    for sign in _TAKEOVER_SIGNS:
        for pat in sign.cnames:
            if host == pat or host.endswith("." + pat) or pat in host:
                return pat if "." in pat else ""
    return ""


def takeover_state(cname: str,
                   target_answer: Optional[DnsAnswer] = None,
                   body: Optional[str] = None
                   ) -> Tuple[str, str, Optional[TakeoverSign]]:
    """Clasifica un CNAME externo. Devuelve (estado, motivo, firma).

    Matcher compuesto, igual que en `discovery.classify_path`: hace
    falta que el CNAME sea de un proveedor conocido Y que la senal
    propia de ese proveedor se cumpla. Un CNAME a un servicio externo,
    por si solo, no es un hallazgo: es como esta montado medio internet.
    """
    sign = sign_for_cname(cname)
    if sign is None:
        return (NO_SIGN,
                "el CNAME no corresponde a ningun proveedor con firma "
                "conocida", None)

    if sign.nxdomain:
        if target_answer is None or target_answer.unmeasured:
            return (UNMEASURED_TK,
                    "no se pudo resolver el destino del CNAME", sign)
        if target_answer.absent:
            return (DANGLING,
                    f"el destino {cname} ya no existe (NXDOMAIN) y "
                    f"{sign.service} permite reclamar ese nombre", sign)
        return (CLAIMED,
                "el destino del CNAME sigue resolviendo: el recurso esta "
                "asignado", sign)

    if body is None:
        return (UNMEASURED_TK,
                "no se pudo leer la respuesta del proveedor", sign)
    if sign.fingerprint is not None and sign.fingerprint.search(body):
        return (TAKEOVER,
                f"{sign.service} responde su pagina de recurso NO "
                f"reclamado", sign)
    return (CLAIMED,
            f"{sign.service} sirve contenido: el recurso esta reclamado",
            sign)


# ---------------------------------------------------------------
# Correo: SPF y DMARC
# ---------------------------------------------------------------
# Mecanismos de SPF que cuestan una consulta DNS (RFC 7208 4.6.4). El
# limite son 10; pasarse hace que el registro entero sea PermError y
# SPF deje de aplicar.
_SPF_LOOKUP_MECHS = ("include:", "a:", "mx:", "ptr:", "exists:",
                     "redirect=")
_SPF_BARE_LOOKUP = ("a", "mx", "ptr")
_ALL_RE = re.compile(r"^([+\-~?]?)all$", re.I)


@dataclass
class SpfRecord:
    present: bool = False
    raw: str = ""
    multiple: bool = False
    all_qualifier: str = ""     # "+", "-", "~", "?" o "" si no hay all
    lookups: int = 0
    has_redirect: bool = False
    # RFC 7208: "This mechanism SHOULD NOT be published". Campo
    # nuevo al final, por compatibilidad.
    has_ptr: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


def parse_spf(txts: Sequence[str]) -> SpfRecord:
    """Extrae el registro SPF de los TXT del dominio.

    El conteo de consultas es de PRIMER NIVEL: no se expanden los
    `include:` anidados. Es una COTA INFERIOR a proposito — si ya de
    primer nivel pasa de 10, el registro esta roto seguro; si no pasa,
    no se afirma nada.
    """
    spf = SpfRecord()
    candidatos = [t.strip() for t in txts
                  if t and t.strip().lower().startswith("v=spf1")]
    if not candidatos:
        return spf
    spf.present = True
    spf.multiple = len(candidatos) > 1
    spf.raw = candidatos[0]
    for token in spf.raw.split():
        low = token.lower()
        m = _ALL_RE.match(low)
        if m:
            spf.all_qualifier = m.group(1) or "+"
            continue
        limpio = low.lstrip("+-~?")
        if limpio.startswith("redirect="):
            spf.has_redirect = True
            spf.lookups += 1
            continue
        if limpio == "ptr" or limpio.startswith("ptr:"):
            spf.has_ptr = True
        if any(limpio.startswith(p) for p in _SPF_LOOKUP_MECHS):
            spf.lookups += 1
        elif limpio in _SPF_BARE_LOOKUP:
            spf.lookups += 1
    return spf


@dataclass
class DmarcRecord:
    present: bool = False
    raw: str = ""
    multiple: bool = False
    policy: str = ""            # none | quarantine | reject
    subdomain_policy: str = ""
    pct: int = 100
    rua: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def parse_dmarc(txts: Sequence[str]) -> DmarcRecord:
    """Extrae la politica DMARC de los TXT de `_dmarc.<dominio>`."""
    rec = DmarcRecord()
    candidatos = [t.strip() for t in txts
                  if t and t.strip().lower().startswith("v=dmarc1")]
    if not candidatos:
        return rec
    rec.present = True
    rec.multiple = len(candidatos) > 1
    rec.raw = candidatos[0]
    for parte in rec.raw.split(";"):
        if "=" not in parte:
            continue
        k, _, v = parte.partition("=")
        k, v = k.strip().lower(), v.strip()
        if k == "p":
            rec.policy = v.lower()
        elif k == "sp":
            rec.subdomain_policy = v.lower()
        elif k == "pct":
            try:
                rec.pct = int(v)
            except ValueError:
                pass
        elif k == "rua":
            rec.rua = [x.strip() for x in v.split(",") if x.strip()]
    return rec


# ---------------------------------------------------------------
# Hallazgos
# ---------------------------------------------------------------
@dataclass
class DomainFinding:
    """Un hallazgo de dominio, con su veredicto de corroboracion."""

    kind: str                  # clave estable: "spf-missing", "takeover"...
    target: str                # nombre afectado
    severity: str = MEDIUM
    title: str = ""
    detail: str = ""
    evidence: str = ""
    # Datos que la corroboracion necesita para relanzar la prueba
    # (destino del CNAME, puerto, servidor de nombres...).
    probe: Dict[str, object] = field(default_factory=dict)
    verdict: Dict[str, object] = field(default_factory=dict)

    @property
    def reportable(self) -> bool:
        """Sin verificar se reporta; verificado, solo si lo supero."""
        if not self.verdict:
            return True
        return bool(self.verdict.get("reportable"))

    def line(self) -> str:
        """Linea para el listado de hallazgos del recon."""
        return f"[{self.severity}] {self.target}: {self.title}"

    def to_dict(self) -> dict:
        d = asdict(self)
        d["reportable"] = self.reportable
        return d


def marcador_en_txt(ans, marcador: str) -> Optional[bool]:
    """Si los TXT de `ans` contienen un registro con ese marcador.

    Devuelve None cuando no se pudo medir, que no es lo mismo que
    False. Vive aqui y no en el modulo de red porque lo usan los dos
    lados: el que descubre y el que corrobora. Tenerlo dos veces es
    como el fuzzer se quedo con la version vieja de un criterio ya
    endurecido.

    Exige el MARCADOR y mira TODOS los registros: un nombre `_algo`
    suele acumular tokens de verificacion de terceros, asi que
    comprobar "el nombre contesta" -o solo el primer registro- da por
    buena una politica que no esta. Es el falso negativo que ya dio
    SPF con `google-site-verification=`.
    """
    if ans is None or getattr(ans, "unmeasured", False):
        return None
    if not getattr(ans, "answered", False):
        return False
    m = marcador.lower()
    return any(m in (r or "").lower() for r in (ans.records or ()))


def transport_findings(domain_name: str, tiene_mx: bool,
                       mta_sts: Optional[bool],
                       tls_rpt: Optional[bool]) -> List[DomainFinding]:
    """Proteccion del TRANSPORTE del correo: MTA-STS y TLS-RPT.

    SPF y DMARC responden a "quien puede enviar en mi nombre". No
    dicen nada sobre si el correo viaja cifrado: STARTTLS es
    oportunista por diseno, asi que un atacante en la ruta puede
    borrar la capacidad del servidor y forzar texto plano. MTA-STS
    (RFC 8461) es lo que cierra esa degradacion, y TLS-RPT (RFC 8460)
    es lo que avisa cuando alguien la intenta.

    Dos guardias, y los dos ya se pagaron en este proyecto:

      · **sin MX no hay nada que proteger.** Un dominio que NO recibe
        correo -o que lo declara con un null MX `0 .` del RFC 7505-
        no tiene transporte entrante que degradar. Reportarle falta de
        MTA-STS es el mismo error que contar el null MX como MX: dar
        por carente lo que esta desactivado a proposito.
      · **None no es False.** `mta_sts=None` significa que el resolver
        no contesto, no que el registro falte. Una ausencia solo
        cuenta si se midio.
    """
    if not tiene_mx:
        return []
    out: List[DomainFinding] = []
    if mta_sts is False:
        out.append(DomainFinding(
            kind="mta-sts-missing", target=domain_name, severity=MEDIUM,
            title="Sin politica MTA-STS",
            detail="STARTTLS es oportunista: sin MTA-STS (RFC 8461) un "
                   "atacante en la ruta puede suprimir el cifrado y "
                   "leer el correo entrante en texto plano.",
            probe={"registro": f"_mta-sts.{domain_name}"}))
    if tls_rpt is False:
        out.append(DomainFinding(
            kind="tls-rpt-missing", target=domain_name, severity=LOW,
            title="Sin TLS-RPT",
            detail="Sin TLS-RPT (RFC 8460) nadie avisa de los fallos de "
                   "cifrado en la entrega, asi que un ataque de "
                   "degradacion pasa desapercibido.",
            probe={"registro": f"_smtp._tls.{domain_name}"}))
    return out


def email_findings(domain_name: str, spf: SpfRecord, dmarc: DmarcRecord,
                   tiene_mx: bool) -> List[DomainFinding]:
    """Hallazgos de suplantacion de correo.

    Todos nacen de registros LEIDOS, no de ausencias sin medir: quien
    llama solo debe invocar esto cuando el resolver contesto por el
    apex de la zona (ver `attacks/domain_verify.verify_absence`).
    """
    out: List[DomainFinding] = []
    correo = ("el dominio recibe correo (tiene MX)" if tiene_mx
              else "aunque no reciba correo, se puede enviar EN SU NOMBRE")

    if spf.multiple:
        out.append(DomainFinding(
            kind="spf-multiple", target=domain_name, severity=MEDIUM,
            title="Mas de un registro SPF",
            detail="Con dos registros v=spf1 el receptor devuelve "
                   "PermError y SPF deja de aplicarse por completo.",
            evidence=spf.raw))
    if not spf.present:
        out.append(DomainFinding(
            kind="spf-missing", target=domain_name, severity=MEDIUM,
            title="Sin registro SPF",
            detail=f"Nada declara que servidores pueden enviar correo "
                   f"como @{domain_name}; {correo}."))
    else:
        if spf.all_qualifier == "+":
            out.append(DomainFinding(
                kind="spf-permissive", target=domain_name, severity=HIGH,
                title="SPF con '+all'",
                detail="'+all' autoriza a CUALQUIER servidor del mundo a "
                       "enviar correo en nombre del dominio: es peor que "
                       "no tener SPF, porque da un PASS legitimo.",
                evidence=spf.raw))
        elif not spf.all_qualifier and not spf.has_redirect:
            out.append(DomainFinding(
                kind="spf-no-all", target=domain_name, severity=LOW,
                title="SPF sin mecanismo 'all'",
                detail="Sin 'all' final el resultado es neutral para "
                       "cualquier emisor no listado.",
                evidence=spf.raw))
        if spf.lookups > 10:
            out.append(DomainFinding(
                kind="spf-lookups", target=domain_name, severity=MEDIUM,
                title=f"SPF con {spf.lookups} consultas DNS de primer nivel",
                detail="El limite del RFC 7208 son 10 consultas y pasarse "
                       "obliga al receptor a devolver PermError: la "
                       "politica NO se evalua, asi que el dominio queda "
                       "como si no tuviera SPF -- y peor, porque quien lo "
                       "publico se cree protegido. Por eso pesa igual que "
                       "su ausencia y no menos. El conteo no expande "
                       "includes anidados, asi que el numero real solo "
                       "puede ser mayor.",
                evidence=spf.raw))
        if spf.has_ptr:
            out.append(DomainFinding(
                kind="spf-ptr", target=domain_name, severity=LOW,
                title="SPF usa el mecanismo 'ptr', desaconsejado",
                detail="RFC 7208: \"This mechanism SHOULD NOT be "
                       "published\". Se concluyo, tras anos de "
                       "despliegue, que es innecesario y que hay "
                       "alternativas mas fiables. Obliga a una consulta "
                       "inversa por cada comprobacion, que es lenta y "
                       "puede fallar; si falla, la evaluacion del SPF se "
                       "degrada. Sustituir por 'a', 'mx' o 'ip4'/'ip6'.",
                evidence=spf.raw))

    if not dmarc.present:
        out.append(DomainFinding(
            kind="dmarc-missing", target=domain_name, severity=MEDIUM,
            title="Sin registro DMARC",
            detail="Sin DMARC nadie le dice al receptor que hacer con un "
                   "correo que falla SPF/DKIM, y el dominio no recibe "
                   "reportes de quien lo esta suplantando."))
    else:
        if dmarc.policy in ("", "none"):
            out.append(DomainFinding(
                kind="dmarc-none", target=domain_name, severity=MEDIUM,
                title="DMARC en modo observacion (p=none)",
                detail="p=none no rechaza ni pone en cuarentena nada: "
                       "sirve para medir, no para proteger.",
                evidence=dmarc.raw))
        if (dmarc.subdomain_policy == "none"
                and dmarc.policy in ("quarantine", "reject")):
            out.append(DomainFinding(
                kind="dmarc-sp-none", target=domain_name, severity=MEDIUM,
                title="DMARC protege el dominio pero no sus subdominios",
                detail="Con sp=none se puede suplantar cualquier "
                       "subdominio aunque el dominio este en reject.",
                evidence=dmarc.raw))
        if dmarc.pct < 100:
            out.append(DomainFinding(
                kind="dmarc-pct", target=domain_name, severity=LOW,
                title=f"DMARC aplicado solo al {dmarc.pct}% del correo",
                evidence=dmarc.raw))
        if not dmarc.rua:
            out.append(DomainFinding(
                kind="dmarc-no-rua", target=domain_name, severity=LOW,
                title="DMARC sin direccion de reportes (rua)",
                detail="Sin rua no llegan los informes agregados: la "
                       "politica no se puede ajustar con datos.",
                evidence=dmarc.raw))
    return out


def dns_hygiene_findings(domain_name: str, caa: Optional[DnsAnswer],
                         dnskey: Optional[DnsAnswer]
                         ) -> List[DomainFinding]:
    """CAA y DNSSEC. Ambos LOW: son endurecimiento, no agujeros."""
    out: List[DomainFinding] = []
    if caa is not None and caa.absent:
        out.append(DomainFinding(
            kind="caa-missing", target=domain_name, severity=LOW,
            title="Sin registro CAA",
            detail="Cualquier autoridad certificadora puede emitir un "
                   "certificado para este dominio."))
    if dnskey is not None and dnskey.absent:
        out.append(DomainFinding(
            kind="dnssec-missing", target=domain_name, severity=LOW,
            title="Sin DNSSEC",
            detail="Las respuestas DNS del dominio no van firmadas: son "
                   "manipulables por quien controle la resolucion."))
    return out


def takeover_findings(name: str, cname: str, estado: str, motivo: str,
                      sign: Optional[TakeoverSign],
                      evidencia: str = "") -> List[DomainFinding]:
    """Convierte el estado de takeover en hallazgo, si lo es."""
    if estado == TAKEOVER:
        return [DomainFinding(
            kind="takeover", target=name, severity=CRITICAL,
            title=f"Subdomain takeover en {sign.service if sign else ''}",
            detail=motivo + ". Quien reclame ese recurso sirve contenido "
                            "bajo el dominio de la organizacion.",
            evidence=evidencia[:220],
            probe={"cname": cname,
                   "service": sign.service if sign else ""})]
    if estado == DANGLING:
        return [DomainFinding(
            kind="dangling-cname", target=name, severity=HIGH,
            title="CNAME colgando hacia un servicio dado de baja",
            detail=motivo,
            evidence=cname,
            probe={"cname": cname,
                   "service": sign.service if sign else ""})]
    return []


# ---------------------------------------------------------------
# TLS
# ---------------------------------------------------------------
@dataclass
class CertInfo:
    host: str = ""
    not_after: str = ""
    days_left: Optional[int] = None
    subject_cn: str = ""
    san: List[str] = field(default_factory=list)
    issuer: str = ""
    protocol: str = ""
    trusted: Optional[bool] = None      # None = no se pudo medir
    verify_error: str = ""
    weak_protocols: List[str] = field(default_factory=list)
    error: str = ""
    # Criptografia negociada y del certificado. Sale del MISMO
    # handshake que ya se hacia para leer el certificado, asi que no
    # cuesta ni una peticion mas ni abre superficie nueva de falsos
    # positivos por sondeo. Cadena vacia y None significan "no
    # medido", nunca "correcto".
    cipher: str = ""
    cipher_bits: Optional[int] = None
    key_type: str = ""                  # rsa | ec | dsa | ed25519...
    key_bits: Optional[int] = None
    sig_algorithm: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


_CERT_FMT = "%b %d %H:%M:%S %Y %Z"


def days_until(not_after: str,
               ahora: Optional[datetime] = None) -> Optional[int]:
    """Dias que le quedan al certificado, o None si no se puede leer."""
    if not not_after:
        return None
    ahora = ahora or datetime.now(timezone.utc)
    try:
        # Formato de OpenSSL ("Jun  1 12:00:00 2026 GMT"). Se usa el
        # parser de la stdlib, que no depende del locale del sistema.
        import ssl as _ssl
        segundos = _ssl.cert_time_to_seconds(not_after)
        venc = datetime.fromtimestamp(segundos, tz=timezone.utc)
        return int((venc - ahora).total_seconds() // 86400)
    except Exception:
        pass
    try:
        venc = datetime.strptime(not_after, _CERT_FMT)
    except ValueError:
        try:
            venc = datetime.fromisoformat(not_after)
        except ValueError:
            return None
    if venc.tzinfo is None:
        venc = venc.replace(tzinfo=timezone.utc)
    return int((venc - ahora).total_seconds() // 86400)


def host_matches_cert(host: str, san: Sequence[str], cn: str = "") -> bool:
    """El certificado cubre ese host (con comodin de UNA etiqueta)."""
    host = (host or "").strip().lower().rstrip(".")
    if not host:
        return False
    nombres = [n.strip().lower().rstrip(".") for n in san if n]
    if cn:
        nombres.append(cn.strip().lower().rstrip("."))
    for n in nombres:
        if n == host:
            return True
        if n.startswith("*."):
            sufijo = n[2:]
            if host.endswith("." + sufijo):
                # El comodin cubre UNA etiqueta: *.a.com vale para
                # x.a.com, no para x.y.a.com.
                if host[:-(len(sufijo) + 1)].count(".") == 0:
                    return True
    return False


# Margen para avisar de caducidad. Por debajo de esto, renovar deja de
# ser rutina y empieza a ser un incidente.
CERT_WARN_DAYS = 15


# ---------------------------------------------------------------
# Criptografia negociada y del certificado
# ---------------------------------------------------------------
# Criterios de sslyze y testssl.sh, que son las dos herramientas de
# referencia para auditar TLS. Se portan los DETERMINISTAS: los que se
# leen del handshake que ya se hizo, sin probar suite por suite. Un
# criterio que hay que sondear anade peticiones y superficie de error;
# estos no.
#
# Dos trampas, y las dos convertirian esto en una fabrica de falsos
# positivos si se implementaran "como se leen":
#
#   1. TLS 1.3 renombro las suites. `TLS_AES_256_GCM_SHA384` no lleva
#      el intercambio de claves en el nombre porque en 1.3 SIEMPRE hay
#      forward secrecy: es obligatorio en el RFC 8446. Buscar "ECDHE"
#      en el nombre marcaria como sin-FS justo a los servidores mejor
#      configurados. Por eso la comprobacion de FS solo corre por
#      debajo de TLS 1.3.
#   2. Una clave ECDSA de 256 bits es MAS fuerte que una RSA de 2048,
#      no diez veces mas debil. Aplicar el umbral de RSA a las curvas
#      marcaria practicamente todos los certificados modernos. El
#      umbral va por TIPO de clave.
#
# Fuera se quedan, a proposito, los criterios que exigen sondear:
# suites debiles que el servidor acepta pero no eligio, renegociacion
# insegura, compresion (CRIME) y grapado OCSP. No es que no importen:
# es que cada uno son varios handshakes mas y aqui todavia no hay con
# que medir si los reportan de mas.

# Cifrados retirados. RC4 (RFC 7465), 3DES/DES por Sweet32, y las
# familias NULL/EXPORT/anonimo, que no cifran o no autentican.
_CIFRADOS_RETIRADOS = (
    ("RC4", "RC4 esta prohibido desde el RFC 7465"),
    ("3DES", "3DES es vulnerable a Sweet32 (CVE-2016-2183)"),
    ("DES-", "DES tiene una clave de 56 bits efectivos"),
    ("NULL", "la suite NULL no cifra el trafico"),
    # Dos formas del mismo nombre: IANA escribe `TLS_RSA_EXPORT_WITH_`
    # y OpenSSL abrevia `EXP-RC4-MD5` / `EXP1024-DES-CBC-SHA`. Con
    # solo "EXPORT" se escapaban justo las que aparecen en la salida
    # de un handshake real.
    ("EXPORT", "las suites EXPORT estan limitadas a 40/56 bits"),
    ("EXP-", "las suites EXPORT estan limitadas a 40/56 bits"),
    ("EXP1024", "las suites EXPORT estan limitadas a 40/56 bits"),
    ("RC2", "RC2 tiene una clave efectiva de 40 bits en estas suites"),
    ("_anon", "la suite anonima no autentica al servidor"),
    ("ADH", "Anonymous Diffie-Hellman no autentica al servidor"),
    ("AECDH", "Anonymous ECDH no autentica al servidor"),
)

# Minimo por TIPO de clave, no un numero unico.
_MINIMO_CLAVE = {"rsa": 2048, "dsa": 2048, "ec": 224}

_FIRMAS_RETIRADAS = ("md5", "sha1")


def _sin_forward_secrecy(cipher: str, protocolo: str) -> bool:
    """True si la suite negociada no da forward secrecy.

    Solo se pronuncia por debajo de TLS 1.3: en 1.3 la FS es
    obligatoria y el nombre de la suite ya no menciona el intercambio
    de claves, asi que buscarlo ahi da un falso positivo garantizado.
    """
    proto = (protocolo or "").upper().replace(" ", "").replace("V", "")
    if not cipher or not proto:
        return False
    if "1.3" in proto:
        return False
    return not any(k in cipher.upper() for k in ("ECDHE", "DHE"))


def tls_crypto_findings(host: str, cert: CertInfo) -> List[DomainFinding]:
    """Hallazgos de la criptografia. Puro: no toca la red."""
    out: List[DomainFinding] = []
    if cert.error:
        return out

    cifrado = cert.cipher or ""
    if cifrado:
        for marca, motivo in _CIFRADOS_RETIRADOS:
            if marca.upper() in cifrado.upper():
                out.append(DomainFinding(
                    kind="tls-weak-cipher", target=host, severity=HIGH,
                    title=f"Cifrado retirado: {cifrado}",
                    detail=f"El servidor negocio esta suite y {motivo}.",
                    evidence=cifrado))
                break

    # `cipher_bits` es None cuando no se pudo leer: no se reporta.
    if cert.cipher_bits is not None and cert.cipher_bits < 128:
        out.append(DomainFinding(
            kind="tls-weak-cipher-bits", target=host, severity=HIGH,
            title=f"Clave de sesion de {cert.cipher_bits} bits",
            detail="Por debajo de 128 bits el cifrado simetrico deja "
                   "de considerarse seguro.",
            evidence=f"{cifrado} ({cert.cipher_bits} bits)"))

    if _sin_forward_secrecy(cifrado, cert.protocol):
        out.append(DomainFinding(
            kind="tls-no-forward-secrecy", target=host, severity=MEDIUM,
            title="La suite negociada no da forward secrecy",
            detail="Sin ECDHE/DHE, quien capture el trafico hoy puede "
                   "descifrarlo entero si obtiene la clave privada "
                   "manana.",
            evidence=f"{cifrado} sobre {cert.protocol}"))

    tipo = (cert.key_type or "").lower()
    minimo = _MINIMO_CLAVE.get(tipo)
    if minimo and cert.key_bits is not None and cert.key_bits < minimo:
        out.append(DomainFinding(
            kind="tls-weak-key", target=host, severity=HIGH,
            title=f"Clave {tipo.upper()} de {cert.key_bits} bits",
            detail=f"El minimo para {tipo.upper()} son {minimo} bits "
                   f"(CA/Browser Forum Baseline Requirements).",
            evidence=f"{tipo} {cert.key_bits}"))

    firma = (cert.sig_algorithm or "").lower()
    if firma and any(f in firma for f in _FIRMAS_RETIRADAS):
        out.append(DomainFinding(
            kind="tls-weak-signature", target=host, severity=MEDIUM,
            title=f"Certificado firmado con {cert.sig_algorithm}",
            detail="SHA-1 y MD5 tienen colisiones practicas; los "
                   "navegadores rechazan estos certificados desde 2017.",
            evidence=cert.sig_algorithm))
    return out


def tls_findings(host: str, cert: CertInfo) -> List[DomainFinding]:
    """Hallazgos del certificado. Sin medicion no hay hallazgo."""
    out: List[DomainFinding] = []
    if cert.error or not cert.not_after and cert.trusted is None:
        return out

    if cert.days_left is not None:
        if cert.days_left < 0:
            out.append(DomainFinding(
                kind="tls-expired", target=host, severity=HIGH,
                title=f"Certificado vencido hace {abs(cert.days_left)} dias",
                detail="Los navegadores muestran interstitial y los "
                       "clientes de API fallan la verificacion.",
                evidence=cert.not_after))
        elif cert.days_left <= CERT_WARN_DAYS:
            out.append(DomainFinding(
                kind="tls-expiring", target=host, severity=MEDIUM,
                title=f"Certificado caduca en {cert.days_left} dias",
                evidence=cert.not_after))

    if (cert.san or cert.subject_cn) and not host_matches_cert(
            host, cert.san, cert.subject_cn):
        out.append(DomainFinding(
            kind="tls-hostname", target=host, severity=HIGH,
            title="El certificado no cubre este nombre",
            detail="El certificado servido es para otro dominio: la "
                   "conexion no autentica al host.",
            evidence=", ".join(cert.san[:5]) or cert.subject_cn))

    if cert.trusted is False and cert.verify_error:
        # No se duplica lo ya explicado: un certificado vencido o para
        # otro nombre tampoco valida, y eso ya salio arriba. Repetirlo
        # como "cadena no confiable" infla el informe con el mismo
        # hecho contado dos veces.
        motivo = cert.verify_error.lower()
        if "hostname" not in motivo and "expired" not in motivo:
            out.append(DomainFinding(
                kind="tls-untrusted", target=host, severity=MEDIUM,
                title="Cadena de certificacion no confiable",
                detail="El certificado no valida contra los almacenes de "
                       "confianza del sistema (autofirmado o cadena "
                       "incompleta).",
                evidence=cert.verify_error))

    if cert.weak_protocols:
        out.append(DomainFinding(
            kind="tls-weak-protocol", target=host, severity=MEDIUM,
            title=f"Acepta {', '.join(cert.weak_protocols)}",
            detail="TLS 1.0 y 1.1 estan retirados desde 2021 (RFC 8996).",
            evidence=", ".join(cert.weak_protocols)))
    return out


# ---------------------------------------------------------------
# Puertos
# ---------------------------------------------------------------
# Solo puertos cuya exposicion a internet ES el hallazgo. No se listan
# 80/443: que esten abiertos es el motivo de que exista el sitio.
#
# La lista de referencia es "Internet Exposure Reduction Guidance" de
# CISA, que enumera los servicios que no deberian verse desde fuera.
# Pero esa lista es para INVENTARIO de activos, no para reportar
# vulnerabilidades, y la propia guia lo dice: "un puerto abierto no
# indica necesariamente una vulnerabilidad". Por eso NO se copian tal
# cual sus tres primeras entradas:
#   · 80 y 443 son la razon de que el sitio exista;
#   · 22 (SSH) es el canal de administracion normal de cualquier
#     servidor Linux. Reportarlo daria un hallazgo en el 100 % de los
#     objetivos, que es la definicion de un criterio que no discrimina.
# De ahi se toman los de ACCESO REMOTO que no tienen esa lectura
# inocente, porque son los que las asesorias #StopRansomware nombran
# una y otra vez como via de entrada.
_RISKY_PORTS: Dict[int, Tuple[str, str]] = {
    21: ("FTP", MEDIUM),
    23: ("Telnet", HIGH),
    25: ("SMTP", LOW),
    110: ("POP3", LOW),
    135: ("MSRPC", HIGH),
    139: ("NetBIOS", HIGH),
    445: ("SMB", HIGH),
    1433: ("MSSQL", HIGH),
    2375: ("Docker API sin TLS", CRITICAL),
    3306: ("MySQL", HIGH),
    3389: ("RDP", HIGH),
    5432: ("PostgreSQL", HIGH),
    5601: ("Kibana", MEDIUM),
    5900: ("VNC", HIGH),
    5938: ("TeamViewer", MEDIUM),
    5984: ("CouchDB", HIGH),
    6379: ("Redis", CRITICAL),
    8080: ("HTTP alternativo", LOW),
    8443: ("HTTPS alternativo", LOW),
    9200: ("Elasticsearch", HIGH),
    11211: ("Memcached", HIGH),
    27017: ("MongoDB", CRITICAL),
}


def risky_ports() -> List[int]:
    return sorted(_RISKY_PORTS)


def port_findings(host: str, abiertos: Sequence[int],
                  control_abierto: bool = False) -> List[DomainFinding]:
    """Puertos expuestos.

    `control_abierto` es la calibracion: si un puerto alto ALEATORIO
    tambien "abre", hay un firewall que acepta cualquier conexion y
    todo el escaneo es ruido. En ese caso no se reporta nada — el
    mismo principio que la ruta aleatoria en el dir-busting.
    """
    if control_abierto:
        return []
    out: List[DomainFinding] = []
    for port in sorted(set(abiertos)):
        nombre, sev = _RISKY_PORTS.get(port, (f"puerto {port}", LOW))
        out.append(DomainFinding(
            kind="port-exposed", target=host, severity=sev,
            title=f"Puerto {port}/tcp abierto ({nombre})",
            detail=f"{nombre} accesible desde internet.",
            probe={"port": port}))
    return out


def axfr_findings(domain_name: str, ns: str, registros: Sequence[str],
                  control: Sequence[str] = ()) -> List[DomainFinding]:
    """Transferencia de zona abierta.

    `control` es el resultado de pedirle al MISMO servidor la zona de
    un dominio inventado. Si tambien devuelve algo, el servidor
    responde cualquier cosa y el hallazgo no vale.
    """
    if not registros or control:
        return []
    return [DomainFinding(
        kind="zone-transfer", target=domain_name, severity=HIGH,
        title=f"Transferencia de zona (AXFR) permitida en {ns}",
        detail=f"El servidor entrego la zona completa: {len(registros)} "
               f"registros, es decir el mapa entero de la infraestructura.",
        evidence="\n".join(list(registros)[:8]),
        probe={"ns": ns})]


def https_findings(domain_name: str, status: Optional[int],
                   location: str, https_ok: Optional[bool]
                   ) -> List[DomainFinding]:
    """Postura HTTP/HTTPS del apex.

    Solo se concluye con medicion: si el puerto 80 no contesta
    (`status is None`) no hay hallazgo, porque no se probo nada.
    """
    out: List[DomainFinding] = []
    if status is None:
        return out
    destino = urlparse(location or "")
    redirige = destino.scheme == "https"
    # "No redirige a HTTPS" solo es un hallazgo aparte cuando HAY
    # HTTPS al que redirigir. Si el dominio no ofrece TLS, reprocharle
    # que no redirija es el mismo hecho contado dos veces -- y ademas
    # sugiere una correccion imposible: no se puede redirigir a un
    # servicio que no existe. El hallazgo correcto ahi es `no-https`,
    # que se emite justo debajo y dice qué hay que levantar primero.
    if not redirige and https_ok is not False:
        out.append(DomainFinding(
            kind="no-https-redirect", target=domain_name, severity=MEDIUM,
            title="HTTP no redirige a HTTPS",
            detail="El sitio sigue sirviendo por HTTP en claro: las "
                   "credenciales y cookies viajan interceptables.",
            evidence=f"HTTP {status} -> {location or '(sin Location)'}"))
    if https_ok is False:
        out.append(DomainFinding(
            kind="no-https", target=domain_name, severity=MEDIUM,
            title="El dominio no ofrece HTTPS",
            detail="No hay servicio TLS en el puerto 443."))
    return out


# ---------------------------------------------------------------
# Registro del dominio (RDAP)
# ---------------------------------------------------------------
# RDAP es el sucesor de WHOIS (RFC 7482/7483) y, a diferencia de este,
# devuelve JSON estructurado. Se llega al servidor correcto por el
# bootstrap de IANA (RFC 7484): un indice TLD -> servidor del registro.
#
# Cubre dos tecnicas ATT&CK que el laboratorio no ejercia: T1596.002
# (Search Open Technical Databases: WHOIS) y T1590.001 (Domain
# Properties). Y responde a dos preguntas que ningun otro modulo
# responde: cuando caduca el dominio, y si esta bloqueado contra
# transferencias.
#
# Dos cosas que NO se pueden dar por supuestas:
#
#   · Que el servidor haya contestado sobre NUESTRO dominio. Un RDAP
#     puede devolver una referencia, un objeto de error o el dominio
#     equivocado. Si `ldhName` no coincide con lo que se pidio, no se
#     reporta nada: es el mismo principio del control negativo.
#   · Que exista servidor RDAP. Muchos ccTLD no publican ninguno —`.mx`
#     entre ellos—, y ahi lo correcto es decir "no medido", nunca
#     "sin bloqueo de transferencia".

# Codigos EPP que interesan, en las dos formas en que aparecen: RDAP
# los normaliza a minusculas con espacios, pero algunos registros
# devuelven el nombre EPP crudo.
_EPP_TRANSFER_LOCK = ("client transfer prohibited", "clienttransferprohibited")
_EPP_DELETE_LOCK = ("client delete prohibited", "clientdeleteprohibited")
_EPP_PENDING_DELETE = ("pending delete", "pendingdelete", "redemptionperiod",
                       "redemption period")

# Margenes de caducidad. Renovar es rutina; lo que deja de serlo es
# llegar al limite: si el dominio expira, cualquiera puede registrarlo
# y el takeover es total.
CADUCIDAD_CRITICA = 0
CADUCIDAD_ALTA = 15
CADUCIDAD_MEDIA = 45


@dataclass
class RdapInfo:
    """Datos de registro de un dominio, ya normalizados."""

    consultado: str = ""
    ldh_name: str = ""
    status: List[str] = field(default_factory=list)
    registration: str = ""
    expiration: str = ""
    last_changed: str = ""
    nameservers: List[str] = field(default_factory=list)
    registrar: str = ""
    server: str = ""
    error: str = ""

    @property
    def corresponde(self) -> bool:
        """El objeto devuelto es el dominio que se pidio."""
        a = (self.ldh_name or "").strip().lower().rstrip(".")
        b = (self.consultado or "").strip().lower().rstrip(".")
        return bool(a and b and a == b)

    @property
    def medido(self) -> bool:
        return not self.error and self.corresponde

    @property
    def bloqueado(self) -> bool:
        """Tiene candado de transferencia."""
        estados = {s.strip().lower() for s in self.status}
        return any(e in estados for e in _EPP_TRANSFER_LOCK)

    def to_dict(self) -> dict:
        d = asdict(self)
        d.update(corresponde=self.corresponde, medido=self.medido,
                 bloqueado=self.bloqueado)
        return d


def days_until_iso(fecha: str,
                   ahora: Optional[datetime] = None) -> Optional[int]:
    """Dias hasta una fecha ISO-8601 de RDAP, o None si no se entiende."""
    if not fecha:
        return None
    texto = fecha.strip().replace("Z", "+00:00")
    try:
        cuando = datetime.fromisoformat(texto)
    except ValueError:
        try:
            cuando = datetime.strptime(texto[:10], "%Y-%m-%d")
        except ValueError:
            return None
    if cuando.tzinfo is None:
        cuando = cuando.replace(tzinfo=timezone.utc)
    ahora = ahora or datetime.now(timezone.utc)
    return int((cuando - ahora).total_seconds() // 86400)


def parse_rdap(dominio: str, data: object, server: str = "") -> RdapInfo:
    """Normaliza una respuesta RDAP. No decide nada: solo ordena."""
    info = RdapInfo(consultado=(dominio or "").strip().lower(),
                    server=server)
    if not isinstance(data, dict):
        info.error = "respuesta RDAP ilegible"
        return info
    info.ldh_name = str(data.get("ldhName") or "").strip().lower()
    info.status = [str(s) for s in (data.get("status") or [])]
    for ev in data.get("events") or []:
        if not isinstance(ev, dict):
            continue
        accion = str(ev.get("eventAction") or "").strip().lower()
        cuando = str(ev.get("eventDate") or "")
        if accion == "registration":
            info.registration = cuando
        elif accion == "expiration":
            info.expiration = cuando
        elif accion == "last changed":
            info.last_changed = cuando
    info.nameservers = [str(n.get("ldhName") or "").lower()
                        for n in (data.get("nameservers") or [])
                        if isinstance(n, dict) and n.get("ldhName")]
    for ent in data.get("entities") or []:
        if not isinstance(ent, dict):
            continue
        roles = {str(r).lower() for r in (ent.get("roles") or [])}
        if "registrar" in roles:
            info.registrar = _nombre_de_entidad(ent) or str(
                ent.get("handle") or "")
            break
    if not info.ldh_name:
        info.error = "la respuesta no trae ldhName"
    return info


def _nombre_de_entidad(ent: dict) -> str:
    """Saca el nombre de una entidad jCard, si lo trae."""
    tarjeta = ent.get("vcardArray")
    if not (isinstance(tarjeta, list) and len(tarjeta) > 1):
        return ""
    for campo in tarjeta[1]:
        if (isinstance(campo, list) and len(campo) >= 4
                and campo[0] == "fn"):
            return str(campo[3])
    return ""


def rdap_findings(domain_name: str,
                  info: Optional[RdapInfo]) -> List[DomainFinding]:
    """Hallazgos del registro del dominio.

    Si no se pudo medir —sin servidor RDAP para ese TLD, o el servidor
    contesto sobre otro dominio— no se reporta NADA. La ausencia de
    dato no es un hallazgo.
    """
    if info is None or not info.medido:
        return []
    out: List[DomainFinding] = []

    dias = days_until_iso(info.expiration)
    if dias is not None:
        if dias < CADUCIDAD_CRITICA:
            out.append(DomainFinding(
                kind="domain-expired", target=domain_name, severity=CRITICAL,
                title=f"El dominio caduco hace {abs(dias)} dias",
                detail="Un dominio expirado puede registrarlo cualquiera. "
                       "Es la forma mas completa de apropiacion: correo, "
                       "web y certificados del nombre entero.",
                evidence=info.expiration,
                probe={"campo": "expiration"}))
        elif dias <= CADUCIDAD_ALTA:
            out.append(DomainFinding(
                kind="domain-expiring", target=domain_name, severity=HIGH,
                title=f"El dominio caduca en {dias} dias",
                detail="Si la renovacion falla, el nombre queda libre.",
                evidence=info.expiration,
                probe={"campo": "expiration"}))
        elif dias <= CADUCIDAD_MEDIA:
            out.append(DomainFinding(
                kind="domain-expiring", target=domain_name, severity=MEDIUM,
                title=f"El dominio caduca en {dias} dias",
                detail="Conviene confirmar que la renovacion automatica "
                       "esta activa.",
                evidence=info.expiration,
                probe={"campo": "expiration"}))

    if info.status and not info.bloqueado:
        out.append(DomainFinding(
            kind="domain-unlocked", target=domain_name, severity=MEDIUM,
            title="Sin candado de transferencia (clientTransferProhibited)",
            detail="Sin ese estado EPP, un secuestro por cambio de "
                   "registrador encuentra menos resistencia.",
            evidence=", ".join(info.status[:5]),
            probe={"campo": "status"}))

    estados = {s.strip().lower() for s in info.status}
    if any(e in estados for e in _EPP_PENDING_DELETE):
        out.append(DomainFinding(
            kind="domain-pending-delete", target=domain_name,
            severity=HIGH,
            title="El dominio esta en proceso de borrado",
            detail="Pasado el periodo de redencion vuelve a estar libre.",
            evidence=", ".join(info.status[:5]),
            probe={"campo": "status"}))
    return out


def severity_rank(sev: str) -> int:
    orden = {CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3}
    return orden.get((sev or "").upper(), 4)


def sort_findings(findings: Sequence[DomainFinding]) -> List[DomainFinding]:
    return sorted(findings, key=lambda f: (severity_rank(f.severity),
                                           f.target, f.kind))
