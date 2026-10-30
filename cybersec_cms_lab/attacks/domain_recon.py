"""Recon a nivel dominio: DNS, correo, subdominios, TLS y puertos.

Es la parte del recon externo que no se puede hacer contra una URL.
`attacks/recon.py` pide `/` y audita lo que el servidor web contesta;
aqui se audita el DOMINIO: que nombres tiene publicados, a donde
apuntan, quien puede enviar correo en su nombre, que certificado sirve
y que puertos deja abiertos.

Nueve comprobaciones, todas aplicables a un dominio real:

  1. Inventario DNS (A, AAAA, MX, NS, TXT, SOA, CAA, DNSKEY).
  2. Calibracion de comodin: que responde la zona a nombres que no
     existen. Va PRIMERO porque sin ella todo lo demas miente.
  3. Subdominios: fuerza bruta con wordlist de alto valor y, en
     pasivo, registros de Certificate Transparency (crt.sh).
  4. Subdomain takeover / CNAME colgando, con firmas de proveedor.
  5. Correo: SPF y DMARC (y los selectores DKIM que existan).
  6. Higiene DNS: CAA y DNSSEC.
  7. Certificado: vigencia, cobertura del nombre, confianza y
     protocolos retirados.
  8. Transferencia de zona (AXFR) contra cada servidor de nombres.
  9. Puertos de administracion y de base de datos expuestos.

Cada hallazgo pasa despues por `attacks/domain_verify.py`, que lo
relanza y le aplica su control negativo. Lo refutado NO se borra:
queda con su veredicto.

El criterio de cada comprobacion vive en `attacks/domain.py` y es
puro. Aqui solo esta el I/O, encapsulado en `LiveProbes`, que se puede
sustituir por un doble para medir sin red (ver
`lab/domain_validation.py`).

RNF-02: un dominio externo es, por definicion, un host de terceros.
Solo corre con `authorized=True`, que el dashboard pide por casilla y
la CLI exige con `--authorized`.
"""
from __future__ import annotations

import ipaddress
import json
import socket
import ssl
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

import requests

from attacks import domain, domain_verify
from lab import target_policy

try:
    import dns.exception
    import dns.query
    import dns.resolver
    import dns.zone
    _HAS_DNS = True
except ImportError:                                   # pragma: no cover
    _HAS_DNS = False

try:                                                  # pragma: no cover
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
except Exception:                                     # pragma: no cover
    pass


# Subdominios de alto valor. No es una wordlist exhaustiva: son los
# nombres donde aparece infraestructura olvidada (entornos de prueba,
# paneles internos, servicios de CI) y los que suelen quedar colgando
# tras dar de baja un servicio.
_SUBDOMAIN_WORDLIST = (
    "www", "mail", "webmail", "smtp", "imap", "pop", "mx", "autodiscover",
    "ns1", "ns2", "vpn", "remote", "portal", "intranet", "extranet",
    "api", "api-dev", "apidev", "dev", "test", "testing", "staging",
    "stage", "qa", "uat", "beta", "demo", "sandbox", "preprod",
    "admin", "panel", "cpanel", "dashboard", "manage", "console",
    "git", "gitlab", "jenkins", "ci", "build", "jira", "confluence",
    "wiki", "docs", "blog", "shop", "tienda", "store", "pay",
    "app", "apps", "m", "mobile", "cdn", "static", "assets", "img",
    "files", "ftp", "sftp", "backup", "old", "legacy", "new",
    "db", "database", "mysql", "phpmyadmin", "grafana", "kibana",
    "elastic", "monitor", "status", "metrics", "logs",
    "crm", "erp", "sso", "auth", "login", "id", "account",
)

# Selectores DKIM habituales. Su AUSENCIA no se reporta: no se puede
# probar que un dominio no firma con DKIM, solo que no lo hace con los
# selectores que uno probo. Reportarlo seria un falso positivo por
# construccion.
_DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "k1",
                   "mail", "dkim", "s1", "s2", "smtp", "mandrill",
                   "zoho", "protonmail", "everlytickey1")

_CT_URL = "https://crt.sh/?q=%25.{domain}&output=json"
_CT_MAX = 80

# Bootstrap RDAP de IANA (RFC 7484): que servidor sirve cada TLD.
# Se cachea por proceso.
_RDAP_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
_RDAP_BOOTSTRAP: Dict[str, str] = {}


# ---------------------------------------------------------------
# Objetivo
# ---------------------------------------------------------------
def domain_of(target: str) -> str:
    """Extrae el dominio de una URL o de un dominio pelado."""
    raw = (target or "").strip().rstrip("/")
    if not raw:
        return ""
    if "://" not in raw:
        raw = "//" + raw
    try:
        host = (urlparse(raw).hostname or "").strip().lower()
    except ValueError:
        return ""
    return host.rstrip(".")


def is_domain_target(target: str) -> bool:
    """True si vale la pena analizarlo como dominio.

    Una IP no tiene zona DNS que auditar y el objetivo local del lab
    tampoco: para ellos este analisis se omite entero, asi que el ciclo
    12 -> 0 -> 12 y las mediciones del laboratorio no cambian.
    """
    host = domain_of(target)
    if not host or "." not in host:
        return False
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        pass
    if target_policy.is_local("http://" + host):
        return False
    return True


# ---------------------------------------------------------------
# Acceso a la red
# ---------------------------------------------------------------
def _leer_clave_y_firma(der: bytes):
    """Tipo y tamano de la clave publica, y algoritmo de firma.

    `getpeercert()` de la stdlib NO expone ninguno de los tres, asi que
    hay que parsear el DER. Se usa `cryptography`, que ya es
    dependencia transitiva de `requests` via `urllib3[secure]`; si no
    estuviera, se devuelve "no medido" en vez de fallar: una ausencia
    de medicion nunca debe convertirse en un hallazgo.

    Devuelve `(tipo, bits, firma)` con "" y None donde no se pudo
    leer.
    """
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import (
            dsa,
            ec,
            ed448,
            ed25519,
            rsa,
        )
    except ImportError:
        return "", None, ""

    try:
        cert = x509.load_der_x509_certificate(der)
    except Exception:
        return "", None, ""

    tipo, bits = "", None
    try:
        pub = cert.public_key()
        if isinstance(pub, rsa.RSAPublicKey):
            tipo, bits = "rsa", pub.key_size
        elif isinstance(pub, dsa.DSAPublicKey):
            tipo, bits = "dsa", pub.key_size
        elif isinstance(pub, ec.EllipticCurvePublicKey):
            # Una curva de 256 bits equivale a RSA de ~3072: el umbral
            # NO es el mismo, y por eso se guarda el tipo.
            tipo, bits = "ec", pub.curve.key_size
        elif isinstance(pub, (ed25519.Ed25519PublicKey,
                              ed448.Ed448PublicKey)):
            # Fuerza fija por definicion; no hay umbral que aplicar.
            tipo, bits = "ed", None
    except Exception:
        pass

    firma = ""
    try:
        alg = cert.signature_algorithm_oid
        firma = getattr(alg, "_name", "") or alg.dotted_string
    except Exception:
        pass
    return tipo, bits, firma


class LiveProbes:
    """Implementacion real de las sondas (DNS, HTTP, TCP, TLS)."""

    def __init__(self, timeout: float = 5.0):
        self.timeout = timeout
        self._local = threading.local()
        self._http = requests.Session()
        self._http.headers.update({
            "User-Agent": "Mozilla/5.0 (CyberSec-CMS-Lab Recon; Educational)",
            "Accept": "*/*",
        })
        self._http.max_redirects = 3

    # -- DNS ------------------------------------------------------
    @property
    def _resolver(self):
        """Un resolver por hilo: se consulta en paralelo."""
        r = getattr(self._local, "resolver", None)
        if r is None:
            r = dns.resolver.Resolver()
            r.timeout = self.timeout
            r.lifetime = self.timeout
            self._local.resolver = r
        return r

    def resolve(self, name: str, rdtype: str = "A") -> domain.DnsAnswer:
        ans = domain.DnsAnswer(name=name, rdtype=rdtype)
        if not _HAS_DNS:
            ans.status = domain.ERROR
            return ans
        try:
            resp = self._resolver.resolve(name, rdtype)
            ans.status = domain.NOERROR
            ans.records = _records_text(resp, rdtype)
        except dns.resolver.NXDOMAIN:
            ans.status = domain.NXDOMAIN
        except dns.resolver.NoAnswer:
            ans.status = domain.NOANSWER
        except dns.resolver.NoNameservers:
            ans.status = domain.SERVFAIL
        except dns.exception.Timeout:
            ans.status = domain.TIMEOUT
        except Exception:
            ans.status = domain.ERROR
        return ans

    def axfr(self, ns: str, zone: str) -> Optional[List[str]]:
        """Intenta una transferencia de zona. None si no se pudo medir."""
        if not _HAS_DNS or not ns:
            return None
        ip = ns
        try:
            ipaddress.ip_address(ns)
        except ValueError:
            a = self.resolve(ns, "A")
            if not a.answered:
                return None
            ip = a.records[0]
        try:
            z = dns.zone.from_xfr(
                dns.query.xfr(ip, zone, timeout=self.timeout,
                              lifetime=self.timeout * 2))
        except Exception:
            # Un AXFR rechazado levanta excepcion: eso es lo normal y
            # significa "no vulnerable", no "no medido".
            return []
        try:
            return [f"{n} {z[n].to_text(n)[:120]}" for n in list(z.nodes)[:40]]
        except Exception:
            return []

    # -- HTTP -----------------------------------------------------
    def fetch(self, url: str):
        try:
            return self._http.get(url, timeout=self.timeout, verify=False,
                                  allow_redirects=True)
        except requests.RequestException:
            return None

    def http_posture(self, host: str) -> Optional[Tuple]:
        """(status, Location, hay_https) del apex. None si no se midio."""
        try:
            r = self._http.get(f"http://{host}/", timeout=self.timeout,
                               allow_redirects=False, verify=False)
        except requests.RequestException:
            return None
        cert = self.tls(host)
        https_ok = None if cert.error and "timed out" in cert.error else (
            not cert.error)
        return (r.status_code, r.headers.get("Location", ""), https_ok)

    # -- RDAP (el WHOIS estructurado) -----------------------------
    def _rdap_bootstrap(self) -> Dict[str, str]:
        """Indice TLD -> servidor RDAP del registro (RFC 7484).

        Lo publica IANA. Se pide una sola vez por proceso: es una tabla
        de 591 servicios que cambia cada pocos dias, no en mitad de una
        auditoria.
        """
        if _RDAP_BOOTSTRAP:
            return _RDAP_BOOTSTRAP
        try:
            r = self._http.get(_RDAP_BOOTSTRAP_URL, timeout=self.timeout)
            datos = r.json()
        except Exception:
            return {}
        for tlds, urls in datos.get("services", []):
            if not urls:
                continue
            for tld in tlds:
                _RDAP_BOOTSTRAP[str(tld).lower()] = str(urls[0]).rstrip("/")
        return _RDAP_BOOTSTRAP

    def rdap(self, dominio: str) -> domain.RdapInfo:
        """Datos de registro del dominio.

        Devuelve siempre un `RdapInfo`: si no hay servidor para ese TLD
        —muchos ccTLD, `.mx` entre ellos, no publican RDAP— vuelve con
        `error` puesto y sin datos, que es distinto de "no tiene
        candado".
        """
        dominio = (dominio or "").strip().lower().rstrip(".")
        tld = dominio.rsplit(".", 1)[-1] if "." in dominio else ""
        servidores = self._rdap_bootstrap()
        base = servidores.get(tld, "")
        if not base:
            return domain.RdapInfo(
                consultado=dominio,
                error=(f"no hay servidor RDAP publicado para .{tld}"
                       if tld else "dominio sin TLD"))
        try:
            r = self._http.get(f"{base}/domain/{dominio}",
                               timeout=self.timeout,
                               headers={"Accept": "application/rdap+json"})
        except requests.RequestException as e:
            return domain.RdapInfo(consultado=dominio, server=base,
                                   error=str(e)[:120])
        if r.status_code == 404:
            return domain.RdapInfo(consultado=dominio, server=base,
                                   error="el registro no conoce el dominio")
        if r.status_code != 200:
            return domain.RdapInfo(consultado=dominio, server=base,
                                   error=f"RDAP respondio {r.status_code}")
        try:
            datos = r.json()
        except ValueError:
            return domain.RdapInfo(consultado=dominio, server=base,
                                   error="respuesta RDAP no es JSON")
        return domain.parse_rdap(dominio, datos, server=base)

    # -- TCP ------------------------------------------------------
    def connect(self, host: str, port: int) -> Optional[bool]:
        try:
            with socket.create_connection((host, port),
                                          timeout=min(3.0, self.timeout)):
                return True
        except (socket.timeout, TimeoutError):
            # Filtrado: no es "cerrado" comprobado, pero tampoco abierto.
            return False
        except OSError:
            return False
        except Exception:
            return None

    # -- TLS ------------------------------------------------------
    def tls(self, host: str, port: int = 443) -> domain.CertInfo:
        info = domain.CertInfo(host=host)
        # 1. Con verificacion: dice si la cadena es de confianza.
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, port),
                                          timeout=self.timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host):
                    info.trusted = True
        except ssl.SSLCertVerificationError as e:
            info.trusted = False
            info.verify_error = str(e)[:160]
        except Exception:
            info.trusted = None

        # 2. Sin verificacion: permite LEER el certificado aunque no
        #    valide, que es justo el caso interesante.
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((host, port),
                                          timeout=self.timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ss:
                    info.protocol = ss.version() or ""
                    cert = ss.getpeercert()
                    # La suite negociada y la clave del certificado
                    # salen de ESTE handshake, el que ya se hacia. No
                    # cuestan una peticion mas.
                    try:
                        suite = ss.cipher()
                        if suite:
                            info.cipher = suite[0] or ""
                            info.cipher_bits = (int(suite[2])
                                                if suite[2] is not None
                                                else None)
                    except Exception:
                        pass
                    try:
                        der = ss.getpeercert(binary_form=True)
                    except Exception:
                        der = None
        except Exception as e:
            info.error = str(e)[:160]
            return info

        if der:
            tipo, bits, firma = _leer_clave_y_firma(der)
            info.key_type, info.key_bits, info.sig_algorithm = (
                tipo, bits, firma)

        if cert:
            info.not_after = cert.get("notAfter", "") or ""
            info.days_left = domain.days_until(info.not_after)
            try:
                subj = dict(x[0] for x in cert.get("subject", []))
                info.subject_cn = subj.get("commonName", "")
                issuer = dict(x[0] for x in cert.get("issuer", []))
                info.issuer = issuer.get("organizationName", "")
            except Exception:
                pass
            info.san = [v for k, v in cert.get("subjectAltName", ())
                        if k.lower() == "dns"]
        info.weak_protocols = self._weak_protocols(host, port)
        return info

    def _weak_protocols(self, host: str, port: int) -> List[str]:
        """Protocolos retirados que el servidor ACEPTA de verdad.

        Solo se reporta un handshake COMPLETADO. Si el OpenSSL local se
        niega a ofrecer TLS 1.0, no se concluye nada: no poder medir no
        es haber comprobado que esta cerrado.
        """
        salida = []
        for nombre, version in (("TLSv1.0", getattr(ssl.TLSVersion,
                                                    "TLSv1", None)),
                                ("TLSv1.1", getattr(ssl.TLSVersion,
                                                    "TLSv1_1", None))):
            if version is None:
                continue
            try:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                ctx.minimum_version = version
                ctx.maximum_version = version
                try:
                    ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
                except ssl.SSLError:
                    pass
                with socket.create_connection((host, port),
                                              timeout=self.timeout) as sock:
                    with ctx.wrap_socket(sock, server_hostname=host) as ss:
                        # Solo cuenta un handshake COMPLETADO en esa
                        # version: "TLSv1" o "TLSv1.1" segun OpenSSL.
                        negociada = (ss.version() or "").upper()
                        if negociada in (nombre.upper(),
                                         nombre.upper().replace(".0", "")):
                            salida.append(nombre)
            except Exception:
                continue
        return salida


def _records_text(resp, rdtype: str) -> List[str]:
    """Normaliza los registros a texto plano.

    Los vacios se descartan: un "null MX" (`0 .`, RFC 7505) declara que
    el dominio NO recibe correo, y contarlo como MX invertiria justo lo
    que se quiere saber.
    """
    out: List[str] = []
    for r in resp:
        try:
            if rdtype.upper() == "TXT":
                out.append(b"".join(getattr(r, "strings", ())).decode(
                    "utf-8", "replace"))
            elif rdtype.upper() == "MX":
                out.append(str(r.exchange).rstrip("."))
            elif rdtype.upper() in ("CNAME", "NS"):
                out.append(r.to_text().strip().rstrip("."))
            elif rdtype.upper() in ("A", "AAAA"):
                out.append(r.address)
            else:
                out.append(r.to_text().strip())
        except Exception:
            out.append(str(r))
    return [x for x in out if x and x.strip()]


# ---------------------------------------------------------------
# Reporte
# ---------------------------------------------------------------
@dataclass
class DomainReport:
    domain: str
    timestamp: str = ""
    resolver_ok: bool = False
    records: Dict[str, List[str]] = field(default_factory=dict)
    calibration: Dict[str, Any] = field(default_factory=dict)
    subdomains: List[Dict[str, Any]] = field(default_factory=list)
    # Nombres que respondieron solo por el comodin. Se guardan aparte,
    # igual que `unconfirmed` en el recon de rutas: no son hallazgos,
    # pero verlos explica por que se descartaron.
    wildcard_hits: List[Dict[str, Any]] = field(default_factory=list)
    email: Dict[str, Any] = field(default_factory=dict)
    # Datos de registro del dominio (RDAP / WHOIS estructurado).
    rdap: Dict[str, Any] = field(default_factory=dict)
    tls: Dict[str, Any] = field(default_factory=dict)
    open_ports: List[int] = field(default_factory=list)
    zone_transfer: List[Dict[str, Any]] = field(default_factory=list)
    findings: List[Dict[str, Any]] = field(default_factory=list)
    verdicts: Dict[str, int] = field(default_factory=dict)
    notes: List[str] = field(default_factory=list)
    duration_ms: int = 0

    def reportable(self) -> List[Dict[str, Any]]:
        """Hallazgos corroborados.

        Es la MISMA regla dura que `recon_verify.reportable`, que aqui
        faltaba: **si la corroboracion corrio, un hallazgo sin veredicto
        no se reporta**. Antes habia dos `True` por omision encadenados
        -el de la propiedad del hallazgo y el `get(..., True)` de aqui-,
        asi que un tipo de hallazgo que se anadiera sin enrutar a su
        procedimiento de verificacion entraba al informe sin que nada lo
        detuviera. Es el agujero que ya dieron MTA-STS y TLS-RPT, una
        capa mas arriba.

        Medido antes de cerrarlo: en las cuatro zonas del arnes, CERO de
        las 36 consultas llegaban sin veredicto, asi que la guarda no la
        ejercia nadie. Una guarda que la medicion no toca es una guarda
        que no sabemos si funciona -- el mismo problema de "un criterio
        sin trampa no esta medido", pero del lado de las guardas.

        Si NO se pidio corroborar (`verify_findings=False`), sale todo:
        ahi no hay veredicto que exigir y vaciar el informe seria peor.
        `rep.verdicts` vacio es justo la senal de que no se corroboro.
        """
        verificado = bool(self.verdicts)
        salida: List[Dict[str, Any]] = []
        for f in self.findings:
            if not verificado:
                salida.append(f)
                continue
            # Se corroboro el resto y a este no le toco: no se afirma.
            if not f.get("verdict"):
                continue
            if f.get("reportable") is True:
                salida.append(f)
        return salida

    def lines(self) -> List[str]:
        """Hallazgos corroborados, en el formato del recon."""
        return [f"[{f['severity']}] {f['target']}: {f['title']}"
                for f in self.reportable()]

    def to_dict(self) -> dict:
        from dataclasses import asdict
        return asdict(self)


# ---------------------------------------------------------------
# Orquestacion
# ---------------------------------------------------------------
def run_domain_recon(target: str, timeout: float = 5.0,
                     deep: bool = True,
                     active: bool = True,
                     ct_logs: bool = True,
                     authorized: bool = False,
                     verify_findings: bool = True,
                     verify_reps: int = 3,
                     progress_cb=None,
                     probes: Optional[object] = None) -> DomainReport:
    """Analiza un dominio y devuelve sus hallazgos ya corroborados.

    `deep` activa la enumeracion de subdominios; `active` las pruebas
    que tocan puertos (AXFR y escaneo). `probes` permite inyectar un
    doble de las sondas para medir sin red.
    """
    zona = domain_of(target)
    if not zona:
        raise ValueError(f"No se pudo extraer un dominio de {target!r}")
    target_policy.check("https://" + zona, authorized=authorized,
                        what="el analisis de dominio")

    t0 = time.time()
    rep = DomainReport(domain=zona,
                       timestamp=datetime.now().isoformat())

    def _say(msg):
        if progress_cb:
            try:
                progress_cb(msg)
            except Exception:
                pass

    if probes is None and not _HAS_DNS:
        rep.notes.append(
            "dnspython no esta instalado: el analisis de dominio se omite. "
            "Instalalo con `pip install dnspython`.")
        return rep
    P = probes if probes is not None else LiveProbes(timeout=timeout)

    hallazgos: List[domain.DomainFinding] = []

    # ---- 1. Inventario DNS ----
    _say(f"resolviendo registros de {zona}...")
    consultas = {"A": zona, "AAAA": zona, "MX": zona, "NS": zona,
                 "TXT": zona, "SOA": zona, "CAA": zona, "DNSKEY": zona,
                 "DMARC": f"_dmarc.{zona}"}
    respuestas: Dict[str, domain.DnsAnswer] = {}
    for clave, nombre in consultas.items():
        rdtype = "TXT" if clave == "DMARC" else clave
        respuestas[clave] = P.resolve(nombre, rdtype)
        rep.records[clave] = list(respuestas[clave].records)

    soa = respuestas["SOA"]
    ns_ans = respuestas["NS"]
    rep.resolver_ok = bool(soa.answered or ns_ans.answered
                           or respuestas["A"].answered)
    if not rep.resolver_ok:
        # Sin una sola respuesta buena no se puede afirmar NADA sobre
        # ausencias: seria describir un resolver caido como un dominio
        # inseguro.
        rep.notes.append(
            "el resolver no contesto por el apex de la zona: no se "
            "evaluan ausencias de registro (SPF, DMARC, CAA, DNSSEC)")

    # ---- 2. Calibracion de comodin ----
    _say("calibrando comodin DNS (nombres aleatorios)...")
    aleatorios = [f"{domain.random_label()}.{zona}" for _ in range(3)]
    cal_ans = [P.resolve(n, "A") for n in aleatorios]
    cal_cnames = []
    for n in aleatorios:
        c = P.resolve(n, "CNAME")
        if c.answered:
            cal_cnames.extend(c.records)
    cal = domain.calibrate_zone(cal_ans, cal_cnames)
    rep.calibration = cal.to_dict()
    if cal.wildcard:
        _say("la zona resuelve nombres inexistentes (comodin): los "
             "subdominios se filtraran por contenido de la respuesta")

    # ---- 3. Correo e higiene DNS ----
    if rep.resolver_ok:
        _say("auditando correo (SPF / DMARC) ...")
        spf = domain.parse_spf(respuestas["TXT"].records)
        dmarc = domain.parse_dmarc(respuestas["DMARC"].records)
        rep.email = {"spf": spf.to_dict(), "dmarc": dmarc.to_dict()}
        tiene_mx = bool(respuestas["MX"].answered)
        hallazgos += domain.email_findings(zona, spf, dmarc, tiene_mx)

        # Transporte del correo. Solo se pregunta si el dominio recibe
        # correo: sin MX no hay entrega que degradar, y preguntar de
        # todos modos gasta dos consultas por nada.
        if tiene_mx:
            mta = P.resolve(f"_mta-sts.{zona}", "TXT")
            rpt = P.resolve(f"_smtp._tls.{zona}", "TXT")
            hallazgos += domain.transport_findings(
                zona, tiene_mx,
                domain.marcador_en_txt(mta, "v=STSv1"),
                domain.marcador_en_txt(rpt, "v=TLSRPTv1"))
        hallazgos += domain.dns_hygiene_findings(
            zona, respuestas["CAA"], respuestas["DNSKEY"])

        selectores = []
        for sel in _DKIM_SELECTORS:
            r = P.resolve(f"{sel}._domainkey.{zona}", "TXT")
            if r.answered and any("v=dkim1" in x.lower() for x in r.records):
                selectores.append(sel)
        rep.email["dkim_selectors"] = selectores
        if not selectores:
            rep.notes.append(
                "no se hallaron selectores DKIM entre los habituales; no "
                "se reporta como ausencia porque un selector propio no es "
                "adivinable")

    # ---- 4. Subdominios ----
    nombres: List[str] = []
    if deep:
        nombres = [f"{w}.{zona}" for w in _SUBDOMAIN_WORDLIST]
        if ct_logs:
            _say("consultando Certificate Transparency (crt.sh)...")
            desde_ct = _ct_names(zona, timeout)
            if desde_ct:
                rep.notes.append(
                    f"{len(desde_ct)} nombres vistos en certificados "
                    f"publicos (crt.sh)")
                nombres += [n for n in desde_ct if n not in nombres]
            else:
                rep.notes.append("crt.sh no devolvio datos (sin red o "
                                 "sin certificados publicados)")

        _say(f"resolviendo {len(nombres)} subdominios candidatos...")
        for v in _resolve_many(P, nombres, cal):
            entrada = v.to_dict()
            if v.state == domain.WILDCARD:
                rep.wildcard_hits.append(entrada)
                continue
            if v.state in (domain.DEAD, domain.UNMEASURED_SUB):
                continue
            rep.subdomains.append(entrada)

        # ---- 4b. Takeover sobre los que tienen CNAME externo ----
        conCname = [s for s in rep.subdomains if s.get("cname")]
        if conCname:
            _say(f"revisando takeover en {len(conCname)} CNAME...")
        for s in conCname:
            cname = s["cname"]
            sign = domain.sign_for_cname(cname)
            if sign is None:
                continue
            destino = P.resolve(cname, "A") if sign.nxdomain else None
            cuerpo = None
            if not sign.nxdomain:
                resp = P.fetch(f"http://{s['name']}/")
                cuerpo = getattr(resp, "text", "") if resp is not None else None
            estado, motivo, sign = domain.takeover_state(cname, destino,
                                                         cuerpo)
            s["takeover"] = estado
            s["takeover_motivo"] = motivo
            hallazgos += domain.takeover_findings(
                s["name"], cname, estado, motivo, sign,
                evidencia=(cuerpo or "")[:220])

    # ---- 4b. Registro del dominio (RDAP) ----
    # Cubre T1596.002 (WHOIS) y T1590.001 (Domain Properties), que el
    # laboratorio no ejercia. Responde dos preguntas que ningun otro
    # modulo responde: cuando caduca y si esta bloqueado.
    _say("consultando el registro del dominio (RDAP)...")
    registro = P.rdap(zona) if hasattr(P, "rdap") else None
    if registro is not None:
        rep.rdap = registro.to_dict()
        if registro.medido:
            hallazgos += domain.rdap_findings(zona, registro)
        else:
            motivo = (registro.error
                      or "el servidor contesto sobre otro dominio")
            rep.notes.append(f"registro del dominio no comprobado: {motivo}")

    # ---- 5. TLS ----
    _say("revisando el certificado...")
    cert = P.tls(zona)
    rep.tls = cert.to_dict()
    hallazgos += domain.tls_findings(zona, cert)
    hallazgos += domain.tls_crypto_findings(zona, cert)

    # ---- 6. Postura HTTP/HTTPS ----
    postura = P.http_posture(zona)
    if postura is not None:
        status, location, https_ok = postura
        hallazgos += domain.https_findings(zona, status, location, https_ok)
    else:
        rep.notes.append("el puerto 80 no respondio: no se evalua la "
                         "redireccion a HTTPS")

    # ---- 7. Transferencia de zona ----
    if active and ns_ans.answered:
        _say("probando transferencia de zona (AXFR)...")
        for ns in ns_ans.records[:4]:
            registros = P.axfr(ns, zona)
            if registros is None:
                rep.notes.append(f"no se pudo probar AXFR contra {ns}")
                continue
            rep.zone_transfer.append({"ns": ns, "registros": len(registros)})
            hallazgos += domain.axfr_findings(zona, ns, registros)

    # ---- 8. Puertos ----
    if active and respuestas["A"].answered:
        ip = respuestas["A"].records[0]
        _say(f"comprobando puertos de riesgo en {ip}...")
        control = P.connect(ip, 49213)
        abiertos = []
        with ThreadPoolExecutor(max_workers=10) as pool:
            futuros = {port: pool.submit(P.connect, ip, port)
                       for port in domain.risky_ports()}
        for port, fut in futuros.items():
            try:
                if fut.result():
                    abiertos.append(port)
            except Exception:
                pass
        rep.open_ports = sorted(abiertos)
        if control:
            rep.notes.append(
                "un puerto alto aleatorio tambien acepta conexiones: hay "
                "un filtro que responde a todo y el escaneo de puertos no "
                "es concluyente")
        hallazgos += domain.port_findings(zona, abiertos,
                                          control_abierto=bool(control))

    # ---- 9. Corroboracion ----
    hallazgos = domain.sort_findings(hallazgos)
    if verify_findings and hallazgos:
        _say(f"corroborando {len(hallazgos)} hallazgo(s) de dominio...")
        probes_v = domain_verify.DomainProbes(
            zone=zona,
            resolve=P.resolve,
            fetch=getattr(P, "fetch", None),
            axfr=getattr(P, "axfr", None),
            connect=getattr(P, "connect", None),
            rdap=getattr(P, "rdap", None),
            tls=getattr(P, "tls", None),
            http_posture=getattr(P, "http_posture", None),
            calibration=cal)
        rep.verdicts = domain_verify.verify_findings(
            hallazgos, probes_v, reps=verify_reps, progress=_say)

    rep.findings = [f.to_dict() for f in hallazgos]
    rep.duration_ms = int((time.time() - t0) * 1000)
    _say("analisis de dominio completo.")
    return rep


def _resolve_many(P, nombres: Sequence[str],
                  cal: domain.DnsCalibration,
                  workers: int = 12) -> List[domain.SubdomainVerdict]:
    """Resuelve una lista de nombres y los clasifica contra el comodin."""

    def _uno(nombre):
        a = P.resolve(nombre, "A")
        c = P.resolve(nombre, "CNAME")
        cname = c.records[0] if c.answered else ""
        return domain.subdomain_verdict(nombre, a, cal, cname=cname)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(_uno, nombres))


def _ct_names(zona: str, timeout: float) -> List[str]:
    """Nombres del dominio vistos en Certificate Transparency.

    Es la fuente pasiva clasica (la que usan subfinder y amass): los
    certificados emitidos son publicos, asi que revelan subdominios sin
    tocar el objetivo. Si crt.sh no responde, se sigue sin ella.
    """
    try:
        r = requests.get(_CT_URL.format(domain=zona),
                         timeout=max(8.0, timeout * 2),
                         headers={"User-Agent": "CyberSec-CMS-Lab Recon"})
        if r.status_code != 200:
            return []
        datos = r.json()
    except (requests.RequestException, json.JSONDecodeError, ValueError):
        return []
    vistos = set()
    for fila in datos if isinstance(datos, list) else []:
        for campo in ("name_value", "common_name"):
            valor = str(fila.get(campo, "") or "")
            for nombre in valor.split("\n"):
                nombre = nombre.strip().lower().lstrip("*.").rstrip(".")
                if nombre.endswith("." + zona) and "*" not in nombre:
                    vistos.add(nombre)
    return sorted(vistos)[:_CT_MAX]


# CLI rapido
if __name__ == "__main__":                            # pragma: no cover
    import sys

    args = [a for a in sys.argv[1:] if not a.startswith("-")]
    if not args:
        print("uso: python -m attacks.domain_recon <dominio> --authorized")
        raise SystemExit(2)
    rep = run_domain_recon(
        args[0], authorized="--authorized" in sys.argv[1:],
        active="--passive" not in sys.argv[1:],
        progress_cb=lambda m: print(f"[dominio] {m}"))
    print(json.dumps({
        "dominio": rep.domain,
        "comodin": rep.calibration.get("wildcard"),
        "subdominios": [s["name"] for s in rep.subdomains],
        "puertos": rep.open_ports,
        "veredictos": rep.verdicts,
        "hallazgos": rep.lines(),
        "notas": rep.notes,
    }, indent=2, ensure_ascii=False))
