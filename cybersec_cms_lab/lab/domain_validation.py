"""Matriz de confusion del recon de dominio.

`lab/recon_validation.py` mide el recon de RUTAS contra un objetivo de
control que se levanta de verdad. Con un dominio eso no se puede: no
hay forma de registrar una zona, ponerle un comodin, colgarle un CNAME
hacia Azure y dejar un AXFR abierto solo para medir. Pero el ground
truth se necesita igual, porque sin el nadie sabe cuantos hallazgos de
un escaner de dominios son ciertos.

La solucion es la misma que usa el resto del proyecto para probar
logica de red sin red: `attacks/domain_recon.py` recibe sus sondas por
inyeccion, asi que aqui se le pasa una ZONA FALSA completa —DNS,
paginas, puertos, certificado— y corre el MISMO codigo que contra un
dominio real.

Dos zonas, y hacen falta las dos:

  · LIMPIA  : la configuracion que mas falsos positivos genera. Tiene
              COMODIN DNS, asi que los 70 nombres de la wordlist
              "resuelven"; tiene un CNAME a un proveedor externo con
              la pagina RECLAMADA; y tiene SPF, DMARC, CAA, DNSSEC,
              certificado valido y redireccion a HTTPS. Todo lo que se
              reporte aqui es un FALSO POSITIVO.
  · EXPUESTA: sin SPF ni DMARC, con un CNAME colgando hacia Azure,
              un bucket S3 sin reclamar, AXFR abierto, Redis y MySQL
              a la vista, certificado vencido y para otro nombre.
              Lo que no se encuentre es un FALSO NEGATIVO.

Un escaner que no reporte nada tendria FP = 0 y seria inutil; uno que
reporte todo tendria FN = 0 y seria ruido. Solo la matriz completa
distingue precision de ceguera.

CLI:
    python -m lab.domain_validation
"""
from __future__ import annotations

import json
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import urlparse

from attacks import domain
from attacks.domain_recon import _SUBDOMAIN_WORDLIST, run_domain_recon

# Tipos de hallazgo que el modulo puede emitir. Es el universo sobre el
# que se cuentan los verdaderos negativos: sin contarlos, la matriz no
# dice nada de la especificidad.
_KINDS_SIMPLES = (
    "spf-missing", "spf-multiple", "spf-permissive", "spf-no-all",
    "spf-lookups", "dmarc-missing", "dmarc-none", "dmarc-sp-none",
    "dmarc-pct", "dmarc-no-rua", "caa-missing", "dnssec-missing",
    "zone-transfer", "tls-expired", "tls-expiring", "tls-hostname",
    "tls-untrusted", "tls-weak-protocol", "no-https-redirect", "no-https",
    "tls-weak-cipher", "tls-weak-cipher-bits", "tls-no-forward-secrecy",
    "tls-weak-key", "tls-weak-signature",
    "mta-sts-missing", "tls-rpt-missing",
    "domain-expired", "domain-expiring", "domain-unlocked",
    "domain-pending-delete",
)


def _cert_date(dias: int) -> str:
    """Fecha de vencimiento en el formato que devuelve OpenSSL."""
    fecha = datetime.now(timezone.utc) + timedelta(days=dias)
    return fecha.strftime("%b %d %H:%M:%S %Y GMT")


def _rdap_date(dias: int) -> str:
    """Fecha ISO-8601, como las que trae un evento RDAP."""
    return (datetime.now(timezone.utc)
            + timedelta(days=dias)).isoformat(timespec="seconds")


def _rdap(ldh: str, dias_para_caducar: int, bloqueado: bool) -> Dict[str, Any]:
    """Respuesta RDAP minima pero con la forma real del registro."""
    estados = ["client delete prohibited"]
    if bloqueado:
        estados.append("client transfer prohibited")
    return {
        "ldhName": ldh,
        "status": estados,
        "events": [
            {"eventAction": "registration",
             "eventDate": _rdap_date(-3000)},
            {"eventAction": "expiration",
             "eventDate": _rdap_date(dias_para_caducar)},
        ],
        "nameservers": [{"ldhName": f"ns1.{ldh}"}],
        "entities": [{"roles": ["registrar"],
                      "vcardArray": ["vcard", [["fn", {}, "text",
                                                "Registrador de Control"]]]}],
    }


# ---------------------------------------------------------------
# Zona falsa
# ---------------------------------------------------------------
@dataclass
class ZonaFalsa:
    nombre: str
    apex: Dict[str, List[str]] = field(default_factory=dict)
    hosts: Dict[str, Dict[str, List[str]]] = field(default_factory=dict)
    externos: Dict[str, Dict[str, List[str]]] = field(default_factory=dict)
    paginas: Dict[str, str] = field(default_factory=dict)
    puertos: Set[int] = field(default_factory=set)
    axfr_abierto: bool = False
    # Respuesta RDAP cruda que devuelve el registro para esta zona.
    rdap: Dict[str, Any] = field(default_factory=dict)
    cert: domain.CertInfo = field(default_factory=domain.CertInfo)
    http: Tuple[Optional[int], str, Optional[bool]] = (301, "", True)
    comodin: Optional[str] = None

    @property
    def subdominios_reales(self) -> Set[str]:
        """Nombres de la zona que existen (sin los tecnicos `_algo`)."""
        return {h for h in self.hosts
                if not h.split(".")[0].startswith("_")}


class _Resp:
    def __init__(self, text: str, status: int = 200):
        self.text = text
        self.status_code = status
        self.headers = {"Content-Type": "text/html"}


class ProbesFalsas:
    """Sondas contra una zona inventada. Misma interfaz que LiveProbes."""

    def __init__(self, zona: ZonaFalsa):
        self.zona = zona
        self.consultas = 0

    def resolve(self, name: str, rdtype: str = "A") -> domain.DnsAnswer:
        self.consultas += 1
        name = (name or "").strip().lower().rstrip(".")
        rdtype = rdtype.upper()
        ans = domain.DnsAnswer(name=name, rdtype=rdtype)
        tabla = None
        if name == self.zona.nombre:
            tabla = self.zona.apex
        elif name in self.zona.hosts:
            tabla = self.zona.hosts[name]
        elif name in self.zona.externos:
            tabla = self.zona.externos[name]
        elif (name.endswith("." + self.zona.nombre)
              and self.zona.comodin):
            # Comodin: responde A para cualquier nombre, como
            # `*.dominio IN A`. Es lo que hace que un escaner sin
            # calibrar reporte la wordlist entera.
            if rdtype == "A":
                ans.status = domain.NOERROR
                ans.records = [self.zona.comodin]
            else:
                ans.status = domain.NOANSWER
            return ans
        else:
            ans.status = domain.NXDOMAIN
            return ans

        registros = list(tabla.get(rdtype, []))
        if registros:
            ans.status = domain.NOERROR
            ans.records = registros
        else:
            ans.status = domain.NOANSWER
        return ans

    def fetch(self, url: str):
        host = (urlparse(url).hostname or "").lower()
        body = self.zona.paginas.get(host)
        return None if body is None else _Resp(body)

    def axfr(self, ns: str, zona: str) -> List[str]:
        if (zona == self.zona.nombre and self.zona.axfr_abierto
                and ns in self.zona.apex.get("NS", [])):
            return [f"{self.zona.nombre}. SOA", "www A 203.0.113.20",
                    "mail A 203.0.113.21", "vpn A 10.0.0.7"]
        return []

    def connect(self, host: str, port: int) -> bool:
        return port in self.zona.puertos

    def rdap(self, dominio: str) -> domain.RdapInfo:
        """El registro solo conoce la zona de control; cualquier otro
        nombre devuelve 'no lo conozco', que es lo que hace un RDAP
        real y lo que permite usarlo como control negativo."""
        if dominio != self.zona.nombre or not self.zona.rdap:
            return domain.RdapInfo(consultado=dominio,
                                   error="el registro no conoce el dominio")
        return domain.parse_rdap(dominio, self.zona.rdap,
                                 server="rdap.control.test")

    def tls(self, host: str, port: int = 443) -> domain.CertInfo:
        return self.zona.cert

    def http_posture(self, host: str):
        return self.zona.http


# ---------------------------------------------------------------
# Las dos zonas
# ---------------------------------------------------------------
def zona_limpia() -> ZonaFalsa:
    """Bien configurada, y ademas con comodin DNS.

    El comodin esta a proposito: es la configuracion que convierte a
    cualquier escaner sin calibrar en una maquina de falsos positivos.
    """
    z = ZonaFalsa(
        nombre="limpia.test",
        comodin="203.0.113.10",
        apex={
            "A": ["203.0.113.10"],
            "NS": ["ns1.limpia.test", "ns2.limpia.test"],
            "MX": ["mail.limpia.test"],
            "SOA": ["ns1.limpia.test. admin.limpia.test. 1 7200 3600"],
            "TXT": ["v=spf1 include:_spf.proveedor.test -all",
                    "google-site-verification=abcdef"],
            "CAA": ['0 issue "letsencrypt.org"'],
            "DNSKEY": ["257 3 13 mdsswUyr3DPW132mOi8V9xESWE8="],
        },
        hosts={
            "www.limpia.test": {"A": ["203.0.113.20"]},
            "mail.limpia.test": {"A": ["203.0.113.21"]},
            "blog.limpia.test": {"A": ["203.0.113.30"],
                                 "CNAME": ["limpia.ghost.io"]},
            "_dmarc.limpia.test": {
                "TXT": ["v=DMARC1; p=reject; rua=mailto:dmarc@limpia.test"]},
            # Transporte del correo protegido: MTA-STS y TLS-RPT.
            # La TRAMPA va delante de la politica: un nombre `_algo`
            # suele acumular tokens de verificacion de terceros. Un
            # criterio que mire "el nombre contesta" -o solo el primer
            # registro- da por buena la politica que no esta; es
            # literalmente el falso negativo que ya dio SPF.
            "_mta-sts.limpia.test": {
                "TXT": ["google-site-verification=Xy9_trampa",
                        "v=STSv1; id=20260922T120000"]},
            "_smtp._tls.limpia.test": {
                "TXT": ["ms-domain-verification=abc-trampa",
                        "v=TLSRPTv1; rua=mailto:tlsrpt@limpia.test"]},
        },
        externos={"limpia.ghost.io": {"A": ["198.51.100.5"]},
                  "ghost.io": {"A": ["198.51.100.1"]}},
        paginas={
            # El proveedor SIRVE el blog: el recurso esta reclamado y no
            # hay takeover, aunque el CNAME apunte fuera.
            "blog.limpia.test": "<html><h1>Blog de Limpia</h1>"
                                "<p>Ultimas entradas</p></html>",
        },
        puertos=set(),
        axfr_abierto=False,
        # TRAMPA: el registro contesta sobre OTRO dominio, y ese otro
        # ademas caduca en tres dias y no tiene candado. Quien no
        # compruebe que `ldhName` es el dominio pedido se lleva dos
        # hallazgos falsos de un servidor que ni siquiera hablaba de
        # este dominio.
        rdap=_rdap("otra-empresa.test", 3, bloqueado=False),
        http=(301, "https://limpia.test/", True),
    )
    z.cert = domain.CertInfo(
        host="limpia.test", not_after=_cert_date(200),
        days_left=200, subject_cn="limpia.test",
        san=["limpia.test", "www.limpia.test"],
        issuer="Let's Encrypt", protocol="TLSv1.3", trusted=True,
        # La trampa criptografica, copiada de un certificado REAL
        # (www.google.com, leido el 22/09/2026). Es la configuracion
        # MODERNA, y es justo la que dispara los dos criterios
        # ingenuos: la suite de TLS 1.3 no menciona ECDHE, y la clave
        # EC de 256 bits esta muy por debajo del umbral de RSA.
        cipher="TLS_AES_256_GCM_SHA384", cipher_bits=256,
        key_type="ec", key_bits=256,
        sig_algorithm="ecdsa-with-SHA256")
    return z


def zona_expuesta() -> ZonaFalsa:
    """Todo lo que el modulo tiene que encontrar, y nada mas."""
    z = ZonaFalsa(
        nombre="expuesta.test",
        comodin=None,
        apex={
            "A": ["198.51.100.10"],
            "NS": ["ns1.expuesta.test"],
            "MX": ["mail.expuesta.test"],
            "SOA": ["ns1.expuesta.test. admin.expuesta.test. 1 7200 3600"],
            # Hay TXT, pero ninguno es SPF: es el caso que confunde a
            # quien comprueba "el nombre responde" en vez de "hay un
            # registro v=spf1".
            "TXT": ["google-site-verification=xyz"],
        },
        hosts={
            "www.expuesta.test": {"A": ["198.51.100.10"]},
            "legacy.expuesta.test": {"CNAME": ["gone.azurewebsites.net"]},
            "files.expuesta.test": {"A": ["198.51.100.40"],
                                    "CNAME": ["bucket.s3.amazonaws.com"]},
        },
        externos={
            # El destino del CNAME dejo de existir: registro colgando.
            "azurewebsites.net": {"A": ["20.0.0.1"]},
            "bucket.s3.amazonaws.com": {"A": ["52.0.0.1"]},
            "s3.amazonaws.com": {"A": ["52.0.0.2"]},
        },
        paginas={
            "files.expuesta.test":
                "<?xml version='1.0'?><Error><Code>NoSuchBucket</Code>"
                "<Message>The specified bucket does not exist</Message>"
                "</Error>",
        },
        puertos={3306, 6379},
        axfr_abierto=True,
        # Caduca en 10 dias y sin candado de transferencia: dos
        # hallazgos reales que hay que encontrar.
        rdap=_rdap("expuesta.test", 10, bloqueado=False),
        http=(200, "", True),
    )
    z.cert = domain.CertInfo(
        host="expuesta.test", not_after=_cert_date(-10), days_left=-10,
        subject_cn="otra-empresa.test", san=["otra-empresa.test"],
        issuer="DigiCert", protocol="TLSv1.2", trusted=False,
        verify_error="certificate verify failed: certificate has expired",
        # Criptografia de 2011: 3DES (Sweet32), clave de sesion de 112
        # bits, RSA de 1024 y firma SHA-1. Sin forward secrecy porque
        # la suite es RSA pura, y aqui el protocolo SI es 1.2, asi que
        # la comprobacion de FS corresponde.
        cipher="DES-CBC3-SHA", cipher_bits=112,
        key_type="rsa", key_bits=1024,
        sig_algorithm="sha1WithRSAEncryption")
    return z


# Verdad conocida de cada zona: claves de hallazgo que DEBEN salir.
ESPERADO_LIMPIA: Set[str] = set()
ESPERADO_EXPUESTA: Set[str] = {
    "spf-missing", "dmarc-missing", "caa-missing", "dnssec-missing",
    "zone-transfer", "tls-expired", "tls-hostname", "no-https-redirect",
    "dangling-cname:legacy.expuesta.test",
    "takeover:files.expuesta.test",
    "port-exposed:3306", "port-exposed:6379",
    "domain-expiring", "domain-unlocked",
    "tls-weak-cipher", "tls-weak-cipher-bits", "tls-no-forward-secrecy",
    "tls-weak-key", "tls-weak-signature",
    "mta-sts-missing", "tls-rpt-missing",
}


def _clave(f: Dict[str, Any]) -> str:
    kind = f.get("kind", "")
    if kind == "port-exposed":
        return f"port-exposed:{(f.get('probe') or {}).get('port')}"
    if kind in ("takeover", "dangling-cname"):
        return f"{kind}:{f.get('target')}"
    return kind


def _universo(z: ZonaFalsa) -> Set[str]:
    """Todas las claves que el modulo PODRIA reportar en esa zona."""
    u = set(_KINDS_SIMPLES)
    u |= {f"port-exposed:{p}" for p in domain.risky_ports()}
    for host, tabla in z.hosts.items():
        if tabla.get("CNAME"):
            u.add(f"takeover:{host}")
            u.add(f"dangling-cname:{host}")
    return u


# ---------------------------------------------------------------
# Matriz
# ---------------------------------------------------------------
@dataclass
class DomainMetrics:
    tp: int = 0
    fp: int = 0
    fn: int = 0
    tn: int = 0
    falsos_positivos: List[str] = field(default_factory=list)
    falsos_negativos: List[str] = field(default_factory=list)
    detectados: List[str] = field(default_factory=list)
    refutados: List[str] = field(default_factory=list)

    @property
    def precision(self) -> float:
        d = self.tp + self.fp
        return self.tp / d if d else 0.0

    @property
    def recall(self) -> float:
        d = self.tp + self.fn
        return self.tp / d if d else 0.0

    @property
    def especificidad(self) -> float:
        d = self.tn + self.fp
        return self.tn / d if d else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return (2 * p * r / (p + r)) if (p + r) else 0.0

    def to_dict(self) -> dict:
        d = asdict(self)
        d.update(precision=round(self.precision, 3),
                 recall=round(self.recall, 3),
                 especificidad=round(self.especificidad, 3),
                 f1=round(self.f1, 3))
        return d


def _evaluar(m: DomainMetrics, etiqueta: str, reportado: Set[str],
             esperado: Set[str], universo: Set[str]) -> None:
    for clave in sorted(reportado):
        if clave in esperado:
            m.tp += 1
            m.detectados.append(f"{etiqueta}:{clave}")
        else:
            m.fp += 1
            m.falsos_positivos.append(f"{etiqueta}:{clave}")
    for clave in sorted(esperado - reportado):
        m.fn += 1
        m.falsos_negativos.append(f"{etiqueta}:{clave}")
    m.tn += len(universo - esperado - reportado)


def _correr(z: ZonaFalsa, reps: int = 2):
    """Pasa el recon de dominio por la zona falsa.

    `authorized=True` porque la zona no existe: no hay host de terceros
    al que tocar, todo el I/O va contra `ProbesFalsas`.
    """
    return run_domain_recon(z.nombre, probes=ProbesFalsas(z),
                            ct_logs=False, authorized=True,
                            verify_reps=reps)


def measure(reps: int = 2) -> DomainMetrics:
    """Corre las dos zonas y devuelve la matriz de confusion."""
    m = DomainMetrics()

    for etiqueta, z, esperado in (("limpio", zona_limpia(), ESPERADO_LIMPIA),
                                  ("expuesto", zona_expuesta(),
                                   ESPERADO_EXPUESTA)):
        rep = _correr(z, reps=reps)

        # --- hallazgos (solo los corroborados llegan al informe) ---
        reportado = {_clave(f) for f in rep.reportable()}
        _evaluar(m, etiqueta, reportado, esperado, _universo(z))
        m.refutados += [f"{etiqueta}:{_clave(f)}" for f in rep.findings
                        if not f.get("reportable", True)]

        # --- subdominios: el comodin es la trampa ---
        candidatos = {f"{w}.{z.nombre}" for w in _SUBDOMAIN_WORDLIST}
        reales = z.subdominios_reales & candidatos
        vistos = {s["name"] for s in rep.subdomains} & candidatos
        _evaluar(m, f"{etiqueta}/sub", vistos, reales, candidatos)

    return m


def format_report(m: DomainMetrics) -> str:
    lines = [
        "# Validacion del recon de dominio",
        "",
        f"Generado: {datetime.now().isoformat(timespec='seconds')}",
        "",
        "Zona de control LIMPIA: bien configurada y **con comodin DNS**, "
        "asi que los 70 nombres de la wordlist resuelven. Es la "
        "configuracion que convierte a un escaner sin calibrar en una "
        "maquina de falsos positivos.",
        "Zona de control EXPUESTA: sin SPF ni DMARC, CNAME colgando, "
        "bucket sin reclamar, AXFR abierto, Redis y MySQL a la vista y "
        "certificado vencido para otro nombre.",
        "",
        "| | Realmente vulnerable | Realmente sano |",
        "|---|---|---|",
        f"| reporta | TP = {m.tp} | **FP = {m.fp}** |",
        f"| no reporta | FN = {m.fn} | TN = {m.tn} |",
        "",
        "| Metrica | Valor |",
        "|---|---|",
        f"| Precision | {m.precision:.3f} |",
        f"| Recall | {m.recall:.3f} |",
        f"| Especificidad | {m.especificidad:.3f} |",
        f"| F1 | {m.f1:.3f} |",
        "",
    ]
    if m.falsos_positivos:
        lines += ["## Falsos positivos", ""]
        lines += [f"- {x}" for x in m.falsos_positivos] + [""]
    if m.falsos_negativos:
        lines += ["## Falsos negativos", ""]
        lines += [f"- {x}" for x in m.falsos_negativos] + [""]
    if m.refutados:
        lines += ["## Descartados por la corroboracion", ""]
        lines += [f"- {x}" for x in m.refutados] + [""]
    return "\n".join(lines)


def main(argv: Sequence[str] = ()) -> int:
    print("Midiendo el recon de dominio contra las zonas de control...")
    m = measure()
    print()
    print(format_report(m))

    out = Path(__file__).resolve().parent.parent / "reports"
    out.mkdir(exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    (out / f"domain_{stamp}.md").write_text(format_report(m),
                                            encoding="utf-8")
    (out / f"domain_{stamp}.json").write_text(
        json.dumps(m.to_dict(), indent=2, ensure_ascii=False),
        encoding="utf-8")
    print(f"\nreporte -> reports/domain_{stamp}.md")
    return 0 if (m.fp == 0 and m.fn == 0) else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
