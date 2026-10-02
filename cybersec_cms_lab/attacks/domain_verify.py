"""Corroboracion de los hallazgos de dominio.

Un hallazgo de dominio es, casi siempre, una afirmacion sobre algo que
NO esta: no hay SPF, el CNAME no resuelve, el puerto no esta filtrado.
Las afirmaciones negativas son justo las que un fallo de medicion
convierte en falso positivo: si el resolver se cae, el informe dice que
el dominio no tiene SPF, ni DMARC, ni CAA, y las tres son mentira.

Por eso cada tipo de hallazgo tiene aqui su CONTROL NEGATIVO propio,
que es la pregunta "¿este mismo criterio dispara donde no deberia?":

  · ausencia de registro  -> se pregunta por el apex de la zona, que
    tiene que existir. Si el criterio tambien lo da por ausente, no
    esta midiendo el registro: esta midiendo un resolver roto.
  · takeover por huella   -> se pide un hermano ALEATORIO de la misma
    zona. Si la huella del proveedor aparece tambien ahi, no es de
    este nombre: la zona entera apunta al proveedor.
  · CNAME colgando        -> se resuelve el apex del proveedor, que
    tiene que existir. Si tampoco resuelve, el NXDOMAIN no dice nada.
  · transferencia de zona -> se pide al MISMO servidor la zona de un
    dominio inventado. Si tambien la entrega, responde cualquier cosa.
  · puerto abierto        -> se conecta a un puerto alto aleatorio. Si
    tambien "abre", hay un firewall que acepta todo y el escaneo
    entero es ruido.

Donde no existe un control util —el certificado caduca o no caduca— se
mide solo reproducibilidad y el veredicto deja constancia de que la
prueba fue parcial, en vez de fingir que fue completa. Es la misma
decision que en `recon_verify.verify_leak`.

El criterio NO se reimplementa aqui: la comprobacion vuelve a llamar a
las funciones de `attacks/domain.py`. Duplicar un criterio ya endurecido
fue exactamente como el fuzzer se quedo con la version vieja del de
command injection (ver CLAUDE.md).
"""
from __future__ import annotations

import random
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from attacks import domain, verify

# Rango efimero: un puerto de aqui casi nunca tiene un servicio
# escuchando, asi que sirve de control para el escaneo.
_CONTROL_PORT_RANGE = (49152, 65535)


@dataclass
class DomainProbes:
    """Acceso a la red que necesita la corroboracion.

    Se inyecta para que toda la logica se pruebe sin red. `resolve` es
    obligatorio; el resto puede faltar y entonces ese tipo de hallazgo
    queda INCONCLUSIVE (no medido), nunca refutado por omision.
    """

    zone: str
    resolve: Callable[[str, str], domain.DnsAnswer]
    fetch: Optional[Callable[[str], object]] = None
    axfr: Optional[Callable[[str, str], List[str]]] = None
    connect: Optional[Callable[[str, int], Optional[bool]]] = None
    rdap: Optional[Callable[[str], object]] = None
    tls: Optional[Callable[[str], domain.CertInfo]] = None
    http_posture: Optional[Callable[[str], Tuple]] = None
    calibration: domain.DnsCalibration = field(
        default_factory=domain.DnsCalibration)


def _measure(probe: Callable[[], Optional[bool]],
             reps: int) -> Tuple[int, int, int]:
    """Lanza `probe` reps veces. Devuelve (hits, intentos, errores)."""
    hits = intentos = errores = 0
    for _ in range(max(1, reps)):
        got = probe()
        if got is None:
            errores += 1
            continue
        intentos += 1
        if got:
            hits += 1
    return hits, intentos, errores


def _judge(payload, control, reps: int) -> verify.Verdict:
    """Mide payload y control y emite el veredicto.

    El control se mide siempre que se pueda: `verify.judge` lo evalua
    ANTES que la reproducibilidad, porque un criterio que dispara
    tambien donde no debe no mide lo que dice medir.
    """
    p_hits, p_att, p_err = _measure(payload, reps)
    if control is None:
        return verify.judge(p_hits, p_att, 0, 0, errors=p_err)
    c_hits, c_att, c_err = _measure(control, reps)
    return verify.judge(p_hits, p_att, c_hits, c_att, errors=p_err + c_err)


# ---------------------------------------------------------------
# Ausencia de registros DNS
# ---------------------------------------------------------------
def verify_absence(probes: DomainProbes, qname: str, rdtype: str,
                   reps: int = 3) -> verify.Verdict:
    """Corrobora que un registro NO existe.

    Control: el apex de la zona por SOA. Un dominio registrado siempre
    tiene SOA; si el criterio de ausencia tambien dispara ahi, lo que
    esta midiendo es el resolver, no la zona.
    """
    def payload():
        r = probes.resolve(qname, rdtype)
        if r is None or r.unmeasured:
            return None
        return r.absent

    def control():
        r = probes.resolve(probes.zone, "SOA")
        if r is None or r.unmeasured:
            return None
        return r.absent

    return _judge(payload, control, reps)


def verify_recheck(check: Callable[[], Optional[bool]],
                   reps: int = 3) -> verify.Verdict:
    """Corrobora un hallazgo que solo admite reproducibilidad.

    Vale para lo que se lee de un registro presente (SPF con '+all',
    DMARC en p=none) y para el estado del certificado: no existe un
    "valor benigno de la misma forma" con el que contrastar. El
    veredicto lo hace constar.
    """
    return _judge(check, None, reps)


# ---------------------------------------------------------------
# Subdominios
# ---------------------------------------------------------------
def verify_subdomain(probes: DomainProbes, name: str,
                     reps: int = 3) -> verify.Verdict:
    """Corrobora que un subdominio existe de verdad.

    Control: un hermano ALEATORIO de la misma zona. Si tambien "existe",
    la zona resuelve cualquier cosa y el hallazgo es del comodin.
    """
    cal = probes.calibration

    def _vivo(nombre):
        a = probes.resolve(nombre, "A")
        if a is None or a.unmeasured:
            return None
        c = probes.resolve(nombre, "CNAME")
        cname = c.records[0] if (c is not None and c.answered) else ""
        return domain.subdomain_verdict(nombre, a, cal, cname=cname).alive

    hermano = f"{domain.random_label()}.{probes.zone}"
    return _judge(lambda: _vivo(name), lambda: _vivo(hermano), reps)


# ---------------------------------------------------------------
# Takeover
# ---------------------------------------------------------------
def verify_takeover(probes: DomainProbes, name: str, cname: str,
                    reps: int = 3) -> verify.Verdict:
    """Corrobora una huella de recurso no reclamado.

    Control: el mismo criterio sobre un hermano aleatorio de la zona.
    Ahi un fallo de resolucion NO es un error de medicion sino la
    respuesta que se buscaba —"un nombre cualquiera no produce esta
    huella"—, asi que cuenta como control que no dispara.
    """
    if probes.fetch is None:
        return verify.judge(0, 0, 0, 0)

    def _huella(nombre, tolerante):
        resp = probes.fetch(f"http://{nombre}/")
        if resp is None:
            return False if tolerante else None
        body = getattr(resp, "text", "") or ""
        estado, _, _ = domain.takeover_state(cname, None, body)
        return estado == domain.TAKEOVER

    hermano = f"{domain.random_label()}.{probes.zone}"
    return _judge(lambda: _huella(name, False),
                  lambda: _huella(hermano, True), reps)


def verify_dangling(probes: DomainProbes, cname: str,
                    reps: int = 3) -> verify.Verdict:
    """Corrobora que el destino de un CNAME ya no existe.

    Control: el apex del proveedor (`azurewebsites.net`,
    `elasticbeanstalk.com`...). Existe siempre; si el criterio lo da
    por inexistente, el NXDOMAIN del destino no prueba nada.
    """
    apex = domain.provider_apex(cname)

    def _no_existe(nombre):
        r = probes.resolve(nombre, "A")
        if r is None or r.unmeasured:
            return None
        return r.absent

    control = (lambda: _no_existe(apex)) if apex else None
    return _judge(lambda: _no_existe(cname), control, reps)


# ---------------------------------------------------------------
# Transferencia de zona y puertos
# ---------------------------------------------------------------
def verify_axfr(probes: DomainProbes, ns: str,
                reps: int = 2) -> verify.Verdict:
    """Corrobora una transferencia de zona abierta.

    Control: la zona de un dominio `.invalid` (RFC 2606, reservado: no
    puede existir). Si el servidor tambien la entrega, responde
    cualquier cosa.
    """
    if probes.axfr is None:
        return verify.judge(0, 0, 0, 0)

    def _transfiere(zona):
        try:
            registros = probes.axfr(ns, zona)
        except Exception:
            return None
        if registros is None:
            return None
        return bool(registros)

    inventada = f"{domain.random_label()}.invalid"
    return _judge(lambda: _transfiere(probes.zone),
                  lambda: _transfiere(inventada), reps)


def verify_port(probes: DomainProbes, host: str, port: int,
                reps: int = 3) -> verify.Verdict:
    """Corrobora que un puerto esta realmente abierto.

    Control: un puerto alto aleatorio. Si tambien abre, delante hay
    algo que acepta cualquier conexion y ningun puerto significa nada.
    """
    if probes.connect is None:
        return verify.judge(0, 0, 0, 0)
    control_port = random.randint(*_CONTROL_PORT_RANGE)

    def _abierto(p):
        try:
            return probes.connect(host, p)
        except Exception:
            return None

    return _judge(lambda: _abierto(port), lambda: _abierto(control_port),
                  reps)


def verify_rdap(probes: DomainProbes, kind: str,
                reps: int = 2) -> verify.Verdict:
    """Corrobora un hallazgo del registro del dominio.

    Control: se pide al MISMO servidor RDAP un dominio inventado del
    mismo TLD. Debe responder que no lo conoce; si devuelve un objeto
    valido, ese servidor contesta cualquier cosa y lo que diga sobre
    el dominio real no vale nada.
    """
    if probes.rdap is None:
        return verify.judge(0, 0, 0, 0)

    def payload():
        info = probes.rdap(probes.zone)
        if info is None or not getattr(info, "medido", False):
            return None
        return kind in {f.kind
                        for f in domain.rdap_findings(probes.zone, info)}

    def control():
        tld = probes.zone.rsplit(".", 1)[-1] if "." in probes.zone else "test"
        inventado = f"{domain.random_label(18)}.{tld}"
        info = probes.rdap(inventado)
        if info is None:
            return None
        # Si "mide" un dominio que no existe, el servidor no discrimina.
        return bool(getattr(info, "medido", False))

    return _judge(payload, control, reps)


# ---------------------------------------------------------------
# Re-evaluacion por tipo (reusa los criterios de attacks/domain.py)
# ---------------------------------------------------------------
def _email_kinds(probes: DomainProbes) -> Optional[set]:
    """Vuelve a leer correo y devuelve los tipos de hallazgo vigentes.

    Devuelve None si no se pudo medir. NO reimplementa el criterio:
    llama a `domain.email_findings`, que es el mismo que produjo el
    hallazgo.
    """
    txt = probes.resolve(probes.zone, "TXT")
    dmarc_txt = probes.resolve(f"_dmarc.{probes.zone}", "TXT")
    mx = probes.resolve(probes.zone, "MX")
    if any(r is None or r.unmeasured for r in (txt, dmarc_txt, mx)):
        return None
    spf = domain.parse_spf(txt.records)
    dmarc = domain.parse_dmarc(dmarc_txt.records)
    hallazgos = domain.email_findings(probes.zone, spf, dmarc,
                                      bool(mx.answered))
    return {f.kind for f in hallazgos}


def _tls_kinds(probes: DomainProbes, host: str) -> Optional[set]:
    if probes.tls is None:
        return None
    cert = probes.tls(host)
    if cert is None or cert.error:
        return None
    # Los dos conjuntos, porque el despachador enruta por el prefijo
    # `tls-` y los criterios criptograficos comparten ese prefijo. Si
    # solo se devolvieran los del certificado, un hallazgo de cifrado
    # se reproduciria como ausente y quedaria refutado siempre.
    return ({f.kind for f in domain.tls_findings(host, cert)}
            | {f.kind for f in domain.tls_crypto_findings(host, cert)})


def _http_kinds(probes: DomainProbes, host: str) -> Optional[set]:
    if probes.http_posture is None:
        return None
    medida = probes.http_posture(host)
    if medida is None:
        return None
    status, location, https_ok = medida
    return {f.kind for f in domain.https_findings(host, status, location,
                                                  https_ok)}


# Ausencias que se comprueban preguntando por un tipo de registro.
# SPF y DMARC NO estan aqui: su ausencia no es "el nombre no responde"
# sino "entre los TXT no hay ninguno v=spf1". Un dominio con TXT de
# verificacion de Google responde al TXT y sigue sin tener SPF — darlo
# por refutado seria un falso negativo.
_ABSENCE_QUERIES = {
    "caa-missing": ("{zone}", "CAA"),
    "dnssec-missing": ("{zone}", "DNSKEY"),
}

# Transporte del correo. NO van por `_ABSENCE_QUERIES` a proposito:
# ese procedimiento comprueba "el nombre no contesta", y el hallazgo
# aqui afirma otra cosa, "no hay politica con este marcador". Un
# dominio cuyo `_mta-sts` solo acumula tokens de verificacion de
# terceros tiene el nombre contestando Y la politica ausente: el
# hallazgo es cierto y `verify_absence` lo habria refutado. Es el
# mismo error que las reglas de deteccion mirando `path` en vez del
# campo que de verdad distingue.
_TRANSPORT_KINDS = {
    "mta-sts-missing": ("_mta-sts.{zone}", "v=STSv1"),
    "tls-rpt-missing": ("_smtp._tls.{zone}", "v=TLSRPTv1"),
}

# Todo hallazgo de correo se re-mide volviendo a llamar a
# `attacks/domain.py`: se comprueba LA MISMA afirmacion, no una
# parecida. Un tipo que falte aqui no queda "sin corroborar": queda
# INCONCLUSIVE, que no es reportable, asi que se PIERDE. Es el mismo
# agujero que ya dieron MTA-STS y TLS-RPT al enrutarse por
# `_ABSENCE_QUERIES`, y se paga igual: en falsos negativos, en
# silencio.
_EMAIL_KINDS = ("spf-missing", "spf-multiple", "spf-permissive",
                "spf-no-all", "spf-lookups", "spf-ptr",
                "dmarc-missing", "dmarc-none",
                "dmarc-sp-none", "dmarc-pct", "dmarc-no-rua")


def verify_finding(f: domain.DomainFinding, probes: DomainProbes,
                   reps: int = 3) -> verify.Verdict:
    """Corrobora un hallazgo segun su tipo."""
    kind = f.kind

    if kind in _ABSENCE_QUERIES:
        plantilla, rdtype = _ABSENCE_QUERIES[kind]
        qname = plantilla.format(zone=probes.zone)
        return verify_absence(probes, qname, rdtype, reps=reps)

    if kind in _TRANSPORT_KINDS:
        plantilla, marcador = _TRANSPORT_KINDS[kind]
        qname = plantilla.format(zone=probes.zone)

        def _check_transporte():
            # El MISMO criterio que uso el descubrimiento. Si se
            # reimplementara aqui, una correccion en uno dejaria al
            # otro midiendo lo de antes.
            presente = domain.marcador_en_txt(
                probes.resolve(qname, "TXT"), marcador)
            return None if presente is None else (not presente)

        def _control_resolver():
            # Si el apex tampoco responde por SOA, el resolver esta
            # roto y no se afirma ninguna ausencia.
            r = probes.resolve(probes.zone, "SOA")
            if r is None or r.unmeasured:
                return None
            return r.absent

        return _judge(_check_transporte, _control_resolver, reps)

    if kind in _EMAIL_KINDS:
        def _check():
            kinds = _email_kinds(probes)
            return None if kinds is None else (kind in kinds)

        if kind in ("spf-missing", "dmarc-missing"):
            # Ausencia: ademas de reproducirla, hay que descartar que
            # el resolver este dando por ausente cualquier cosa. El
            # control es el apex por SOA, que existe siempre.
            def _control():
                r = probes.resolve(probes.zone, "SOA")
                if r is None or r.unmeasured:
                    return None
                return r.absent
            return _judge(_check, _control, reps)
        return verify_recheck(_check, reps=reps)

    if kind == "takeover":
        return verify_takeover(probes, f.target,
                               str(f.probe.get("cname", "")), reps=reps)

    if kind == "dangling-cname":
        return verify_dangling(probes, str(f.probe.get("cname", "")),
                               reps=reps)

    if kind.startswith("domain-"):
        return verify_rdap(probes, kind, reps=2)

    if kind == "zone-transfer":
        return verify_axfr(probes, str(f.probe.get("ns", "")), reps=2)

    if kind == "port-exposed":
        try:
            port = int(f.probe.get("port", 0))
        except (TypeError, ValueError):
            port = 0
        if not port:
            return verify.judge(0, 0, 0, 0)
        return verify_port(probes, f.target, port, reps=reps)

    if kind.startswith("tls-"):
        def _check_tls():
            kinds = _tls_kinds(probes, f.target)
            return None if kinds is None else (kind in kinds)
        return verify_recheck(_check_tls, reps=max(1, reps - 1))

    if kind in ("no-https-redirect", "no-https"):
        def _check_http():
            kinds = _http_kinds(probes, f.target)
            return None if kinds is None else (kind in kinds)
        return verify_recheck(_check_http, reps=max(1, reps - 1))

    # Tipo sin procedimiento de corroboracion: se deja sin medir antes
    # que inventar una prueba que no prueba nada.
    return verify.judge(0, 0, 0, 0)


def verify_findings(findings: Sequence[domain.DomainFinding],
                    probes: DomainProbes, reps: int = 3,
                    progress=None) -> Dict[str, int]:
    """Corrobora todos los hallazgos, anotando el veredicto en cada uno.

    Los refutados NO se borran: quedan con su veredicto para que se vea
    que se descarto y por que.
    """
    def _say(msg):
        if progress:
            try:
                progress(msg)
            except Exception:
                pass

    veredictos: List[verify.Verdict] = []
    for f in findings:
        v = verify_finding(f, probes, reps=reps)
        f.verdict = v.to_dict()
        veredictos.append(v)
        _say(f"  {v.status}: {f.target} ({f.kind})")
    return verify.summarize(veredictos)


def reportable(findings: Sequence[domain.DomainFinding]
               ) -> List[domain.DomainFinding]:
    """Los que superaron la corroboracion (o no se verificaron)."""
    return [f for f in findings if f.reportable]
