"""Recon de dominio: la logica anti-falsos-positivos, sin red.

El escaner de dominios repite, en el DNS, el mismo error que el
dir-busting cometia en las rutas: concluir de una respuesta. Si la zona
tiene comodin, cualquier nombre "existe"; si el resolver se cae, todo
"falta". Cada regla que cierra ese hueco se fija aqui.

La medicion completa vive en `python -m lab.domain_validation`.
"""
import pytest

from attacks import domain, domain_recon, domain_verify, verify
from lab import domain_validation as DV


# ---------------------------------------------------------------
# Comodin DNS: la mayor fuente de falsos positivos
# ---------------------------------------------------------------
def _ans(records, status=domain.NOERROR, rdtype="A"):
    return domain.DnsAnswer(name="x", rdtype=rdtype, status=status,
                            records=list(records))


def test_calibracion_detecta_el_comodin():
    cal = domain.calibrate_zone([_ans(["1.2.3.4"]), _ans(["1.2.3.4"]),
                                 _ans(["1.2.3.4"])])
    assert cal.wildcard
    assert cal.addresses == {"1.2.3.4"}


def test_zona_sin_comodin_no_calibra_comodin():
    vacio = _ans([], status=domain.NXDOMAIN)
    cal = domain.calibrate_zone([vacio, vacio, vacio])
    assert not cal.wildcard


def test_subdominio_con_la_ip_del_comodin_no_se_reporta():
    """Es EL falso positivo del escaneo de subdominios: bajo comodin
    los 70 nombres de la wordlist resuelven a la misma direccion."""
    cal = domain.calibrate_zone([_ans(["1.2.3.4"])])
    v = domain.subdomain_verdict("jenkins.x.com", _ans(["1.2.3.4"]), cal)
    assert v.state == domain.WILDCARD
    assert not v.alive


def test_subdominio_con_ip_propia_si_se_reporta():
    cal = domain.calibrate_zone([_ans(["1.2.3.4"])])
    v = domain.subdomain_verdict("vpn.x.com", _ans(["9.9.9.9"]), cal)
    assert v.alive


def test_subdominio_con_cname_propio_si_se_reporta():
    """Bajo comodin, un CNAME distinto del calibrado SI distingue."""
    cal = domain.calibrate_zone([_ans(["1.2.3.4"])], cnames=[])
    v = domain.subdomain_verdict("blog.x.com", _ans(["1.2.3.4"]), cal,
                                 cname="x.ghost.io")
    assert v.alive


def test_no_medido_no_es_existe_ni_no_existe():
    cal = domain.calibrate_zone([_ans([], status=domain.NXDOMAIN)])
    v = domain.subdomain_verdict("x.x.com", _ans([], domain.SERVFAIL), cal)
    assert v.state == domain.UNMEASURED_SUB


# ---------------------------------------------------------------
# Subdomain takeover: la firma es puerta, no adorno
# ---------------------------------------------------------------
def test_cname_externo_por_si_solo_no_es_takeover():
    """Medio internet tiene CNAME a un proveedor. Eso no es hallazgo."""
    estado, _, _ = domain.takeover_state("mi-sitio.cloudfront.net", None,
                                         "<html>sitio real</html>")
    assert estado == domain.NO_SIGN


def test_proveedor_que_sirve_contenido_esta_reclamado():
    estado, _, _ = domain.takeover_state(
        "cliente.ghost.io", None, "<html><h1>Blog del cliente</h1></html>")
    assert estado == domain.CLAIMED


def test_takeover_exige_la_huella_del_proveedor():
    estado, _, sign = domain.takeover_state(
        "bucket.s3.amazonaws.com", None,
        "<Error><Message>The specified bucket does not exist</Message>")
    assert estado == domain.TAKEOVER
    assert sign.service == "AWS/S3"


def test_dangling_exige_que_el_destino_no_exista():
    vivo = _ans(["20.0.0.1"])
    estado, _, _ = domain.takeover_state("app.azurewebsites.net", vivo, None)
    assert estado == domain.CLAIMED

    muerto = _ans([], status=domain.NXDOMAIN)
    estado, _, _ = domain.takeover_state("app.azurewebsites.net", muerto,
                                         None)
    assert estado == domain.DANGLING


def test_destino_no_medido_no_es_dangling():
    caido = _ans([], status=domain.TIMEOUT)
    estado, _, _ = domain.takeover_state("app.azurewebsites.net", caido,
                                         None)
    assert estado == domain.UNMEASURED_TK


def test_firmas_genericas_quedan_fuera():
    """"404 Not Found" o "page not found" los devuelve medio internet:
    incluirlos daria un falso positivo por cada pagina de error."""
    for firma in (domain._TAKEOVER_SIGNS):
        if firma.fingerprint is None:
            continue
        patron = firma.fingerprint.pattern.lower()
        assert patron not in ("404 not found", "page not found",
                              "not found", "")
        assert len(patron) >= 12, f"firma demasiado corta: {patron}"


def test_servicios_edge_case_no_estan():
    """GitHub Pages, Heroku, Shopify y Zendesk exigen verificar el
    dominio antes de reclamarlo: un CNAME colgando no implica takeover.
    Estan fuera a proposito."""
    nombres = " ".join(s.service.lower() for s in domain._TAKEOVER_SIGNS)
    for excluido in ("github", "heroku", "shopify", "zendesk"):
        assert excluido not in nombres


# ---------------------------------------------------------------
# Correo
# ---------------------------------------------------------------
def test_spf_bien_configurado_no_genera_hallazgos():
    spf = domain.parse_spf(["v=spf1 include:_spf.google.com -all"])
    dmarc = domain.parse_dmarc(
        ["v=DMARC1; p=reject; rua=mailto:a@x.com"])
    assert domain.email_findings("x.com", spf, dmarc, True) == []


def test_spf_tilde_all_no_es_permisivo():
    """~all es softfail: lo normal en despliegues reales. Reportarlo
    como '+all' seria inflar el informe."""
    spf = domain.parse_spf(["v=spf1 include:a.com ~all"])
    dmarc = domain.parse_dmarc(["v=DMARC1; p=reject; rua=mailto:a@x.com"])
    kinds = {f.kind for f in domain.email_findings("x.com", spf, dmarc, True)}
    assert "spf-permissive" not in kinds


def test_spf_mas_all_es_hallazgo_alto():
    spf = domain.parse_spf(["v=spf1 +all"])
    f = [x for x in domain.email_findings(
        "x.com", spf, domain.parse_dmarc(["v=DMARC1; p=reject; "
                                          "rua=mailto:a@x.com"]), True)
         if x.kind == "spf-permissive"]
    assert f and f[0].severity == domain.HIGH


def test_varios_spf_se_reportan():
    spf = domain.parse_spf(["v=spf1 include:a.com -all",
                            "v=spf1 include:b.com -all"])
    assert spf.multiple


def test_txt_de_verificacion_no_cuenta_como_spf():
    """Un TXT de Google no es SPF. Confundirlos daria el falso
    NEGATIVO simetrico: 'tiene TXT, luego tiene SPF'."""
    spf = domain.parse_spf(["google-site-verification=abc",
                            "MS=ms12345"])
    assert not spf.present


def test_conteo_de_lookups_es_cota_inferior():
    spf = domain.parse_spf(["v=spf1 " + " ".join(
        f"include:x{i}.com" for i in range(12)) + " -all"])
    assert spf.lookups == 12
    kinds = {f.kind for f in domain.email_findings(
        "x.com", spf, domain.parse_dmarc([]), True)}
    assert "spf-lookups" in kinds


def test_dmarc_reject_con_rua_no_genera_hallazgos():
    dmarc = domain.parse_dmarc(["v=DMARC1; p=reject; rua=mailto:a@x.com"])
    spf = domain.parse_spf(["v=spf1 -all"])
    assert domain.email_findings("x.com", spf, dmarc, True) == []


def test_dmarc_sp_none_se_reporta_solo_si_la_politica_aplica():
    spf = domain.parse_spf(["v=spf1 -all"])
    suelto = domain.parse_dmarc(
        ["v=DMARC1; p=reject; sp=none; rua=mailto:a@x.com"])
    kinds = {f.kind for f in domain.email_findings("x.com", spf, suelto,
                                                   True)}
    assert "dmarc-sp-none" in kinds


def test_dkim_ausente_nunca_es_hallazgo():
    """No se puede probar que un dominio no firma con DKIM: solo que no
    lo hace con los selectores que uno probo."""
    spf = domain.parse_spf(["v=spf1 -all"])
    dmarc = domain.parse_dmarc(["v=DMARC1; p=reject; rua=mailto:a@x.com"])
    kinds = {f.kind for f in domain.email_findings("x.com", spf, dmarc,
                                                   True)}
    assert not any("dkim" in k for k in kinds)


# ---------------------------------------------------------------
# TLS
# ---------------------------------------------------------------
def test_comodin_de_certificado_cubre_una_etiqueta():
    assert domain.host_matches_cert("www.x.com", ["*.x.com"])
    assert not domain.host_matches_cert("a.b.x.com", ["*.x.com"])
    assert domain.host_matches_cert("x.com", [], "x.com")


def test_certificado_valido_no_genera_hallazgos():
    cert = domain.CertInfo(host="x.com", not_after=DV._cert_date(90),
                           days_left=90, san=["x.com", "www.x.com"],
                           trusted=True)
    assert domain.tls_findings("x.com", cert) == []


def test_certificado_vencido_no_se_reporta_dos_veces():
    """Vencido y 'cadena no confiable' son el MISMO hecho contado dos
    veces: el informe solo debe decirlo una."""
    cert = domain.CertInfo(
        host="x.com", not_after=DV._cert_date(-5), days_left=-5,
        san=["x.com"], trusted=False,
        verify_error="certificate verify failed: certificate has expired")
    kinds = {f.kind for f in domain.tls_findings("x.com", cert)}
    assert kinds == {"tls-expired"}


def test_sin_medicion_de_tls_no_hay_hallazgo():
    cert = domain.CertInfo(host="x.com", error="timed out")
    assert domain.tls_findings("x.com", cert) == []


# ---------------------------------------------------------------
# Puertos y AXFR
# ---------------------------------------------------------------
def test_firewall_que_acepta_todo_anula_el_escaneo():
    """Si un puerto alto aleatorio tambien 'abre', delante hay algo que
    acepta cualquier conexion: ningun puerto significa nada."""
    assert domain.port_findings("x.com", [3306, 6379],
                                control_abierto=True) == []
    assert len(domain.port_findings("x.com", [3306, 6379],
                                    control_abierto=False)) == 2


def test_axfr_no_se_reporta_si_el_ns_entrega_cualquier_zona():
    assert domain.axfr_findings("x.com", "ns1", ["a", "b"],
                                control=["c"]) == []
    assert len(domain.axfr_findings("x.com", "ns1", ["a", "b"])) == 1


def test_sin_medicion_de_http_no_hay_hallazgo_de_redireccion():
    assert domain.https_findings("x.com", None, "", None) == []
    kinds = {f.kind for f in domain.https_findings("x.com", 200, "", True)}
    assert kinds == {"no-https-redirect"}


def test_redireccion_a_https_no_es_hallazgo():
    assert domain.https_findings("x.com", 301, "https://x.com/", True) == []


# ---------------------------------------------------------------
# Corroboracion: cada tipo con su control negativo
# ---------------------------------------------------------------
class _Probes:
    """Resolver de mentira con una tabla fija."""

    def __init__(self, tabla, paginas=None, puertos=(), axfr_todo=False):
        self.tabla = tabla
        self.paginas = paginas or {}
        self.puertos = set(puertos)
        self.axfr_todo = axfr_todo

    def resolve(self, name, rdtype="A"):
        clave = (name, rdtype)
        if clave in self.tabla:
            return self.tabla[clave]
        if name in self.tabla:
            return self.tabla[name]
        return domain.DnsAnswer(name=name, rdtype=rdtype,
                                status=domain.NXDOMAIN)

    def fetch(self, url):
        from urllib.parse import urlparse
        host = urlparse(url).hostname or ""
        cuerpo = self.paginas.get(host)
        if cuerpo is None and not self.paginas.get("*"):
            return None
        return DV._Resp(cuerpo if cuerpo is not None
                        else self.paginas["*"])

    def axfr(self, ns, zona):
        return ["a", "b"] if self.axfr_todo else []

    def connect(self, host, port):
        return True if self.axfr_todo else (port in self.puertos)


def _probes(p, zone="x.com", **kw):
    return domain_verify.DomainProbes(zone=zone, resolve=p.resolve,
                                      fetch=getattr(p, "fetch", None),
                                      axfr=getattr(p, "axfr", None),
                                      connect=getattr(p, "connect", None),
                                      **kw)


def test_ausencia_con_resolver_caido_queda_sin_concluir():
    caido = _Probes({})
    caido.resolve = lambda n, t="A": domain.DnsAnswer(
        name=n, rdtype=t, status=domain.SERVFAIL)
    v = domain_verify.verify_absence(_probes(caido), "x.com", "CAA")
    assert v.status == verify.INCONCLUSIVE
    assert not v.reportable


def test_ausencia_se_refuta_si_el_apex_tambien_falta():
    """Si el criterio da por ausente hasta el SOA del apex, no esta
    midiendo el registro: esta midiendo un resolver roto."""
    p = _Probes({})           # todo NXDOMAIN, incluido el SOA
    v = domain_verify.verify_absence(_probes(p), "x.com", "CAA")
    assert v.status == verify.REFUTED


def test_ausencia_confirmada_con_apex_sano():
    p = _Probes({("x.com", "SOA"): domain.DnsAnswer(
        name="x.com", rdtype="SOA", status=domain.NOERROR,
        records=["ns1. admin. 1"])})
    v = domain_verify.verify_absence(_probes(p), "x.com", "CAA")
    assert v.status == verify.CONFIRMED


def test_takeover_se_refuta_si_la_huella_sale_en_toda_la_zona():
    """Si un hermano ALEATORIO devuelve la misma huella, el hallazgo no
    es de ese nombre: la zona entera apunta al proveedor."""
    huella = "The specified bucket does not exist"
    p = _Probes({}, paginas={"*": huella})
    v = domain_verify.verify_takeover(_probes(p), "files.x.com",
                                      "b.s3.amazonaws.com")
    assert v.status == verify.REFUTED


def test_takeover_se_confirma_si_el_hermano_no_responde():
    huella = "The specified bucket does not exist"
    p = _Probes({}, paginas={"files.x.com": huella})
    v = domain_verify.verify_takeover(_probes(p), "files.x.com",
                                      "b.s3.amazonaws.com")
    assert v.status == verify.CONFIRMED


def test_dangling_se_refuta_si_el_apex_del_proveedor_tampoco_resuelve():
    p = _Probes({})           # ni el destino ni azurewebsites.net
    v = domain_verify.verify_dangling(_probes(p), "app.azurewebsites.net")
    assert v.status == verify.REFUTED


def test_dangling_se_confirma_con_el_proveedor_vivo():
    p = _Probes({("azurewebsites.net", "A"): domain.DnsAnswer(
        name="azurewebsites.net", rdtype="A", status=domain.NOERROR,
        records=["20.0.0.1"])})
    v = domain_verify.verify_dangling(_probes(p), "app.azurewebsites.net")
    assert v.status == verify.CONFIRMED


def test_puerto_se_refuta_con_firewall_que_acepta_todo():
    p = _Probes({}, axfr_todo=True)     # connect() abre siempre
    v = domain_verify.verify_port(_probes(p), "x.com", 6379)
    assert v.status == verify.REFUTED


def test_axfr_se_refuta_si_el_ns_entrega_una_zona_inventada():
    p = _Probes({}, axfr_todo=True)     # axfr() devuelve algo siempre
    v = domain_verify.verify_axfr(_probes(p), "ns1.x.com")
    assert v.status == verify.REFUTED


# ---------------------------------------------------------------
# Politica de destino y aislamiento del laboratorio
# ---------------------------------------------------------------
def test_el_analisis_de_dominio_no_toca_el_laboratorio():
    """Contra el objetivo local o una IP no hay zona que auditar: el
    bloque se omite entero, asi que el ciclo 12 -> 0 -> 12 no cambia."""
    assert not domain_recon.is_domain_target("http://127.0.0.1:5000")
    assert not domain_recon.is_domain_target("http://localhost:8000")
    assert not domain_recon.is_domain_target("http://target.lab")
    assert not domain_recon.is_domain_target("http://198.51.100.7")
    assert domain_recon.is_domain_target("https://ejemplo.com/ruta")


def test_dominio_externo_exige_autorizacion():
    from lab import target_policy
    with pytest.raises(target_policy.TargetNotAllowed):
        domain_recon.run_domain_recon("ejemplo.com", authorized=False)


def test_domain_of_acepta_dominio_pelado_y_url():
    assert domain_recon.domain_of("ejemplo.com") == "ejemplo.com"
    assert domain_recon.domain_of("https://Ejemplo.com:443/x") == "ejemplo.com"


# ---------------------------------------------------------------
# Matriz de confusion (medicion completa, sin red)
# ---------------------------------------------------------------
def test_matriz_de_confusion_sin_falsos_positivos():
    m = DV.measure(reps=2)
    assert m.fp == 0, f"falsos positivos: {m.falsos_positivos}"
    assert m.fn == 0, f"falsos negativos: {m.falsos_negativos}"
    assert m.tp > 0


def test_la_calibracion_es_lo_que_evita_los_falsos_positivos(monkeypatch):
    """Sin calibrar, la zona con comodin devuelve la wordlist entera.
    Medido: 82 subdominios reportados frente a los 3 que existen."""
    sin_calibrar = DV.zona_limpia()
    monkeypatch.setattr(domain, "calibrate_zone",
                        lambda *a, **k: domain.DnsCalibration())
    rep = DV._correr(sin_calibrar)
    assert len(rep.subdomains) > 50

    monkeypatch.undo()
    rep2 = DV._correr(DV.zona_limpia())
    assert {s["name"] for s in rep2.subdomains} == {
        "www.limpia.test", "mail.limpia.test", "blog.limpia.test"}
    assert len(rep2.wildcard_hits) > 50


# ---------------------------------------------------------------
# Registro del dominio (RDAP): WHOIS estructurado
# ---------------------------------------------------------------
# Cubre T1596.002 y T1590.001, que el lab no ejercia. Su falso
# positivo propio es creerle al servidor sin comprobar SOBRE QUE
# dominio contesto.
def _rdap_crudo(ldh, dias, bloqueado=True, extra=()):
    from datetime import datetime, timedelta, timezone
    cuando = (datetime.now(timezone.utc)
              + timedelta(days=dias)).isoformat(timespec="seconds")
    estados = ["client delete prohibited"] + list(extra)
    if bloqueado:
        estados.append("client transfer prohibited")
    return {"ldhName": ldh, "status": estados,
            "events": [{"eventAction": "expiration", "eventDate": cuando}],
            "nameservers": [{"ldhName": f"ns1.{ldh}"}],
            "entities": [{"roles": ["registrar"],
                          "vcardArray": ["vcard", [["fn", {}, "text",
                                                    "Mi Registrador"]]]}]}


def test_rdap_que_contesta_sobre_otro_dominio_no_se_reporta():
    """EL falso positivo de RDAP: un servidor puede devolver una
    referencia o el objeto equivocado. Si `ldhName` no es el dominio
    pedido, no se afirma nada sobre el."""
    datos = _rdap_crudo("otra-empresa.com", 3, bloqueado=False)
    info = domain.parse_rdap("miempresa.com", datos)
    assert not info.corresponde
    assert not info.medido
    assert domain.rdap_findings("miempresa.com", info) == []


def test_dominio_bien_registrado_no_genera_hallazgos():
    info = domain.parse_rdap("x.com", _rdap_crudo("x.com", 300))
    assert info.medido and info.bloqueado
    assert domain.rdap_findings("x.com", info) == []


def test_dominio_a_punto_de_caducar_es_hallazgo_alto():
    info = domain.parse_rdap("x.com", _rdap_crudo("x.com", 9))
    f = [x for x in domain.rdap_findings("x.com", info)
         if x.kind == "domain-expiring"]
    assert f and f[0].severity == domain.HIGH


def test_dominio_ya_caducado_es_critico():
    info = domain.parse_rdap("x.com", _rdap_crudo("x.com", -4))
    f = [x for x in domain.rdap_findings("x.com", info)
         if x.kind == "domain-expired"]
    assert f and f[0].severity == domain.CRITICAL


def test_sin_candado_de_transferencia_se_reporta():
    info = domain.parse_rdap("x.com", _rdap_crudo("x.com", 300,
                                                  bloqueado=False))
    kinds = {f.kind for f in domain.rdap_findings("x.com", info)}
    assert "domain-unlocked" in kinds


def test_el_candado_se_reconoce_en_sus_dos_formas():
    """RDAP normaliza a minusculas con espacios, pero algunos registros
    devuelven el nombre EPP crudo."""
    for forma in ("client transfer prohibited", "clientTransferProhibited"):
        info = domain.parse_rdap("x.com", {"ldhName": "x.com",
                                           "status": [forma]})
        assert info.bloqueado, forma


def test_sin_servidor_rdap_no_se_concluye_nada():
    """Muchos ccTLD no publican RDAP —`.mx` entre ellos—. Ahi lo
    correcto es 'no medido', nunca 'sin candado'."""
    info = domain.RdapInfo(consultado="algo.mx",
                           error="no hay servidor RDAP publicado para .mx")
    assert not info.medido
    assert domain.rdap_findings("algo.mx", info) == []


def test_rdap_se_refuta_si_el_registro_conoce_dominios_inventados():
    """Control negativo: si el servidor 'mide' un dominio que no puede
    existir, lo que diga del real no vale."""
    class _Todo:
        def rdap(self, d):
            return domain.parse_rdap(d, _rdap_crudo(d, 5, bloqueado=False))
    p = _Todo()
    probes = domain_verify.DomainProbes(zone="x.com", resolve=lambda n, t="A": None,
                                        rdap=p.rdap)
    v = domain_verify.verify_rdap(probes, "domain-expiring")
    assert v.status == verify.REFUTED


def test_rdap_se_confirma_si_el_registro_discrimina():
    class _Serio:
        def rdap(self, d):
            if d != "x.com":
                return domain.RdapInfo(consultado=d, error="no lo conozco")
            return domain.parse_rdap(d, _rdap_crudo("x.com", 5,
                                                    bloqueado=False))
    probes = domain_verify.DomainProbes(zone="x.com", resolve=lambda n, t="A": None,
                                        rdap=_Serio().rdap)
    assert domain_verify.verify_rdap(probes, "domain-expiring").status == verify.CONFIRMED


def test_fechas_iso_de_rdap():
    from datetime import datetime, timedelta, timezone
    manana = (datetime.now(timezone.utc) + timedelta(days=30)).isoformat()
    assert 29 <= domain.days_until_iso(manana) <= 30
    assert domain.days_until_iso("2020-01-01T00:00:00Z") < 0
    assert domain.days_until_iso("") is None
    assert domain.days_until_iso("no es una fecha") is None


# ---------------------------------------------------------------
# Criptografia TLS: los dos criterios que hay que implementar al reves
# ---------------------------------------------------------------
# Criterios de sslyze y testssl.sh. Se portan los deterministas -los
# que se leen del handshake que ya se hizo-, y los dos que mas se
# prestan a implementarse mal son justo los que marcarian como debil a
# un servidor BIEN configurado. Los valores de la configuracion buena
# salen de un certificado real: www.google.com, leido el 22/09/2026.
_BUENO = dict(protocol="TLSv1.3", cipher="TLS_AES_256_GCM_SHA384",
              cipher_bits=256, key_type="ec", key_bits=256,
              sig_algorithm="ecdsa-with-SHA256")


def _cert(**kw):
    datos = dict(host="ejemplo.test")
    datos.update(kw)
    return domain.CertInfo(**datos)


def test_tls13_no_se_marca_sin_forward_secrecy():
    """TLS 1.3 renombro las suites: `TLS_AES_256_GCM_SHA384` no lleva
    el intercambio de claves porque en 1.3 la FS es OBLIGATORIA
    (RFC 8446). Buscar "ECDHE" en el nombre marca como sin-FS a los
    servidores mejor configurados que existen."""
    f = domain.tls_crypto_findings("ejemplo.test", _cert(**_BUENO))
    assert f == [], [x.kind for x in f]


def test_una_clave_ec_de_256_bits_no_es_una_clave_debil():
    """Una curva de 256 bits equivale a RSA de ~3072. Aplicarle el
    umbral de RSA marcaria practicamente todos los certificados
    modernos."""
    f = domain.tls_crypto_findings("ejemplo.test", _cert(**_BUENO))
    assert not [x for x in f if x.kind == "tls-weak-key"]
    # Y el control: el mismo tamano en RSA si es debil.
    rsa = dict(_BUENO, key_type="rsa", key_bits=256)
    kinds = [x.kind for x in domain.tls_crypto_findings("e.test",
                                                        _cert(**rsa))]
    assert "tls-weak-key" in kinds


def test_sin_forward_secrecy_si_se_detecta_bajo_tls12():
    """El otro lado: por debajo de 1.3 el nombre SI dice el
    intercambio, y una suite RSA pura no da forward secrecy."""
    malo = dict(_BUENO, protocol="TLSv1.2", cipher="AES128-SHA")
    kinds = [x.kind for x in domain.tls_crypto_findings("e.test",
                                                        _cert(**malo))]
    assert "tls-no-forward-secrecy" in kinds


@pytest.mark.parametrize("cipher,esperado", [
    ("ECDHE-RSA-RC4-SHA", True),
    ("ECDHE-RSA-DES-CBC3-SHA", True),
    ("ADH-AES256-SHA", True),
    ("EXP-RC2-CBC-MD5", True),
    ("ECDHE-RSA-AES256-GCM-SHA384", False),
    ("TLS_CHACHA20_POLY1305_SHA256", False),
])
def test_solo_los_cifrados_retirados_se_reportan(cipher, esperado):
    c = _cert(**dict(_BUENO, protocol="TLSv1.2", cipher=cipher))
    kinds = [x.kind for x in domain.tls_crypto_findings("e.test", c)]
    assert ("tls-weak-cipher" in kinds) is esperado


def test_lo_no_medido_no_produce_hallazgos():
    """La regla de siempre: no haber podido leer la suite o la clave
    no es haber comprobado que son correctas."""
    assert domain.tls_crypto_findings("e.test", _cert(error="timeout")) == []
    sin_datos = _cert(protocol="TLSv1.2")     # cipher="", bits=None
    kinds = [x.kind for x in domain.tls_crypto_findings("e.test",
                                                        sin_datos)]
    assert "tls-weak-cipher" not in kinds
    assert "tls-weak-cipher-bits" not in kinds
    assert "tls-weak-key" not in kinds
    assert "tls-weak-signature" not in kinds


def test_una_firma_sha256_no_se_confunde_con_sha1():
    """`sha1` como subcadena aparece en... casi nada, pero `ecdsa-with
    -SHA256` contiene "sha2", no "sha1". El control de que el
    emparejado no es demasiado laxo."""
    for firma in ("sha256WithRSAEncryption", "ecdsa-with-SHA384",
                  "ecdsa-with-SHA256"):
        c = _cert(**dict(_BUENO, sig_algorithm=firma))
        kinds = [x.kind for x in domain.tls_crypto_findings("e.test", c)]
        assert "tls-weak-signature" not in kinds, firma
    for firma in ("sha1WithRSAEncryption", "md5WithRSAEncryption"):
        c = _cert(**dict(_BUENO, sig_algorithm=firma))
        kinds = [x.kind for x in domain.tls_crypto_findings("e.test", c)]
        assert "tls-weak-signature" in kinds, firma


def test_el_lector_del_certificado_no_inventa_cuando_no_puede_leer():
    """Si el DER no parsea o falta `cryptography`, se devuelve "no
    medido". Un fallo de lectura nunca debe volverse un hallazgo."""
    from attacks.domain_recon import _leer_clave_y_firma
    assert _leer_clave_y_firma(b"esto no es un certificado") == \
        ("", None, "")
    assert _leer_clave_y_firma(b"") == ("", None, "")


# ---------------------------------------------------------------
# Transporte del correo: MTA-STS y TLS-RPT
# ---------------------------------------------------------------
# SPF y DMARC dicen QUIEN puede enviar en nombre del dominio. No dicen
# nada de si el correo viaja cifrado: STARTTLS es oportunista por
# diseno, asi que un atacante en la ruta puede suprimirlo. MTA-STS
# (RFC 8461) cierra esa degradacion y TLS-RPT (RFC 8460) avisa cuando
# alguien la intenta.
#
# La afirmacion aqui es NEGATIVA -"no tiene politica"- y por eso
# cualquier fallo de medicion se convierte en hallazgo si no se
# vigila. Dos guardias, los dos ya pagados en este proyecto.
def test_sin_mx_no_hay_transporte_que_proteger():
    """Un dominio que no recibe correo no tiene entrega que degradar.
    Reportarle falta de MTA-STS es el mismo error que contar un null
    MX (RFC 7505) como si fuera un MX: dar por carente lo que esta
    desactivado a proposito."""
    assert domain.transport_findings("x.test", False, False, False) == []


def test_con_mx_la_ausencia_si_se_reporta():
    """El control del anterior: si el dominio SI recibe correo, la
    ausencia es un hallazgo real y no se puede perder."""
    kinds = [f.kind for f in
             domain.transport_findings("x.test", True, False, False)]
    assert kinds == ["mta-sts-missing", "tls-rpt-missing"]


def test_no_medido_no_es_ausente():
    """None significa que el resolver no contesto. Si se tratara como
    False, un DNS caido produciria dos hallazgos por dominio."""
    assert domain.transport_findings("x.test", True, None, None) == []
    kinds = [f.kind for f in
             domain.transport_findings("x.test", True, None, False)]
    assert kinds == ["tls-rpt-missing"]


def test_que_el_nombre_conteste_no_es_que_exista_la_politica():
    """El falso negativo simetrico, y es literalmente la leccion de
    SPF: un `google-site-verification=` hace que el nombre responda al
    TXT sin que exista la politica. Hay que exigir el MARCADOR."""
    class _Ans:
        def __init__(self, records, answered=True, unmeasured=False):
            self.records = records
            self.answered = answered
            self.unmeasured = unmeasured

    otro = _Ans(["google-site-verification=abc123"])
    assert domain.marcador_en_txt(otro, "v=STSv1") is False
    real = _Ans(["v=STSv1; id=20260922T120000"])
    assert domain.marcador_en_txt(real, "v=STSv1") is True
    assert domain.marcador_en_txt(_Ans([], answered=False), "v=STSv1") is False
    assert domain.marcador_en_txt(_Ans([], unmeasured=True), "v=STSv1") is None
    assert domain.marcador_en_txt(None, "v=STSv1") is None


# ---------------------------------------------------------------
# Puertos de acceso remoto
# ---------------------------------------------------------------
def test_los_puertos_de_acceso_remoto_de_cisa_estan_cubiertos():
    """VNC y TeamViewer salen de la lista de CISA "Internet Exposure
    Reduction Guidance", junto con Telnet y RDP que ya estaban. Son
    las vias de entrada que las asesorias #StopRansomware nombran una
    y otra vez."""
    puertos = set(domain.risky_ports())
    for p in (23, 3389, 5900, 5938):
        assert p in puertos, p


def test_no_se_reportan_los_puertos_que_hacen_que_el_sitio_exista():
    """CISA lista 22, 80 y 443 porque su guia es de INVENTARIO de
    activos, y la propia guia dice que un puerto abierto no indica
    necesariamente una vulnerabilidad. Copiarlos daria un hallazgo en
    el 100 % de los objetivos, que es la definicion de un criterio que
    no discrimina."""
    puertos = set(domain.risky_ports())
    for p in (22, 80, 443):
        assert p not in puertos, p


# ---------------------------------------------------------------
# SPF: publicado y no evaluable
# ---------------------------------------------------------------
def test_spf_ptr_se_detecta():
    """RFC 7208 sobre `ptr`: "This mechanism SHOULD NOT be published".
    Obliga a una consulta inversa por comprobacion, lenta y falible."""
    from attacks.domain import parse_spf
    assert parse_spf(["v=spf1 a mx ptr -all"]).has_ptr
    assert parse_spf(["v=spf1 ptr:otro.test -all"]).has_ptr


def test_spf_sin_ptr_no_lo_marca():
    from attacks.domain import parse_spf
    assert not parse_spf(["v=spf1 a mx ip4:1.2.3.4 -all"]).has_ptr
    # `ptr` como subcadena de otro token no cuenta.
    assert not parse_spf(["v=spf1 include:ptr-ejemplo.test -all"]).has_ptr


def test_exceso_de_consultas_pesa_como_la_ausencia():
    """Pasar de 10 consultas obliga al receptor a devolver PermError:
    la politica NO se evalua, asi que el dominio queda como si no
    tuviera SPF. Rebajarlo a LOW diria que importa menos que faltar,
    y es al reves -- quien lo publico se cree protegido."""
    from attacks import domain
    from attacks.domain import email_findings, parse_dmarc, parse_spf

    spf = parse_spf(["v=spf1 " + " ".join(
        f"include:s{i}.test" for i in range(11)) + " -all"])
    fs = {f.kind: f for f in email_findings(
        "x.test", spf,
        parse_dmarc(["v=DMARC1; p=reject; rua=mailto:a@x.test"]),
        True)}
    assert "spf-lookups" in fs
    assert fs["spf-lookups"].severity == domain.MEDIUM


def test_todo_hallazgo_de_correo_tiene_procedimiento():
    """Un tipo que falte en `_EMAIL_KINDS` no queda "sin corroborar":
    queda INCONCLUSIVE, que no es reportable, asi que se PIERDE. Es el
    agujero que ya dieron MTA-STS y TLS-RPT, y se paga en falsos
    negativos silenciosos. Medido al anadir `spf-ptr`: sin esta linea,
    el hallazgo se detectaba y la corroboracion lo tumbaba."""
    from attacks import domain_verify
    from attacks.domain import email_findings, parse_dmarc, parse_spf

    spf = parse_spf(["v=spf1 a mx ptr " + " ".join(
        f"include:s{i}.test" for i in range(11)) + " ?all"])
    dmarc = parse_dmarc(["v=DMARC1; p=none; pct=10"])
    emitidos = {f.kind for f in email_findings("x.test", spf, dmarc, True)}
    faltan = emitidos - set(domain_verify._EMAIL_KINDS)
    assert not faltan, f"sin procedimiento de corroboracion: {faltan}"


# ---------------------------------------------------------------
# Cobertura del arnes: un criterio sin trampa no esta medido
# ---------------------------------------------------------------
def test_todo_criterio_del_universo_lo_ejerce_alguna_zona():
    """La regla del proyecto, exigida por estructura.

    Un `kind` que este en `_KINDS_SIMPLES` pero que ninguna zona
    dispare cuenta como verdadero negativo en las cuatro zonas -- sube
    el TN -- sin que nadie compruebe que sabe detectar. Si ademas
    estuviera roto, no dispararia nunca y la matriz seguiria saliendo
    perfecta.

    Medido el 29/09/2026: **13 de los 32 criterios estaban asi**. Al
    anadir las zonas ROTA y CADUCA pasaron a 32 de 32, y la matriz
    subio de TP=27 a TP=48 sin un solo falso positivo -- es decir, ya
    detectaba casi todo, pero no constaba.
    """
    from lab import domain_validation as DV

    universo = set(DV._KINDS_SIMPLES)
    ejercidos = (set(DV.ESPERADO_LIMPIA) | set(DV.ESPERADO_EXPUESTA)
                 | set(DV.ESPERADO_ROTA) | set(DV.ESPERADO_CADUCA))
    sin_medir = universo - ejercidos
    assert not sin_medir, (
        f"criterios sin trampa en ninguna zona: {sorted(sin_medir)}. "
        f"Anade la trampa a la zona que corresponda, o el TN sube sin "
        f"que nadie mida la deteccion.")


def test_lo_esperado_existe_en_el_universo():
    """El simetrico: esperar un `kind` que el codigo ya no emite
    dejaria un falso negativo permanente en la matriz."""
    from lab import domain_validation as DV

    universo = set(DV._KINDS_SIMPLES)
    for nombre, esperado in (("ROTA", DV.ESPERADO_ROTA),
                             ("CADUCA", DV.ESPERADO_CADUCA)):
        fuera = {k for k in esperado if k not in universo}
        assert not fuera, f"ESPERADO_{nombre} espera tipos inexistentes: {fuera}"


# ---------------------------------------------------------------
# Un hecho, un hallazgo
# ---------------------------------------------------------------
def test_sin_https_no_se_reprocha_ademas_la_falta_de_redireccion():
    """Si el dominio no ofrece TLS, decirle que "no redirige a HTTPS"
    es el mismo hecho contado dos veces, y sugiere una correccion
    imposible: no se puede redirigir a un servicio que no existe."""
    from attacks.domain import https_findings

    kinds = {f.kind for f in https_findings("x.test", 200, "", False)}
    assert kinds == {"no-https"}
    assert "no-https-redirect" not in kinds


def test_con_https_si_se_reprocha_no_redirigir():
    """El caso que si es un hallazgo: hay HTTPS levantado y el sitio
    sigue sirviendo por HTTP en claro."""
    from attacks.domain import https_findings

    kinds = {f.kind for f in https_findings("x.test", 200, "", True)}
    assert "no-https-redirect" in kinds
    assert "no-https" not in kinds


def test_si_no_se_probo_el_puerto_80_no_se_afirma_nada():
    from attacks.domain import https_findings
    assert https_findings("x.test", None, "", False) == []
