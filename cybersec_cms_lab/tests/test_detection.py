"""Reglas de deteccion: que se ve en el log cuando el ataque ocurre.

El laboratorio cerraba el ciclo atacar -> parchear -> verificar. Esto
anade el eslabon que faltaba, DETECTAR, y lo somete a la misma
disciplina que el resto del proyecto: una regla que salta con trafico
normal no sirve, igual que un hallazgo sin corroborar no se reporta.

Dos exigencias sobre cada regla:
  · dispara con el ataque REAL, en la forma en que queda en el log
    (URL-encodeado, que es como viaja);
  · NO dispara con un corpus de trafico legitimo.

La tercera exigencia es de honestidad: el log de acceso no registra el
cuerpo de la peticion, asi que las reglas que dependen de el tienen que
declararlo en vez de fingir que detectan.
"""
from pathlib import Path

import pytest

from lab import attack_map, detection
from lab.catalog import VULNERABILITIES

# Trafico legitimo de un sitio cualquiera. Es el control negativo: si
# una regla salta aqui, se desactiva el primer dia y no detecta nada.
TRAFICO_NORMAL = [
    '1.2.3.4 - - [21/Sep/2026 10:00:00] "GET / HTTP/1.1" 200 -',
    '1.2.3.4 - - [21/Sep/2026 10:00:01] "GET /static/app.css HTTP/1.1" 304 -',
    '1.2.3.4 - - [21/Sep/2026 10:00:02] "GET /search?q=zapatos+rojos HTTP/1.1" 200 -',
    '1.2.3.4 - - [21/Sep/2026 10:00:03] "GET /search?q=c%C3%B3mo+comprar HTTP/1.1" 200 -',
    '1.2.3.4 - - [21/Sep/2026 10:00:04] "POST /login HTTP/1.1" 302 -',
    '1.2.3.4 - - [21/Sep/2026 10:00:05] "GET /download/manual.pdf HTTP/1.1" 200 -',
    '1.2.3.4 - - [21/Sep/2026 10:00:06] "GET /redirect?url=/mi-cuenta HTTP/1.1" 302 -',
    '1.2.3.4 - - [21/Sep/2026 10:00:07] "GET /tools/ping?host=8.8.8.8 HTTP/1.1" 200 -',
    '1.2.3.4 - - [21/Sep/2026 10:00:08] "GET /preview?tpl=hola+mundo HTTP/1.1" 200 -',
    '1.2.3.4 - - [21/Sep/2026 10:00:09] "GET /fetch?url=https://cdn.propio.com/a.png HTTP/1.1" 200 -',
    '1.2.3.4 - - [21/Sep/2026 10:00:10] "GET /admin/pages HTTP/1.1" 200 -',
    '1.2.3.4 - - [21/Sep/2026 10:00:11] "GET /api/users HTTP/1.1" 401 -',
]

# Peticiones de ATAQUE tal y como quedan en el log de acceso.
ATAQUES = {
    "lab-xss-reflected":
        "GET /search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
    "lab-path-traversal":
        "GET /download/..%2F..%2Flab_etc%2Fpasswd",
    "lab-ssti":
        "GET /preview?tpl=%7B%7B7*7%7D%7D",
    "lab-ssrf":
        "GET /fetch?url=http%3A%2F%2F169.254.169.254%2Flatest%2Fmeta-data%2F",
    "lab-open-redirect":
        "GET /redirect?url=https%3A%2F%2Fevil.example.com",
    "lab-info-disclosure":
        "GET /api/users",
}

# Los ataques que NO se ven en el log de acceso, con el evento que la
# aplicacion instrumentada tendria que emitir. `lab-cmd-injection` esta
# aqui y no arriba porque el atacante invoca la herramienta por POST:
# medido contra el log real, la linea que queda es "POST /tools/ping"
# y el payload no aparece por ningun lado.
ATAQUES_APP = {
    "lab-sqli-login": {
        "path": "/login", "method": "POST",
        "body": "usuario=admin&clave=' OR '1'='1"},
    "lab-xss-stored": {
        "path": "/comment", "method": "POST",
        "body": "texto=<script>alert(1)</script>"},
    "lab-cmd-injection": {
        "path": "/tools/ping", "method": "POST",
        "body": "host=127.0.0.1; whoami"},
    "lab-upload-webshell": {
        "path": "/admin/upload", "method": "POST",
        "body": 'Content-Disposition: form-data; filename="s.php"'},
    "lab-idor": {
        "path": "/admin/pages/edit/7", "method": "GET",
        "recurso_ajeno": "si"},
    "lab-csrf": {
        "path": "/admin/pages/new", "method": "POST",
        "token_csrf": "ausente"},
}


def _evento(linea_peticion, status="200"):
    metodo, destino = linea_peticion.split(" ", 1)
    ruta, _, query = destino.partition("?")
    return {"method": metodo, "path": ruta, "query": query,
            "status": status, "request_line": linea_peticion, "body": ""}


# ---------------------------------------------------------------
# Cada regla ve su propio ataque
# ---------------------------------------------------------------
@pytest.mark.parametrize("rule_id,peticion", sorted(ATAQUES.items()))
def test_la_regla_dispara_con_el_ataque(rule_id, peticion):
    r = detection.rule(rule_id)
    assert r is not None, rule_id
    assert r.matches(_evento(peticion)), (
        f"{rule_id} no vio su propio ataque: {peticion}")


@pytest.mark.parametrize("rule_id,evento", sorted(ATAQUES_APP.items()))
def test_la_regla_instrumentada_ve_su_ataque(rule_id, evento):
    """Estas reglas no salen del log de acceso, pero tienen que
    detectar de verdad cuando la aplicacion si emite el campo."""
    r = detection.rule(rule_id)
    assert r is not None, rule_id
    assert r.matches(evento), f"{rule_id} no vio su propio ataque"


@pytest.mark.parametrize("rule_id,evento", sorted(ATAQUES_APP.items()))
def test_la_regla_instrumentada_calla_si_falta_el_campo(rule_id, evento):
    """Y el control: sin el campo que exige, no dispara. Es lo que
    impide que vuelva a saltar sobre trafico legitimo."""
    r = detection.rule(rule_id)
    del_servidor = {"method", "path", "query", "status", "request_line"}
    sin_instrumentar = {k: v for k, v in evento.items()
                        if k in del_servidor}
    assert not r.matches(sin_instrumentar), (
        f"{rule_id} dispara sin el campo instrumentado")


def test_cada_regla_tiene_su_caso_segun_de_donde_sale():
    """Si se anade una regla, hay que anadir su ataque al conjunto que
    le corresponde. Asi no vuelve a quedar una sin probar contra el
    log que de verdad va a leer."""
    acceso = {r.rule_id for r in detection.RULES
              if not r.requiere_instrumentacion}
    app = {r.rule_id for r in detection.RULES if r.requiere_instrumentacion}
    assert set(ATAQUES) == acceso
    assert set(ATAQUES_APP) == app


def test_el_payload_url_encodeado_se_ve_igual():
    """El payload viaja codificado; una regla que solo mire la forma
    cruda no detecta nada en un log real."""
    r = detection.rule("lab-path-traversal")
    assert r.matches(_evento("GET /download/../../etc/passwd"))
    assert r.matches(_evento("GET /download/..%2F..%2Fetc%2Fpasswd"))
    assert r.matches(_evento("GET /download/%2e%2e%2f%2e%2e%2fetc"))


# ---------------------------------------------------------------
# Y NO dispara con trafico normal: el control negativo
# ---------------------------------------------------------------
def test_ninguna_regla_salta_con_trafico_normal():
    disparos = detection.scan_log(TRAFICO_NORMAL)
    assert disparos == {}, f"falsos positivos en trafico normal: {disparos}"


@pytest.mark.parametrize("linea", TRAFICO_NORMAL)
def test_cada_peticion_normal_por_separado(linea):
    ev = detection.parse_access_line(linea)
    assert ev is not None
    assert detection.evaluate(ev) == []


def test_redirigir_a_una_ruta_propia_no_dispara():
    """Es el uso legitimo del endpoint."""
    assert not detection.rule("lab-open-redirect").matches(
        _evento("GET /redirect?url=/mi-cuenta"))


def test_ping_a_una_ip_normal_no_dispara():
    assert not detection.rule("lab-cmd-injection").matches(
        _evento("GET /tools/ping?host=8.8.8.8"))


def test_api_de_usuarios_protegida_no_dispara():
    """Con 401 la informacion no salio: no hay nada que detectar."""
    assert not detection.rule("lab-info-disclosure").matches(
        _evento("GET /api/users", status="401"))


def test_una_url_externa_legitima_en_fetch_no_dispara():
    assert not detection.rule("lab-ssrf").matches(
        _evento("GET /fetch?url=https://cdn.propio.com/a.png"))


# ---------------------------------------------------------------
# Honestidad sobre la fuente del log
# ---------------------------------------------------------------
def test_los_ataques_por_cuerpo_declaran_que_necesitan_instrumentacion():
    """El log de acceso NO registra el cuerpo. Una regla que dijera
    detectar ahi un POST de inyeccion estaria mintiendo."""
    for clave in ("sql", "xss_stored", "rce", "csrf"):
        reglas = detection.rules_for(clave)
        assert reglas, clave
        assert all(r.requiere_instrumentacion for r in reglas), clave


def test_las_reglas_de_log_de_acceso_no_miran_el_cuerpo():
    for r in detection.RULES:
        if r.fuente != detection.LOG_ACCESO:
            continue
        assert all(s.campo != "body" for s in r.senales), r.rule_id


def test_la_regla_de_sqli_si_dispara_cuando_hay_cuerpo():
    """Con instrumentacion la deteccion existe; sin ella, no. Las dos
    mitades se afirman por separado."""
    r = detection.rule("lab-sqli-login")
    atacante = {"path": "/login", "body": "usuario=admin'--&password=x",
                "request_line": "POST /login", "status": "302"}
    normal = {"path": "/login", "body": "usuario=ana&password=secreta",
              "request_line": "POST /login", "status": "302"}
    assert r.matches(atacante)
    assert not r.matches(normal)


def test_la_subida_de_webshell_necesita_el_nombre_del_archivo():
    r = detection.rule("lab-upload-webshell")
    assert r.matches({"path": "/admin/upload",
                      "body": 'filename="shell.php"', "status": "200"})
    assert not r.matches({"path": "/admin/upload",
                          "body": 'filename="logo.png"', "status": "200"})


def test_la_cuenta_de_fuentes_cuadra_con_las_reglas():
    c = detection.coverage()
    assert (len(c["detectables_en_log_de_acceso"])
            + len(c["requieren_instrumentacion"])) == c["con_regla"]


# ---------------------------------------------------------------
# Cobertura y trazabilidad
# ---------------------------------------------------------------
def test_todos_los_vectores_del_catalogo_tienen_regla():
    c = detection.coverage()
    assert c["sin_regla"] == []
    assert c["con_regla"] == len(VULNERABILITIES) == 12


def test_cada_regla_hereda_severidad_y_tecnica_sin_duplicarlas():
    """La severidad sale del catalogo y la tecnica del mapeo ATT&CK.
    Copiarlas aqui las desincronizaria a la primera."""
    for r in detection.RULES:
        assert r.level in ("critical", "high", "medium", "low")
        mapeo = attack_map.for_vuln(r.vuln_key)
        if mapeo:
            assert r.techniques == list(mapeo.techniques), r.rule_id


def test_las_etiquetas_sigma_llevan_tactica_y_tecnica():
    r = detection.rule("lab-path-traversal")
    assert "attack.t1190" in r.tags
    assert any(t.startswith("attack.initial_access") for t in r.tags)


def test_csrf_no_inventa_tecnica_attack():
    """ATT&CK no cubre CSRF. La regla existe; la etiqueta, no. No se
    rellena un hueco del marco con un identificador inventado."""
    r = detection.rule("lab-csrf")
    assert r.techniques == []
    assert not any(t.startswith("attack.t") for t in r.tags)


# ---------------------------------------------------------------
# Exportacion a Sigma
# ---------------------------------------------------------------
def test_sigma_tiene_la_forma_del_estandar():
    y = detection.to_sigma(detection.rule("lab-xss-reflected"))
    for campo in ("title:", "id:", "description:", "logsource:",
                  "detection:", "condition:", "falsepositives:", "level:"):
        assert campo in y, campo
    assert "attack.t1059.007" in y


def test_cada_regla_declara_sus_falsos_positivos():
    """Una regla sin falsos positivos declarados es una regla que nadie
    reviso."""
    for r in detection.RULES:
        assert r.falsos_positivos, r.rule_id
        assert "falsepositives:" in detection.to_sigma(r)


def test_las_reglas_que_necesitan_instrumentacion_lo_dicen_en_el_yaml():
    y = detection.to_sigma(detection.rule("lab-sqli-login"))
    assert "log de acceso no lo contiene" in y


def test_el_documento_completo_separa_las_reglas():
    doc = detection.all_sigma()
    assert doc.count("title:") == len(detection.RULES)
    assert doc.count("\n---\n") == len(detection.RULES) - 1


def test_lineas_que_no_son_peticiones_se_ignoran():
    for basura in ("* Running on http://127.0.0.1:5000",
                   " * Debugger is active!", "", "[ok] Base de datos"):
        assert detection.parse_access_line(basura) is None


def test_el_log_de_acceso_se_lee_con_su_formato_real():
    ev = detection.parse_access_line(
        '127.0.0.1 - - [21/Sep/2026 17:00:01] "GET /a?b=c HTTP/1.1" 404 -')
    assert ev == {"method": "GET", "path": "/a", "query": "b=c",
                  "status": "404", "request_line": "GET /a?b=c", "body": ""}


# ---------------------------------------------------------------
# El YAML tiene que ser YAML
# ---------------------------------------------------------------
def test_cada_regla_sigma_es_yaml_valido():
    """El patron de SQLi empieza por una comilla simple, que dentro de
    un escalar YAML entre comillas simples hay que doblar. Sin eso el
    documento no parsea y la regla no la carga ningun SIEM."""
    yaml = pytest.importorskip("yaml")
    for r in detection.RULES:
        doc = yaml.safe_load(detection.to_sigma(r))
        assert doc["id"] == r.rule_id
        assert doc["level"] == r.level
        assert "seleccion" in doc["detection"]
        assert doc["detection"]["condition"] == "seleccion"
        assert doc["falsepositives"]


def test_el_documento_multiparte_carga_entero():
    yaml = pytest.importorskip("yaml")
    docs = [d for d in yaml.safe_load_all(detection.all_sigma()) if d]
    assert len(docs) == len(detection.RULES)
    assert {d["id"] for d in docs} == {r.rule_id for r in detection.RULES}


def test_los_patrones_sobreviven_al_viaje_por_yaml():
    """Un regex que se rompe al escaparlo deja de detectar."""
    import re as _re
    yaml = pytest.importorskip("yaml")
    r = detection.rule("lab-sqli-login")
    doc = yaml.safe_load(detection.to_sigma(r))
    patron = doc["detection"]["seleccion"]["cs-body|re"]
    assert _re.search(patron, "usuario=admin'--", _re.IGNORECASE)
    assert not _re.search(patron, "usuario=ana&password=secreta",
                          _re.IGNORECASE)


# ---------------------------------------------------------------
# Contra el log REAL, no contra lineas que escribi yo
# ---------------------------------------------------------------
# Los tests de arriba construyen el evento a mano, y eso esconde
# exactamente lo que hay que medir. Contra el log que Werkzeug escribio
# mientras el atacante lanzaba el corpus completo aparecieron tres
# defectos que ningun test sintetico habia visto:
#
#   · `lab-cmd-injection` se declaraba detectable en el log de acceso,
#     pero la herramienta se invoca por POST: el payload viaja en el
#     cuerpo y ese log solo guarda "POST /tools/ping". Nunca habria
#     disparado en produccion.
#   · `lab-idor` y `lab-csrf` estaban BIEN marcadas como "exigen
#     instrumentar", pero sus senales miraban solo `path`, asi que
#     contra un log de acceso disparaban con cualquier visita legitima
#     al endpoint: 16 y 2 veces en una sola corrida.
#
# Es el mismo error que el proyecto ya pago en el recon —concluir de
# algo que no era salida de la aplicacion— en su version de deteccion:
# una regla que no se prueba contra el log que va a leer no esta
# probada.
_LOG_REAL = Path(__file__).parent / "fixtures" / "acceso_real.log"


def _lineas_reales():
    texto = _LOG_REAL.read_text(encoding="utf-8", errors="ignore")
    return [ln for ln in texto.splitlines() if not ln.startswith("#")]


def test_el_fixture_es_un_log_de_acceso_de_verdad():
    peticiones = [ln for ln in _lineas_reales()
                  if detection.parse_access_line(ln)]
    assert len(peticiones) > 40, "el log real se quedo corto"


def test_toda_regla_del_log_de_acceso_dispara_con_el_ataque_real():
    """Si una regla dice salir del log de acceso, tiene que verse en
    el log de acceso de un ataque de verdad. La de command injection
    decia eso y no disparaba nunca."""
    conteo = detection.scan_log(_lineas_reales())
    mudas = [r.rule_id for r in detection.RULES
             if not r.requiere_instrumentacion
             and not conteo.get(r.rule_id)]
    assert not mudas, f"declaradas detectables y sin disparar: {mudas}"


def test_ninguna_regla_que_exige_instrumentar_sale_del_log_de_acceso():
    """El guardia estructural que faltaba.

    `requiere_instrumentacion` era prosa en la documentacion: el codigo
    no lo cumplia. Una regla asi tiene que apoyarse en un campo que el
    servidor web no escribe —el cuerpo, o algo que solo la aplicacion
    sabe— o acaba disparando sobre trafico normal."""
    conteo = detection.scan_log(_lineas_reales())
    filtradas = [r.rule_id for r in detection.RULES
                 if r.requiere_instrumentacion and conteo.get(r.rule_id)]
    assert not filtradas, f"disparan sin instrumentacion: {filtradas}"


def test_una_regla_de_app_log_se_apoya_en_un_campo_que_el_servidor_no_ve():
    """La razon por la que lo anterior se cumple, fijada aparte: si
    alguien anade una regla LOG_APP cuyas senales solo miran `path`,
    este test cae aunque el log de ejemplo no la active."""
    del_servidor = {"request_line", "path", "query", "status"}
    for r in detection.RULES:
        if not r.requiere_instrumentacion:
            continue
        campos = {s.campo for s in r.senales}
        assert campos - del_servidor, (
            f"{r.rule_id} exige instrumentar pero todas sus senales "
            f"salen del log de acceso: {sorted(campos)}")


def test_el_trafico_legitimo_del_mismo_log_no_dispara_de_mas():
    """Control negativo con datos reales: las peticiones normales que
    el propio atacante hizo para autenticarse y navegar."""
    benignas = [ln for ln in _lineas_reales()
                if (ev := detection.parse_access_line(ln))
                and ev["path"] in ("/", "/login", "/admin", "/logout")]
    assert benignas, "el log real no trae trafico de control"
    for ln in benignas:
        assert not detection.evaluate(detection.parse_access_line(ln)), ln
