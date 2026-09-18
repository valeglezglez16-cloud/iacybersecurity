"""Guia de remediacion para hallazgos contra hosts desplegados.

Cuando no hay codigo fuente no hay parche, asi que el entregable es
esta guia. Dos invariantes importan: que el catalogo siga siendo la
fuente unica (nada duplicado aqui) y que TODA vulnerabilidad del
catalogo tenga procedimiento de verificacion — una guia que dice que
cambiar pero no como comprobarlo deja el cierre en una opinion.
"""
from attacks.remediation import (
    _VERIFICACION,
    key_for,
    remediation_for,
    remediation_report,
)
from lab.catalog import CATALOG


# ---------------------------------------------------------------
# Invariantes contra el catalogo
# ---------------------------------------------------------------
def test_toda_vulnerabilidad_del_catalogo_tiene_verificacion():
    """Si se agrega una vuln al catalogo hay que decir como verificar
    su cierre. Este test es el recordatorio."""
    faltan = [k for k in CATALOG if k not in _VERIFICACION]
    assert faltan == [], f"sin procedimiento de verificacion: {faltan}"


def test_toda_vulnerabilidad_del_catalogo_tiene_guia():
    for key in CATALOG:
        rem = remediation_for(key)
        assert rem is not None, f"sin guia: {key}"
        assert rem.pasos, f"sin pasos: {key}"


def test_la_guia_no_duplica_datos_del_catalogo():
    """Severidad, CVSS, OWASP y CWE salen del catalogo, no de aqui."""
    v = CATALOG["sql"]
    rem = remediation_for("sql")
    assert rem.severity == v.severity
    assert rem.cvss == v.cvss
    assert rem.owasp == v.owasp
    assert rem.cwe == v.cwe
    assert rem.pasos == list(v.mitigation)


# ---------------------------------------------------------------
# Traduccion de nombres
# ---------------------------------------------------------------
def test_nombre_del_fuzzer_se_traduce_a_clave():
    assert key_for("SQL Injection") == "sql"
    assert key_for("XSS Reflejado") == "xss_reflected"
    assert key_for("Path Traversal") == "path"
    assert key_for("Open Redirect") == "redirect"
    assert key_for("Command Injection") == "cmd"
    assert key_for("SSTI") == "ssti"


def test_clave_del_catalogo_se_acepta_directa():
    assert key_for("sql") == "sql"
    assert key_for("redirect") == "redirect"


def test_nombre_con_sufijo_se_resuelve_por_prefijo():
    """El catalogo llama a la vuln "SQL Injection - Login Bypass"."""
    assert key_for("SQL Injection - Login Bypass") == "sql"


def test_mayusculas_y_espacios_no_importan():
    assert key_for("  sql injection  ") == "sql"
    assert key_for("OPEN REDIRECT") == "redirect"


def test_nombre_desconocido_no_inventa_guia():
    """Mejor no dar guia que dar la equivocada."""
    assert key_for("Vulnerabilidad rarisima") == ""
    assert remediation_for("Vulnerabilidad rarisima") is None


def test_nombre_vacio():
    assert key_for("") == ""
    assert key_for(None) == ""
    assert remediation_for("") is None


# ---------------------------------------------------------------
# Contenido de la guia
# ---------------------------------------------------------------
def test_la_guia_dice_como_verificar_el_cierre():
    rem = remediation_for("SQL Injection")
    assert rem.verificacion
    # el cierre de SQLi no se prueba solo con que no haya error
    assert "parametrizada" in rem.verificacion


def test_verificacion_de_rce_distingue_recuperar_de_ejecutar():
    """Leccion ya pagada: recuperar el archivo subido es normal; lo que
    prueba ejecucion es la extension de la ruta servida."""
    rem = remediation_for("rce")
    assert "RUTA SERVIDA" in rem.verificacion


def test_verificacion_de_redirect_menciona_resolver_el_host():
    rem = remediation_for("Open Redirect")
    assert "urljoin" in rem.verificacion


def test_es_una_dataclass_serializable():
    d = remediation_for("sql").to_dict()
    assert isinstance(d, dict)
    assert d["key"] == "sql" and d["pasos"]


# ---------------------------------------------------------------
# Informe
# ---------------------------------------------------------------
def test_informe_deduplica_por_clave():
    """Cinco parametros inyectables comparten una sola guia: el arreglo
    es el mismo."""
    md = remediation_report(["SQL Injection"] * 5)
    assert md.count("## SQL Injection") == 1


def test_informe_ordena_por_gravedad():
    md = remediation_report(["Open Redirect", "SQL Injection"])
    assert md.index("SQL Injection") < md.index("Open Redirect")


def test_informe_incluye_el_objetivo():
    md = remediation_report(["SQL Injection"], target="https://midominio.com")
    assert "https://midominio.com" in md


def test_informe_avisa_que_no_aplica_cambios():
    """El informe reemplaza al parche: tiene que quedar explicito que
    nadie toco el codigo del objetivo."""
    md = remediation_report(["SQL Injection"])
    assert "NO aplica cambios" in md


def test_informe_marca_el_codigo_como_ilustrativo():
    md = remediation_report(["SQL Injection"])
    assert "ILUSTRATIVO" in md


def test_informe_lista_los_hallazgos_sin_guia():
    md = remediation_report(["SQL Injection", "Cosa desconocida"])
    assert "Hallazgos sin guia automatica" in md
    assert "Cosa desconocida" in md


def test_informe_vacio_no_rompe():
    md = remediation_report([])
    assert "Sin hallazgos" in md


def test_informe_incluye_verificacion_por_vulnerabilidad():
    md = remediation_report(["SQL Injection", "Open Redirect"])
    assert md.count("### Como verificar el cierre") == 2
