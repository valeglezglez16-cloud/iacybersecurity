"""Remediacion: que cambiar cuando NO podes parchear el codigo.

Contra los targets del lab el ciclo termina aplicando un fix: el
patron vulnerable es texto literal de `cms/app.py` y `apply_patch` lo
reemplaza. Contra un host desplegado eso es imposible por definicion —
no tenes el archivo. El entregable, entonces, no es un parche: es una
guia de remediacion accionable mas un procedimiento de verificacion.

Las tres piezas que necesita quien va a arreglarlo:

  1. QUE cambiar, en pasos concretos (viene del catalogo: `mitigation`).
  2. COMO se ve el patron correcto (viene de `fix_code`; es ILUSTRATIVO,
     no se pega tal cual en otro codigo: usa las variables del lab).
  3. COMO comprobar que quedo cerrado, con la senal negativa concreta
     que hay que observar. Sin esto, "ya lo arreglamos" es una opinion.

El catalogo sigue siendo la fuente unica: aqui no se duplica ni la
explicacion, ni el impacto, ni las referencias, ni el CVSS.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional

from lab.catalog import CATALOG

# Nombre que usan el fuzzer y el recon -> clave del catalogo.
# El fuzzer no conoce las claves del lab: reporta nombres legibles.
_ALIASES: Dict[str, str] = {
    "sql injection": "sql",
    "sqli": "sql",
    "inyeccion sql": "sql",
    "xss reflejado": "xss_reflected",
    "reflected xss": "xss_reflected",
    "xss": "xss_reflected",
    "xss almacenado": "xss_stored",
    "stored xss": "xss_stored",
    "ssti": "ssti",
    "server-side template injection": "ssti",
    "path traversal": "path",
    "directory traversal": "path",
    "lfi": "path",
    "open redirect": "redirect",
    "redireccion abierta": "redirect",
    "command injection": "cmd",
    "inyeccion de comandos": "cmd",
    "rce": "rce",
    "file upload rce": "rce",
    "idor": "idor",
    "ssrf": "ssrf",
    "csrf": "csrf",
    "information disclosure": "info",
    "fuga de informacion": "info",
}

# Como comprobar que el arreglo cerro de verdad la vulnerabilidad.
# Se describe la senal NEGATIVA concreta que hay que observar, no un
# generico "volver a probar": lo que prueba el cierre es que el mismo
# payload deje de producir el efecto, no que la pagina responda 200.
_VERIFICACION: Dict[str, str] = {
    "sql": (
        "Relanzar el mismo payload y comprobar las tres cosas: (a) la "
        "respuesta ya no contiene firmas de error SQL, (b) el par "
        "TRUE/FALSE deja de divergir en tamano, y (c) el payload "
        "temporal (WITH RECURSIVE / SLEEP) ya no produce retardo. Si "
        "solo se filtran comillas, (c) sigue disparando: la unica "
        "senal de cierre real es la consulta parametrizada."),
    "xss_reflected": (
        "Enviar el marcador con markup (`<xTOKEN>`) y comprobar que en "
        "la respuesta vuelve escapado (`&lt;xTOKEN&gt;`). Ojo: un "
        "payload URL-encodeado se refleja intacto sin ser vulnerable, "
        "porque no lleva '<' que escapar — hay que exigir el markup "
        "ORIGINAL."),
    "xss_stored": (
        "Publicar el marcador, recargar la vista que lo lista y "
        "comprobar que aparece escapado. Verificar en la vista de "
        "lectura, no solo en la respuesta del POST."),
    "ssti": (
        "Enviar `{{8888*8888}}` y comprobar que la respuesta NO "
        "contiene 78996544. Que el template vuelva literal es el "
        "resultado esperado."),
    "path": (
        "Pedir `../../../../etc/passwd` y sus variantes codificadas "
        "(`..%2f`, `....//`) y comprobar que ninguna devuelve contenido "
        "tipo `root:x:0:0:`. Probar tambien la variante Windows "
        "(`windows/win.ini`)."),
    "cmd": (
        "Enviar el separador con `echo <token>` y comprobar que el "
        "token NO aparece fuera del eco del formulario. Importante: el "
        "formulario re-pinta el payload HTML-escapado, asi que hay que "
        "descontar todas las variantes del eco antes de buscarlo."),
    "redirect": (
        "Pedir la redireccion hacia un host externo y resolver el "
        "Location con urljoin, como hace el navegador. El cierre es que "
        "el host resultante siga siendo el propio. Comparar por "
        "substring da falso positivo con `/%5C/host-externo`."),
    "rce": (
        "Subir un archivo con extension ejecutable y comprobar que la "
        "RUTA SERVIDA ya no la conserva (el fix renombra a un uuid con "
        "extension inocua). Que el archivo se pueda recuperar es "
        "normal en cualquier gestor de archivos: no prueba ejecucion."),
    "idor": (
        "Autenticarse como un usuario y pedir el recurso de otro. El "
        "cierre es 403/404, no un 200 con contenido ajeno. Comprobar "
        "con al menos dos identificadores distintos."),
    "ssrf": (
        "Pedir una URL interna (169.254.169.254, 127.0.0.1, "
        "file://) y comprobar que la aplicacion la rechaza ANTES de "
        "resolverla. Verificar tambien redirecciones encadenadas: un "
        "host publico que redirige a uno interno."),
    "csrf": (
        "Repetir la peticion de cambio de estado sin el token y "
        "comprobar que se rechaza. Repetirla con un token de OTRA "
        "sesion y comprobar que tambien se rechaza."),
    "info": (
        "Forzar errores (rutas inexistentes, tipos invalidos) y "
        "comprobar que la respuesta ya no trae stack traces, rutas del "
        "sistema de archivos ni valores de configuracion. Confirmar "
        "que el modo debug esta apagado."),
}


@dataclass
class Remediation:
    """Guia accionable para cerrar una vulnerabilidad hallada."""

    key: str
    vuln: str
    severity: str
    cvss: float
    owasp: str
    cwe: str
    resumen: str
    impacto: str
    pasos: List[str] = field(default_factory=list)
    patron_correcto: str = ""
    verificacion: str = ""
    referencias: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def key_for(vuln: str) -> str:
    """Traduce el nombre de un hallazgo a una clave del catalogo.

    Devuelve "" si no hay correspondencia: mejor no dar guia que dar la
    guia equivocada.
    """
    raw = (vuln or "").strip().lower()
    if not raw:
        return ""
    if raw in CATALOG:
        return raw
    if raw in _ALIASES:
        return _ALIASES[raw]
    # Coincidencia por prefijo: el fuzzer anade sufijos ("SQL Injection
    # - Login Bypass"). Se ordena por longitud para que el alias mas
    # especifico gane sobre el mas corto.
    for alias in sorted(_ALIASES, key=len, reverse=True):
        if raw.startswith(alias):
            return _ALIASES[alias]
    return ""


def remediation_for(vuln: str) -> Optional[Remediation]:
    """Guia de remediacion para un hallazgo, o None si no se reconoce."""
    key = key_for(vuln)
    if not key or key not in CATALOG:
        return None
    v = CATALOG[key]
    return Remediation(
        key=key,
        vuln=v.name,
        severity=v.severity,
        cvss=v.cvss,
        owasp=v.owasp,
        cwe=v.cwe,
        resumen=v.explanation,
        impacto=v.impact,
        pasos=list(v.mitigation),
        patron_correcto=v.fix_code,
        verificacion=_VERIFICACION.get(key, ""),
        referencias=list(v.references),
    )


def remediation_report(vulns: List[str], target: str = "") -> str:
    """Informe Markdown de remediacion para una lista de hallazgos.

    Deduplica por clave: cinco parametros inyectables comparten una
    sola guia, porque el arreglo es el mismo.
    """
    vistos: List[str] = []
    guias: List[Remediation] = []
    sin_guia: List[str] = []
    for name in vulns:
        rem = remediation_for(name)
        if rem is None:
            if name not in sin_guia:
                sin_guia.append(name)
            continue
        if rem.key in vistos:
            continue
        vistos.append(rem.key)
        guias.append(rem)

    # Mas grave primero.
    guias.sort(key=lambda r: r.cvss, reverse=True)

    lines = ["# Guia de remediacion", ""]
    if target:
        lines += [f"Objetivo: `{target}`", ""]
    lines += [
        "Este informe NO aplica cambios. Contra un host desplegado no se ",
        "dispone del codigo fuente, asi que cada entrada describe que ",
        "cambiar, como se ve el patron correcto y como comprobar que el ",
        "arreglo cerro la vulnerabilidad.",
        "",
        "El bloque de codigo es ILUSTRATIVO: viene del catalogo del lab y ",
        "usa sus variables. Hay que adaptarlo al codigo real.",
        "",
    ]

    if not guias:
        lines += ["_Sin hallazgos con guia de remediacion._", ""]

    for r in guias:
        lines += [
            f"## {r.vuln}",
            "",
            f"**Severidad:** {r.severity} · **CVSS:** {r.cvss} · "
            f"**{r.owasp}** · **{r.cwe}**",
            "",
            r.resumen,
            "",
            f"**Impacto.** {r.impacto}",
            "",
            "### Que cambiar",
            "",
        ]
        lines += [f"{i}. {paso}" for i, paso in enumerate(r.pasos, 1)]
        if r.patron_correcto:
            lines += ["", "### Patron correcto (ilustrativo)", "",
                      "```python", r.patron_correcto.strip(), "```"]
        if r.verificacion:
            lines += ["", "### Como verificar el cierre", "", r.verificacion]
        if r.referencias:
            lines += ["", "### Referencias", ""]
            lines += [f"- {ref}" for ref in r.referencias]
        lines.append("")

    if sin_guia:
        lines += ["## Hallazgos sin guia automatica", "",
                  "No corresponden a ninguna entrada del catalogo; hay que "
                  "documentarlos a mano:", ""]
        lines += [f"- {name}" for name in sin_guia]
        lines.append("")

    return "\n".join(lines)
