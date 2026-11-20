"""Estructura: ningun tipo de hallazgo del recon se pierde en silencio.

El recon de DOMINIO ya tenia esta guarda (`_EMAIL_KINDS` en
`test_domain_recon.py`). El de RUTAS no, y es el mismo despacho por
`kind` con la misma trampa: `verify_checks` compara el tipo contra una
cadena de `if/elif`, y lo que no case queda INCONCLUSIVE. INCONCLUSIVE
no es reportable, asi que un tipo sin rama **se detecta bien y
desaparece del informe**. Es un falso negativo silencioso, que en este
proyecto es el modo de fallo mas caro: nadie lo ve.

Ese agujero ya se pago TRES veces, las tres documentadas en CLAUDE.md:
MTA-STS, TLS-RPT y `spf-ptr`. Las tres se detectaban y la corroboracion
las tumbaba. Acordarse no es una garantia, asi que aqui se exige por
estructura.

Los tipos NO se leen de una lista escrita a mano —se desincronizaria—:
se sacan del codigo. Los literales, con el AST de `attacks/recon.py`
(por AST y no por texto, que es otra leccion ya pagada: un grep casa
con los comentarios que EXPLICAN el problema); los dinamicos,
ejerciendo los criterios puros que los producen, igual que hace la
prueba del lado de dominio.
"""
import ast
import pathlib

from attacks import headers as H
from attacks import subrecursos as S

RAIZ = pathlib.Path(__file__).resolve().parent.parent / "attacks"


def _literales_de_check(ruta: pathlib.Path) -> set:
    """Primer argumento de cada `_check(...)` que sea literal."""
    arbol = ast.parse(ruta.read_text(encoding="utf-8"))
    fuera = set()
    for n in ast.walk(arbol):
        if (isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
                and n.func.id == "_check" and n.args
                and isinstance(n.args[0], ast.Constant)
                and isinstance(n.args[0].value, str)):
            fuera.add(n.args[0].value)
    return fuera


def _kinds_del_despacho(ruta: pathlib.Path, nombre: str) -> tuple:
    """(exactos, prefijos) con los que esa funcion compara `kind`."""
    arbol = ast.parse(ruta.read_text(encoding="utf-8"))
    fn = next(n for n in ast.walk(arbol)
              if isinstance(n, ast.FunctionDef) and n.name == nombre)
    exactos, prefijos = set(), set()
    for n in ast.walk(fn):
        if isinstance(n, ast.Compare) and isinstance(n.left, ast.Name) \
                and n.left.id == "kind":
            for comp in n.comparators:
                if isinstance(comp, ast.Constant) \
                        and isinstance(comp.value, str):
                    exactos.add(comp.value)
                elif isinstance(comp, (ast.Tuple, ast.List)):
                    for e in comp.elts:
                        if isinstance(e, ast.Constant) \
                                and isinstance(e.value, str):
                            exactos.add(e.value)
        if (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                and n.func.attr == "startswith"
                and isinstance(n.func.value, ast.Name)
                and n.func.value.id == "kind"):
            for a in n.args:
                if isinstance(a, ast.Constant):
                    prefijos.add(str(a.value))
                elif isinstance(a, (ast.Tuple, ast.List)):
                    for e in a.elts:
                        if isinstance(e, ast.Constant):
                            prefijos.add(str(e.value))
    return exactos, prefijos


def kinds_dinamicos() -> set:
    """Los que no son literales en `recon.py`: se ejercen sus criterios.

    `recon.py` los pasa como `h["kind"]`, asi que el AST no los ve. Se
    obtienen llamando a las funciones puras que los producen con
    valores que los disparan — si una deja de emitir un tipo, aqui se
    nota.
    """
    fuera = set()
    for valor in ("default-src *; script-src 'unsafe-inline'",
                  "default-src 'none'"):
        fuera |= {h["kind"] for h in H.csp_findings(valor)}
    for valor in ("max-age=0", "invalido", "max-age=100"):
        fuera |= {h["kind"] for h in H.hsts_findings(valor, "https")}
    fuera |= {h["kind"] for h in H.csp_report_only_findings(
        "", "default-src 'none'")}
    fuera |= {h["kind"] for h in H.csp_report_only_findings(
        "", "default-src 'none'; report-uri /x")}
    fuera |= {h["kind"] for h in H.cookie_findings("s", "None", False)}
    fuera |= {h["kind"] for h in H.cookie_prefix_findings(
        "__Host-s", False, True, "/x")}
    fuera |= {h["kind"] for h in H.cookie_prefix_findings(
        "__host-s", True, False, "/")}
    fuera |= {h["kind"] for h in S.sri_findings(
        '<script src="https://ajeno.test/a.js"></script>'
        '<script src="http://ajeno.test/b.js" integrity="sha384-corto">'
        '</script>', "https://mio.test", "text/html")}
    return fuera


def kinds_emitidos() -> set:
    return _literales_de_check(RAIZ / "recon.py") | kinds_dinamicos()


# ---------------------------------------------------------------
# La guarda
# ---------------------------------------------------------------
def test_los_criterios_puros_siguen_emitiendo_sus_tipos():
    """Si esta prueba se queda corta, la siguiente mide de menos.

    `kinds_dinamicos()` solo vale como inventario si de verdad dispara
    los criterios. Una funcion que deje de emitir —por un cambio de
    firma, o porque el valor de prueba ya no la activa— vaciaria el
    conjunto y la guarda de abajo pasaria sin comprobar nada. Es la
    misma leccion que «un criterio sin trampa no esta medido», aplicada
    a la trampa de esta prueba.
    """
    dinamicos = kinds_dinamicos()
    for esperado in ("csp-unsafe-inline", "hsts-desactivada",
                     "cookie-samesite-none", "sri-ausente",
                     "csp-solo-informe", "cookie-prefijo-invalido"):
        assert esperado in dinamicos, (
            f"{esperado} ya no lo emite su criterio: o cambio de nombre "
            f"—y hay que actualizar su rama de corroboracion— o el valor "
            f"de prueba dejo de dispararlo y este inventario mide de "
            f"menos")


def test_todo_kind_del_recon_tiene_rama_de_corroboracion():
    """La regla dura, exigida por estructura.

    Un tipo sin rama en `verify_checks` no queda «sin corroborar»:
    queda INCONCLUSIVE, que no es reportable, asi que el hallazgo se
    PIERDE. Medido tres veces en este proyecto (MTA-STS, TLS-RPT,
    `spf-ptr`), siempre igual: la deteccion funcionaba y la
    corroboracion la tumbaba.
    """
    from attacks import recon_verify

    exactos, prefijos = _kinds_del_despacho(
        RAIZ / "recon_verify.py", "verify_checks")
    assert exactos, "no se pudo leer el despacho: la prueba no mide nada"

    def cubierto(k):
        return k in exactos or any(k.startswith(p) for p in prefijos)

    sin_rama = sorted(k for k in kinds_emitidos() if not cubierto(k))
    assert not sin_rama, (
        f"tipos de hallazgo sin procedimiento de corroboracion: "
        f"{sin_rama}. Se detectan y no llegan al informe. Anade su rama "
        f"en recon_verify.verify_checks, o el hallazgo es un falso "
        f"negativo silencioso.")
    # Y que el modulo exponga de verdad lo que el despacho nombra.
    assert hasattr(recon_verify, "verify_checks")


# Deuda CONOCIDA y acotada, no un descuido: tipos del recon que no
# tienen entrada en `FINDING_MAP`. No corrompen ninguna cifra —
# `coverage()` se calcula sobre `RECON_APLICABLES`, una lista curada de
# tecnicas, asi que un tipo sin mapear solo puede dejar el porcentaje
# POR DEBAJO, nunca inflarlo—, pero el anexo de trazabilidad no los
# nombra. Mapearlos exige leer la ficha oficial de cada tecnica, y
# CLAUDE.md prohibe inventar un identificador, asi que se declara la
# deuda en vez de rellenarla a ojo.
_SIN_MAPEO_CONOCIDO = frozenset({
    "cookie", "cookie-prefijo-aparente", "cookie-prefijo-invalido",
    "cookie-samesite-none", "csp-informe-sin-destino", "csp-solo-informe",
    "csp-unsafe-inline", "hsts-corta", "hsts-desactivada", "hsts-invalida",
    "sourcemap-expuesto", "sourcemap-incrustado", "sri-ausente",
    "subrecurso-http",
})


def test_el_mapeo_attack_no_pierde_terreno():
    """Tope, no exigencia: la deuda puede bajar, no subir.

    Un tipo nuevo sin mapeo falla aqui. Uno que se mapee hay que
    quitarlo de `_SIN_MAPEO_CONOCIDO`, porque una deuda que se declara
    mas grande de lo que es tambien es un dato falso.
    """
    from lab.attack_map import FINDING_MAP

    sin_mapeo = {k for k in kinds_emitidos() if k not in FINDING_MAP}
    nuevos = sorted(sin_mapeo - _SIN_MAPEO_CONOCIDO)
    assert not nuevos, (
        f"tipos de hallazgo nuevos sin mapeo ATT&CK: {nuevos}. CLAUDE.md "
        f"dice que cada tipo del recon se mapea; anadelo a FINDING_MAP "
        f"leyendo la ficha oficial, nunca inventando el identificador.")
    saldados = sorted(_SIN_MAPEO_CONOCIDO - sin_mapeo)
    assert not saldados, (
        f"estos ya tienen mapeo y siguen declarados como deuda: "
        f"{saldados}. Quitalos de _SIN_MAPEO_CONOCIDO.")
