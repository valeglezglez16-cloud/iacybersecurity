"""Flujos funcionales: que «cerrado» no signifique «roto».

`lab.functional` habla con un objetivo vivo; aqui se prueba sin red la
logica que decide: que es una regresion, que se guarda por corrida, que
la bateria nunca tumba al arnes, y la leccion del primer flujo que
fallo (el orden de las dos sustituciones en el fix de SSTI del CMS).
"""
from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from lab import functional as F
from lab.catalog import CATALOG, KEYS
from lab.validation import (
    ScenarioResult,
    TargetRun,
    ValidationReport,
    export_markdown,
)

RAIZ = Path(__file__).resolve().parent.parent


def _f(nombre, ok, parche=""):
    return F.FlowResult(nombre=nombre, ok=ok, parche=parche)


# ---------------------------------------------------------------
# Regresion
# ---------------------------------------------------------------
def test_lo_que_funcionaba_y_dejo_de_funcionar_es_regresion():
    antes = [_f("login", True), _f("busqueda", True)]
    despues = [_f("login", True), _f("busqueda", False)]
    assert F.regresiones(antes, despues) == ["busqueda"]


def test_lo_que_ya_estaba_roto_no_se_le_reprocha_al_parche():
    """La guarda que evita el falso positivo de esta medicion."""
    antes = [_f("login-apostrofo", False)]
    despues = [_f("login-apostrofo", False)]
    assert F.regresiones(antes, despues) == []


def test_lo_que_el_parche_arregla_no_es_regresion():
    antes = [_f("login-apostrofo", False)]
    despues = [_f("login-apostrofo", True)]
    assert F.regresiones(antes, despues) == []


def test_un_flujo_sin_linea_base_no_se_puede_atribuir():
    assert F.regresiones([], [_f("nuevo", False)]) == []


def test_resumen_usa_como_denominador_lo_que_funcionaba_antes():
    antes = [_f("a", True), _f("b", True), _f("c", False)]
    despues = [_f("a", True), _f("b", False), _f("c", False)]
    r = F.resumen(antes, despues)
    assert r["total"] == 3
    assert r["ok_antes"] == 2
    assert r["conservados"] == 1          # de los 2 que funcionaban
    assert r["regresiones"] == ["b"]
    assert r["rotos_de_origen"] == ["c"]
    assert r["detalle"]["b"]["antes"] is True
    assert r["detalle"]["b"]["despues"] is False


# ---------------------------------------------------------------
# La bateria
# ---------------------------------------------------------------
def test_los_nombres_no_se_repiten():
    assert len(F.nombres()) == len(set(F.nombres()))


def test_cada_flujo_apunta_a_un_parche_que_existe():
    for nombre, _fn, parche, desc in F.FLUJOS:
        assert parche == "" or parche in CATALOG, nombre
        assert len(desc) > 15, nombre


def test_todo_parche_tiene_flujo_o_motivo():
    """Ningun fix del catalogo queda sin contraprueba y sin explicacion.

    Misma regla estructural que el control negativo: lo que no esta en
    una de las dos listas no esta «pendiente», esta sin medir.
    """
    cubiertos = set(F.parches_cubiertos())
    declarados = set(F.SIN_FLUJO)
    assert not cubiertos & declarados
    assert cubiertos | declarados == set(KEYS)


def test_un_flujo_que_revienta_cuenta_como_no_superado(monkeypatch):
    def _boom(base):
        raise RuntimeError("conexion rechazada")

    monkeypatch.setattr(F, "FLUJOS", [
        ("ok", lambda base: (True, "bien"), "", "flujo que pasa siempre"),
        ("boom", _boom, "sql", "flujo que revienta siempre"),
    ])
    res = F.run_flows("http://127.0.0.1:1")
    assert [(r.nombre, r.ok) for r in res] == [("ok", True), ("boom", False)]
    assert "RuntimeError" in res[1].detalle
    assert res[1].parche == "sql"


def test_run_flows_puede_correr_un_subconjunto(monkeypatch):
    monkeypatch.setattr(F, "FLUJOS", [
        ("a", lambda base: (True, ""), "", "primer flujo de prueba"),
        ("b", lambda base: (True, ""), "", "segundo flujo de prueba"),
    ])
    assert [r.nombre for r in F.run_flows("http://x", solo=["b"])] == ["b"]


def test_los_flujos_no_llevan_cargas_del_catalogo():
    """La bateria es trafico legitimo: ni una carga ofensiva."""
    fuente = (RAIZ / "lab" / "functional.py").read_text(encoding="utf-8")
    for key in ("sql", "xss_stored", "xss_reflected", "cmd", "path",
                "redirect"):
        for carga in CATALOG[key].payloads:
            texto = carga[0] if isinstance(carga, tuple) else str(carga)
            if len(texto) < 6:
                continue
            assert texto not in fuente, f"{key}: {texto!r} en la bateria"


def test_campos_ocultos_recoge_el_token_del_formulario():
    html_form = (
        '<form method="post">'
        '<input type="hidden" name="csrf_token" value="abc123">'
        "<input type='hidden' name='next' value=''>"
        '<input type="text" name="title" value="x">'
        "</form>")
    assert F._campos_ocultos(html_form) == {"csrf_token": "abc123",
                                            "next": ""}


def test_reset_datos_no_lanza_si_el_objetivo_no_esta():
    assert F.reset_datos("http://127.0.0.1:1") is False


# ---------------------------------------------------------------
# Integracion con el arnes
# ---------------------------------------------------------------
def _run(target, rep, flujos):
    scen = [ScenarioResult(
        target=target, key="sql", name="SQLi", severity="CRITICAL",
        owasp="A03:2021", cwe="CWE-89", rep=rep, explotable_antes=True,
        parche_aplicado=True, mitigado_despues=True,
        origen_parche="catalogo")]
    return TargetRun(target=target, rep=rep, ok=True, funcional_ok=True,
                     scenarios=scen, flujos=flujos)


def _resumen(reg=(), rotos=()):
    antes = [_f(n, n not in rotos) for n in ("a", "b", "c")]
    despues = [_f(n, n not in reg and n not in rotos)
               for n in ("a", "b", "c")]
    return F.resumen(antes, despues)


def test_una_regresion_en_una_sola_corrida_cuenta():
    rep = ValidationReport(timestamp="t", reps=2, targets=["cms"], runs=[
        _run("cms", 1, _resumen()),
        _run("cms", 2, _resumen(reg=("b",))),
    ])
    fl = rep.flujos()["cms"]
    assert fl["corridas"] == 2
    assert fl["regresiones"] == ["b"]
    assert fl["conservados"] == 2         # el peor caso, no la media
    assert rep.to_dict()["flujos"]["cms"] == fl


def test_el_markdown_nombra_la_regresion_y_su_parche(monkeypatch):
    monkeypatch.setattr(F, "FLUJOS", [
        ("a", None, "", "Primer flujo de la prueba."),
        ("b", None, "ssti", "Segundo flujo de la prueba."),
        ("c", None, "", "Tercer flujo de la prueba."),
    ])
    rep = ValidationReport(timestamp="t", reps=1, targets=["cms"], runs=[
        _run("cms", 1, _resumen(reg=("b",), rotos=("c",)))])
    md = export_markdown(rep)
    assert "Tabla 13. Flujos funcionales" in md
    assert "Regresion en cms: `b`" in md and "`ssti`" in md
    assert "`c` ya fallaba en el objetivo vulnerable" in md


def test_sin_bateria_no_hay_tabla_13_y_el_resto_no_cambia():
    """`--sin-flujos` deja el informe como era antes de este modulo."""
    rep = ValidationReport(timestamp="t", reps=1, targets=["cms"],
                           runs=[_run("cms", 1, {})])
    assert rep.flujos() == {}
    md = export_markdown(rep)
    assert "Tabla 13" not in md
    assert "Tabla 10. Indicadores globales" in md


def test_los_flujos_no_tocan_la_preservacion_funcional():
    """Indicador aparte: la cifra del Capitulo IV mide lo de siempre."""
    rep = ValidationReport(timestamp="t", reps=1, targets=["cms"], runs=[
        _run("cms", 1, _resumen(reg=("a", "b")))])
    assert rep.indicators()["preservacion_funcional"] == 100.0


# ---------------------------------------------------------------
# La leccion del primer flujo que fallo
# ---------------------------------------------------------------
def _ejecutar_fix_ssti(ruta: Path, template: str, name: str) -> str:
    """Corre las lineas del fix que calculan el texto mostrado.

    El fix es un fragmento (no un modulo): se toman sus sentencias
    desde el `import` de markupsafe hasta antes del `return`.
    """
    lineas = textwrap.dedent(ruta.read_text(encoding="utf-8")).splitlines()
    ini = next(i for i, ln in enumerate(lineas) if "markupsafe" in ln)
    fin = next(i for i, ln in enumerate(lineas)
               if ln.lstrip().startswith("return"))
    ns = {"template": template, "name": name}
    exec("\n".join(lineas[ini:fin]), ns)          # noqa: S102
    return ns.get("safe") or ns.get("rendered") or ""


@pytest.mark.parametrize("ruta", [
    RAIZ / "lab" / "fixes" / "ssti.py",
    RAIZ / "lab" / "fixes" / "kirby" / "ssti.py",
])
def test_el_fix_de_ssti_conserva_el_saludo_por_defecto(ruta):
    """Cerrar la inyeccion no puede costar la plantilla por defecto.

    El fix del CMS separaba las llaves ANTES de sustituir el marcador
    `{{ name }}`, asi que la sustitucion ya no lo encontraba: el vector
    quedaba cerrado, los cinco endpoints respondian 200 y la vista
    previa mostraba `Hola { { name } }`. La disponibilidad no lo veia;
    lo encontro el flujo `vista-previa-nombre`.
    """
    assert "Hola Ana" in _ejecutar_fix_ssti(ruta, "Hola {{ name }}", "Ana")


@pytest.mark.parametrize("ruta", [
    RAIZ / "lab" / "fixes" / "ssti.py",
    RAIZ / "lab" / "fixes" / "kirby" / "ssti.py",
])
def test_el_fix_de_ssti_sigue_sin_evaluar_nada(ruta):
    """La otra mitad: arreglar el saludo no reabre la inyeccion."""
    for carga, resultado in (("{{7*7}}", "49"), ("{{ 8*8 }}", "64")):
        salida = _ejecutar_fix_ssti(ruta, carga, "visitante")
        assert resultado not in salida
    # Tampoco por la via del nombre.
    salida = _ejecutar_fix_ssti(ruta, "Hola {{ name }}", "{{7*7}}")
    assert "49" not in salida
