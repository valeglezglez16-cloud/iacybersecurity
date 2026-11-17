"""Control negativo sobre los vectores del catalogo.

`lab.control_validation` corre contra objetivos vivos; aqui se prueba
todo lo que se puede probar sin red: que ningun vector quede sin
clasificar, que cada control tenga la FORMA que su vector desempaqueta,
que el veredicto mire el control antes que el ataque, y la leccion que
dejo el primer control que disparo (los marcadores de IDOR).
"""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from attacks.vectors import VECTORS, idor
from lab import control_validation as cv
from lab.catalog import CATALOG, KEYS

BASE = "http://127.0.0.1:5999"
RAIZ = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------
# Cobertura: nada sin clasificar
# ---------------------------------------------------------------
def test_todo_vector_tiene_control_o_motivo():
    """Un vector nuevo en el catalogo obliga a decidir aqui.

    Es la misma regla estructural que `_EMAIL_KINDS`: lo que no esta en
    la lista no queda «pendiente», queda sin medir y nadie lo nota.
    """
    cob = cv.cobertura()
    assert cob["sin_clasificar"] == []
    assert sorted(cob["con_control"] + cob["sin_control"]) == sorted(KEYS)


def test_ningun_vector_esta_en_las_dos_listas():
    assert not set(cv.CONTROLES) & set(cv.NO_APLICA)


def test_no_hay_controles_de_vectores_que_no_existen():
    for key in list(cv.CONTROLES) + list(cv.NO_APLICA):
        assert key in CATALOG and key in VECTORS, key


def test_cada_exclusion_dice_cual_es_su_control():
    """Excluir sin decir que lo sustituye es esconder el hueco."""
    for key, motivo in cv.NO_APLICA.items():
        assert "fase B" in motivo, f"{key}: no dice cual es su control"
        assert len(motivo) > 40


def test_cada_control_explica_por_que_es_benigno():
    for key, c in cv.CONTROLES.items():
        assert len(c.motivo) > 30, key


# ---------------------------------------------------------------
# Forma de las cargas
# ---------------------------------------------------------------
@pytest.mark.parametrize("key", sorted(cv.CONTROLES))
def test_el_control_tiene_la_forma_del_catalogo(key):
    """El vector desempaqueta la carga; otra forma no ejerce el criterio.

    `for username, password in payloads` con cadenas sueltas no falla en
    el criterio: revienta antes, se traga la excepcion y el control
    «calla» sin haber medido nada.
    """
    control = cv.CONTROLES[key].valores(BASE)
    catalogo = CATALOG[key].payloads
    assert control, f"{key}: sin cargas de control"
    tipo = type(catalogo[0])
    for carga in control:
        assert isinstance(carga, tipo), (
            f"{key}: el catalogo usa {tipo.__name__} y el control trae "
            f"{type(carga).__name__}")
        if tipo is tuple:
            assert len(carga) == len(catalogo[0])


@pytest.mark.parametrize("key", sorted(cv.CONTROLES))
def test_ningun_control_es_una_carga_del_catalogo(key):
    """Si el control fuera un ataque, que dispare no diria nada."""
    control = cv.CONTROLES[key].valores(BASE)
    ataque = {str(p) for p in CATALOG[key].payloads}
    if key == "idor":
        # Los ids del catalogo son una enumeracion (1..10) que incluye
        # las paginas publicas; lo que distingue al control es que SOLO
        # trae las publicas, no la privada (id 3).
        assert 3 not in control
        return
    for carga in control:
        assert str(carga) not in ataque, f"{key}: {carga!r} es un ataque"


_METACARACTERES = {
    "sql": ["--", "/*", " OR ", "="],
    "cmd": [";", "|", "&", "`", "$(", "\n"],
    "path": ["..", "%2e", "%2f", "\\"],
    "ssti": ["{{", "}}", "{%"],
}


@pytest.mark.parametrize("key,prohibidos", sorted(_METACARACTERES.items()))
def test_los_controles_no_llevan_metacaracteres(key, prohibidos):
    for carga in cv.CONTROLES[key].valores(BASE):
        texto = carga[0] if isinstance(carga, tuple) else str(carga)
        for meta in prohibidos:
            assert meta not in texto, (
                f"{key}: el control {texto!r} lleva {meta!r}")


def test_el_control_de_redirect_no_sale_del_origen():
    for carga in cv.CONTROLES["redirect"].valores(BASE):
        assert carga.startswith("/") and not carga.startswith("//")


def test_el_control_de_ssrf_apunta_al_propio_objetivo():
    for carga in cv.CONTROLES["ssrf"].valores(BASE):
        assert carga.startswith(BASE + "/")


def test_el_control_de_rce_no_trae_extension_ejecutable():
    from attacks.vectors.rce import _EXECUTABLE_EXT
    for nombre in cv.CONTROLES["rce"].valores(BASE):
        assert nombre.rsplit(".", 1)[-1].lower() not in _EXECUTABLE_EXT


# ---------------------------------------------------------------
# Veredicto
# ---------------------------------------------------------------
def test_ataque_dispara_y_control_calla_es_especifico():
    assert cv.juzgar(True, False, 3) == cv.ESPECIFICO


def test_el_control_manda_sobre_el_ataque():
    """Si el benigno dispara, da igual que el ataque acierte."""
    assert cv.juzgar(True, True, 3) == cv.INESPECIFICO
    assert cv.juzgar(False, True, 3) == cv.INESPECIFICO


def test_sin_ataque_no_hay_nada_que_contrastar():
    assert cv.juzgar(False, False, 3) == cv.NO_EJERCIDO


def test_un_control_sin_respuestas_no_callo_no_se_midio():
    """El silencio de un objetivo caido no es especificidad."""
    assert cv.juzgar(True, False, 0) == cv.NO_EJERCIDO


# ---------------------------------------------------------------
# El atacante de control solo cambia las cargas
# ---------------------------------------------------------------
def test_el_atacante_de_control_sustituye_solo_el_vector_pedido():
    atk = cv._nuevo_atacante(BASE, "cms/app.py", {"sql": [("a", "b")]})
    assert atk.payloads("sql") == [("a", "b")]
    # El resto sigue saliendo del catalogo, recortado por `fast`.
    assert atk.payloads("path") == list(CATALOG["path"].payloads)[:4]
    assert atk.fast is True and atk.parallel is False


def test_sin_cargas_es_el_atacante_de_siempre():
    atk = cv._nuevo_atacante(BASE, "cms/app.py")
    assert atk.payloads("sql") == list(CATALOG["sql"].payloads)[:4]


def test_el_atacante_de_control_respeta_la_politica_de_destino():
    from lab.target_policy import TargetNotAllowed
    with pytest.raises(TargetNotAllowed):
        cv._nuevo_atacante("http://example.com", "cms/app.py")


def test_medir_vector_no_reimplementa_el_criterio(monkeypatch):
    """Control y ataque pasan por `VECTORS[key].run`, y en ese orden."""
    llamadas = []

    def _run(attacker):
        cargas = attacker.payloads("redirect")
        es_control = cargas == cv.CONTROLES["redirect"].valores(BASE)
        llamadas.append("control" if es_control else "ataque")
        attacker._resp_count = 2
        return SimpleNamespace(success=not es_control, payload="p",
                               description="d", response_snippet="s")

    monkeypatch.setattr(VECTORS["redirect"], "run", _run)
    limpiezas = []
    r = cv.medir_vector(BASE, "cms/app.py", "cms", "redirect",
                        limpiar=lambda: limpiezas.append(1))
    assert llamadas == ["control", "ataque"]
    assert len(limpiezas) == 2            # estado limpio antes de cada uno
    assert r.veredicto == cv.ESPECIFICO
    assert r.control_dispara is False and r.ataque_dispara is True


def test_si_el_control_dispara_se_guarda_con_que(monkeypatch):
    def _run(attacker):
        attacker._resp_count = 1
        return SimpleNamespace(success=True, payload="/x",
                               description="salio del origen",
                               response_snippet="Location: //evil")

    monkeypatch.setattr(VECTORS["redirect"], "run", _run)
    r = cv.medir_vector(BASE, "cms/app.py", "cms", "redirect")
    assert r.veredicto == cv.INESPECIFICO
    assert "salio del origen" in r.control_evidencia


def test_una_excepcion_del_vector_no_tumba_el_arnes(monkeypatch):
    def _run(attacker):
        raise RuntimeError("boom")

    monkeypatch.setattr(VECTORS["redirect"], "run", _run)
    r = cv.medir_vector(BASE, "cms/app.py", "cms", "redirect")
    assert r.veredicto == cv.NO_EJERCIDO
    assert "RuntimeError" in r.error


# ---------------------------------------------------------------
# Informe
# ---------------------------------------------------------------
def _reporte(malo=False):
    rep = cv.ControlReport(timestamp="t", targets=["cms"])
    rep.results.append(cv.ControlResult(
        target="cms", key="sql", name="SQLi", veredicto=cv.ESPECIFICO,
        ataque_dispara=True, control_respuestas=4,
        control_cargas=["('admin', 'x')"]))
    if malo:
        rep.results.append(cv.ControlResult(
            target="cms", key="idor", name="IDOR",
            veredicto=cv.INESPECIFICO, ataque_dispara=True,
            control_dispara=True, control_respuestas=2,
            control_evidencia="carga='id=1' · Página Privada"))
    return rep


def test_reporte_limpio_es_ok_y_lo_dice():
    rep = _reporte()
    assert rep.ok is True
    md = cv.export_markdown(rep)
    assert "**1 especificos**" in md and "**0 inespecificos**" in md
    assert "Controles que dispararon" not in md
    # Las exclusiones van siempre en el informe, no solo en el codigo.
    for key in cv.NO_APLICA:
        assert f"**{key}**" in md


def test_un_control_que_dispara_rompe_el_ok_y_sale_con_evidencia():
    rep = _reporte(malo=True)
    assert rep.ok is False
    md = cv.export_markdown(rep)
    assert "Controles que dispararon" in md
    assert "cms/idor" in md and "Página Privada" in md


def test_un_objetivo_que_no_levanta_no_es_un_ok():
    rep = _reporte()
    rep.errores.append("cms: el puerto 5000 esta ocupado")
    assert rep.ok is False


def test_el_json_lleva_cobertura_y_exclusiones(tmp_path):
    paths = cv.write_reports(_reporte(), tmp_path)
    assert set(paths) == {"md", "json"}
    import json
    data = json.loads(paths["json"].read_text(encoding="utf-8"))
    assert data["cobertura"]["sin_clasificar"] == []
    assert set(data["no_aplica"]) == set(cv.NO_APLICA)
    assert data["resumen"][cv.ESPECIFICO] == 1


# ---------------------------------------------------------------
# La leccion del primer control que disparo
# ---------------------------------------------------------------
def _plantillas():
    carpetas = [RAIZ / "cms" / "templates",
                RAIZ.parent / "tienda_kirby" / "templates"]
    for carpeta in carpetas:
        if carpeta.is_dir():
            yield from carpeta.rglob("*.html")


def test_ningun_marcador_de_idor_es_texto_fijo_de_una_plantilla():
    """Un marcador que la interfaz pinta siempre no prueba una fuga.

    «Página Privada» era a la vez el titulo de la pagina privada del CMS
    y la etiqueta de una casilla del formulario de edicion, asi que
    aparecia al abrir cualquier pagina. El vector acertaba igual, pero
    `idor_impact` contaba 3 recursos privados donde hay 1. Lo encontro
    el control negativo, y esta prueba impide que vuelva: un marcador
    solo vale si sale de los DATOS, no de la plantilla.
    """
    plantillas = list(_plantillas())
    assert plantillas, "no se encontraron las plantillas de los objetivos"
    for html in plantillas:
        texto = html.read_text(encoding="utf-8", errors="replace")
        for marcador in idor.INDICATORS:
            assert marcador not in texto, (
                f"{marcador!r} es texto fijo de {html.name}: dispararia "
                f"con cualquier pagina, no solo con la privada")


def test_la_pagina_privada_de_cada_objetivo_sigue_teniendo_marcadores():
    """La guarda no puede costar la deteccion.

    Se mira el codigo del objetivo en estado vulnerable (el `.pristine`
    si existe): la pagina privada de cada uno debe traer al menos dos
    marcadores, para que quitar uno no deje al vector ciego.
    """
    for app in (RAIZ / "cms" / "app.py",
                RAIZ.parent / "tienda_kirby" / "app.py"):
        fuente = app.with_name(app.name + ".pristine")
        if not fuente.is_file():
            fuente = app
        if not fuente.is_file():
            pytest.skip(f"no existe {app}")
        texto = fuente.read_text(encoding="utf-8", errors="replace")
        presentes = [m for m in idor.INDICATORS if m in texto]
        assert len(presentes) >= 2, f"{app.parent.name}: {presentes}"
