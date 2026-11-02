"""Tab Parches. Aplicar fixes con backup automatico y verificar."""
from pathlib import Path

import requests
import streamlit as st

from ai_patcher.llm_analyzer import LLMSecurityAnalyzer
from attacks.cms_attacker import CMSAttacker
from dashboard import cache as C
from dashboard.components import diff_view, tab_header
from lab import persistence as P
from lab import snapshots

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent.parent


def _salud_endpoints(url: str) -> dict:
    """{endpoint: ok}. Vacio si el objetivo no responde."""
    from attacks.cms_attacker import CMSAttacker

    try:
        h = CMSAttacker(url, fast=True).health_check()
    except Exception:                                # noqa: BLE001
        return {}
    return {k: bool(v.get("ok"))
            for k, v in (h.get("endpoints") or {}).items()}


def _regresiones(antes: dict, despues: dict) -> list:
    """Endpoints que FUNCIONABAN y ahora no."""
    return sorted(e for e, ok in antes.items()
                  if ok and not despues.get(e, False))


def _aplicar_catalogo_y_verificar(ss, analyzer, file_path, sel_a,
                                  attack_key, target_file) -> bool:
    """Ultimo recurso: el fix del catalogo cuando el del modelo no cerro.

    Devuelve True solo si el re-ataque confirma el cierre. No relaja
    ninguna guarda -- el fix del catalogo pasa por las mismas
    validaciones de `apply_patch` -- y persiste el veredicto, porque
    RF-07 exige que el cierre quede registrado y no solo mostrado.
    """
    from lab.catalog import patch_for, target_kind_from_file

    try:
        patron, fix = patch_for(attack_key,
                                target_kind_from_file(str(file_path)))
    except Exception:                                # noqa: BLE001
        return False
    if not patron or not fix:
        return False
    if not analyzer.apply_patch(str(file_path), patron, fix,
                                project_root=str(PROJECT_ROOT)):
        return False

    try:
        requests.post(f"{ss.cms_url}/lab/reset", timeout=10)
    except requests.RequestException:
        pass
    out2 = analyzer.verify_patch_closes(attack_key, ss.cms_url,
                                        target_file=target_file)
    P.save_patch(sel_a.vulnerability_name, str(file_path), True,
                 before=patron, after=fix, attack_key=attack_key,
                 owasp=sel_a.owasp_category, cvss=sel_a.cvss_score,
                 source="fallback",
                 backup_path=analyzer.last_backup_path)
    if out2.get("closed"):
        P.update_patch_verification(ss.get("last_patch_id", 0), True)
    C.invalidate()
    return bool(out2.get("closed"))


def render(ss):
    st.markdown(tab_header(
        "Remediacion", "Aplicar parches",
        "Aplica los fixes generados al codigo fuente. Backup "
        "automatico antes de cada parche."),
        unsafe_allow_html=True)

    if not ss.analyses:
        st.info("Primero genera dossiers en la pestana **Analisis IA**.")
        return

    st.warning("Los parches modifican el codigo fuente. "
               "Se crea backup automatico.")

    patch_options = [f"{i+1}. {a.vulnerability_name}"
                     for i, a in enumerate(ss.analyses)]
    selected = st.selectbox("Seleccionar parche", patch_options)
    sel_idx = int(selected.split(".")[0]) - 1
    sel_a = ss.analyses[sel_idx]

    cl, cr = st.columns(2)
    with cl:
        diff_view(sel_a.vulnerable_code, "vuln", "Antes  ·  vulnerable")
    with cr:
        diff_view(sel_a.fixed_code, "fix", "Despues  ·  seguro")

    default_path = str(snapshots.resolve_target_path(
        "kirby" if "8000" in ss.cms_url else "cms"))
    cms_path = st.text_input("Archivo objetivo", value=default_path)
    auto_verify = st.checkbox(
        "Auto-verificar tras aplicar (re-attack)", value=True,
        help="Tras parchear, espera el reload de Flask y re-ejecuta el "
             "vector para confirmar que la vuln quedo cerrada.")

    col_apply, col_verify = st.columns(2)
    with col_apply:
        if st.button("Aplicar parche", type="primary",
                     use_container_width=True):
            # Salud ANTES de tocar nada: un parche puede cerrar su
            # vector y romper un endpoint, y eso no lo ve ninguna
            # guarda de `apply_patch` -- son de sintaxis. Medido: con
            # los fixes del catalogo los 5 endpoints aguantan las 12
            # aplicaciones; con los del modelo, a veces cae uno.
            salud_antes = _salud_endpoints(ss.cms_url)
            with st.spinner("Aplicando..."):
                analyzer = LLMSecurityAnalyzer(ss.api_key)
                file_path = snapshots.resolve_target_path(cms_path.strip())

                # Si las guardas rechazan el fix del modelo, se
                # prueba el del catalogo. Medido contra el CMS vivo:
                # de 12 fixes del modelo, 3 no pasaron las guardas y
                # 8 de 12 vectores quedaron cerrados; los del catalogo
                # cierran los 12. Quedarse en el rechazo es honesto
                # pero deja el objetivo a medio reparar.
                # No se relaja nada: el fix del catalogo pasa por las
                # MISMAS guardas, y `fuente` deja constancia de cual
                # se uso.
                ok, fuente = analyzer.apply_patch_con_catalogo(
                    str(file_path), sel_a,
                    project_root=str(PROJECT_ROOT))
                # Bitacora completa de la incidencia (RF-05): escenario,
                # OWASP, CVSS, origen del fix y ruta del respaldo.
                patch_id = P.save_patch(
                    sel_a.vulnerability_name, str(file_path), ok,
                    before=sel_a.vulnerable_code,
                    after=sel_a.fixed_code,
                    attack_key=getattr(sel_a, "key", "") or "",
                    owasp=sel_a.owasp_category,
                    cvss=sel_a.cvss_score,
                    source=fuente or sel_a.source,
                    backup_path=analyzer.last_backup_path)
                ss["last_patch_id"] = patch_id
                C.invalidate()
                if ok and fuente == "fallback":
                    st.success("Parche aplicado desde el catalogo "
                               "verificado.")
                    st.caption("El fix propuesto por el modelo no paso "
                               "las validaciones, asi que se aplico la "
                               "remediacion del catalogo.")
                elif ok:
                    st.success("Parche aplicado correctamente.")
                    st.info(f"Backup en `{analyzer.last_backup_path}`")
                    ss.last_patched = sel_a.vulnerability_name
                else:
                    reason = analyzer.last_patch_report.get("reason", "")
                    st.error(f"No se pudo aplicar el parche: "
                             f"{reason or 'motivo desconocido'}")
                    st.caption("El archivo objetivo quedo intacto.")

            attack_key = getattr(sel_a, "key", "") or ""
            if ok and auto_verify and attack_key:
                target_file = ("../tienda_kirby/app.py"
                               if "8000" in ss.cms_url else "cms/app.py")
                # Limpiar los DATOS del objetivo antes de re-atacar.
                # Sin esto, `xss_stored` sale "SIGUE abierta" aunque el
                # parche este bien: el fix sanea la ENTRADA, asi que el
                # comentario que guardo la fase de ataque se sigue
                # sirviendo. Medido: 1/12 sin limpiar, 0/12 limpiando.
                # `/lab/reset` solo borra datos (comentarios, paginas
                # creadas, subidas); NO toca el codigo, asi que el
                # parche sobrevive.
                try:
                    requests.post(f"{ss.cms_url}/lab/reset", timeout=10)
                except requests.RequestException:
                    st.caption("No se pudo limpiar el estado del "
                               "objetivo; si el vector guarda datos "
                               "(XSS almacenado, subida), la "
                               "verificacion puede dar un falso "
                               "'sigue abierta'.")
                with st.spinner(f"Verificando {attack_key} "
                                f"(esperando reload)..."):
                    out = LLMSecurityAnalyzer(ss.api_key).verify_patch_closes(
                        attack_key, ss.cms_url, target_file=target_file)
                res = out.get("result")
                if res is not None:
                    from attacks.cms_attacker import AttackResult as _AR
                    if isinstance(res, dict):
                        try:
                            ss.attack_results.append(_AR(**res))
                        except Exception:
                            pass
                if out["closed"] or out["still_vulnerable"]:
                    # RF-07: el veredicto se persiste, no solo se muestra.
                    P.update_patch_verification(ss.get("last_patch_id", 0),
                                                out["closed"])
                    C.invalidate()
                if out["closed"]:
                    rotos = _regresiones(salud_antes,
                                         _salud_endpoints(ss.cms_url))
                    if rotos and fuente != "fallback":
                        with st.spinner(f"Cerro el vector pero rompio "
                                        f"{rotos}; aplicando la "
                                        f"remediacion del catalogo..."):
                            rescatado = _aplicar_catalogo_y_verificar(
                                ss, analyzer, file_path, sel_a,
                                attack_key, target_file)
                        rotos2 = _regresiones(
                            salud_antes, _salud_endpoints(ss.cms_url))
                        if rescatado and not rotos2:
                            st.success("Cerrada con la remediacion del "
                                       "catalogo, sin perder "
                                       "funcionalidad.")
                            st.caption("El fix del modelo cerro el "
                                       "vector pero dejo sin servicio "
                                       f"{rotos}. Mitigar rompiendo la "
                                       "aplicacion no es mitigar.")
                        else:
                            st.warning("Cerrada, pero sigue degradada: "
                                       f"{rotos2 or rotos}.")
                    elif rotos:
                        st.warning("Verificado: la vulnerabilidad quedo "
                                   f"cerrada, pero dejo sin servicio "
                                   f"{rotos}.")
                    else:
                        st.success("Verificado: la vulnerabilidad quedo "
                                   "cerrada (el ataque ya no funciona).")
                elif out["still_vulnerable"]:
                    # Las guardas dicen si el parche es SEGURO, no si es
                    # EFICAZ: un fix del modelo puede aplicarse limpio y
                    # no cerrar el vector. Eso solo lo sabe el
                    # re-ataque, y es justo lo que acaba de pasar.
                    # Se prueba la remediacion del catalogo, que es la
                    # que sostiene el 100 % del Capitulo IV, y se
                    # vuelve a verificar UNA vez.
                    rescatado = False
                    if fuente != "fallback":
                        with st.spinner("El fix del modelo no cerro el "
                                        "vector; aplicando la "
                                        "remediacion del catalogo..."):
                            rescatado = _aplicar_catalogo_y_verificar(
                                ss, analyzer, file_path, sel_a,
                                attack_key, target_file)
                    if rescatado:
                        st.success("Cerrada con la remediacion del "
                                   "catalogo.")
                        st.caption("El fix del modelo se aplico sin "
                                   "romper nada pero no cerro el "
                                   "vector; el re-ataque lo detecto y "
                                   "entro el catalogo verificado.")
                    else:
                        st.error("Verificado: la vulnerabilidad SIGUE "
                                 "abierta. Revisa que el fix encaje en "
                                 "el target.")
                else:
                    st.warning("No se pudo verificar (vector no "
                               "disponible).")

    with col_verify:
        if st.button("Verificar (re-attack)", use_container_width=True):
            attack_key = getattr(sel_a, "key", "") or ""
            if not attack_key:
                st.warning(f"Sin key asociada a "
                           f"'{sel_a.vulnerability_name}'.")
            else:
                with st.spinner(f"Re-ejecutando {attack_key}..."):
                    target_file = ("../tienda_kirby/app.py"
                                   if "8000" in ss.cms_url
                                   else "cms/app.py")
                    attacker = CMSAttacker(ss.cms_url,
                                           target_file=target_file)
                    result = attacker.run_attack_by_name(attack_key)
                    if result is None:
                        st.error("Ataque no implementado.")
                    elif not result.success:
                        st.success(f"Parche efectivo: "
                                   f"'{result.attack_type}' ya no funciona.")
                        ss.attack_results.append(result)
                    else:
                        st.error(f"'{result.attack_type}' "
                                 f"sigue siendo exitoso.")
                        ss.attack_results.append(result)
                    # Persistir como single para que el tab Comparar funcione
                    P.save_single_attack(ss.cms_url, result)

    # Re-attack masivo: corre todos los hits previos, marca cuales murieron
    if ss.last_run_id:
        st.markdown('<div class="divider"></div>', unsafe_allow_html=True)
        st.markdown("##### Validar todos los parches aplicados")
        st.caption("Re-ejecuta todos los hits de la corrida actual contra "
                   "el target. Compara cuantos siguen siendo hit y cuantos "
                   "se cerraron.")
        if st.button("Re-atacar todos", use_container_width=True):
            with st.spinner("Re-atacando..."):
                target_file = ("../tienda_kirby/app.py"
                               if "8000" in ss.cms_url else "cms/app.py")
                attacker = CMSAttacker(ss.cms_url, target_file=target_file)
                prev_hits = [r for r in ss.attack_results if r.success]
                results = []
                for prev in prev_hits:
                    r = attacker.run_attack_by_name(prev.key)
                    if r:
                        results.append(r)
                rid = P.save_run(ss.cms_url, results,
                                  attacker.get_summary())
                C.invalidate()
                ss.attack_results = results + ss.attack_results
                still = sum(1 for r in results if r.success)
                fixed = len(results) - still
                if fixed > 0 and still == 0:
                    st.success(f"Todos los parches efectivos: "
                                f"{fixed} cerrados, 0 abiertos. Run #{rid}")
                else:
                    st.warning(f"{fixed} cerrados, {still} aun vulnerables. "
                                f"Run #{rid}")

    st.markdown('<div class="divider"></div>', unsafe_allow_html=True)
    st.markdown("##### Historial de parches")

    # Tasa de mitigacion sobre parches ya re-verificados (OE-6).
    rate = P.mitigation_rate()
    if rate["verified"]:
        c1, c2, c3 = st.columns(3)
        c1.metric("Tasa de mitigacion", f"{rate['rate'] * 100:.1f}%",
                  help="Parches aplicados y re-verificados que cerraron "
                       "el ataque. Los no verificados no se cuentan.")
        c2.metric("Cerrados", rate["mitigated"])
        c3.metric("Aun vulnerables", rate["still_vulnerable"])

    patches = C.list_patches(limit=20)
    if not patches:
        st.caption("Sin parches aplicados aun.")
    else:
        for p in patches:
            ok_p = bool(p["success"])
            tag = "ok" if ok_p else "fail"
            tag_class = "success" if ok_p else "danger"
            ver = p.get("verified")
            if ver is None:
                ver_chip = "<span class='chip'>sin verificar</span>"
            elif ver:
                ver_chip = "<span class='chip success'>mitigado</span>"
            else:
                ver_chip = "<span class='chip danger'>sigue abierta</span>"
            src = p.get("source") or "-"
            src_label = {"ai": "IA", "fallback": "catalogo"}.get(src, src)
            meta = [f"<span class='chip'>{p.get('attack_key') or '-'}</span>",
                    f"<span class='chip'>{p.get('owasp') or '-'}</span>",
                    f"<span class='chip'>fix: {src_label}</span>",
                    ver_chip]
            backup = p.get("backup_path") or ""
            st.markdown(f"""
            <div class='card' style='display:flex;
                                      justify-content:space-between;
                                      align-items:center;'>
              <div>
                <div class='label'>{p['ts']}</div>
                <div class='value'>{p['vuln_name']}
                  <span style='color:var(--txt-dim);'>·
                  <code>{p['file_path']}</code></span>
                </div>
                <div style='margin-top:6px;'>{''.join(meta)}</div>
              </div>
              <span class='chip {tag_class}'>{tag}</span>
            </div>""", unsafe_allow_html=True)
            if backup:
                st.caption(f"respaldo: {backup}")
