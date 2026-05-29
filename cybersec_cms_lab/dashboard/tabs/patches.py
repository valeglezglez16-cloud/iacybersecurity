"""Tab Parches. Aplicar fixes con backup automatico y verificar."""
import os
from pathlib import Path

import streamlit as st

from attacks.cms_attacker import CMSAttacker
from ai_patcher.gpt_analyzer import GPTSecurityAnalyzer
from dashboard import cache as C
from dashboard.components import diff_view, tab_header
from lab import persistence as P


PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent.parent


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

    default_path = ("../tienda_kirby/app.py" if "8000" in ss.cms_url
                    else "../cms/app.py")
    cms_path = st.text_input("Archivo objetivo", value=default_path)
    auto_verify = st.checkbox(
        "Auto-verificar tras aplicar (re-attack)", value=True,
        help="Tras parchear, espera el reload de Flask y re-ejecuta el "
             "vector para confirmar que la vuln quedo cerrada.")

    col_apply, col_verify = st.columns(2)
    with col_apply:
        if st.button("Aplicar parche", type="primary",
                     use_container_width=True):
            with st.spinner("Aplicando..."):
                analyzer = GPTSecurityAnalyzer(ss.api_key)
                base_dir = PROJECT_ROOT / "cybersec_cms_lab"
                raw = cms_path.strip()
                if raw.startswith("../"):
                    file_path = (base_dir / raw).resolve()
                elif os.path.isabs(raw):
                    file_path = Path(raw)
                else:
                    cand = base_dir / raw
                    file_path = cand if cand.exists() else PROJECT_ROOT / raw

                ok = analyzer.apply_patch(
                    str(file_path),
                    sel_a.vulnerable_code,
                    sel_a.fixed_code,
                    project_root=str(PROJECT_ROOT))
                P.save_patch(sel_a.vulnerability_name, str(file_path), ok,
                             before=sel_a.vulnerable_code,
                             after=sel_a.fixed_code)
                C.invalidate()
                if ok:
                    st.success("Parche aplicado correctamente.")
                    st.info(f"Backup en `{file_path}.backup.*`")
                    ss.last_patched = sel_a.vulnerability_name
                else:
                    st.error("No se pudo aplicar el parche. "
                             "Revisa que el path este dentro del proyecto, "
                             "que el fix sea Python valido y que el bloque "
                             "vulnerable exista.")

            attack_key = getattr(sel_a, "key", "") or ""
            if ok and auto_verify and attack_key:
                target_file = ("../tienda_kirby/app.py"
                               if "8000" in ss.cms_url else "cms/app.py")
                with st.spinner(f"Verificando {attack_key} "
                                f"(esperando reload)..."):
                    out = GPTSecurityAnalyzer(ss.api_key).verify_patch_closes(
                        attack_key, ss.cms_url, target_file=target_file)
                res = out.get("result")
                if res is not None:
                    from attacks.cms_attacker import AttackResult as _AR
                    if isinstance(res, dict):
                        try:
                            ss.attack_results.append(_AR(**res))
                        except Exception:
                            pass
                if out["closed"]:
                    st.success("Verificado: la vulnerabilidad quedo "
                               "cerrada (el ataque ya no funciona).")
                elif out["still_vulnerable"]:
                    st.error("Verificado: la vulnerabilidad SIGUE abierta. "
                             "Revisa que el fix encaje en el target.")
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
    patches = C.list_patches(limit=20)
    if not patches:
        st.caption("Sin parches aplicados aun.")
    else:
        for p in patches:
            ok_p = bool(p["success"])
            tag = "ok" if ok_p else "fail"
            tag_class = "success" if ok_p else "danger"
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
              </div>
              <span class='chip {tag_class}'>{tag}</span>
            </div>""", unsafe_allow_html=True)
