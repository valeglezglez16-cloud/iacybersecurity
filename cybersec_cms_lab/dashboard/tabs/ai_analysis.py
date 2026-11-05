"""Tab Analisis IA. Genera dossiers con CVSS, codigo fix y mitigaciones."""
from datetime import datetime
from pathlib import Path

import streamlit as st

from ai_patcher.llm_analyzer import LLMSecurityAnalyzer
from dashboard import cache as C
from dashboard.components import (
    cvss_dial,
    diff_view,
    esc,
    severity_badge,
    tab_header,
)
from lab import attack_map
from lab import exporters as X

REPORTS_DIR = Path(__file__).resolve().parent.parent.parent / "reports"


def _attack_chips(key: str) -> str:
    """Tecnicas ATT&CK del vector, con enlace a su ficha.

    El dossier decia QUE es la vulnerabilidad (OWASP, CWE) pero no a
    que tecnica adversaria corresponde, que es lo que pregunta
    cualquiera que lea el informe. Sale de `lab/attack_map.py`.
    """
    tecnicas = attack_map.techniques_for(key or "")
    if not tecnicas:
        return ""
    return "".join(
        f"<a class='chip info' href='{t.url}' target='_blank' "
        f"rel='noopener' title='{esc(t.name)} · {esc(t.tactic)}'>"
        f"{esc(t.tid)}</a>" for t in tecnicas)


def render(ss):
    st.markdown(tab_header(
        "Motor de IA", "Analisis de vulnerabilidades",
        "El modelo de Groq disponible en la cuenta, o el fallback local, "
        "generan diagnostico, CVSS, "
        "codigo corregido y mitigaciones."),
        unsafe_allow_html=True)

    # Quien va a pulsar "Analizar" merece saber ANTES si el dossier lo
    # va a escribir el modelo o el catalogo local. Es la comprobacion
    # real, la misma del LED de la barra lateral.
    salud = C.api_health(ss.api_key)
    if salud["ok"]:
        st.caption(f"API conectada · {salud['model']} · "
                   f"{salud['latency_ms']} ms · clave {salud['key_hint']}")
    else:
        st.warning(
            f"Sin API: los dossiers saldran del catalogo local del "
            f"catalogo local ({salud['mensaje']}). El analisis sigue "
            f"funcionando, pero el texto no lo escribe el modelo.")

    if not ss.attack_results:
        st.info("Primero ejecuta ataques en la pestana **Ataques**.")
        return

    c1, c2, c3 = st.columns(3)
    with c1:
        if st.button("Analizar hallazgos", use_container_width=True,
                     type="primary"):
            with st.spinner("Analizando..."):
                analyzer = LLMSecurityAnalyzer(ss.api_key)
                analyses = []
                for r in ss.attack_results:
                    if r.success:
                        analyses.append(analyzer.analyze_vulnerability(r))
                ss.analyses = analyses
                sources = {a.source for a in analyses}
                if analyses and analyzer.motivo_catalogo:
                    # Motivo concreto (red caida o fallos seguidos). Va
                    # antes que el aviso generico de abajo, que solo
                    # sabe decir "no devolvio un analisis utilizable".
                    st.warning(f"{len(analyses)} dossiers del catalogo "
                               f"local: {analyzer.motivo_catalogo}")
                elif analyses and sources == {"fallback"} and salud["ok"]:
                    # La API contestaba al conectar pero no sirvio ni un
                    # dossier: decirlo, en vez de dejar al usuario
                    # creyendo que el texto lo escribio el modelo.
                    detalle = (f": {analyzer.last_error}"
                               if analyzer.last_error else ".")
                    st.warning(f"{len(analyses)} dossiers, todos del "
                               f"catalogo local: la API no devolvio un "
                               f"analisis utilizable{detalle}")
                else:
                    st.success(f"{len(analyses)} dossiers generados "
                               f"({', '.join(sources)})")
                st.rerun()
    with c2:
        if st.button("Generar reporte HTML", use_container_width=True):
            if ss.analyses:
                analyzer = LLMSecurityAnalyzer(ss.api_key)
                REPORTS_DIR.mkdir(exist_ok=True)
                ts = datetime.now().strftime("%Y%m%d_%H%M%S")
                report_file = REPORTS_DIR / f"report_{ts}.html"
                analyzer.generate_report(ss.analyses, str(report_file))
                with open(report_file, "r", encoding="utf-8") as f:
                    st.download_button("Descargar HTML", f.read(),
                                       file_name=report_file.name,
                                       mime="text/html",
                                       use_container_width=True)
    with c3:
        if ss.analyses:
            st.download_button("Export JSON",
                               X.export_analyses_json(ss.analyses),
                               file_name="analyses.json",
                               mime="application/json",
                               use_container_width=True)

    if ss.analyses:
        st.markdown('<div class="divider"></div>', unsafe_allow_html=True)
        st.markdown("##### Dossiers")
        st.caption(
            "La puntuacion CVSS es una estimacion automatica con fines "
            "didacticos: sirve para practicar la priorizacion, no "
            "sustituye una evaluacion formal con el vector base completo.")
        for analysis in ss.analyses:
            src_chip = ("<span class='chip success'>IA</span>"
                        if analysis.source == "ai"
                        else "<span class='chip'>fallback</span>")
            st.markdown(f"""
            <div class='card'>
              <div style='display:flex;justify-content:space-between;
                          align-items:flex-start;gap:24px;'>
                <div>
                  <div class='label'>{src_chip}</div>
                  <div class='value' style='font-size:1.05rem;
                                            font-weight:600;margin-top:6px;'>
                    {analysis.vulnerability_name}
                  </div>
                  <div style='margin-top:8px;'>
                    <span class='chip'>{esc(analysis.owasp_category) or '-'}</span>
                    <span class='chip'>{esc(analysis.cwe) or '-'}</span>
                    {_attack_chips(analysis.key)}
                    {severity_badge(analysis.severity)}
                  </div>
                </div>
                <div style='min-width:240px;'>
                  <div class='label' style='text-align:right;'>CVSS</div>
                  <div style='margin-top:8px;'>{cvss_dial(analysis.cvss_score)}</div>
                </div>
              </div>
            </div>""", unsafe_allow_html=True)

            with st.expander("Ver dossier completo"):
                cl, cr = st.columns(2)
                with cl:
                    st.markdown("**Explicacion**")
                    st.markdown(analysis.explanation)
                    st.markdown("**Impacto**")
                    st.markdown(analysis.impact)
                with cr:
                    st.markdown("**Mitigacion**")
                    for step in analysis.mitigation_steps:
                        st.markdown(f"- {step}")
                    if analysis.references:
                        st.markdown("**Referencias**")
                        for ref in analysis.references:
                            st.markdown(f"- {ref}")

                st.markdown('<div class="divider"></div>',
                            unsafe_allow_html=True)
                d1, d2 = st.columns(2)
                with d1:
                    diff_view(analysis.vulnerable_code, "vuln")
                with d2:
                    diff_view(analysis.fixed_code, "fix")
