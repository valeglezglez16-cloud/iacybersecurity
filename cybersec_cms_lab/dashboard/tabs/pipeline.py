"""Tab Pipeline. Ciclo end-to-end: ataque + analisis + reporte + persistencia."""
from datetime import datetime
from pathlib import Path

import streamlit as st

from ai_patcher.llm_analyzer import LLMSecurityAnalyzer
from attacks.cms_attacker import CMSAttacker
from dashboard import cache as C
from dashboard.components import (
    is_port_open,
    severity_badge,
    tab_header,
)
from lab import persistence as P

REPORTS_DIR = Path(__file__).resolve().parent.parent.parent / "reports"


def _deep_health(url: str) -> dict:
    try:
        return CMSAttacker(url).health_check()
    except Exception as e:
        return {"target": url, "alive": False, "errors": [str(e)]}


def _caja_log(hueco, lineas):
    hueco.markdown(
        "<div class='term-box'><div class='term-content'>"
        + "\n".join(lineas[-22:])
        + "<span class='caret'></span></div></div>",
        unsafe_allow_html=True)


def _render_demo(ss, target_alive, target_port):
    """El lazo entero en un boton, sin tocar la red.

    Existe porque presentar con la API en medio es apostar la
    demostracion a una red ajena: con una red que acepta el paquete y no
    lo entrega, una sola llamada cuesta 87 s y las doce, 35 minutos.
    Ya paso en una presentacion real. Aqui no hay llamada que colgarse.
    """
    st.caption(
        "Atacar, corregir, limpiar el estado y volver a atacar, contra el "
        "objetivo seleccionado en la barra lateral. **No usa internet ni la "
        "API**: las correcciones salen del catalogo verificado, que es el "
        "mismo con el que se midieron las cifras del Capitulo IV. "
        "Tarda unos 16 segundos."
    )

    c1, c2 = st.columns([2, 1])
    with c1:
        correr_btn = st.button("Ejecutar ciclo completo", type="primary",
                               use_container_width=True,
                               disabled=not target_alive, key="demo_run")
    with c2:
        reset_btn = st.button("Reiniciar laboratorio",
                              use_container_width=True, key="demo_reset",
                              help="Devuelve el codigo vulnerable y borra "
                                   "los datos de prueba, para volver a "
                                   "correr el ciclo desde cero.")

    if reset_btn:
        from lab.reset import reset_lab
        with st.spinner("Restaurando el codigo vulnerable..."):
            rep = reset_lab()
        C.invalidate()
        ss["_demo_informe"] = None
        if rep["errors"]:
            st.warning("Reiniciado con avisos: " + "; ".join(rep["errors"]))
        else:
            # Sin el rerun, el aviso "Kirby parcheado" de la barra lateral
            # sigue en pantalla junto al mensaje de reinicio: se calculo
            # antes de restaurar. Dos carteles que se contradicen en medio
            # de una demostracion.
            ss["_demo_reiniciado"] = True
            st.rerun()

    if ss.pop("_demo_reiniciado", False):
        st.success("Laboratorio reiniciado: el objetivo vuelve a estar "
                   "vulnerable.")

    # Un solo hueco para el log, creado SIEMPRE en la misma posicion: si
    # se crea uno durante la corrida y otro al pintar el informe, salen
    # dos cajas con el mismo texto.
    hueco = st.empty()

    if correr_btn:
        from lab import demo_ciclo

        lineas = []

        def _log(msg):
            lineas.append(f"[{datetime.now():%H:%M:%S}]  {msg}")
            _caja_log(hueco, lineas)

        _log(f"objetivo = {ss.cms_url}")
        _log("sin red: los dossiers y los parches salen del catalogo")
        with st.spinner("Corriendo el ciclo completo..."):
            try:
                inf = demo_ciclo.correr(ss.cms_url, log=_log)
            except Exception as e:                      # noqa: BLE001
                _log(f"error: {e}")
                st.error(f"El ciclo fallo: {e}")
                return
        ss["_demo_informe"] = inf
        ss["_demo_log"] = lineas
        # Dejar cargadas las demas pestanas: el ciclo ya hizo el trabajo,
        # asi que Ataques, Analisis IA y Parches deben poder enseñarse
        # sin repetirlo. Son los hallazgos ANTES del parche, que es la
        # evidencia que se muestra.
        ss.attack_results = inf.get("_resultados") or []
        ss.analyses = inf.get("_dossiers") or []
        try:
            from lab import persistence as P
            ss.last_run_id = P.save_run(
                inf["url"], ss.attack_results,
                {"hits": inf["antes"]["hits"],
                 "total": inf["antes"]["total"],
                 "posture": inf["antes"]["postura"]})
            C.invalidate()
        except Exception as e:                          # noqa: BLE001
            _log(f"  ! no se pudo guardar en el historial: {e}")
        # Cambiar de pestaña en Streamlit NO provoca un rerun: el
        # contenido de todas ya esta en el DOM y solo se muestra por CSS.
        # Sin este rerun, los contadores de la barra lateral se quedan en
        # cero con doce dossiers en pantalla, que delante de un jurado
        # parece que la herramienta no hizo nada.
        st.rerun()

    inf = ss.get("_demo_informe")
    if not inf:
        return

    if ss.get("_demo_log") and not correr_btn:
        _caja_log(hueco, ss["_demo_log"])

    st.markdown('<div class="divider"></div>', unsafe_allow_html=True)

    antes, desp = inf.get("antes", {}), inf.get("despues", {})
    ep, fl = inf.get("endpoints", {}), inf.get("flujos", {})
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Vulnerabilidades", f"{desp.get('abiertas', '?')} abiertas",
              delta=f"-{antes.get('hits', 0) - desp.get('abiertas', 0)}",
              delta_color="inverse",
              help=f"Antes del parche: {antes.get('hits', '?')} de "
                   f"{antes.get('total', '?')}")
    m2.metric("Cerradas", f"{desp.get('cerradas', '?')}/{desp.get('de', '?')}")
    m3.metric("Endpoints vivos",
              f"{ep.get('despues', '?')}/{ep.get('total', '?')}",
              help="Mitigar rompiendo la aplicacion no es mitigar.")
    if fl:
        m4.metric("Flujos conservados",
                  f"{fl.get('conservados', '?')}/{fl.get('ok_antes', '?')}",
                  help="Flujos de usuario legitimo que funcionaban antes "
                       "del parche y siguen funcionando despues.")
    else:
        m4.metric("Duracion", f"{inf['tiempos'].get('total', 0):.0f} s")

    if inf.get("ok"):
        st.success(
            f"Ciclo cerrado en **{inf['tiempos'].get('total', 0):.1f} s**: "
            f"las {antes.get('hits', 0)} vulnerabilidades quedaron cerradas "
            "y el sitio sigue funcionando.")
    else:
        pend = desp.get("siguen_abiertas") or []
        rotos = ep.get("rotos") or []
        regr = (fl or {}).get("regresiones") or []
        st.warning("El ciclo termino con pendientes: "
                   + "; ".join(filter(None, [
                       f"siguen abiertas {pend}" if pend else "",
                       f"endpoints rotos {rotos}" if rotos else "",
                       f"regresiones {regr}" if regr else ""])))

    fuentes = ", ".join(inf.get("dossiers", {}).get("fuentes") or []) or "-"
    st.caption(
        f"Objetivo `{inf.get('url')}` · dossiers desde **{fuentes}** · "
        f"ataque {inf['tiempos'].get('ataque', 0):.1f} s · "
        f"parches {inf['tiempos'].get('parches', 0):.2f} s · "
        f"verificacion {inf['tiempos'].get('verificacion', 0):.2f} s")

    with st.expander("Detalle por vulnerabilidad"):
        for d in antes.get("detalle", []):
            cerrada = d["key"] not in (desp.get("siguen_abiertas") or [])
            if not d["hit"]:
                chip = "<span class='chip'>no acerto</span>"
            elif cerrada:
                chip = "<span class='chip success'>cerrada</span>"
            else:
                chip = "<span class='chip danger'>sigue abierta</span>"
            st.markdown(
                f"<div class='card' style='display:flex;"
                f"justify-content:space-between;align-items:center;'>"
                f"<div><div class='value'>{d['nombre']}</div></div>"
                f"<div>{severity_badge(d['severidad'])} {chip}</div></div>",
                unsafe_allow_html=True)


def render(ss):
    target_port = 8000 if "8000" in ss.cms_url else 5000
    target_alive = is_port_open("localhost", target_port)
    chip_class = "success" if target_alive else "danger"
    chip_text = "target online" if target_alive else "target offline"
    aside = (
        f"<span class='chip {chip_class}'>{chip_text}</span>"
        f"<div style='color:var(--txt-dim);font-size:.75rem;margin-top:8px;'>"
        f"<code>{ss.cms_url}</code></div>"
    )
    st.markdown(tab_header(
        "Ciclo completo", "Pipeline end-to-end",
        "Ataque, analisis, reporte y persistencia en una sola corrida.",
        aside=aside,
    ), unsafe_allow_html=True)

    if not target_alive:
        st.error(f"El target en puerto {target_port} no responde. "
                 "Levantalo con `python start.py`.")

    modo = st.segmented_control(
        " ", ["Demostracion (sin internet)", "Completo (con IA)"],
        default="Demostracion (sin internet)", key="pipe_modo")
    # segmented_control admite DESELECCIONAR y devuelve None. Sin este
    # respaldo la pagina se queda en blanco y parece rota.
    modo = modo or "Demostracion (sin internet)"

    if modo.startswith("Demostracion"):
        _render_demo(ss, target_alive, target_port)
        return

    with st.expander("Health check HTTP"):
        if st.button("Inspeccionar endpoints", key="hc_btn"):
            with st.spinner("Inspeccionando..."):
                hc = _deep_health(ss.cms_url)
            if hc.get("alive"):
                st.success(f"Alive · {hc.get('latency_ms', '?')}ms · "
                           f"root={hc.get('root_status', '?')}")
                for path, info in hc.get("endpoints", {}).items():
                    if info.get("ok"):
                        st.markdown(
                            f"<span class='chip success'>{path} · "
                            f"{info.get('status', '?')} · "
                            f"{info.get('size', 0)}B</span>",
                            unsafe_allow_html=True)
                    else:
                        st.markdown(
                            f"<span class='chip danger'>{path} · "
                            f"{info.get('status') or info.get('error', 'err')}"
                            f"</span>",
                            unsafe_allow_html=True)
            else:
                st.error("Target offline")
                for e in hc.get("errors", []):
                    st.code(e)

    col_opts, col_run = st.columns([3, 1])
    with col_opts:
        run_analysis = st.checkbox("Analisis con IA (Groq)",
                                   value=True)
        gen_report = st.checkbox("Generar reporte HTML descargable",
                                 value=True)
        save_run_db = st.checkbox("Guardar la corrida en el historial",
                                  value=True)
    with col_run:
        st.markdown("&nbsp;", unsafe_allow_html=True)
        run_btn = st.button("Ejecutar pipeline", type="primary",
                            use_container_width=True,
                            disabled=not target_alive)

    if run_btn:
        progress = st.progress(0, text="Iniciando...")
        log_box = st.empty()
        logs = []

        def _log(msg):
            ts = datetime.now().strftime("%H:%M:%S")
            logs.append(f"[{ts}]  {msg}")
            log_box.markdown(
                "<div class='term-box'><div class='term-content'>"
                + "\n".join(logs[-26:])
                + "<span class='caret'></span></div></div>",
                unsafe_allow_html=True)

        _log(f"target = {ss.cms_url}")
        _log("payload corpus cargado (12 vectores)")
        progress.progress(10, text="Preparando motor...")

        attacker = CMSAttacker(ss.cms_url,
                               target_file=("../tienda_kirby/app.py"
                                            if "8000" in ss.cms_url
                                            else "cms/app.py"))
        try:
            results = attacker.run_all_attacks()
            ss.attack_results = results
            successful = [r for r in results if r.success]
            for r in results:
                tag = "hit " if r.success else "miss"
                _log(f"  [{tag}] {r.attack_type:<32} "
                     f"{r.severity:<8} {r.duration_ms:>5}ms")
            _log(f"hits = {len(successful)}/{len(results)} · "
                 f"posture = {attacker.security_posture_score():.0f}/100")
            progress.progress(40, text=f"Ataques: {len(successful)} hits")
        except Exception as e:
            _log(f"error: {e}")
            st.error(f"Error en ataques: {e}")
            st.stop()

        if run_analysis and successful:
            progress.progress(45, text="Analizando...")
            analyzer = LLMSecurityAnalyzer(ss.api_key)
            analyses = []
            for idx, result in enumerate(successful):
                try:
                    analysis = analyzer.analyze_vulnerability(result)
                    analyses.append(analysis)
                    _log(f"  > {analysis.vulnerability_name:<32} "
                         f"cvss={analysis.cvss_score} "
                         f"src={analysis.source}")
                except Exception as e:
                    _log(f"  ! {result.attack_type}: {e}")
                progress.progress(
                    45 + int(30 * (idx + 1) / max(1, len(successful))),
                    text=f"Analizando ({idx+1}/{len(successful)})")
            ss.analyses = analyses
            # Si la API se descarto, decir POR QUE. "lo arreglo el
            # catalogo" y "lo arreglo el catalogo porque no habia red"
            # no son lo mismo, y quien presenta tiene que saberlo en el
            # momento, no al revisar el informe despues.
            if analyzer.motivo_catalogo:
                _log(f"  ! {analyzer.motivo_catalogo}")
                st.warning(analyzer.motivo_catalogo)
            progress.progress(76, text=f"Analisis: {len(analyses)} dossiers")
        elif not successful:
            _log("sin hits, se omite analisis")

        if gen_report and ss.analyses:
            progress.progress(82, text="Generando reporte...")
            try:
                analyzer = LLMSecurityAnalyzer(ss.api_key)
                REPORTS_DIR.mkdir(exist_ok=True)
                ts = datetime.now().strftime("%Y%m%d_%H%M%S")
                report_path = REPORTS_DIR / f"report_{ts}.html"
                analyzer.generate_report(ss.analyses, str(report_path))
                with open(report_path, "r", encoding="utf-8") as f:
                    ss["_demo_report_html"] = f.read()
                ss["_demo_report_name"] = report_path.name
                _log(f"reporte generado: {report_path.name}")
            except Exception as e:
                _log(f"  ! error reporte: {e}")

        if save_run_db:
            progress.progress(92, text="Persistiendo...")
            try:
                summary = attacker.get_summary()
                run_id = P.save_run(ss.cms_url, results, summary)
                C.invalidate()
                ss.last_run_id = run_id
                _log(f"corrida #{run_id} guardada")
            except Exception as e:
                _log(f"  ! error persistencia: {e}")

        progress.progress(100, text="Pipeline completado")
        _log("-" * 56)

    if ss.attack_results:
        st.markdown('<div class="divider"></div>', unsafe_allow_html=True)
        st.markdown("##### Resultados")
        successful = [r for r in ss.attack_results if r.success]
        critical = len([r for r in successful if r.severity == "CRITICAL"])
        high = len([r for r in successful if r.severity == "HIGH"])
        medium = len([r for r in successful if r.severity == "MEDIUM"])

        m1, m2, m3, m4, m5 = st.columns(5)
        m1.metric("Total", len(ss.attack_results))
        m2.metric("Hits", len(successful))
        m3.metric("Critical", critical)
        m4.metric("High", high)
        m5.metric("Medium", medium)

        st.markdown("&nbsp;")
        for r in successful:
            st.markdown(f"""
            <div class='card' style='display:flex;justify-content:space-between;
                                      align-items:center;'>
              <div>
                <div class='label'>{r.duration_ms}ms · {r.request_count} req</div>
                <div class='value'>{r.attack_type}</div>
              </div>
              <div>{severity_badge(r.severity)}</div>
            </div>""", unsafe_allow_html=True)

        report_html = ss.get("_demo_report_html")
        if report_html:
            name = ss.get("_demo_report_name", "report.html")
            st.download_button("Descargar reporte HTML", report_html,
                                file_name=name, mime="text/html",
                                use_container_width=True)
