"""Tab Recon externo: reconocimiento de pentest sobre una URL.

Fingerprint, auditoria de cabeceras, cookies, metodos HTTP, directory
busting, archivos sensibles, fuga de info, WAF, CORS y score de
exposicion. Opcionalmente lanza la bateria de ataques despues.
"""
from urllib.parse import urlparse

import streamlit as st

from attacks import domain_recon
from attacks.cms_attacker import CMSAttacker
from attacks.recon import run_recon
from dashboard import cache as C
from dashboard.components import esc, severity_badge, tab_header, tech
from lab import persistence as P
from lab import target_policy


def _normalizar_entrada(valor: str) -> str:
    """Acepta un dominio pelado: `ejemplo.com` -> `https://ejemplo.com`.

    Un recon externo empieza casi siempre por el nombre del dominio, no
    por una URL completa. Exigir el esquema solo obliga a escribirlo.
    El objetivo local sigue resolviendose a http.
    """
    valor = (valor or "").strip().rstrip("/")
    if not valor or "://" in valor:
        return valor
    host = valor.split("/")[0]
    if not host:
        return valor
    esquema = "http" if target_policy.is_local("http://" + host) else "https"
    return f"{esquema}://{valor}"


def _bar(pct: int, color: str) -> str:
    pct = max(0, min(100, int(pct)))
    return (f"<div style='height:8px;background:var(--bg-input);"
            f"border:1px solid var(--border-soft);border-radius:4px;"
            f"overflow:hidden;'><div style='height:100%;width:{pct}%;"
            f"background:{color};'></div></div>")


def render(ss):
    st.markdown(tab_header(
        "Reconocimiento", "Recon externo",
        "Inspeccion estilo pentest: tecnologia, cabeceras, archivos "
        "expuestos, WAF, CORS y score de exposicion. SOLO con "
        "autorizacion."), unsafe_allow_html=True)

    st.warning("Atacar/escanear sistemas sin autorizacion es ilegal. "
               "Usar solo contra labs propios o hosts con permiso.")

    url_input = st.text_input(
        "URL o dominio del target", value=ss.get("recon_url", ""),
        placeholder="http://localhost:5000  ·  http://target.lab  ·  ejemplo.com")
    if url_input:
        ss["recon_url"] = _normalizar_entrada(url_input)
        if "://" not in url_input.strip():
            st.caption(f"Objetivo: {ss['recon_url']}")
    if not ss.get("recon_url"):
        st.info("Introduce una URL o un dominio para empezar el recon.")
        return

    target = ss["recon_url"]
    parsed = urlparse(target)
    if not parsed.scheme or not parsed.hostname:
        st.error("Objetivo invalido. Usa http://host:puerto o un dominio.")
        return
    authorized = target_policy.is_local(target)
    if not authorized:
        st.warning(f"Target externo: {parsed.hostname}.")
        authorized = st.checkbox(
            "Confirmo autorizacion explicita para este host")
        if not authorized:
            return

    c1, c2, c3 = st.columns(3)
    with c1:
        deep = st.checkbox("Recon profundo (directory busting)", value=True)
        es_dominio = domain_recon.is_domain_target(target)
        dominio_on = st.checkbox(
            "Analisis de dominio (DNS, correo, subdominios, TLS)",
            value=es_dominio, disabled=not es_dominio,
            help="Solo aplica a dominios: una IP o el objetivo local del "
                 "entorno local no tienen zona DNS que auditar.")
    with c2:
        do_recon = st.button("Ejecutar recon", use_container_width=True,
                             type="primary")
    with c3:
        do_attack = st.button("Lanzar bateria de ataques",
                              use_container_width=True)

    if do_recon:
        log = st.empty()
        steps = []

        def _cb(m):
            steps.append(m)
            log.markdown(
                "<div class='term-box'><div class='term-content'>"
                + "\n".join(f"[recon] {s}" for s in steps[-12:])
                + "</div></div>", unsafe_allow_html=True)

        with st.spinner("Reconociendo target..."):
            rep = run_recon(target, deep=deep, progress_cb=_cb,
                            authorized=authorized,
                            domain_checks=bool(dominio_on))
        ss["recon_rep"] = rep.to_dict()
        log.empty()

    rep = ss.get("recon_rep")
    if rep and rep.get("target") == target:
        _render_report(rep)

    if do_attack:
        # Los 12 vectores del catalogo estan escritos contra los endpoints
        # del lab y solo corren contra el objetivo local (R-04). El recon,
        # que si acepta hosts autorizados, no habilita la bateria.
        if not target_policy.is_local(target):
            st.error("La bateria de los 12 vectores solo corre contra el "
                     "objetivo local autorizado. Para un host "
                     "externo autorizado usa el fuzzer de la pestana "
                     "Avanzado.")
        else:
            with st.spinner("Atacando..."):
                attacker = CMSAttacker(target, target_file="(target externo)")
                results = attacker.run_all_attacks()
                ss.attack_results = results
                ss.cms_url = target
                wins = len([r for r in results if r.success])
                ss.last_run_id = P.save_run(target, results,
                                            attacker.get_summary())
                C.invalidate()
                st.success(f"{wins} hits / {len(results)} · "
                           f"corrida #{ss.last_run_id}")
                st.rerun()

    if ss.attack_results and ss.cms_url == target:
        st.markdown('<div class="divider"></div>', unsafe_allow_html=True)
        st.markdown("##### Resultados de la bateria")
        for r in ss.attack_results:
            cls = "success" if r.success else ""
            st.markdown(f"""
            <div class='card' style='display:flex;
                 justify-content:space-between;align-items:center;'>
              <div><span class='chip {cls}'>
                {"hit" if r.success else "miss"}</span>
                <span style='margin-left:8px;'>{r.attack_type}</span></div>
              {severity_badge(r.severity)}
            </div>""", unsafe_allow_html=True)


def _render_borde(rep: dict) -> bool:
    """Avisa de QUE se audito y DE QUIEN, antes de cualquier numero.

    Va primero a proposito. Este panel pintaba "AUSENTE" en rojo para
    cada cabecera que no viniera en la respuesta, sin mirar si la
    respuesta era del sitio: contra un objetivo detras de un filtro
    anti-bot eso son ocho chips rojos afirmando que no hay CSP, ni
    HSTS, ni X-Frame-Options en un sitio que si las tiene. El motor ya
    dejaba esas afirmaciones sin corroborar; era esta pantalla la que
    las afirmaba igual.

    Devuelve si las cabeceras se pudieron medir.
    """
    conf = rep.get("confianza") or {}
    borde = rep.get("borde") or {}
    redir = rep.get("redirecciones") or {}
    auditable = conf.get("auditable", True)

    if not auditable:
        st.warning(
            f"**La respuesta auditada no es la pagina del objetivo** "
            f"({conf.get('estado', '?').lower()}"
            + (f", {conf.get('proveedor')}" if conf.get("proveedor") else "")
            + f"). {conf.get('motivo', '')}\n\n"
            f"Por eso las cabeceras aparecen como **no medidas** y no "
            f"como ausentes: lo que no se pudo medir no es un hallazgo. "
            f"Para auditar la configuracion real hay que pedirla desde "
            f"una IP autorizada por el cliente, o con el filtro en modo "
            f"registro.")
    if borde.get("salvedad"):
        st.info(f"**Atribucion** · {borde['salvedad']}")
    # Las salvedades que no son hallazgos pero sin las cuales el
    # informe engana: viven en su propio campo para que nadie las
    # cuente como hallazgos, y se muestran para que nadie las ignore.
    for s in (rep.get("salvedades") or []):
        if s.startswith("atribucion:"):
            continue                      # ya salio arriba
        st.caption(f"⚠ {esc(s)}")
    if redir.get("saltos"):
        ruta = " → ".join(redir.get("ruta") or [])
        st.caption(f"Cadena de redirecciones ({redir.get('saltos')} "
                   f"saltos, {redir.get('resultado', '')}): {esc(ruta)}")
    if rep.get("url_auditada") and rep["url_auditada"] != rep.get("target"):
        st.caption(f"Las cabeceras de abajo son de "
                   f"**{esc(rep['url_auditada'])}**, no de "
                   f"{esc(rep.get('target', ''))}.")
    return bool(auditable)


def _render_report(rep: dict):
    st.markdown('<div class="divider"></div>', unsafe_allow_html=True)

    medido = _render_borde(rep)

    # --- Resumen: scores ---
    exp = rep.get("exposure_score", 0)
    sec = rep.get("security_score", 0)
    exp_color = ("#6a9c78" if exp < 25 else "#c2a26a" if exp < 55
                 else "#c97064")
    sec_color = ("#c97064" if sec < 35 else "#c2a26a" if sec < 70
                 else "#6a9c78")
    m1, m2, m3 = st.columns(3)
    with m1:
        st.markdown(f"""
        <div class='card'><div class='label'>Exposure score</div>
          <div class='value' style='font-size:1.6rem;color:{exp_color};'>
            {exp}/100</div>{_bar(exp, exp_color)}</div>""",
                    unsafe_allow_html=True)
        # El score mide la EXPOSICION DE LA URL, y no incluye el
        # dominio: ni puertos, ni SPF/DMARC, ni TLS. Es deliberado
        # —asi el ciclo de la demostracion mide siempre lo mismo—,
        # pero sin decirlo un 9/100 se lee como "el sitio esta bien"
        # teniendo un MySQL publico tres tarjetas mas abajo. Un numero
        # que no declara su alcance miente por omision.
        st.caption(
            "Archivos, fugas, métodos, cabeceras y CORS de esta URL. "
            "**No incluye el dominio**: puertos, correo y TLS se "
            "puntúan aparte, más abajo.")
        graves = [f for f in ((rep.get("domain") or {}).get("findings") or [])
                  if f.get("reportable") is True
                  and str(f.get("severity", "")).upper()
                  in ("CRITICAL", "HIGH")]
        if graves:
            st.caption(
                f"⚠ {len(graves)} hallazgo(s) de dominio ALTO/CRÍTICO "
                f"fuera de este score.")
    with m2:
        # Un numero se cita sin leer la salvedad, asi que el numero no
        # puede decir 0/100 cuando lo que hubo fue un bloqueo.
        if medido:
            st.markdown(f"""
            <div class='card'><div class='label'>Security headers</div>
              <div class='value' style='font-size:1.6rem;color:{sec_color};'>
                {sec}/100</div>{_bar(sec, sec_color)}</div>""",
                        unsafe_allow_html=True)
        else:
            st.markdown("""
            <div class='card'><div class='label'>Security headers</div>
              <div class='value' style='font-size:1.2rem;
                   color:var(--txt-dim);'>no medido</div>
              <div style='color:var(--txt-dim);font-size:.75rem;
                   margin-top:4px;'>la respuesta no era del sitio</div>
            </div>""", unsafe_allow_html=True)
    with m3:
        st.markdown(f"""
        <div class='card'><div class='label'>Latencia · estado</div>
          <div class='value'>{rep.get('latency_ms','?')} ms ·
            {'vivo' if rep.get('alive') else 'caido'}</div>
          <div style='color:var(--txt-dim);font-size:.75rem;
               margin-top:4px;'>{rep.get('scheme','http')}</div></div>""",
                    unsafe_allow_html=True)

    # --- Cadenas: lo que junto significa mas que por separado ---
    # Arriba de los hallazgos sueltos a proposito: una lista plana
    # esconde que tres defectos LOW compongan un escenario HIGH, y eso
    # es lo que decide la prioridad de quien tiene que arreglarlo.
    for cad in (rep.get("cadenas") or []):
        st.error(
            f"**{esc(cad['titulo'])}** · {cad['severidad']}\n\n"
            f"{esc(cad['impacto'])}\n\n"
            f"**Eslabones** (todos corroborados): "
            + ", ".join(f"`{esc(e)}`" for e in cad["eslabones"])
            + f"\n\n**Como se cierra** · {esc(cad['remedio'])}")
    if rep.get("cadenas"):
        st.caption(
            "Las cadenas AGRUPAN hallazgos ya corroborados: no suben la "
            "severidad de sus eslabones ni entran en el exposure score "
            "—seria contar dos veces los mismos defectos—.")

    # --- Findings (lo mas importante arriba) ---
    findings = rep.get("findings", [])
    checks = rep.get("checks", [])
    descartadas = [c for c in checks
                   if not (c.get("verdict") or {}).get("reportable")]
    if findings:
        st.markdown("##### Hallazgos corroborados")
        for f in findings:
            crit = ("CRITICA" in f or "critico" in f.lower()
                    or "Fuga" in f)
            cls = "danger" if crit else "warning"
            st.markdown(f"<span class='chip {cls}'>{esc(f)}</span>",
                        unsafe_allow_html=True)
    elif checks:
        st.success("Ninguna de las afirmaciones evaluadas supero la "
                   "corroboracion: no hay hallazgos que reportar.")

    # --- Lo que se descarto, y por que ---
    # Un informe que solo ensena lo que encontro no deja comprobar si
    # esta filtrando de mas — ni si esta inventando.
    if descartadas:
        with st.expander(f"Afirmaciones descartadas ({len(descartadas)})"):
            st.caption(
                "Cada una se relanzo con su control negativo. REFUTED = "
                "el control tambien disparo o no se reprodujo. "
                "INCONCLUSIVE = no se pudo medir, que no es lo mismo que "
                "descartado. Ninguna entra al informe.")
            for c in descartadas:
                v = c.get("verdict") or {}
                st.markdown(
                    f"<span class='chip'>{esc(v.get('status', 'sin medir'))}"
                    f"</span> {esc(c.get('title', ''))}",
                    unsafe_allow_html=True)
                for rz in v.get("reasons", [])[:2]:
                    st.caption(rz)

    # --- Fingerprint ---
    st.markdown("##### Fingerprint")
    fc1, fc2 = st.columns(2)
    with fc1:
        st.markdown(f"""
        <div class='card'><div class='label'>Server / Powered-By</div>
          <div class='value'>{rep.get('server') or 'oculto'}</div>
          <div style='color:var(--txt-dim);font-size:.78rem;'>
            {rep.get('powered_by') or ''}</div>
          <div style='color:var(--txt-dim);font-size:.78rem;
               margin-top:4px;'>{rep.get('title') or ''}</div></div>""",
                    unsafe_allow_html=True)
    with fc2:
        tech = rep.get("technology") or ["desconocido"]
        chips = "".join(f"<span class='chip'>{t}</span>" for t in tech)
        waf = rep.get("waf")
        wchip = (f"<span class='chip danger'>WAF: {waf}</span>"
                 if waf else "<span class='chip success'>sin WAF</span>")
        st.markdown(f"""
        <div class='card'><div class='label'>Stack · WAF</div>
          <div style='margin-top:6px;'>{chips}</div>
          <div style='margin-top:8px;'>{wchip}</div></div>""",
                    unsafe_allow_html=True)

    # --- CVEs inferidos del banner: hipotesis, no hallazgos ---
    cves = rep.get("known_cves", [])
    if cves:
        st.markdown("##### CVEs posibles segun la version anunciada")
        st.caption(
            "Hipotesis, no hallazgos. El backport de parches no cambia el "
            "banner: Red Hat y Debian arreglan la vulnerabilidad y dejan "
            "el numero de version igual. Hay que comprobarlo contra el "
            "paquete instalado antes de afirmarlo, asi que no cuentan "
            "como hallazgo ni suman al score.")
        for c in cves:
            st.markdown(
                f"<div class='card' style='border-left:3px solid "
                f"#c97064;'><b style='color:#d49185;'>{c['cve']}</b> "
                f"· {c['software']} {c['version']} · {c['severity']} "
                f"· CVSS {c['cvss']}<div style='color:var(--txt-dim);"
                f"font-size:.8rem;margin-top:2px;'>{c['title']}</div>"
                f"</div>", unsafe_allow_html=True)

    # --- Archivos sensibles expuestos (lo mas grave) ---
    # Solo se muestran las exposiciones corroboradas. Las refutadas
    # quedan mas abajo con su motivo: un informe que esconde lo que
    # descarto no deja comprobar si esta filtrando de mas.
    # Un hallazgo sin veredicto NO se muestra como hallazgo: sin
    # corroborar no es una falla, es una sospecha.
    todas_sens = rep.get("sensitive_exposed", [])
    sens = [x for x in todas_sens
            if (x.get("verdict") or {}).get("reportable")]
    refutadas = [x for x in todas_sens if x not in sens]
    if sens:
        st.markdown("##### Archivos sensibles EXPUESTOS")
        for s in sens:
            st.markdown(
                f"<div class='card' style='border-left:3px solid "
                f"#c97064;'><b style='color:#d49185;'>{s['path']}</b> "
                f"· HTTP {s['status']} · {s['size']}B · "
                f"{s.get('ctype','')}</div>", unsafe_allow_html=True)

    # --- Fuga de informacion (solo la corroborada) ---
    leaks = [lk for lk in rep.get("info_leaks", [])
             if (lk.get("verdict") or {}).get("reportable")]
    if leaks:
        st.markdown("##### Fuga de informacion")
        for lk in leaks:
            st.markdown(
                f"<span class='chip danger'>{esc(lk['type'])} · "
                f"HTTP {lk['status']}</span>", unsafe_allow_html=True)

    # --- Metodos HTTP ---
    methods = rep.get("http_methods", [])
    dang = rep.get("dangerous_methods", [])
    if methods:
        st.markdown("##### Metodos HTTP")
        ch = "".join(
            f"<span class='chip {'danger' if m in dang else ''}'>{m}"
            f"</span>" for m in methods)
        st.markdown(ch, unsafe_allow_html=True)

    # --- Cabeceras de seguridad ---
    with st.expander("Cabeceras de seguridad (detalle)"):
        matriz = rep.get("matriz_cabeceras") or {}
        if not medido:
            st.caption("No se midieron: la respuesta auditada no era la "
                       "pagina del objetivo (ver el aviso de arriba). "
                       "**No medido no es ausente.**")
        for hk, val in rep.get("security_headers", {}).items():
            if not medido:
                cls, txt = "", "NO MEDIDO"
            elif val is not None:
                cls, txt = "success", val[:60]
            else:
                # Puede estar en otras rutas y no en esta: entonces no
                # es una ausencia, es una cobertura incompleta.
                en_otras = [u for u, hh in matriz.items() if hk in hh]
                if en_otras:
                    cls = "warning"
                    txt = (f"solo en {len(en_otras)} de {len(matriz)} "
                           f"rutas auditadas")
                else:
                    cls, txt = "danger", "AUSENTE"
            st.markdown(
                f"<span class='chip {cls}'>{tech(hk)}: {tech(txt)}</span>",
                unsafe_allow_html=True)
        if len(matriz) > 1:
            st.caption(
                f"Comprobadas en {len(matriz)} rutas del sitio "
                f"({', '.join(esc(u) for u in list(matriz)[:4])}), no "
                f"solo en la portada: una plataforma puede inyectar la "
                f"cabecera en el documento de inicio y no en una ruta "
                f"secundaria.")

    # --- Cookies ---
    cookies = rep.get("cookies", [])
    if cookies:
        with st.expander(f"Cookies ({len(cookies)})"):
            for c in cookies:
                # Una cookie del CDN no es del sitio: se lista para que
                # se vea que estaba, y no se juzga. Reprocharle al
                # cliente los atributos de una cookie que no emite ni
                # puede cambiar es inventarle un defecto.
                if not c.get("auditada", True):
                    st.markdown(
                        f"<span class='chip'>{tech(c['name'])} · "
                        f"{tech(str(c.get('origen', 'borde')))} · "
                        f"no se audita</span>", unsafe_allow_html=True)
                    continue
                # `Secure` solo es exigible sobre HTTPS: la norma no
                # aplica en claro, y marcarlo ahi seria un hallazgo que
                # el propio motor no sostiene.
                falta_secure = (not c["secure"]
                                and rep.get("scheme") == "https")
                bad = (not c["httponly"]) or falta_secure
                cls = "danger" if bad else "success"
                origen = str(c.get("origen") or "")
                st.markdown(
                    f"<span class='chip {cls}'>{tech(c['name'])} · "
                    f"HttpOnly={c['httponly']} · Secure={c['secure']} · "
                    f"SameSite={tech(str(c['samesite']))}</span>",
                    unsafe_allow_html=True)
                if origen:
                    st.caption(f"emitida en {esc(origen)}")

    # --- Calibracion: como responde el servidor a lo que no existe ---
    cal = rep.get("calibration") or {}
    if cal.get("samples"):
        estados = ", ".join(str(x) for x in cal.get("statuses", []))
        if cal.get("catch_all"):
            st.caption(
                f"Calibracion: el servidor responde **{estados}** a rutas "
                f"inexistentes (catch-all). Los hallazgos se filtran "
                f"comparando el contenido, no el codigo de estado — sin "
                f"esto toda la wordlist saldria como 'encontrada'.")
        else:
            st.caption(
                f"Calibracion: el servidor responde {estados} a rutas "
                f"inexistentes ({cal['samples']} muestras aleatorias).")

    # --- Paths descubiertos + robots ---
    paths = rep.get("paths_found", [])
    if paths:
        with st.expander(f"Paths descubiertos ({len(paths)})"):
            for pf in paths:
                cls = ("success" if 200 <= pf["status"] < 300
                       else "warning" if 300 <= pf["status"] < 400
                       else "danger")
                verificado = pf.get("contenido_verificado")
                sello = (" · contenido confirmado" if verificado
                         else " · existe")
                st.markdown(
                    f"<span class='chip {cls}'>{tech(pf['path'])} · "
                    f"{pf['status']} · {pf['size']}B{sello}</span>",
                    unsafe_allow_html=True)
                if pf.get("motivo"):
                    st.caption(pf["motivo"])

    # --- Rutas descartadas: por que NO se reportan ---
    # Se muestran a proposito. Un informe que solo ensena lo que
    # encontro no deja comprobar si esta filtrando de mas.
    descartadas = rep.get("unconfirmed", [])
    if descartadas:
        with st.expander(f"Descartadas por contenido ({len(descartadas)})"):
            st.caption(
                "Respondieron algo, pero el cuerpo no corresponde al "
                "artefacto buscado. Reportarlas seria un falso positivo.")
            for pf in descartadas:
                st.markdown(
                    f"<span class='chip'>{tech(pf['path'])} · "
                    f"{pf['status']}</span>",
                    unsafe_allow_html=True)
                st.caption(pf.get("motivo", ""))
    robots = rep.get("robots_paths", [])
    if robots:
        with st.expander(f"Rutas declaradas en robots/sitemap "
                         f"({len(robots)})"):
            st.code("\n".join(robots), language="text")

    # --- Evidencia de las exposiciones corroboradas ---
    if sens:
        with st.expander(f"Evidencia de las exposiciones ({len(sens)})"):
            st.caption(
                "Cada hallazgo se relanzo varias veces y se comparo con "
                "una ruta aleatoria a la que se aplico el mismo criterio. "
                "Si el control tambien hubiera pasado, el hallazgo se "
                "habria descartado.")
            for item in sens:
                v = item.get("verdict") or {}
                estado = v.get("status", "sin verificar")
                st.markdown(
                    f"**{item.get('path')}** · {estado} · "
                    f"reproducido {v.get('payload_hits', '-')}/"
                    f"{v.get('payload_attempts', '-')} · control "
                    f"{v.get('control_hits', '-')}/"
                    f"{v.get('control_attempts', '-')}")
                if item.get("evidence"):
                    st.code(item["evidence"], language="text")

    if refutadas:
        with st.expander(f"Exposiciones refutadas ({len(refutadas)})"):
            st.caption(
                "Respondieron algo en la primera peticion, pero no "
                "superaron la verificacion. No se reportan.")
            for item in refutadas:
                v = item.get("verdict") or {}
                st.markdown(f"**{item.get('path')}** · {v.get('status')}")
                for r in v.get("reasons", []):
                    st.caption(r)

    # --- CORS ---
    cors = rep.get("cors", {})
    if cors:
        with st.expander("CORS"):
            st.code(
                f"Access-Control-Allow-Origin: "
                f"{cors.get('allow_origin') or '(none)'}\n"
                f"Access-Control-Allow-Credentials: "
                f"{cors.get('allow_credentials') or '(none)'}",
                language="text")

    # --- Dominio (DNS, correo, subdominios, TLS, puertos) ---
    _render_domain(rep.get("domain") or {})


_SEV_CLASE = {"CRITICAL": "danger", "HIGH": "danger",
              "MEDIUM": "warning", "LOW": ""}


def _finding_card(f: dict) -> str:
    """Tarjeta de un hallazgo de dominio.

    Todo lo interpolado viene del objetivo auditado —el nombre de un
    subdominio, el contenido de un TXT— asi que se escapa. Es la misma
    regla que fija `tests/test_components_render.py`.
    """
    cls = _SEV_CLASE.get(str(f.get("severity", "")).upper(), "")
    detalle = esc(f.get("detail", ""))
    return (f"<div class='card' style='border-left:3px solid "
            f"var(--border-soft);'><span class='chip {cls}'>"
            f"{esc(f.get('severity'))}</span> <b>{esc(f.get('target'))}</b>"
            f" · {esc(f.get('title'))}"
            f"<div style='color:var(--txt-dim);font-size:.8rem;"
            f"margin-top:4px;'>{detalle}</div></div>")


def _render_domain(dom: dict):
    """Bloque de dominio: lo que no se ve pidiendo una URL."""
    if not dom:
        return
    st.markdown('<div class="divider"></div>', unsafe_allow_html=True)
    st.markdown(f"##### Dominio · {dom.get('domain', '')}")

    if dom.get("error"):
        st.warning(f"El analisis de dominio no pudo completarse: "
                   f"{dom['error']}")
        return

    hallazgos = [f for f in dom.get("findings", [])
                 if f.get("reportable", True)]
    refutados = [f for f in dom.get("findings", [])
                 if not f.get("reportable", True)]
    cal = dom.get("calibration") or {}
    subs = dom.get("subdomains", [])

    m1, m2, m3 = st.columns(3)
    with m1:
        st.markdown(f"""
        <div class='card'><div class='label'>Hallazgos corroborados</div>
          <div class='value' style='font-size:1.6rem;'>{len(hallazgos)}
          </div><div style='color:var(--txt-dim);font-size:.75rem;'>
            {len(refutados)} descartados en la verificacion</div></div>""",
                    unsafe_allow_html=True)
    with m2:
        st.markdown(f"""
        <div class='card'><div class='label'>Subdominios vivos</div>
          <div class='value' style='font-size:1.6rem;'>{len(subs)}</div>
          <div style='color:var(--txt-dim);font-size:.75rem;'>
            {len(dom.get('wildcard_hits', []))} descartados por comodin
          </div></div>""", unsafe_allow_html=True)
    with m3:
        # Los puertos que SOBREVIVIERON a la verificacion, no los que
        # el escaneo vio abiertos. Decir "3 (21, 110, 3306)" cuando dos
        # se refutaron contradice al propio informe tres lineas mas
        # abajo, y el numero es lo que se cita.
        abiertos = dom.get("open_ports", [])
        puertos = sorted({
            (f.get("probe") or {}).get("port") for f in hallazgos
            if f.get("kind") == "port-exposed"
            and (f.get("probe") or {}).get("port") is not None})
        refutados_puerto = len(
            [p for p in abiertos if p not in puertos])
        st.markdown(f"""
        <div class='card'><div class='label'>Puertos de riesgo</div>
          <div class='value' style='font-size:1.6rem;'>{len(puertos)}</div>
          <div style='color:var(--txt-dim);font-size:.75rem;'>
            {', '.join(str(p) for p in puertos) or 'ninguno'}{f' · {refutados_puerto} refutado(s)' if refutados_puerto else ''}</div>
        </div>""", unsafe_allow_html=True)

    if cal.get("samples"):
        if cal.get("wildcard"):
            st.caption(
                "Calibracion DNS: la zona resuelve nombres que no existen "
                "(comodin). Los subdominios se filtran comparando la "
                "respuesta — sin esto la wordlist entera saldria como "
                "'encontrada'.")
        else:
            st.caption(
                f"Calibracion DNS: la zona no tiene comodin "
                f"({cal['samples']} nombres aleatorios probados).")

    if hallazgos:
        for f in hallazgos:
            st.markdown(_finding_card(f), unsafe_allow_html=True)
            v = f.get("verdict") or {}
            if v:
                st.caption(
                    f"{v.get('status')} · reproducido "
                    f"{v.get('payload_hits')}/{v.get('payload_attempts')} · "
                    f"control {v.get('control_hits')}/"
                    f"{v.get('control_attempts')}")
            if f.get("evidence"):
                st.code(str(f["evidence"])[:400], language="text")
    else:
        st.caption("Sin hallazgos de dominio corroborados.")

    correo = dom.get("email") or {}
    if correo:
        with st.expander("Correo (SPF · DMARC · DKIM)"):
            spf = correo.get("spf") or {}
            dmarc = correo.get("dmarc") or {}
            st.code(
                f"SPF   : {spf.get('raw') or '(ausente)'}\n"
                f"DMARC : {dmarc.get('raw') or '(ausente)'}\n"
                f"DKIM  : {', '.join(correo.get('dkim_selectors') or []) or '(sin selectores habituales)'}",
                language="text")

    if subs:
        with st.expander(f"Subdominios ({len(subs)})"):
            for s in subs:
                extra = (f" -> {esc(s['cname'])}" if s.get("cname") else "")
                st.markdown(
                    f"<span class='chip'>{esc(s['name'])}{extra}</span>",
                    unsafe_allow_html=True)
                if s.get("takeover_motivo"):
                    st.caption(f"{s.get('takeover')}: {s['takeover_motivo']}")

    descartados = dom.get("wildcard_hits", [])
    if descartados:
        with st.expander(f"Descartados por comodin ({len(descartados)})"):
            st.caption(
                "Resolvieron, pero a lo mismo que un nombre inventado. "
                "Reportarlos seria un falso positivo.")
            st.code("\n".join(s["name"] for s in descartados[:60]),
                    language="text")

    tls = dom.get("tls") or {}
    if tls and not tls.get("error"):
        with st.expander("Certificado"):
            st.code(
                f"Vence   : {tls.get('not_after') or '?'} "
                f"({tls.get('days_left')} dias)\n"
                f"Emisor  : {tls.get('issuer') or '?'}\n"
                f"Protocolo: {tls.get('protocol') or '?'}\n"
                f"Nombres : {', '.join(tls.get('san') or [])[:200]}\n"
                f"Confianza: {tls.get('trusted')}",
                language="text")

    if refutados:
        with st.expander(f"Hallazgos no corroborados ({len(refutados)})"):
            st.caption(
                "Cada uno se relanzo con su control negativo. Los "
                "REFUTED no lo superaron; los INCONCLUSIVE no se "
                "pudieron medir, que no es lo mismo que descartados. "
                "No se reportan, pero quedan a la vista.")
            for f in refutados:
                v = f.get("verdict") or {}
                # El TITULO, no el `kind`. Con el tipo, dos puertos
                # refutados distintos salian como dos tarjetas
                # identicas ("port-exposed") y el informe no decia QUE
                # se habia descartado: un descarte que no se puede
                # auditar es tan opaco como un hallazgo sin evidencia.
                st.markdown(
                    f"**{tech(str(f.get('target')))}** · "
                    f"{tech(str(f.get('title') or f.get('kind')))} · "
                    f"{esc(str(v.get('status')))}", unsafe_allow_html=True)
                for r in v.get("reasons", []):
                    st.caption(r)

    notas = dom.get("notes", [])
    if notas:
        with st.expander(f"Lo que no se pudo medir ({len(notas)})"):
            for n in notas:
                st.caption(n)
