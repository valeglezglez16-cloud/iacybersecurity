"""Punto de entrada del dashboard. Compone tema, sidebar y tabs."""
import sys
from pathlib import Path

import streamlit as st

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))


from attacks.cms_attacker import CMSAttacker  # noqa: E402
from dashboard import cache as CACHE  # noqa: E402
from dashboard.components import (  # noqa: E402
    is_port_open,
    led,
    posture_color,
)
from dashboard.tabs import (  # noqa: E402
    advanced,
    ai_analysis,
    attacks,
    compare,
    guided,
    history,
    overrides,
    patches,
    pipeline,
    playbook,
    posture,
    recon,
    report,
    validation,
)
from dashboard.theme import css  # noqa: E402
from lab import config as LABCFG  # noqa: E402
from lab import persistence as P  # noqa: E402

# La clave de la API se carga SOLA desde `.env` (ver lab/config.py).
# Antes habia que exportarla a mano o pegarla en la barra lateral en
# cada arranque, y por eso "la API no se conectaba sola".
LABCFG.load_env()

st.set_page_config(
    page_title="IACYBERSECURITY",
    page_icon=":shield:",
    layout="wide",
    initial_sidebar_state="expanded",
)
P.init_db()
st.markdown(css(), unsafe_allow_html=True)


# ---- estado ----
ss = st.session_state
ss.setdefault("attack_results", [])
ss.setdefault("analyses", [])
# La tienda es el objetivo por omision: es contra lo que se demuestra, y
# dejar el CMS por defecto obliga a acordarse de cambiarlo cada arranque.
# 127.0.0.1 y no localhost: en Windows el segundo resuelve primero a ::1
# y cuesta ~2 s por peticion (ver lab.target_policy.normalize).
ss.setdefault("cms_url", "http://127.0.0.1:8000")
ss.setdefault("api_key", LABCFG.groq_api_key())
ss.setdefault("last_run_id", None)


# La comprobacion de la API vive en dashboard/cache.py —es una lectura
# cacheada mas— para que las pestanas puedan usarla sin importar este
# modulo, que las importa a ellas.
api_health = CACHE.api_health


# ---- header ----
st.markdown("""
<div style='display:flex;align-items:center;gap:14px;padding:8px 0;'>
  <div style='width:38px;height:38px;border-radius:8px;
              background:linear-gradient(135deg,var(--bg-elev-2),var(--bg-elev));
              border:1px solid var(--border-hi);
              display:flex;align-items:center;justify-content:center;
              font-family:"Inter",sans-serif;font-weight:700;color:var(--txt);'>
    IA
  </div>
  <div>
    <h1 class='app-title'>IACYBERSECURITY</h1>
    <div class='app-sub'>Deteccion  ·  Analisis  ·  Remediacion asistida</div>
  </div>
</div>
""", unsafe_allow_html=True)
st.markdown('<div class="divider"></div>', unsafe_allow_html=True)


# ---- sidebar ----
with st.sidebar:
    st.markdown("""
    <div style='padding:4px 0 16px 0;'>
      <div style='font-size:.95rem;font-weight:600;color:var(--txt);'>
        Panel de control
      </div>
      <div style='color:var(--txt-dim);font-size:.72rem;
                  letter-spacing:.06em;margin-top:2px;'>
        Consola del operador
      </div>
    </div>
    """, unsafe_allow_html=True)

    st.markdown("<div style='font-size:.7rem;color:var(--txt-dim);"
                "letter-spacing:.08em;text-transform:uppercase;"
                "font-weight:500;margin-bottom:6px;'>Target</div>",
                unsafe_allow_html=True)
    target_options = ["CMS (5000)", "Tienda Kirby (8000)"]
    # 127.0.0.1 y no localhost: en Windows el segundo resuelve primero a
    # ::1 y agrega ~2 s a CADA peticion (ver lab.target_policy.normalize).
    target_url_map = {
        "CMS (5000)": "http://127.0.0.1:5000",
        "Tienda Kirby (8000)": "http://127.0.0.1:8000",
    }
    default_target = ("Tienda Kirby (8000)" if "8000" in ss.cms_url
                      else "CMS (5000)")

    # El objetivo lo fija el widget que el usuario TOCO, no el ultimo que
    # se dibuja. Antes el radio asignaba `cms_url` en cada rerun y el
    # campo "Endpoint personalizado" lo volvia a pisar unas lineas
    # despues: como ese campo tiene `key`, Streamlit ignora su `value=`
    # a partir del segundo rerun y devolvia siempre la URL con la que se
    # sembro. Resultado: elegir "Tienda Kirby" marcaba el radio en
    # pantalla y los ataques seguian yendo al CMS, sin que nada lo
    # dijera. Un expander cerrado NO evita esto: construye su contenido
    # igual, solo lo oculta por CSS.
    def _objetivo_del_radio():
        ss.cms_url = target_url_map[ss["_target_radio"]]
        ss["custom_url"] = ss.cms_url

    def _objetivo_manual():
        escrito = (ss.get("custom_url") or "").strip()
        if escrito:
            ss.cms_url = escrito

    if "_target_radio" not in ss:
        ss["_target_radio"] = default_target
        ss.cms_url = target_url_map[default_target]
        ss["custom_url"] = ss.cms_url

    st.radio(" ", target_options, key="_target_radio",
             on_change=_objetivo_del_radio,
             label_visibility="collapsed")

    st.markdown("<div style='font-size:.7rem;color:var(--txt-dim);"
                "letter-spacing:.08em;text-transform:uppercase;"
                "font-weight:500;margin:18px 0 6px 0;'>Estado</div>",
                unsafe_allow_html=True)
    cms_up = is_port_open("localhost", 5000)
    kirby_up = is_port_open("localhost", 8000)
    st.markdown(led("CMS Flask", cms_up, "5000"), unsafe_allow_html=True)
    st.markdown(led("Kirby store", kirby_up, "8000"), unsafe_allow_html=True)

    # El LED de la API se enciende con una COMPROBACION real contra
    # Groq, no con "hay algo escrito en el campo". Con lo anterior, una
    # clave revocada o la red caida daban verde igualmente y el usuario
    # se enteraba cuando el analisis salia del catalogo local.
    salud = api_health(ss.api_key)
    st.markdown(led("Groq", salud["ok"],
                    salud["model"].replace("-versatile", "")
                    if salud["ok"] else "fallback"),
                unsafe_allow_html=True)
    if not salud["ok"]:
        st.caption(salud["mensaje"])
    elif salud["latency_ms"]:
        st.caption(f"API verificada · {salud['latency_ms']} ms · "
                   f"clave {salud['key_hint']}")

    if st.button("Refrescar estado", use_container_width=True):
        # `is_port_open` no esta cacheada a proposito (ver components.py):
        # llamar .clear() sobre ella tiraba el dashboard con AttributeError.
        st.rerun()

    # ---- Reset lab: vuelve a vulnerable para re-atacar ----
    from lab import snapshots as _snap
    cms_patched = _snap.is_patched("cms")
    kirby_patched = _snap.is_patched("kirby")
    if cms_patched or kirby_patched:
        flags = []
        if cms_patched:
            flags.append("CMS parcheado")
        if kirby_patched:
            flags.append("Kirby parcheado")
        st.markdown(
            f"<div style='font-size:.72rem;color:var(--warning,#c2a26a);"
            f"margin:6px 0;'>&#9888; {' / '.join(flags)}</div>",
            unsafe_allow_html=True)
    if st.button("Restaurar objetivo (volver a vulnerable)",
                 use_container_width=True,
                 help="Restaura el codigo vulnerable y limpia datos para "
                      "poder atacar de nuevo."):
        from lab.reset import reset_lab
        with st.spinner("Restaurando codigo vulnerable y limpiando datos..."):
            rep = reset_lab()
        ss.attack_results = []
        ss.analyses = []
        ss.last_run_id = None
        from dashboard import cache as _C
        _C.invalidate()
        if rep.get("ok"):
            st.success("Objetivo restaurado. Codigo vulnerable repuesto y "
                       "datos limpios. Ya puedes atacar de nuevo.")
        else:
            st.warning(f"Reset parcial: {rep}")
        st.rerun()

    with st.expander("Endpoint personalizado"):
        # Sin `value=`: el valor vive en session_state bajo la `key`, y
        # lo siembra el radio. Solo manda cuando el usuario lo edita.
        st.text_input("URL", key="custom_url", on_change=_objetivo_manual)

    # ---- Clave de la API ----
    # Se rellena sola con lo que haya en `.env` o en el entorno. Solo
    # hay que escribirla la primera vez.
    api_key_input = st.text_input(
        "Groq API key", value=ss.api_key, type="password",
        help="Se carga sola desde .env. Sin clave, el analisis sale del "
             "catalogo local de remediaciones.")
    if api_key_input != ss.api_key:
        ss.api_key = api_key_input
        LABCFG.set_groq_key(api_key_input)
        api_health.clear()          # la comprobacion vuelve a hacerse

    ka, kb = st.columns(2)
    if ka.button("Probar API", use_container_width=True,
                 help="Pide la lista de modelos a Groq: comprueba red, "
                      "clave y modelo sin gastar tokens."):
        api_health.clear()
        with st.spinner("Comprobando la API..."):
            s = api_health(ss.api_key)
        if s["ok"]:
            st.success(f"API conectada · {s['model']} · {s['latency_ms']} ms")
        else:
            st.error(s["mensaje"])

    # Guardar es una accion EXPLICITA: escribir un secreto a disco lo
    # decide quien lo escribe. `.env` esta en .gitignore.
    if kb.button("Guardar en .env", use_container_width=True,
                 disabled=not ss.api_key,
                 help="Persiste la clave para que la plataforma se conecte sola "
                      "en el proximo arranque."):
        try:
            destino = LABCFG.save_groq_key(ss.api_key)
            st.success(f"Clave guardada en {destino.name} "
                       f"({LABCFG.mask(ss.api_key)}). El proximo arranque "
                       f"se conecta solo.")
        except Exception as e:
            st.error(f"No se pudo guardar: {e}")

    st.markdown("<div style='font-size:.7rem;color:var(--txt-dim);"
                "letter-spacing:.08em;text-transform:uppercase;"
                "font-weight:500;margin:18px 0 6px 0;'>Sesion</div>",
                unsafe_allow_html=True)
    a, b = st.columns(2)
    a.metric("Ataques", len(ss.attack_results))
    b.metric("Hits", len([r for r in ss.attack_results if r.success]))
    a, b = st.columns(2)
    a.metric("Dossiers", len(ss.analyses))
    b.metric("Critical",
             len([a for a in ss.analyses if a.severity == "CRITICAL"]))

    if ss.attack_results:
        try:
            tmp = CMSAttacker(ss.cms_url)
            tmp.results = ss.attack_results
            score = tmp.security_posture_score()
            st.markdown(f"""
            <div style='margin-top:14px;padding:12px 14px;
                        background:var(--bg-input);
                        border:1px solid var(--border-soft);
                        border-radius:6px;
                        display:flex;justify-content:space-between;
                        align-items:center;'>
              <div>
                <div style='font-size:.65rem;color:var(--txt-dim);
                            letter-spacing:.08em;text-transform:uppercase;
                            font-weight:500;'>Posture</div>
                <div style='font-size:.75rem;color:var(--txt-mid);
                            margin-top:2px;'>Security score</div>
              </div>
              <div style='font-size:1.6rem;font-weight:600;
                          color:{posture_color(score)};'>
                {score:.0f}<span style='font-size:.65rem;color:var(--txt-dim);
                                          font-weight:400;margin-left:2px;'>/100</span>
              </div>
            </div>""", unsafe_allow_html=True)
        except Exception:
            pass

    st.markdown("<div style='font-size:.7rem;color:var(--txt-dim);"
                "letter-spacing:.08em;text-transform:uppercase;"
                "font-weight:500;margin:18px 0 6px 0;'>Accesos</div>",
                unsafe_allow_html=True)
    st.markdown(
        f"<div style='display:flex;flex-wrap:wrap;gap:4px;'>"
        f"<a class='chip' href='{ss.cms_url}' target='_blank'>Home</a>"
        f"<a class='chip' href='{ss.cms_url}/login' target='_blank'>Login</a>"
        f"<a class='chip' href='{ss.cms_url}/admin' target='_blank'>Admin</a>"
        f"</div>",
        unsafe_allow_html=True)


# ---- tabs ----
# Agrupadas por fase del flujo: cada grupo es una pestana de primer
# nivel con sub-pestanas. Reduce la fila de 12 tabs planos a 4 grupos.
GROUPS = [
    ("Operacion", [
        ("Pipeline", pipeline), ("Guiado", guided),
        ("Ataques", attacks), ("Analisis IA", ai_analysis),
        ("Parches", patches),
    ]),
    ("Analisis", [
        ("Validacion", validation), ("Reporte", report),
        ("Posture", posture), ("Comparar", compare),
        ("Historial", history),
    ]),
    ("Pentest", [
        ("Recon externo", recon), ("Avanzado", advanced),
        ("Playbook", playbook),
    ]),
    ("Config", [
        ("Overrides", overrides),
    ]),
]

# Navegacion: control segmentado ARRIBA, pestanas DENTRO. No se
# anidan `st.tabs`.
#
# El motivo no es estetico. Streamlit no carga las pestanas bajo
# demanda: ejecuta el `render()` de TODOS los modulos en cada rerun y
# deja el contenido en el DOM, ocultando lo inactivo por CSS. Con dos
# niveles anidados eso eran 19 pestanas montadas a la vez y 12.979
# nodos, medido en el navegador. Es el disparador documentado del
# `NotFoundError: removeChild` de Streamlit, que saltaba al parchear.
#
# Con el selector arriba solo se renderiza la seccion activa: una
# cuarta parte del arbol. Ademas va mas fluido, que es consecuencia
# del mismo cambio.
_SECCIONES = [g[0] for g in GROUPS]
_activa = st.segmented_control(
    "Seccion", _SECCIONES, default=_SECCIONES[0],
    key="seccion_activa", label_visibility="collapsed")
# `segmented_control` admite DESELECCIONAR y entonces devuelve None.
# Sin esta guarda la pagina se queda en blanco y parece rota.
if _activa not in dict(GROUPS):
    _activa = _SECCIONES[0]

_members = dict(GROUPS)[_activa]
if len(_members) == 1:
    _members[0][1].render(ss)
else:
    for sub_tab, (_, mod) in zip(
            st.tabs([m[0] for m in _members]), _members):
        with sub_tab:
            mod.render(ss)


# ---- footer ----
st.markdown("""
<div class='footer-band'>
  <b>IACYBERSECURITY</b> &nbsp; entorno controlado  ·  127.0.0.1
</div>
""", unsafe_allow_html=True)
