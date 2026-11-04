"""Lecturas de persistencia cacheadas.

Streamlit re-ejecuta TODO el script en cada interaccion. Sin cache,
cada clic abria SQLite varias veces (list_runs, global_stats, etc).
Estos wrappers cachean por unos segundos; invalidate() limpia tras una
escritura (guardar run, aplicar parche, reset)."""
from __future__ import annotations

import streamlit as st

from lab import persistence as P

_TTL = 8  # segundos: balance frescura / fluidez


@st.cache_data(ttl=_TTL, show_spinner=False)
def list_runs(target=None, limit: int = 50):
    return P.list_runs(target=target, limit=limit)


@st.cache_data(ttl=_TTL, show_spinner=False)
def get_run(run_id: int):
    """El detalle de UNA corrida.

    Faltaba aqui, y el Historial lo llamaba directo a `persistence`
    dentro del bucle: con `limit=50` eran cincuenta consultas a SQLite
    en CADA rerun, abiertas o no las corridas.
    """
    return P.get_run(run_id)


@st.cache_data(ttl=_TTL, show_spinner=False)
def global_stats():
    return P.global_stats()


@st.cache_data(ttl=_TTL, show_spinner=False)
def list_patches(limit: int = 20):
    return P.list_patches(limit=limit)


@st.cache_data(ttl=_TTL, show_spinner=False)
def posture_evolution(target: str, limit: int = 30):
    return P.posture_evolution(target, limit=limit)


@st.cache_data(ttl=_TTL, show_spinner=False)
def list_baselines(target: str):
    return P.list_baselines(target)


# TTL propio: una comprobacion de la API es una llamada de red, no una
# lectura de SQLite. Cinco minutos es suficiente para que el LED no
# mienta y para no preguntar a Groq en cada clic.
_TTL_API = 300


@st.cache_data(ttl=_TTL_API, show_spinner=False)
def api_health(api_key: str) -> dict:
    """Estado REAL de la API de Groq (red, clave y modelo).

    La clave entra como argumento para que la cache se invalide sola
    cuando cambia. `api_health.clear()` la fuerza a rehacerse, que es
    lo que hace el boton "Probar API".
    """
    from ai_patcher.llm_analyzer import LLMSecurityAnalyzer
    return LLMSecurityAnalyzer(api_key=api_key or "").health_check().to_dict()


def invalidate() -> None:
    """Limpia todas las lecturas cacheadas. Llamar tras escribir
    (save_run, save_patch, save_baseline, reset)."""
    for fn in (list_runs, get_run, global_stats, list_patches,
               posture_evolution, list_baselines):
        try:
            fn.clear()
        except Exception:
            pass
