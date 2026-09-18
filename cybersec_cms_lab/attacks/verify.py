"""Corroboracion de hallazgos: distinguir vulnerabilidad de ruido.

Contra los dos targets del lab no hace falta: el ground-truth se conoce
de antemano (12 vulnerabilidades antes, 0 despues), asi que un falso
positivo se ve en la matriz de confusion. Contra un host desplegado NO
hay ground-truth: nadie puede decirte si el hallazgo era real. Lo unico
que queda es corroborarlo, y eso significa tres cosas:

1. REPRODUCIBILIDAD. El mismo payload, varias veces. Una pagina que
   dispara el criterio una vez de tres no evidencia una vulnerabilidad;
   evidencia una pagina inestable.

2. CONTROL NEGATIVO. El mismo campo, con un valor BENIGNO de la misma
   forma. Si el control tambien dispara el criterio, el criterio no
   esta midiendo la inyeccion: esta midiendo algo que la pagina hace
   de por si. Es la prueba diferencial, y es la que caza los falsos
   positivos que ningun ajuste de umbral caza.

3. ESTABILIDAD DEL BASELINE. Dos peticiones identicas seguidas. Si la
   pagina ya cambia sola (tokens CSRF, timestamps, anuncios rotativos),
   cualquier criterio basado en diferencias es sospechoso y hay que
   bajarle la confianza.

El modulo es agnostico de HTTP a proposito: recibe un `probe` que el
llamador construye. Asi la logica de decision se prueba sin red (ver
tests/test_verify.py) y sirve igual para el fuzzer, el recon o lo que
venga.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Callable, Dict, List, Optional

# Estados posibles de un hallazgo tras corroborarlo.
CONFIRMED = "CONFIRMED"        # se reproduce siempre y el control calla
PROBABLE = "PROBABLE"          # se reproduce a veces, el control calla
REFUTED = "REFUTED"            # no se reproduce, o el control tambien dispara
INCONCLUSIVE = "INCONCLUSIVE"  # no se pudo medir (red caida, 0 intentos)


@dataclass
class Verdict:
    """Resultado de corroborar un hallazgo."""

    status: str = INCONCLUSIVE
    confidence: str = "low"          # high | medium | low
    payload_hits: int = 0
    payload_attempts: int = 0
    control_hits: int = 0
    control_attempts: int = 0
    errors: int = 0
    baseline_unstable: bool = False
    reasons: List[str] = field(default_factory=list)

    @property
    def reportable(self) -> bool:
        """Solo CONFIRMED y PROBABLE deberian llegar al informe."""
        return self.status in (CONFIRMED, PROBABLE)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["reportable"] = self.reportable
        return d


# ---------------------------------------------------------------
# Decision (pura)
# ---------------------------------------------------------------
def judge(payload_hits: int, payload_attempts: int,
          control_hits: int, control_attempts: int,
          errors: int = 0, baseline_unstable: bool = False) -> Verdict:
    """Convierte las observaciones en un veredicto.

    El orden de las reglas importa: el control se evalua ANTES que la
    reproducibilidad. Un hallazgo que se reproduce el 100 % de las veces
    pero cuyo control tambien dispara el 100 % de las veces no es una
    vulnerabilidad reproducible: es un criterio que mide otra cosa.
    """
    v = Verdict(payload_hits=payload_hits, payload_attempts=payload_attempts,
                control_hits=control_hits, control_attempts=control_attempts,
                errors=errors, baseline_unstable=baseline_unstable)

    if payload_attempts <= 0:
        v.status = INCONCLUSIVE
        v.reasons.append("no se pudo lanzar ninguna peticion de prueba")
        return v

    # 1. Control negativo: la prueba diferencial manda.
    if control_attempts > 0 and control_hits > 0:
        v.status = REFUTED
        v.confidence = "low"
        v.reasons.append(
            f"el control benigno tambien dispara el criterio "
            f"({control_hits}/{control_attempts}): el criterio mide algo "
            f"propio de la pagina, no la inyeccion")
        return v

    # 2. Reproducibilidad.
    if payload_hits == 0:
        v.status = REFUTED
        v.confidence = "low"
        v.reasons.append(
            f"el payload no reprodujo el hallazgo en {payload_attempts} "
            f"intentos")
        return v

    if control_attempts == 0:
        v.reasons.append(
            "sin control negativo: no se pudo descartar que el criterio "
            "dispare por si solo")

    if payload_hits == payload_attempts:
        v.status = CONFIRMED
        v.confidence = "high"
        v.reasons.append(
            f"reproducido {payload_hits}/{payload_attempts} veces")
    else:
        v.status = PROBABLE
        v.confidence = "medium"
        v.reasons.append(
            f"reproducido solo {payload_hits}/{payload_attempts} veces "
            f"(intermitente)")

    if control_attempts > 0:
        v.reasons.append(
            f"el control benigno no disparo en {control_attempts} intentos")

    # 3. Ajustes por calidad de la medicion.
    if baseline_unstable:
        v.baseline_unstable = True
        v.reasons.append(
            "la pagina cambia entre peticiones identicas: la medicion es "
            "menos fiable de lo normal")
        if v.confidence == "high":
            v.confidence = "medium"
        elif v.confidence == "medium":
            v.confidence = "low"

    if errors:
        v.reasons.append(f"{errors} peticiones fallaron durante la prueba")
        if v.status == CONFIRMED and errors >= payload_attempts:
            v.confidence = "medium"

    return v


# ---------------------------------------------------------------
# Controles negativos por tecnica
# ---------------------------------------------------------------
# Para cada tecnica, un valor BENIGNO con la misma forma que el payload.
# Debe ser algo que un usuario legitimo podria escribir: si el criterio
# dispara con esto, dispara con trafico normal.
_CONTROLS: Dict[str, str] = {
    "error-based": "1",
    "boolean-blind": "1",
    "time-based": "1",
    "reflected-marker": "ZzQw7k",      # alfanumerico, sin markup
    "template-eval": "8888 por 8888",  # la operacion en texto, sin llaves
    "file-read": "index.html",
    "redirect": "/",
    "echo-token": "127.0.0.1",
}

_DEFAULT_CONTROL = "1"


def control_for(technique: str) -> str:
    """Valor benigno de la misma forma que el payload de esa tecnica."""
    return _CONTROLS.get((technique or "").strip().lower(), _DEFAULT_CONTROL)


def known_techniques() -> List[str]:
    return sorted(_CONTROLS)


# ---------------------------------------------------------------
# Ejecucion
# ---------------------------------------------------------------
def corroborate(probe: Callable[[str], Optional[bool]],
                payload: str,
                control: Optional[str] = None,
                technique: str = "",
                reps: int = 3) -> Verdict:
    """Lanza payload y control `reps` veces cada uno y juzga.

    `probe(valor)` devuelve True si el criterio disparo, False si no, y
    None si la peticion fallo (esos intentos no cuentan como exito ni
    como fracaso: cuentan como error).

    Coste: 2 * reps peticiones por hallazgo. Se cobra una sola vez, al
    final, y solo sobre hallazgos ya detectados — nunca durante el
    barrido.
    """
    reps = max(1, int(reps))
    if control is None:
        control = control_for(technique)

    p_hits = p_att = errors = 0
    for _ in range(reps):
        got = probe(payload)
        if got is None:
            errors += 1
            continue
        p_att += 1
        if got:
            p_hits += 1

    c_hits = c_att = 0
    for _ in range(reps):
        got = probe(control)
        if got is None:
            errors += 1
            continue
        c_att += 1
        if got:
            c_hits += 1

    return judge(p_hits, p_att, c_hits, c_att, errors=errors)


def summarize(verdicts: List[Verdict]) -> Dict[str, int]:
    """Cuenta de veredictos por estado, para el encabezado del informe."""
    out = {CONFIRMED: 0, PROBABLE: 0, REFUTED: 0, INCONCLUSIVE: 0}
    for v in verdicts:
        out[v.status] = out.get(v.status, 0) + 1
    return out
