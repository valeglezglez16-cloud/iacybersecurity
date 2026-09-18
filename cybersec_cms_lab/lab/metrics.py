"""Metricas de deteccion: matriz de confusion y precision/recall/F1.

Evalua al `CMSAttacker` COMO detector de vulnerabilidades contra un
ground-truth etiquetado. La metodologia reutiliza el ciclo del lab:

- Run VULNERABLE  -> los 12 endpoints SI son vulnerables  (positivos)
- Run PARCHEADO   -> los mismos 12 ya NO lo son            (negativos)

Cada ataque produce success=True (detecto) / False (no detecto). Cruzar
la prediccion con la etiqueta real da la matriz de confusion:

                        | Realmente vuln | Realmente sano |
  detecta  (success T)  |       TP       |       FP       |
  no detecta(success F) |       FN       |       TN       |

De ahi salen precision, recall, F1, accuracy, especificidad y FPR. El
modulo es puro (no hace IO ni red): recibe los resultados ya corridos.
"""
from __future__ import annotations

import statistics
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, Iterable, Optional, Sequence


def _key_of(r: Any) -> str:
    if isinstance(r, dict):
        return r.get("key", "")
    return getattr(r, "key", "")


def _success_of(r: Any) -> bool:
    if isinstance(r, dict):
        return bool(r.get("success"))
    return bool(getattr(r, "success", False))


def _safe_div(num: float, den: float) -> float:
    return num / den if den else 0.0


@dataclass
class DetectionMetrics:
    """Resultado de evaluar el detector contra el ground-truth."""

    tp: int = 0
    fp: int = 0
    tn: int = 0
    fn: int = 0
    precision: float = 0.0
    recall: float = 0.0
    f1: float = 0.0
    accuracy: float = 0.0
    specificity: float = 0.0
    fpr: float = 0.0
    support_pos: int = 0
    support_neg: int = 0
    # Etiqueta por caso: "<key>@vuln" / "<key>@patched" -> TP|FP|TN|FN
    per_case: Dict[str, str] = field(default_factory=dict)

    @property
    def total(self) -> int:
        return self.tp + self.fp + self.tn + self.fn

    def to_dict(self) -> dict:
        d = asdict(self)
        d["total"] = self.total
        return d


def confusion_from_runs(
    vulnerable_results: Sequence[Any],
    patched_results: Sequence[Any],
    keys: Optional[Sequence[str]] = None,
) -> DetectionMetrics:
    """Construye la matriz de confusion a partir de dos corridas.

    vulnerable_results: AttackResult (o dicts) contra el target vulnerable
        -> etiqueta POSITIVA (la vuln existe de verdad).
    patched_results: los mismos ataques contra el target parcheado
        -> etiqueta NEGATIVA (la vuln ya no existe).
    keys: subconjunto de claves a evaluar; por defecto la union observada.
    """
    vuln_by_key = {_key_of(r): _success_of(r) for r in vulnerable_results}
    patched_by_key = {_key_of(r): _success_of(r) for r in patched_results}

    if keys is None:
        keys = sorted(set(vuln_by_key) | set(patched_by_key))

    m = DetectionMetrics()
    for k in keys:
        # Caso positivo: target vulnerable -> deberia detectar (success).
        if k in vuln_by_key:
            if vuln_by_key[k]:
                m.tp += 1
                m.per_case[f"{k}@vuln"] = "TP"
            else:
                m.fn += 1
                m.per_case[f"{k}@vuln"] = "FN"
        # Caso negativo: target parcheado -> NO deberia detectar.
        if k in patched_by_key:
            if patched_by_key[k]:
                m.fp += 1
                m.per_case[f"{k}@patched"] = "FP"
            else:
                m.tn += 1
                m.per_case[f"{k}@patched"] = "TN"

    m.support_pos = m.tp + m.fn
    m.support_neg = m.tn + m.fp
    m.precision = _safe_div(m.tp, m.tp + m.fp)
    m.recall = _safe_div(m.tp, m.tp + m.fn)
    m.f1 = _safe_div(2 * m.precision * m.recall, m.precision + m.recall)
    m.accuracy = _safe_div(m.tp + m.tn, m.total)
    m.specificity = _safe_div(m.tn, m.tn + m.fp)
    m.fpr = _safe_div(m.fp, m.fp + m.tn)
    return m


def format_confusion_matrix(m: DetectionMetrics) -> str:
    """Matriz de confusion en texto plano (consola / logs)."""
    return (
        "                      | Realmente vuln | Realmente sano |\n"
        f"  detecta  (hit)      |   TP = {m.tp:<6} |   FP = {m.fp:<6} |\n"
        f"  no detecta (miss)   |   FN = {m.fn:<6} |   TN = {m.tn:<6} |"
    )


def format_metrics_markdown(m: DetectionMetrics) -> str:
    """Tabla Markdown lista para la memoria / README."""
    rows = [
        ("Precision", m.precision),
        ("Recall (sensibilidad)", m.recall),
        ("F1-score", m.f1),
        ("Accuracy", m.accuracy),
        ("Especificidad", m.specificity),
        ("Tasa de falsos positivos (FPR)", m.fpr),
    ]
    lines = ["| Metrica | Valor |", "|---|---|"]
    for name, val in rows:
        lines.append(f"| {name} | {val:.3f} |")
    lines += [
        "",
        f"Matriz de confusion: TP={m.tp} FP={m.fp} FN={m.fn} TN={m.tn} "
        f"(positivos={m.support_pos}, negativos={m.support_neg}, "
        f"total={m.total})",
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------
# Dispersion entre repeticiones
# ---------------------------------------------------------------
# Un promedio solo no dice si el resultado es estable. "Tasa de
# deteccion 100 %" con tres repeticiones puede ser 100/100/100 o
# 100/100/100 por casualidad sobre un detector ruidoso: la media no
# los distingue. Reportar sigma y el rango convierte "lo medi" en "lo
# medi y se repite".


@dataclass
class Dispersion:
    """Resumen estadistico de un indicador a lo largo de N corridas."""

    n: int = 0
    mean: float = 0.0
    stdev: float = 0.0
    minimum: float = 0.0
    maximum: float = 0.0
    cv: float = 0.0            # coeficiente de variacion, en %

    @property
    def estable(self) -> bool:
        """Sin varianza observada: todas las corridas dieron lo mismo."""
        return self.n > 1 and self.stdev == 0.0

    def to_dict(self) -> dict:
        d = asdict(self)
        d["estable"] = self.estable
        return d


def dispersion(values: Iterable[float], ndigits: int = 2) -> Dispersion:
    """Media, desviacion tipica muestral, rango y CV de una serie.

    Con una sola observacion la desviacion muestral no esta definida
    (statistics.stdev exige n >= 2); se reporta 0.0 y `estable` queda en
    False, porque una corrida unica no evidencia estabilidad.
    """
    xs = [float(v) for v in values]
    if not xs:
        return Dispersion()
    mean = statistics.mean(xs)
    sd = statistics.stdev(xs) if len(xs) > 1 else 0.0
    return Dispersion(
        n=len(xs),
        mean=round(mean, ndigits),
        stdev=round(sd, ndigits),
        minimum=round(min(xs), ndigits),
        maximum=round(max(xs), ndigits),
        cv=round((sd / mean * 100) if mean else 0.0, ndigits),
    )


def format_dispersion_markdown(rows: Dict[str, Dispersion],
                               unidades: Optional[Dict[str, str]] = None) -> str:
    """Tabla Markdown de dispersion, lista para la memoria."""
    unidades = unidades or {}
    lines = [
        "| Indicador | n | Media | Desv. tipica | Min | Max | CV |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for name, d in rows.items():
        u = unidades.get(name, "")
        suf = f" {u}" if u else ""
        lines.append(
            f"| {name} | {d.n} | {d.mean:.2f}{suf} | {d.stdev:.2f}{suf} | "
            f"{d.minimum:.2f}{suf} | {d.maximum:.2f}{suf} | {d.cv:.2f} % |"
        )
    return "\n".join(lines)
