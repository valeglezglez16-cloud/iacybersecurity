"""Exportadores: AttackResult / SecurityAnalysis -> JSON, CSV, Markdown."""
from __future__ import annotations

import csv
import io
import json
from dataclasses import asdict, is_dataclass
from datetime import datetime
from typing import Any, Iterable, List


def _to_dict(obj: Any) -> dict:
    if is_dataclass(obj):
        return asdict(obj)
    if hasattr(obj, "__dict__"):
        return {k: v for k, v in obj.__dict__.items() if not k.startswith("_")}
    return dict(obj)


# ============================================================
# JSON
# ============================================================
def export_results_json(results: Iterable[Any], summary: dict | None = None) -> str:
    """Serializa la lista de AttackResult + summary a JSON pretty."""
    payload = {
        "exported_at": datetime.now().isoformat(),
        "version": "2.0",
        "summary": summary or {},
        "results": [_to_dict(r) for r in results],
    }
    return json.dumps(payload, indent=2, default=str, ensure_ascii=False)


def export_analyses_json(analyses: Iterable[Any]) -> str:
    payload = {
        "exported_at": datetime.now().isoformat(),
        "version": "2.0",
        "analyses": [_to_dict(a) for a in analyses],
    }
    return json.dumps(payload, indent=2, default=str, ensure_ascii=False)


# ============================================================
# CSV
# ============================================================
def export_results_csv(results: Iterable[Any]) -> str:
    """CSV plano con los hits/miss para abrir en Excel/Sheets."""
    rows = [_to_dict(r) for r in results]
    if not rows:
        return ""
    fields = ["timestamp", "attack_type", "severity", "success",
              "owasp", "cwe", "endpoint", "target_url", "payload",
              "duration_ms", "request_count", "description", "error"]
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
    w.writeheader()
    for r in rows:
        w.writerow({k: r.get(k, "") for k in fields})
    return buf.getvalue()


def export_analyses_csv(analyses: Iterable[Any]) -> str:
    rows = [_to_dict(a) for a in analyses]
    if not rows:
        return ""
    fields = ["timestamp", "vulnerability_name", "severity", "cvss_score",
              "owasp_category", "cwe", "source", "confidence",
              "explanation", "impact"]
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
    w.writeheader()
    for r in rows:
        w.writerow({k: r.get(k, "") for k in fields})
    return buf.getvalue()


# ============================================================
# MARKDOWN
# ============================================================
def export_markdown(results: Iterable[Any], analyses: Iterable[Any] | None = None,
                    summary: dict | None = None) -> str:
    """Reporte ejecutivo en Markdown listo para PR/issue."""
    results = list(results)
    analyses = list(analyses or [])
    successful = [r for r in results if getattr(r, "success", False)]

    lines: List[str] = []
    lines.append("# CyberSec CMS Lab - Security Report")
    lines.append("")
    lines.append(f"_Generado:_ {datetime.now().isoformat()}  ")
    if summary:
        lines.append(f"_Posture score:_ **{summary.get('posture_score', '?'):.1f}/100**  ")
        lines.append(f"_Hits:_ {summary.get('successful', 0)}/"
                     f"{summary.get('total_attacks', 0)}  ")
        lines.append(f"_Tiempo total:_ {summary.get('total_duration_ms', 0)} ms  ")
        lines.append("")

    lines.append("## Resumen por severidad")
    lines.append("")
    lines.append("| Severidad | Hits |")
    lines.append("|-----------|------|")
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        n = len([r for r in successful if getattr(r, "severity", "") == sev])
        lines.append(f"| **{sev}** | {n} |")
    lines.append("")

    if successful:
        lines.append("## Hallazgos")
        lines.append("")
        for i, r in enumerate(successful, 1):
            lines.append(f"### {i}. {getattr(r, 'attack_type', '?')} "
                         f"`{getattr(r, 'severity', '')}`")
            lines.append("")
            lines.append(f"- **OWASP:** {getattr(r, 'owasp', '-')} &middot; "
                         f"**CWE:** {getattr(r, 'cwe', '-')}")
            lines.append(f"- **Endpoint:** `{getattr(r, 'endpoint', '-')}`")
            lines.append(f"- **URL atacada:** `{getattr(r, 'target_url', '-')}`")
            lines.append(f"- **Payload:** `{getattr(r, 'payload', '-')}`")
            ev = getattr(r, "evidence", {}) or {}
            if ev:
                lines.append(f"- **Evidencia:** `{json.dumps(ev, default=str)[:200]}`")
            lines.append(f"- **Descripcion:** {getattr(r, 'description', '')}")
            lines.append("")

    if analyses:
        lines.append("## Recomendaciones (analisis IA)")
        lines.append("")
        for a in analyses:
            lines.append(f"### {getattr(a, 'vulnerability_name', '?')} "
                         f"(CVSS {getattr(a, 'cvss_score', '?')})")
            lines.append("")
            lines.append(f"_{getattr(a, 'explanation', '')}_")
            lines.append("")
            lines.append("**Mitigacion:**")
            for step in getattr(a, "mitigation_steps", []) or []:
                lines.append(f"- {step}")
            lines.append("")
            fix = getattr(a, "fixed_code", "")
            if fix:
                lines.append("**Fix sugerido:**")
                lines.append("")
                lines.append("```python")
                lines.append(fix)
                lines.append("```")
                lines.append("")

    lines.append("---")
    lines.append("_CyberSec CMS Lab - uso exclusivamente educativo._")
    return "\n".join(lines)
