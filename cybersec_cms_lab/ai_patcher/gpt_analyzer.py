"""Analizador de seguridad usando Groq con fallback local."""
from __future__ import annotations

import ast
import json
import logging
import os
import re
import traceback
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, List, Optional

from lab.catalog import CATALOG, DEFAULT_CVSS, cvss_for, Vulnerability


log = logging.getLogger("cybersec.analyzer")

# Formato Groq: gsk_ + 50+ chars alfanumericos
GROQ_API_KEY_RE = re.compile(r"^gsk_[A-Za-z0-9]{40,}$")


def is_valid_groq_key(key: str) -> bool:
    return bool(key and GROQ_API_KEY_RE.match(key))


try:
    from groq import Groq
    GROQ_AVAILABLE = True
except ImportError:
    GROQ_AVAILABLE = False


@dataclass
class SecurityAnalysis:
    vulnerability_name: str
    severity: str
    cvss_score: float
    explanation: str
    impact: str
    vulnerable_code: str
    fixed_code: str
    mitigation_steps: List[str]
    owasp_category: str
    references: List[str]
    timestamp: str
    cwe: str = ""
    confidence: str = "medium"
    source: str = "ai"            # "ai" | "fallback"
    key: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


class GPTSecurityAnalyzer:

    def __init__(self, api_key: Optional[str] = None):
        self.api_key = api_key or os.environ.get("GROQ_API_KEY", "")
        self.client = None
        if GROQ_AVAILABLE and self.api_key:
            if not is_valid_groq_key(self.api_key):
                log.warning("GROQ_API_KEY no parece valida "
                            "(esperado: gsk_<40+ chars>). Usando fallback.")
            else:
                try:
                    self.client = Groq(api_key=self.api_key)
                except Exception as e:
                    log.warning(f"Groq init fallo: {e}")
        self.model = "llama-3.3-70b-versatile"
        self.fallback_model = "llama-3.1-8b-instant"

    def analyze_vulnerability(self, attack_result) -> SecurityAnalysis:
        if not self.client:
            return self._fallback_analysis(attack_result)

        prompt = self._build_analysis_prompt(attack_result)
        try:
            resp = self.client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content":
                     "Eres un experto en seguridad web. Responde SIEMPRE en "
                     "espanol y SOLO con JSON valido."},
                    {"role": "user", "content": prompt},
                ],
                temperature=0.3, max_tokens=2000,
            )
            text = resp.choices[0].message.content
            if text.startswith("```json"):
                text = text[7:]
            if text.startswith("```"):
                text = text[3:]
            if text.endswith("```"):
                text = text[:-3]
            data = json.loads(text)
            key = getattr(attack_result, "key", "")
            return SecurityAnalysis(
                vulnerability_name=data.get("vulnerability_name",
                                            attack_result.attack_type),
                severity=data.get("severity", attack_result.severity),
                cvss_score=float(data.get("cvss_score",
                                          cvss_for(getattr(attack_result, "key", ""),
                                                   attack_result.severity))),
                explanation=data.get("explanation", ""),
                impact=data.get("impact", ""),
                vulnerable_code=data.get("vulnerable_code",
                                         getattr(attack_result, "vulnerable_code", "")),
                fixed_code=data.get("fixed_code", ""),
                mitigation_steps=data.get("mitigation_steps", []),
                owasp_category=data.get("owasp_category",
                                        getattr(attack_result, "owasp", "")),
                references=data.get("references", []),
                cwe=data.get("cwe", getattr(attack_result, "cwe", "")),
                confidence="high",
                source="ai",
                key=key,
                timestamp=datetime.now().isoformat(),
            )
        except json.JSONDecodeError as e:
            log.warning(f"JSON inval. de Groq: {e}")
            return self._fallback_analysis(attack_result)
        except Exception as e:
            log.warning(f"Error en Groq: {e}")
            return self._fallback_analysis(attack_result)

    def _build_analysis_prompt(self, attack_result) -> str:
        file_context = ""
        tf = getattr(attack_result, "target_file", None)
        if tf:
            try:
                with open(tf, "r", encoding="utf-8") as f:
                    file_context = (
                        f"\n**CODIGO FUENTE COMPLETO ({tf}):**\n"
                        f"```python\n{f.read()}\n```\n"
                    )
            except Exception as e:
                file_context = f"\n(No se pudo leer {tf}: {e})\n"

        return f"""Analiza la siguiente vulnerabilidad y responde SOLO con JSON.

**ATAQUE:**
- Tipo: {attack_result.attack_type}
- Severidad: {attack_result.severity}
- URL: {attack_result.target_url}
- Payload: {attack_result.payload}
- Evidencia: {attack_result.response_snippet}
{file_context}

**INSTRUCCIONES:**
1. Identifica la vulnerabilidad (OWASP Top 10) y CWE.
2. Calcula CVSS 0-10.
3. Extrae EXACTAMENTE las lineas vulnerables del archivo (subcadena
   exacta, preservando indentacion y saltos de linea).
4. Genera el codigo Python corregido completo y compilable.
5. Lista pasos de mitigacion.

**JSON:**
{{
    "vulnerability_name": "...",
    "severity": "CRITICAL|HIGH|MEDIUM|LOW",
    "cvss_score": 7.5,
    "cwe": "CWE-89",
    "owasp_category": "A03:2021 - Injection",
    "explanation": "...",
    "impact": "...",
    "vulnerable_code": "...",
    "fixed_code": "...",
    "mitigation_steps": ["...", "..."],
    "references": ["https://..."]
}}

Responde SOLO con el JSON, sin texto adicional."""

    def _fallback_analysis(self, attack_result) -> SecurityAnalysis:
        # Si el AttackResult trae key del catalogo, usarla directo.
        # Si no (otros origenes), genericos por severidad.
        key = getattr(attack_result, "key", "") or ""
        if key in CATALOG:
            v: Vulnerability = CATALOG[key]
            # Derivar el target (cms|kirby) del archivo objetivo del ataque
            # y elegir el par (patron, fix) que encaja con ESE codigo.
            from lab.catalog import patch_for, target_kind_from_file
            tf = (getattr(attack_result, "target_file", "")
                  or getattr(attack_result, "target_url", ""))
            tkind = target_kind_from_file(tf)
            pat, fix = patch_for(key, tkind)
            # vulnerable_code: priorizar lo que reporto el ataque; si no,
            # el patron del catalogo para el target correcto.
            vuln_code = (getattr(attack_result, "vulnerable_code", "")
                         or pat)
            return SecurityAnalysis(
                vulnerability_name=v.name,
                severity=v.severity,
                cvss_score=v.cvss,
                explanation=v.explanation,
                impact=v.impact,
                vulnerable_code=vuln_code,
                fixed_code=fix,
                mitigation_steps=list(v.mitigation),
                owasp_category=v.owasp,
                references=list(v.references),
                cwe=v.cwe,
                confidence="medium",
                source="fallback",
                key=key,
                timestamp=datetime.now().isoformat(),
            )

        sev = getattr(attack_result, "severity", "MEDIUM")
        return SecurityAnalysis(
            vulnerability_name=getattr(attack_result, "attack_type", "Vulnerabilidad"),
            severity=sev,
            cvss_score=DEFAULT_CVSS.get(sev, 7.0),
            explanation="Vulnerabilidad detectada. Revision manual recomendada.",
            impact="Compromiso potencial del sistema.",
            vulnerable_code=getattr(attack_result, "vulnerable_code", ""),
            fixed_code="# Revisar codigo manualmente\n",
            mitigation_steps=["Revisar codigo y aplicar OWASP Top 10."],
            owasp_category=getattr(attack_result, "owasp", "OWASP Top 10"),
            references=["https://owasp.org/www-project-top-ten/"],
            cwe=getattr(attack_result, "cwe", ""),
            confidence="low",
            source="fallback",
            key="",
            timestamp=datetime.now().isoformat(),
        )

    def apply_patch(self, file_path: str, vulnerable_code: str,
                    fixed_code: str,
                    project_root: Optional[str] = None) -> bool:
        """Aplica un parche con matching tolerante (literal -> normalizado -> fuzzy).

        Antes de escribir:
        - Verifica que `file_path` resuelva dentro de `project_root` si se da
        - Verifica que `fixed_code` sea Python sintacticamente valido
        """
        import difflib

        try:
            target = Path(file_path).resolve()
        except Exception as e:
            log.error(f"path invalido: {e}")
            return False

        if project_root:
            try:
                root = Path(project_root).resolve()
                if root not in target.parents and target != root:
                    log.error(f"path fuera del proyecto: {target}")
                    return False
            except Exception as e:
                log.error(f"validacion de path fallo: {e}")
                return False

        if not target.is_file():
            log.error(f"no es archivo: {target}")
            return False

        # Validar sintaxis del fix antes de escribir
        try:
            ast.parse(fixed_code)
        except SyntaxError as e:
            log.error(f"fixed_code no es Python valido: {e}")
            return False

        try:
            with open(target, "r", encoding="utf-8") as f:
                original = f.read()

            backup_path = f"{target}.backup.{datetime.now().strftime('%Y%m%d_%H%M%S')}"
            with open(backup_path, "w", encoding="utf-8") as f:
                f.write(original)

            vuln = (vulnerable_code or "").strip("\n")
            fix = (fixed_code or "").strip("\n")
            if not vuln:
                log.error("vulnerable_code vacio")
                return False

            # 1) Literal
            if vuln in original:
                with open(target, "w", encoding="utf-8") as f:
                    f.write(original.replace(vuln, fix, 1))
                log.info(f"patch literal -> {target}")
                return True

            # 2) Normalizado por linea
            def _norm(s: str) -> str:
                return "\n".join(line.strip() for line in s.splitlines()
                                 if line.strip())

            vuln_norm = _norm(vuln)
            if vuln_norm:
                orig_lines = original.splitlines()
                vuln_lines = [l for l in vuln.splitlines() if l.strip()]
                window = len(vuln_lines)
                for i in range(0, len(orig_lines) - window + 1):
                    chunk = orig_lines[i:i + window]
                    if _norm("\n".join(chunk)) == vuln_norm:
                        m = re.match(r"^(\s*)", orig_lines[i])
                        indent = m.group(1) if m and orig_lines[i] else ""
                        fix_indented = "\n".join(
                            (indent + l) if l else l
                            for l in fix.splitlines()
                        )
                        new_lines = (orig_lines[:i] + fix_indented.splitlines()
                                     + orig_lines[i + window:])
                        new_content = "\n".join(new_lines)
                        if not new_content.endswith("\n"):
                            new_content += "\n"
                        with open(target, "w", encoding="utf-8") as f:
                            f.write(new_content)
                        log.info(f"patch normalized -> {target}")
                        return True

            # 3) Fuzzy
            matcher = difflib.SequenceMatcher(None, original, vuln)
            ratio = matcher.ratio()
            if ratio > 0.6:
                match = matcher.find_longest_match(0, len(original), 0, len(vuln))
                if match.size > 20:
                    new_content = (original[:match.a] + fix
                                   + original[match.a + match.size:])
                    with open(target, "w", encoding="utf-8") as f:
                        f.write(new_content)
                    log.info(f"patch fuzzy ratio={ratio:.2f} -> {target}")
                    return True

            log.warning("no se encontro el bloque vulnerable")
            return False
        except Exception as e:
            log.error(f"error aplicando parche: {e}")
            traceback.print_exc()
            return False

    def verify_patch_closes(self, key: str, base_url: str,
                            target_file: str = "cms/app.py",
                            wait_reload: float = 1.5,
                            timeout: float = 4.0) -> Dict[str, Any]:
        """Cierra el lazo: tras aplicar un fix, re-lanza ESE ataque y
        confirma que ya no funciona.

        Requiere el target corriendo: Flask en debug recarga el archivo
        parcheado solo. `wait_reload` da margen a esa recarga.

        Devuelve:
          {"key", "closed": bool, "still_vulnerable": bool,
           "result": <AttackResult.to_dict() | None>}
        - closed=True  -> el ataque ya falla (parche efectivo)
        - closed=False -> el ataque sigue funcionando o no se pudo correr
        """
        import time as _time

        from attacks.cms_attacker import CMSAttacker

        if wait_reload and wait_reload > 0:
            _time.sleep(wait_reload)
        try:
            attacker = CMSAttacker(base_url, target_file=target_file,
                                   fast=True, timeout=timeout)
            result = attacker.run_attack_by_name(key)
        except Exception as e:
            log.error(f"verify_patch_closes fallo para {key}: {e}")
            return {"key": key, "closed": False, "still_vulnerable": False,
                    "result": None, "error": str(e)}
        still = bool(result is not None and result.success)
        return {
            "key": key,
            "closed": (result is not None and not result.success),
            "still_vulnerable": still,
            "result": result.to_dict() if result is not None else None,
        }

    def generate_report(self, analyses: List[SecurityAnalysis],
                        output_file: Optional[str] = None,
                        summary: Optional[dict] = None,
                        attack_results: Optional[list] = None,
                        diff: Optional[dict] = None) -> str:
        """Reporte HTML enriquecido.

        - summary: dict de CMSAttacker.get_summary() para metrics + posture
        - attack_results: lista AttackResult para timeline
        - diff: lab.persistence.diff_runs() para mostrar comparativa
        """
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        sev_count = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for a in analyses:
            sev_count[a.severity] = sev_count.get(a.severity, 0) + 1

        body_parts = []
        for i, a in enumerate(analyses, 1):
            sev = a.severity
            cvss_pct = max(0.0, min(10.0, float(a.cvss_score))) * 10
            mit_html = "".join(f"<li>{_html_esc(s)}</li>" for s in a.mitigation_steps)
            ref_html = "".join(
                f"<li><a href='{_html_esc(r)}' target='_blank' rel='noopener'>"
                f"{_html_esc(r)}</a></li>"
                for r in a.references
            ) if a.references else ""
            body_parts.append(f"""
<div class="vuln sev-{sev}">
  <div class="vuln-head">
    <div>
      <span class="num">#{i:02d}</span>
      <h3>{_html_esc(a.vulnerability_name)}</h3>
      <div class="meta">
        <span class="badge sev-{sev}">{sev}</span>
        <span class="badge owasp">{_html_esc(a.owasp_category or '-')}</span>
        <span class="badge cwe">{_html_esc(a.cwe or 'CWE-?')}</span>
        <span class="badge src">{a.source}</span>
      </div>
    </div>
    <div class="cvss-box">
      <div class="cvss-label">CVSS</div>
      <div class="cvss-value">{a.cvss_score:.1f}</div>
      <div class="cvss-bar"><div class="cvss-fill" style="width:{cvss_pct:.0f}%"></div></div>
    </div>
  </div>

  <div class="vuln-grid">
    <div>
      <h4>Explicacion</h4>
      <p>{_html_esc(a.explanation)}</p>
      <h4>Impacto</h4>
      <p>{_html_esc(a.impact)}</p>
    </div>
    <div>
      <h4>Mitigacion</h4>
      <ul>{mit_html}</ul>
      {f'<h4>Referencias</h4><ul>{ref_html}</ul>' if ref_html else ''}
    </div>
  </div>

  <div class="diff">
    <div class="diff-pane vuln-pane">
      <div class="diff-label">Codigo vulnerable</div>
      <pre>{_html_esc(a.vulnerable_code or '(no extraido)')}</pre>
    </div>
    <div class="diff-pane fix-pane">
      <div class="diff-label">Codigo corregido</div>
      <pre>{_html_esc(a.fixed_code or '(sin fix)')}</pre>
    </div>
  </div>
</div>
""")

        bars_html = "".join(
            f"<div class='bar-row'>"
            f"<span class='bar-label sev-{s}'>{s}</span>"
            f"<div class='bar-track'>"
            f"<div class='bar-fill bar-{s}' style='width:{(c / max(1, len(analyses))) * 100:.0f}%'></div>"
            f"</div><span class='bar-count'>{c}</span></div>"
            for s, c in sev_count.items()
        )

        # Posture ring + duration + requests
        posture_section = ""
        if summary:
            posture = float(summary.get("posture_score", 100.0))
            color = ("#6a9c78" if posture >= 80
                     else "#c2a26a" if posture >= 60
                     else "#c98e64" if posture >= 40 else "#c97064")
            R = 70
            offset = 2 * 3.14159 * R * (1 - posture / 100)
            verdict = ("Aceptable" if posture >= 80
                       else "Mejorable" if posture >= 60
                       else "Preocupante" if posture >= 40 else "Critica")
            posture_section = f"""
    <section class="posture">
      <div class="ring">
        <svg viewBox="0 0 160 160" width="160" height="160">
          <circle cx="80" cy="80" r="{R}" fill="none"
                  stroke="#262c34" stroke-width="8"/>
          <circle cx="80" cy="80" r="{R}" fill="none"
                  stroke="{color}" stroke-width="8" stroke-linecap="round"
                  stroke-dasharray="{2 * 3.14159 * R:.1f}"
                  stroke-dashoffset="{offset:.1f}"
                  transform="rotate(-90 80 80)"/>
        </svg>
        <div class="ring-num" style="color:{color}">
          {posture:.0f}<small>POSTURE</small>
        </div>
      </div>
      <div class="ring-meta">
        <h3>Veredicto: <span style="color:{color}">{verdict}</span></h3>
        <ul>
          <li>Total ataques: <b>{summary.get('total_attacks', '?')}</b></li>
          <li>Hits: <b>{summary.get('successful', 0)}</b></li>
          <li>Duracion: <b>{summary.get('total_duration_ms', 0)} ms</b></li>
          <li>Requests: <b>{summary.get('total_requests', 0)}</b></li>
        </ul>
      </div>
    </section>"""

        # Timeline de ataques (SVG simple)
        timeline_section = ""
        if attack_results:
            COLORS = {"CRITICAL": "#c97064", "HIGH": "#c2a26a",
                      "MEDIUM": "#94a0b3", "LOW": "#6a9c78"}
            n = len(attack_results)
            w = 700
            h = 110
            xstep = (w - 40) / max(1, n - 1) if n > 1 else 0
            dots = []
            for i, r in enumerate(attack_results):
                x = 20 + i * xstep
                y = {"CRITICAL": 25, "HIGH": 50,
                     "MEDIUM": 75, "LOW": 100}.get(
                    getattr(r, "severity", "MEDIUM"), 70)
                color = COLORS.get(getattr(r, "severity", "MEDIUM"), "#94a0b3")
                success = getattr(r, "success", False)
                if success:
                    dots.append(
                        f'<circle cx="{x:.1f}" cy="{y}" r="5" '
                        f'fill="{color}" stroke="#0d1014" stroke-width="1"/>')
                else:
                    dots.append(
                        f'<g transform="translate({x:.1f}, {y})" '
                        f'stroke="{color}" stroke-width="1.5">'
                        f'<line x1="-4" y1="-4" x2="4" y2="4"/>'
                        f'<line x1="-4" y1="4" x2="4" y2="-4"/></g>')
            timeline_section = f"""
    <section class="timeline">
      <h2>Linea de tiempo</h2>
      <svg viewBox="0 0 {w} {h}" width="100%" height="{h}">
        <text x="6" y="28" fill="#6c727d" font-size="9">CRITICAL</text>
        <text x="6" y="53" fill="#6c727d" font-size="9">HIGH</text>
        <text x="6" y="78" fill="#6c727d" font-size="9">MEDIUM</text>
        <text x="6" y="103" fill="#6c727d" font-size="9">LOW</text>
        {''.join(dots)}
      </svg>
      <div class="timeline-legend">
        <span><span class="dot success"></span> hit</span>
        <span><span class="dot fail"></span> miss</span>
      </div>
    </section>"""

        # Diff post-parche
        diff_section = ""
        if diff and not diff.get("error"):
            fixed = diff.get("fixed", [])
            new = diff.get("new", [])
            persisted = diff.get("persisted", [])
            d_post = diff.get("delta_posture", 0)
            d_color = ("#6a9c78" if d_post >= 0 else "#c97064")
            sign = "+" if d_post >= 0 else ""
            diff_section = f"""
    <section class="diff-section">
      <h2>Comparativa con corrida anterior</h2>
      <div class="diff-cards">
        <div class="diff-card-big">
          <div class="card-label">Delta posture</div>
          <div class="card-value" style="color:{d_color}">
            {sign}{d_post:.1f}
          </div>
        </div>
        <div class="diff-card-big">
          <div class="card-label">Vulns resueltas</div>
          <div class="card-value" style="color:#6a9c78">{len(fixed)}</div>
        </div>
        <div class="diff-card-big">
          <div class="card-label">Vulns nuevas</div>
          <div class="card-value" style="color:#c97064">{len(new)}</div>
        </div>
        <div class="diff-card-big">
          <div class="card-label">Persistentes</div>
          <div class="card-value">{len(persisted)}</div>
        </div>
      </div>
      <div class="diff-detail">
        <div>
          <h4 style="color:#8bb89a">Resueltas tras el parche</h4>
          <ul>{''.join(f'<li>{_html_esc(h["attack_type"])}</li>' for h in fixed) or '<li>(ninguna)</li>'}</ul>
        </div>
        <div>
          <h4 style="color:#d49185">Nuevas vulnerabilidades</h4>
          <ul>{''.join(f'<li>{_html_esc(h["attack_type"])}</li>' for h in new) or '<li>(ninguna)</li>'}</ul>
        </div>
      </div>
    </section>"""

        html = f"""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="UTF-8">
<title>Reporte de Seguridad</title>
<style>
{_REPORT_CSS}
</style>
</head>
<body>
  <div class="wrap">
    <header>
      <div class="brand">CyberSec CMS Lab</div>
      <h1>Reporte de analisis de seguridad</h1>
      <div class="ts">Generado: {ts} &middot; {len(analyses)} hallazgos</div>
    </header>

    <section class="summary">
      <div class="card">
        <div class="card-label">Total</div>
        <div class="card-value">{len(analyses)}</div>
      </div>
      <div class="card crit">
        <div class="card-label">Critical</div>
        <div class="card-value">{sev_count['CRITICAL']}</div>
      </div>
      <div class="card high">
        <div class="card-label">High</div>
        <div class="card-value">{sev_count['HIGH']}</div>
      </div>
      <div class="card med">
        <div class="card-label">Medium</div>
        <div class="card-value">{sev_count['MEDIUM']}</div>
      </div>
      <div class="card low">
        <div class="card-label">Low</div>
        <div class="card-value">{sev_count['LOW']}</div>
      </div>
    </section>

    {posture_section}

    <section class="dist">
      <h2>Distribucion por severidad</h2>
      {bars_html}
    </section>

    {timeline_section}

    {diff_section}

    <section class="findings">
      <h2>Hallazgos detallados</h2>
      {''.join(body_parts)}
    </section>

    <footer>
      <div>CyberSec CMS Lab &middot; uso exclusivamente educativo</div>
    </footer>
  </div>
</body>
</html>
"""
        if output_file:
            with open(output_file, "w", encoding="utf-8") as f:
                f.write(html)
        return html


_REPORT_CSS = """
:root {
  --bg: #0d1014;
  --bg-card: #161a20;
  --bg-card-2: #1c2128;
  --txt: #e6e8eb;
  --txt-mid: #a8aeb8;
  --txt-dim: #6c727d;
  --border: #262c34;
  --accent: #adb4bd;
  --critical: #c97064;
  --high: #c2a26a;
  --medium: #94a0b3;
  --low: #6a9c78;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--txt);
  font-family: 'Inter', system-ui, -apple-system, sans-serif;
  font-weight: 400;
}
.wrap { max-width: 1200px; margin: 0 auto; padding: 32px 24px; }
header { text-align: center; padding-bottom: 24px;
         border-bottom: 1px solid var(--border); margin-bottom: 24px; }
.brand { font-size: 0.75rem; letter-spacing: 0.18em; color: var(--accent);
         text-transform: uppercase; }
header h1 { margin: 8px 0; color: var(--txt); font-size: 1.8rem;
            font-weight: 600; letter-spacing: -0.01em; }
.ts { color: var(--txt-dim); font-size: 0.8rem; }

.summary { display: grid;
           grid-template-columns: repeat(auto-fit, minmax(150px,1fr));
           gap: 12px; margin-bottom: 24px; }
.card { background: var(--bg-card); border: 1px solid var(--border);
        border-radius: 8px; padding: 16px; text-align: center; }
.card.crit { border-left: 3px solid var(--critical); }
.card.high { border-left: 3px solid var(--high); }
.card.med  { border-left: 3px solid var(--medium); }
.card.low  { border-left: 3px solid var(--low); }
.card-label { color: var(--txt-dim); font-size: 0.7rem; letter-spacing: 0.08em;
              text-transform: uppercase; margin-bottom: 6px; font-weight: 500; }
.card-value { font-size: 1.8rem; font-weight: 600; color: var(--txt); }

.dist { background: var(--bg-card); padding: 18px 22px; border-radius: 8px;
        border: 1px solid var(--border); margin-bottom: 24px; }
.dist h2 { margin: 0 0 12px 0; font-size: 0.95rem; font-weight: 600; }
.bar-row { display: flex; align-items: center; gap: 12px; margin: 6px 0; }
.bar-label { width: 90px; font-size: 0.75rem; letter-spacing: 0.04em; }
.bar-label.sev-CRITICAL { color: var(--critical); }
.bar-label.sev-HIGH     { color: var(--high); }
.bar-label.sev-MEDIUM   { color: var(--medium); }
.bar-label.sev-LOW      { color: var(--low); }
.bar-track { flex: 1; height: 6px; background: rgba(255,255,255,0.04);
             border: 1px solid var(--border); border-radius: 3px;
             overflow: hidden; }
.bar-fill { height: 100%; transition: width 0.6s; }
.bar-CRITICAL { background: var(--critical); }
.bar-HIGH     { background: var(--high); }
.bar-MEDIUM   { background: var(--medium); }
.bar-LOW      { background: var(--low); }
.bar-count { width: 32px; text-align: right; color: var(--txt-dim); }

.findings h2 { font-size: 0.95rem; font-weight: 600; }
.vuln { background: var(--bg-card); border: 1px solid var(--border);
        border-radius: 8px; padding: 22px; margin: 16px 0; }
.vuln.sev-CRITICAL { border-left: 3px solid var(--critical); }
.vuln.sev-HIGH     { border-left: 3px solid var(--high); }
.vuln.sev-MEDIUM   { border-left: 3px solid var(--medium); }
.vuln.sev-LOW      { border-left: 3px solid var(--low); }

.vuln-head { display: flex; justify-content: space-between;
             align-items: flex-start; gap: 24px; margin-bottom: 16px; }
.vuln-head .num { color: var(--txt-dim); font-size: 0.85rem; }
.vuln-head h3 { margin: 4px 0 8px 0; font-size: 1.15rem; font-weight: 600; }
.meta { display: flex; gap: 6px; flex-wrap: wrap; }
.badge { padding: 3px 10px; border-radius: 4px; font-size: 0.7rem;
         letter-spacing: 0.04em; font-weight: 600; }
.badge.sev-CRITICAL { background: rgba(201,112,100,0.12); color: #d49185;
                      border: 1px solid rgba(201,112,100,0.4); }
.badge.sev-HIGH     { background: rgba(194,162,106,0.12); color: #d4b486;
                      border: 1px solid rgba(194,162,106,0.4); }
.badge.sev-MEDIUM   { background: rgba(148,160,179,0.12); color: #c0c5cc;
                      border: 1px solid rgba(148,160,179,0.4); }
.badge.sev-LOW      { background: rgba(106,156,120,0.12); color: #8bb89a;
                      border: 1px solid rgba(106,156,120,0.4); }
.badge.owasp { background: rgba(173,180,189,0.10); color: var(--accent);
               border: 1px solid var(--border); }
.badge.cwe   { background: rgba(173,180,189,0.10); color: var(--accent);
               border: 1px solid var(--border); }
.badge.src   { background: var(--bg-card-2); color: var(--txt-dim);
               border: 1px solid var(--border); text-transform: uppercase; }

.cvss-box { min-width: 220px; text-align: right; }
.cvss-label { color: var(--txt-dim); font-size: 0.7rem; letter-spacing: 0.08em;
              text-transform: uppercase; }
.cvss-value { font-size: 1.8rem; color: var(--txt); font-weight: 600;
              margin: 2px 0 6px 0; }
.cvss-bar { height: 6px; background: rgba(255,255,255,0.04);
            border: 1px solid var(--border); border-radius: 3px;
            overflow: hidden; }
.cvss-fill { height: 100%;
             background: linear-gradient(90deg, var(--low) 0%,
                                          var(--high) 50%, var(--critical) 100%); }

.vuln-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 24px;
             margin: 16px 0; }
.vuln-grid h4 { font-size: 0.78rem; color: var(--accent); margin: 12px 0 6px 0;
                letter-spacing: 0.04em; font-weight: 600;
                text-transform: uppercase; }
.vuln-grid p { color: var(--txt-mid); line-height: 1.55; margin: 0;
               font-size: 0.88rem; }
.vuln-grid ul { margin: 0; padding-left: 20px; color: var(--txt-mid); }
.vuln-grid li { margin: 4px 0; font-size: 0.85rem; }
.vuln-grid a { color: var(--accent); text-decoration: none; word-break: break-all; }
.vuln-grid a:hover { text-decoration: underline; }

.diff { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; margin-top: 16px; }
.diff-pane { background: #0a0d11; border-radius: 6px; padding: 12px 14px;
             font-size: 0.78rem; border: 1px solid var(--border); }
.vuln-pane { border-left: 3px solid var(--critical); }
.fix-pane  { border-left: 3px solid var(--low); }
.diff-label { font-size: 0.7rem; letter-spacing: 0.08em;
              text-transform: uppercase; font-weight: 600;
              margin-bottom: 6px; }
.vuln-pane .diff-label { color: #d49185; }
.fix-pane .diff-label { color: #8bb89a; }
.diff-pane pre { margin: 0; color: var(--txt-mid); white-space: pre-wrap;
                 word-break: break-word; line-height: 1.5;
                 font-family: 'JetBrains Mono', monospace; }

footer { margin-top: 32px; padding-top: 16px;
         border-top: 1px solid var(--border);
         text-align: center; color: var(--txt-dim);
         font-size: 0.75rem; letter-spacing: 0.04em; }

@media (max-width: 800px) {
  .vuln-head { flex-direction: column; }
  .vuln-grid { grid-template-columns: 1fr; }
  .diff { grid-template-columns: 1fr; }
  .cvss-box { text-align: left; }
  .posture { flex-direction: column !important; }
}

/* Posture ring */
.posture {
  display: flex; gap: 30px; align-items: center;
  background: var(--bg-card); border: 1px solid var(--border);
  border-radius: 8px; padding: 22px; margin-bottom: 24px;
}
.ring { position: relative; width: 160px; height: 160px;
        flex-shrink: 0; }
.ring-num {
  position: absolute; inset: 0; display: flex;
  flex-direction: column; align-items: center; justify-content: center;
  font-size: 2.4rem; font-weight: 600;
}
.ring-num small {
  font-size: 0.6rem; letter-spacing: 0.12em; color: var(--txt-dim);
  font-weight: 500; margin-top: 4px;
}
.ring-meta h3 { margin: 0 0 8px 0; font-size: 1.1rem; font-weight: 500; }
.ring-meta ul { margin: 0; padding: 0; list-style: none; }
.ring-meta li { color: var(--txt-mid); margin: 4px 0; font-size: 0.88rem; }
.ring-meta li b { color: var(--txt); }

/* Timeline */
.timeline {
  background: var(--bg-card); border: 1px solid var(--border);
  border-radius: 8px; padding: 18px 22px; margin-bottom: 24px;
}
.timeline h2 { margin: 0 0 12px 0; font-size: 1rem; font-weight: 600; }
.timeline svg { background: #0a0d11; border: 1px solid var(--border);
                border-radius: 6px; }
.timeline-legend {
  margin-top: 8px; display: flex; gap: 14px;
  color: var(--txt-dim); font-size: 0.78rem;
}
.dot { display: inline-block; width: 8px; height: 8px;
       border-radius: 50%; margin-right: 4px; vertical-align: middle; }
.dot.success { background: var(--accent); }
.dot.fail    { background: var(--critical); border-radius: 0; }

/* Diff section */
.diff-section {
  background: var(--bg-card); border: 1px solid var(--border);
  border-radius: 8px; padding: 18px 22px; margin-bottom: 24px;
}
.diff-section h2 { margin: 0 0 12px 0; font-size: 1rem; font-weight: 600; }
.diff-cards { display: grid;
              grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
              gap: 12px; margin-bottom: 16px; }
.diff-card-big {
  background: #0a0d11; border: 1px solid var(--border);
  border-radius: 6px; padding: 14px; text-align: center;
}
.diff-card-big .card-label {
  font-size: 0.7rem; color: var(--txt-dim);
  letter-spacing: 0.08em; text-transform: uppercase;
  font-weight: 500;
}
.diff-card-big .card-value {
  font-size: 1.7rem; font-weight: 600; margin-top: 4px;
  color: var(--txt);
}
.diff-detail { display: grid; grid-template-columns: 1fr 1fr;
               gap: 18px; }
.diff-detail h4 { margin: 0 0 6px 0; font-size: 0.78rem;
                   letter-spacing: 0.06em; text-transform: uppercase; }
.diff-detail ul { margin: 0; padding-left: 20px; color: var(--txt-mid); }
.diff-detail li { font-size: 0.85rem; margin: 3px 0; }
"""


def _html_esc(s: Any) -> str:
    if s is None:
        return ""
    return (str(s).replace("&", "&amp;")
                  .replace("<", "&lt;")
                  .replace(">", "&gt;")
                  .replace('"', "&quot;"))


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(message)s")

    class Mock:
        attack_type = "SQL Injection - Login Bypass"
        severity = "CRITICAL"
        target_url = "http://localhost:5000/login"
        payload = "admin'--"
        response_snippet = "Acceso confirmado"
        vulnerable_code = "query = f\"SELECT * FROM user WHERE u='{u}'\"\ncursor.execute(query)"
        target_file = None
        owasp = "A03:2021"
        cwe = "CWE-89"
        key = "sql"

    a = GPTSecurityAnalyzer()
    analysis = a.analyze_vulnerability(Mock())
    print(f"vuln:    {analysis.vulnerability_name}")
    print(f"source:  {analysis.source}")
    print(f"cvss:    {analysis.cvss_score}")
    print(f"owasp:   {analysis.owasp_category}")
    print(f"fix len: {len(analysis.fixed_code)}")
