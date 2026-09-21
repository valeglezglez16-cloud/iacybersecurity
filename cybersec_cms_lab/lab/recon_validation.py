"""Matriz de confusion del recon.

El arnes del Capitulo IV (`lab/validation.py`) puede medir falsos
positivos porque conoce el ground-truth: los 12 escenarios son
explotables antes de parchear y no lo son despues. El recon no tenia
equivalente, y por eso su tasa de falsos positivos nunca se habia
medido: contra un host real nadie sabe cuantos hallazgos eran ciertos.

Aqui se construye ese ground-truth con dos corridas del MISMO objetivo
de control (`tests/fixtures/control_target.py`), que es un SPA con ruta
catch-all —la configuracion que mas falsos positivos genera—:

  · modo LIMPIO   : no expone nada salvo /robots.txt.
                    Todo lo que se reporte de mas es un FALSO POSITIVO.
  · modo EXPUESTO : sirve .env, .git/HEAD, backup.sql y demas con su
                    contenido real. Lo que no se encuentre es un
                    FALSO NEGATIVO.

Hacen falta los dos. Un recon que no reporte nada tendria FP = 0 y seria
inutil; uno que reporte todo tendria FN = 0 y seria ruido. La matriz
completa es lo unico que distingue precision de ceguera.

CLI:
    python -m lab.recon_validation
"""
from __future__ import annotations

import json
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import List, Sequence

from attacks.recon import _WORDLIST, run_recon
from lab import procutil

FIXTURE = Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "control_target.py"

# Verdad conocida del objetivo de control.
LEGITIMOS_LIMPIO = {"/robots.txt"}
EXPUESTOS = {".env", ".git/HEAD", ".git/config", ".htpasswd",
             "backup.sql", "settings.py", "docker-compose.yml"}
LEGITIMOS_EXPUESTO = LEGITIMOS_LIMPIO | {"/" + p for p in EXPUESTOS}


@dataclass
class ReconMetrics:
    """Matriz de confusion del recon sobre el objetivo de control."""

    tp: int = 0
    fp: int = 0
    fn: int = 0
    tn: int = 0
    falsos_positivos: List[str] = field(default_factory=list)
    falsos_negativos: List[str] = field(default_factory=list)
    detectados: List[str] = field(default_factory=list)
    descartados: List[str] = field(default_factory=list)

    @property
    def precision(self) -> float:
        d = self.tp + self.fp
        return self.tp / d if d else 0.0

    @property
    def recall(self) -> float:
        d = self.tp + self.fn
        return self.tp / d if d else 0.0

    @property
    def especificidad(self) -> float:
        d = self.tn + self.fp
        return self.tn / d if d else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return (2 * p * r / (p + r)) if (p + r) else 0.0

    def to_dict(self) -> dict:
        d = asdict(self)
        d.update(precision=round(self.precision, 3),
                 recall=round(self.recall, 3),
                 especificidad=round(self.especificidad, 3),
                 f1=round(self.f1, 3))
        return d


def _reportadas(rep) -> List[str]:
    """Rutas que el recon afirma haber encontrado."""
    return sorted({p["path"] for p in rep.paths_found})


def _afirmaciones(m: "ReconMetrics", etiqueta: str, rep) -> None:
    """Mide la OTRA mitad del informe: lo que el recon afirma.

    El objetivo de control no tiene ninguna vulnerabilidad, asi que
    toda afirmacion que no sea una exposicion de archivo —esas ya se
    cuentan en la dimension de rutas— es un falso positivo. Aqui es
    donde aparecian los CVEs deducidos del banner, los metodos leidos
    del `Allow`, la fuga que estaba en el contenido del sitio y el
    "posible WAF" deducido de un 403 generico: 7 de golpe.

    Cada afirmacion candidata que la corroboracion descarta cuenta
    como verdadero negativo: es exactamente lo que gana el control
    negativo, y sin contarlo no se ve en la matriz.
    """
    for f in rep.findings:
        if f.startswith("EXPOSICION CRITICA"):
            continue
        m.fp += 1
        m.falsos_positivos.append(f"{etiqueta}-afirmacion:{f[:70]}")
    for c in getattr(rep, "checks", []):
        v = c.get("verdict") or {}
        if not v.get("reportable"):
            m.tn += 1
            m.descartados.append(
                f"{etiqueta}-afirmacion:{c.get('title', '')[:50]} "
                f"({v.get('status', 'sin medir')})")


def _run_against(port: int, exposed: bool, timeout: float = 25.0):
    """Levanta el objetivo de control y le pasa el recon."""
    argv = [sys.executable, str(FIXTURE), str(port)]
    if exposed:
        argv.append("--exposed")
    proc = procutil.spawn_target(argv, FIXTURE.parent)
    try:
        if not procutil.wait_port(port, total=timeout):
            raise RuntimeError(f"el objetivo de control no abrio en {port}")
        return run_recon(f"http://127.0.0.1:{port}")
    finally:
        procutil.kill_process_tree(proc)


def measure(port: int = 0) -> ReconMetrics:
    """Corre las dos fases y devuelve la matriz de confusion."""
    m = ReconMetrics()

    # ---- fase A: objetivo limpio -> todo hallazgo es falso positivo ----
    puerto_a = port or procutil.free_port()
    rep = _run_against(puerto_a, exposed=False)
    encontradas = set(_reportadas(rep))
    for ruta in sorted(encontradas):
        if ruta in LEGITIMOS_LIMPIO:
            m.tp += 1
            m.detectados.append(f"limpio:{ruta}")
        else:
            m.fp += 1
            m.falsos_positivos.append(f"limpio:{ruta}")
    for ruta in sorted(LEGITIMOS_LIMPIO - encontradas):
        m.fn += 1
        m.falsos_negativos.append(f"limpio:{ruta}")
    # Verdaderos negativos: cada palabra de la wordlist que NO existe
    # y que, correctamente, no se reporto. Es lo que gana el filtrado,
    # y sin contarlo la matriz no dice nada de la especificidad.
    ausentes = len(_WORDLIST) - len(LEGITIMOS_LIMPIO)
    m.tn += max(0, ausentes - len([x for x in m.falsos_positivos
                                   if x.startswith('limpio:')]))
    m.descartados += [f"limpio:{p['path']}" for p in rep.unconfirmed]
    _afirmaciones(m, "limpio", rep)

    # ---- fase B: objetivo con archivos expuestos -> hay que verlos ----
    puerto_b = port or procutil.free_port()
    rep2 = _run_against(puerto_b, exposed=True)
    encontradas2 = set(_reportadas(rep2))
    expuestas_ok = {s["path"] for s in rep2.sensitive_exposed}
    for ruta in sorted(encontradas2):
        if ruta in LEGITIMOS_EXPUESTO:
            m.tp += 1
            m.detectados.append(f"expuesto:{ruta}")
        else:
            m.fp += 1
            m.falsos_positivos.append(f"expuesto:{ruta}")
    for ruta in sorted(LEGITIMOS_EXPUESTO - encontradas2):
        m.fn += 1
        m.falsos_negativos.append(f"expuesto:{ruta}")
    ausentes2 = len(_WORDLIST) - len(LEGITIMOS_EXPUESTO)
    m.tn += max(0, ausentes2 - len([x for x in m.falsos_positivos
                                    if x.startswith('expuesto:')]))
    m.descartados += [f"expuesto:{p['path']}" for p in rep2.unconfirmed]
    _afirmaciones(m, "expuesto", rep2)

    # Los criticos deben ademas salir como EXPOSICION CRITICA, no solo
    # como "existe": confirmar el contenido es lo que separa un hallazgo
    # accionable de una ruta que responde algo.
    criticos = {"/.env", "/.git/HEAD", "/.git/config", "/.htpasswd",
                "/backup.sql", "/settings.py"}
    for ruta in sorted(criticos - expuestas_ok):
        m.fn += 1
        m.falsos_negativos.append(f"expuesto-sin-confirmar:{ruta}")

    return m


def format_report(m: ReconMetrics) -> str:
    lines = [
        "# Validacion del recon",
        "",
        f"Generado: {datetime.now().isoformat(timespec='seconds')}",
        "",
        "Objetivo de control: SPA con ruta catch-all que responde HTTP 200 "
        "a cualquier ruta, repite la ruta pedida en el cuerpo y menciona "
        "'admin', 'configuracion' y 'API_KEY'. Es la configuracion que mas "
        "falsos positivos provoca en un escaner de rutas.",
        "",
        "Ademas reune las trampas que dan falsos positivos contra un "
        "dominio real: anuncia PUT/DELETE/TRACE en el `Allow` y los "
        "responde 405, publica un banner con CVEs conocidos, tiene un "
        "formulario de acceso en la cabecera, cita un traceback en su "
        "pagina de ayuda y responde 403 a cualquier peticion con "
        "parametros. Se miden las dos dimensiones: las RUTAS que reporta "
        "y las AFIRMACIONES que hace sobre el objetivo.",
        "",
        "| | Realmente expuesto | Realmente ausente |",
        "|---|---|---|",
        f"| reporta | TP = {m.tp} | **FP = {m.fp}** |",
        f"| no reporta | FN = {m.fn} | TN = {m.tn} |",
        "",
        "| Metrica | Valor |",
        "|---|---|",
        f"| Precision | {m.precision:.3f} |",
        f"| Recall | {m.recall:.3f} |",
        f"| Especificidad | {m.especificidad:.3f} |",
        f"| F1 | {m.f1:.3f} |",
        "",
    ]
    if m.falsos_positivos:
        lines += ["## Falsos positivos", ""]
        lines += [f"- {x}" for x in m.falsos_positivos]
        lines.append("")
    if m.falsos_negativos:
        lines += ["## Falsos negativos", ""]
        lines += [f"- {x}" for x in m.falsos_negativos]
        lines.append("")
    return "\n".join(lines)


def main(argv: Sequence[str] = ()) -> int:
    print("Midiendo el recon contra el objetivo de control...")
    m = measure()
    print()
    print(format_report(m))

    out = Path(__file__).resolve().parent.parent / "reports"
    out.mkdir(exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    (out / f"recon_{stamp}.md").write_text(format_report(m), encoding="utf-8")
    (out / f"recon_{stamp}.json").write_text(
        json.dumps(m.to_dict(), indent=2, ensure_ascii=False),
        encoding="utf-8")
    print(f"\nreporte -> reports/recon_{stamp}.md")
    return 0 if m.fp == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
