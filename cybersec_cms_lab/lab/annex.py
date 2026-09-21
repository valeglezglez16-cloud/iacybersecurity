"""Anexo de trazabilidad, listo para pegar en el reporte.

Une las tres fuentes del proyecto sin duplicar ninguna:

  · `lab/catalog.py`     — que es cada vulnerabilidad (severidad, CVSS,
                           OWASP, CWE)
  · `lab/attack_map.py`  — a que tecnica adversaria corresponde
                           (ATT&CK, CAPEC, D3FEND)
  · `lab/detection.py`   — como se detecta (regla Sigma y de que log
                           sale su senal)

Escribe cuatro archivos en `reports/`:

    anexo_trazabilidad_<ts>.md    la tabla completa, en Markdown
    anexo_trazabilidad_<ts>.csv   la misma tabla, para la hoja de calculo
    cobertura_attack_<ts>.md      que tecnicas se cubren y cuales no
    sigma_rules_<ts>.yml          las reglas de deteccion

CLI:
    python -m lab.annex
"""
from __future__ import annotations

import csv
import io
import sys
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Sequence

from lab import attack_map, detection

REPORTS = Path(__file__).resolve().parent.parent / "reports"

_COLUMNAS = [
    ("clave", "Clave"),
    ("vulnerabilidad", "Vulnerabilidad"),
    ("severidad", "Severidad"),
    ("cvss", "CVSS"),
    ("owasp", "OWASP"),
    ("cwe", "CWE"),
    ("capec", "CAPEC"),
    ("attack_ids", "ATT&CK"),
    ("tacticas", "Tactica"),
    ("mitigaciones_attack", "Mitigaciones ATT&CK"),
    ("d3fend", "D3FEND"),
    ("regla", "Regla de deteccion"),
    ("fuente_log", "Fuente del log"),
    ("deteccion", "Senal observable"),
]


def filas() -> List[Dict[str, str]]:
    """Trazabilidad completa: catalogo + marco adversario + deteccion."""
    out = []
    for fila in attack_map.traceability_rows():
        reglas = detection.rules_for(fila["clave"])
        r = reglas[0] if reglas else None
        fila = dict(fila)
        fila["regla"] = r.rule_id if r else "—"
        fila["fuente_log"] = (
            ("log de acceso" if r.fuente == detection.LOG_ACCESO
             else "requiere instrumentar la aplicacion") if r else "—")
        out.append(fila)
    return out


def to_markdown() -> str:
    datos = filas()
    cab = [t for _, t in _COLUMNAS]
    out = [
        "# Anexo A. Trazabilidad: vulnerabilidad, adversario y deteccion",
        "",
        f"Generado el {datetime.now().strftime('%d/%m/%Y')}. Fuentes: "
        f"MITRE ATT&CK, CWE, CAPEC y D3FEND, consultadas el "
        f"{attack_map.CONSULTADO}.",
        "",
        "La severidad, el CVSS, la categoria OWASP y el CWE provienen "
        "del catalogo del laboratorio; la capa adversaria, de "
        "`lab/attack_map.py`; la regla de deteccion, de "
        "`lab/detection.py`. Esta tabla las une: no copia ninguna.",
        "",
        "| " + " | ".join(cab) + " |",
        "|" + "|".join("---" for _ in cab) + "|",
    ]
    for f in datos:
        out.append("| " + " | ".join(str(f.get(k, "—")) or "—"
                                     for k, _ in _COLUMNAS) + " |")

    out += ["", "## Huecos declarados del marco", "",
            "Donde la fuente oficial no publica correspondencia, la "
            "celda queda vacia y el motivo se escribe aqui. Un mapeo "
            "inventado es peor que un hueco: el hueco se ve.", ""]
    for f in datos:
        if f.get("nota"):
            out.append(f"- **{f['vulnerabilidad']}**: {f['nota']}")

    cob = detection.coverage()
    out += ["", "## Cobertura de deteccion", "",
            f"Los {cob['vectores']} vectores del catalogo tienen regla. "
            f"{len(cob['detectables_en_log_de_acceso'])} son detectables "
            f"en el log de acceso del servidor; "
            f"{len(cob['requieren_instrumentacion'])} exigen registrar "
            f"el cuerpo de la peticion, que ese log no contiene.", "",
            "Detectables con el log de acceso: "
            + ", ".join(cob["detectables_en_log_de_acceso"]), "",
            "Requieren instrumentar la aplicacion: "
            + ", ".join(cob["requieren_instrumentacion"]), ""]
    return "\n".join(out) + "\n"


def to_csv() -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow([t for _, t in _COLUMNAS])
    for f in filas():
        w.writerow([str(f.get(k, "")) for k, _ in _COLUMNAS])
    return buf.getvalue()


def cobertura_markdown() -> str:
    """Tabla de cobertura ATT&CK: aplicables frente a cubiertas."""
    cob = attack_map.coverage()
    quien = attack_map.covered_techniques(solo_recon=True)
    out = [
        "# Anexo B. Cobertura de MITRE ATT&CK",
        "",
        f"Generado el {datetime.now().strftime('%d/%m/%Y')}. "
        f"{attack_map.ATTACK_VERSION}.",
        "",
        "## Reconnaissance (TA0043) y Resource Development (TA0042)",
        "",
        f"De las {len(cob['aplicables'])} tecnicas que un escaner "
        f"web/dominio autorizado puede ejercer, el laboratorio cubre "
        f"**{len(cob['cubiertas'])} por completo ({cob['porcentaje']} %)**, "
        f"{len(cob['parciales'])} a medias y {len(cob['no_cubiertas'])} "
        f"ninguna.",
        "",
        "El criterio es estricto: solo cuenta lo que ejerce el modulo de "
        "reconocimiento. Que un vector del catalogo reproduzca una "
        "tecnica no significa que el recon sepa descubrirla.",
        "",
        "| Tecnica | Nombre | Estado | Lo ejerce |",
        "|---|---|---|---|",
    ]
    for t in cob["aplicables"]:
        tec = attack_map.technique(t)
        if t in cob["cubiertas"]:
            estado = "Cubierta"
        elif t in cob["parciales"]:
            estado = "Parcial"
        else:
            estado = "No cubierta"
        out.append(f"| {t} | {tec.name if tec else '—'} | {estado} | "
                   f"{', '.join(quien.get(t, [])) or '—'} |")

    if cob["parciales"]:
        out += ["", "### Por que estan a medias", ""]
        out += [f"- **{t}**: {attack_map.PARCIALES[t]}"
                for t in cob["parciales"]]

    out += ["", "### Fuera de alcance por definicion", "",
            "No son una carencia de implementacion: son actividades "
            "humanas, de terceros o de fuentes de pago.", ""]
    out += [f"- **{t}**: {motivo}"
            for t, motivo in sorted(cob["fuera_de_alcance"].items())]

    out += ["", "## Tecnicas que reproduce el laboratorio", "",
            "| Tecnica | Nombre | Tactica | Vectores |", "|---|---|---|---|"]
    todas = attack_map.covered_techniques()
    for t, claves in todas.items():
        tec = attack_map.technique(t)
        if not tec:
            continue
        out.append(f"| {t} | {tec.name} | {tec.tactic} | "
                   f"{', '.join(claves)} |")
    out += ["", "## Quien emplea estas tecnicas", "",
            "ATT&CK cataloga tambien a los adversarios (G####) y al "
            "software ofensivo (S####) asociados a cada tecnica. Se "
            "incluye porque responde a la pregunta que da sentido al "
            "laboratorio: esto que se reproduce en un entorno "
            "controlado, quien lo usa de verdad.", "",
            "Es CITA, no implementacion: el laboratorio no contiene "
            "ninguna de estas herramientas ni reproduce el "
            "comportamiento de ninguno de estos grupos. Se listan pocos "
            "y verificados en la ficha de la propia tecnica, en vez de "
            "una lista larga sin respaldo.", ""]
    for tid, actores in sorted(attack_map.ADVERSARIOS.items()):
        tec = attack_map.technique(tid)
        out += ["", f"### {tid} - {tec.name if tec else ''}", ""]
        if todas.get(tid):
            out += [f"Lo reproduce el laboratorio en: "
                    f"{', '.join(todas[tid])}.", ""]
        out += ["| Identificador | Tipo | Nombre | Como la emplea |",
                "|---|---|---|---|"]
        for a in actores:
            out.append(f"| [{a.aid}]({a.url}) | "
                       f"{'Grupo' if a.es_grupo else 'Software'} | "
                       f"{a.nombre} | {a.nota} |")
    return "\n".join(out) + "\n"


def write_all(out_dir: Path = REPORTS) -> Dict[str, Path]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    archivos = {
        "trazabilidad_md": out_dir / f"anexo_trazabilidad_{ts}.md",
        "trazabilidad_csv": out_dir / f"anexo_trazabilidad_{ts}.csv",
        "cobertura_md": out_dir / f"cobertura_attack_{ts}.md",
        "sigma": out_dir / f"sigma_rules_{ts}.yml",
    }
    archivos["trazabilidad_md"].write_text(to_markdown(), encoding="utf-8")
    archivos["trazabilidad_csv"].write_text(to_csv(), encoding="utf-8")
    archivos["cobertura_md"].write_text(cobertura_markdown(),
                                        encoding="utf-8")
    archivos["sigma"].write_text(detection.all_sigma(), encoding="utf-8")
    return archivos


def main(argv: Sequence[str] = ()) -> int:
    archivos = write_all()
    print("Anexos generados:")
    for nombre, ruta in archivos.items():
        print(f"  {nombre:18} -> reports/{ruta.name} "
              f"({ruta.stat().st_size} bytes)")
    cob = attack_map.coverage()
    det = detection.coverage()
    print(f"\nCobertura ATT&CK del recon: {len(cob['cubiertas'])}/"
          f"{len(cob['aplicables'])} ({cob['porcentaje']} %)")
    print(f"Reglas de deteccion: {det['con_regla']}/{det['vectores']} "
          f"vectores, {len(det['detectables_en_log_de_acceso'])} desde el "
          f"log de acceso")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
