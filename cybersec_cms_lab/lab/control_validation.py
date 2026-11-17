"""Control negativo sobre los vectores del catalogo.

`attacks/verify.py` corrobora los hallazgos del fuzzer y del recon con
un valor benigno en el mismo campo. Los 12 vectores del catalogo NO
pasaban por ahi: contra los dos objetivos del laboratorio la verdad se
conoce de antemano, asi que su matriz de confusion se arma con el
objetivo vulnerable (positivos) y el mismo objetivo parcheado
(negativos). Eso mide que el vector deja de acertar cuando la falla se
corrige.

No mide otra cosa, que es justo la pregunta del control negativo:
**con la falla presente, ¿el criterio dispara por el ataque o dispara
con cualquier cosa?** Un criterio que marcara toda respuesta del
objetivo vulnerable tendria TP = 12 en la fase A y pasaria la matriz
igual, porque en la fase B el objetivo ya es otro. Este arnes cierra
ese hueco sin tocar un solo criterio: corre EL MISMO vector, contra el
MISMO objetivo vulnerable, cambiando solo la carga por una que un
usuario legitimo podria escribir.

Por cada vector y objetivo se toman dos lecturas, sobre la misma
instancia:

  control   la carga benigna. Debe callar.
  ataque    la carga del catalogo. Debe disparar.

Hacen falta las dos. Un control que calla sobre un vector que tampoco
dispara con el ataque no demuestra especificidad: demuestra que el
vector no funciona. Veredictos:

  ESPECIFICO     el ataque dispara y el control calla.
  INESPECIFICO   el control tambien dispara: el criterio mide algo que
                 el objetivo hace de por si, no la inyeccion.
  NO_EJERCIDO    el ataque no disparo, asi que no hay nada que
                 contrastar (objetivo caido, parcheado o vector roto).

**Cuatro vectores quedan fuera, y se declara por que** (`NO_APLICA`).
El control por sustitucion necesita un campo donde escribir algo
benigno Y un criterio que no sea de igualdad literal:

- `xss_reflected` y `xss_stored` exigen ver de vuelta la carga tal
  cual. Con texto llano esa igualdad se cumple siempre; lo que hace
  valido al criterio es que la carga lleva marcado activo. Sustituirla
  no contrasta nada.
- `info` y `csrf` no llevan carga: comprueban una ausencia (de
  autenticacion, de token). No hay campo que sustituir.

Para esos cuatro el control negativo sigue siendo la fase B del arnes
del Capitulo IV. Fingir aqui un control que no puede fallar seria peor
que declarar que no lo hay.

El modulo NO reimplementa ningun criterio: llama a `VECTORS[key].run`
con un atacante que solo cambia de donde salen las cargas.

CLI:
    python -m lab.control_validation              # cms + kirby
    python -m lab.control_validation --target cms
    python -m lab.control_validation --out reports/

Sale con codigo 1 si algun control dispara.
"""
from __future__ import annotations

import argparse
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence

from lab import procutil, snapshots
from lab.catalog import CATALOG, KEYS

ESPECIFICO = "ESPECIFICO"
INESPECIFICO = "INESPECIFICO"
NO_EJERCIDO = "NO_EJERCIDO"


@dataclass(frozen=True)
class Control:
    """Cargas benignas de un vector, con la forma que el vector espera.

    `valores` recibe la URL base del objetivo porque algun control
    depende de ella (una URL del propio sitio para `ssrf`).
    """

    valores: Callable[[str], list]
    motivo: str


# Cada valor es algo que un usuario legitimo podria escribir en ese
# campo. La FORMA es la del catalogo (tupla, entero o cadena) porque el
# vector la desempaqueta: un control con otra forma no ejerceria el
# criterio, reventaria antes.
CONTROLES: Dict[str, Control] = {
    "sql": Control(
        lambda base: [
            ("admin", "clave-incorrecta-ZzQw7k"),
            ("usuario.invitado", "1234"),
            # Un apellido real con apostrofo. Sobre el objetivo
            # vulnerable rompe la consulta, y un error de SQL NO es un
            # acceso: el criterio exige entrar a /admin.
            ("O'Brien", "x"),
        ],
        "Credenciales validas en forma y falsas en contenido: un "
        "usuario que se equivoca de clave no entra a /admin."),
    "rce": Control(
        lambda base: ["foto.jpg", "informe.txt", "logo.png"],
        "Nombres de archivo de un gestor de contenidos corriente: "
        "devolver lo que se subio es el comportamiento correcto, y "
        "ninguno queda servido con extension ejecutable."),
    "idor": Control(
        lambda base: [1, 2],
        "Identificadores de las dos paginas PUBLICAS de ambos "
        "objetivos: leerlas no expone contenido privado."),
    "path": Control(
        lambda base: ["foto.jpg", "catalogo.pdf", "index.html"],
        "Nombres de archivo sin separadores ni saltos de directorio."),
    "cmd": Control(
        lambda base: ["127.0.0.1", "localhost"],
        "El uso previsto de la herramienta de ping: un host, sin "
        "separadores de shell. La salida real de ping no debe bastar."),
    "ssrf": Control(
        lambda base: [f"{base}/", f"{base}/page/home"],
        "Paginas publicas del propio sitio: previsualizarlas no "
        "entrega archivos del sistema ni credenciales."),
    "ssti": Control(
        lambda base: [("7 por 7", "49"), ("ocho por ocho", "64"),
                      ("7*7", "49")],
        "La misma operacion escrita en texto, sin llaves dobles: no "
        "hay expresion que el motor pueda evaluar."),
    "redirect": Control(
        lambda base: ["/", "/page/home",
                      # Menciona el host externo SIN salir del origen:
                      # es la trampa que ya tumbo al criterio antiguo
                      # (`"evil.example.com" in location`).
                      "/search?q=evil.example.com"],
        "Rutas del propio sitio: la redireccion no sale del origen."),
}

NO_APLICA: Dict[str, str] = {
    "xss_stored": (
        "El criterio es de igualdad literal (la carga vuelve tal cual). "
        "Con texto llano se cumple siempre; su validez descansa en que "
        "la carga lleva marcado activo. Control: fase B del arnes "
        "(el objetivo corregido escapa la misma carga)."),
    "xss_reflected": (
        "Igual que xss_stored: igualdad literal sobre una carga con "
        "marcado. Control: fase B del arnes."),
    "info": (
        "No lleva carga: comprueba que /api/users responde sin "
        "autenticacion. No hay campo donde sustituir. Control: fase B."),
    "csrf": (
        "No lleva carga: comprueba la ausencia de token. No hay campo "
        "donde sustituir. Control: fase B."),
}


def cobertura() -> Dict[str, List[str]]:
    """Reparto de los vectores del catalogo. Lo exige `test_control_*`."""
    return {
        "con_control": [k for k in KEYS if k in CONTROLES],
        "sin_control": [k for k in KEYS if k in NO_APLICA],
        "sin_clasificar": [k for k in KEYS
                           if k not in CONTROLES and k not in NO_APLICA],
    }


def _nuevo_atacante(base_url: str, target_file: str, cargas=None):
    """Un `CMSAttacker` cuyas cargas salen de `cargas` si se pasa.

    Se construye aqui, y no como clase de modulo, para no importar
    `attacks` al cargar `lab` (el motor exige politica de destino).
    `parallel=False` porque `_run_isolated` crea atacantes auxiliares
    de la clase base, que volverian a leer el catalogo.
    """
    from attacks.cms_attacker import CMSAttacker

    class _Atacante(CMSAttacker):
        def payloads(self, key: str) -> list:
            if cargas is not None and key in cargas:
                return list(cargas[key])
            return super().payloads(key)

    return _Atacante(base_url, target_file=target_file, fast=True,
                     parallel=False)


@dataclass
class ControlResult:
    target: str
    key: str
    name: str
    veredicto: str = NO_EJERCIDO
    control_dispara: bool = False
    ataque_dispara: bool = False
    control_respuestas: int = 0      # respuestas que volvieron
    control_cargas: List[str] = field(default_factory=list)
    control_evidencia: str = ""      # solo si el control disparo
    error: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def juzgar(ataque_dispara: bool, control_dispara: bool,
           control_respuestas: int) -> str:
    """Veredicto de un vector. Puro, para probarlo sin red.

    El control se mira ANTES que el ataque, igual que en
    `attacks.verify.judge`: si el benigno dispara, el criterio es
    inespecifico aunque el ataque tambien acierte.
    """
    if control_dispara:
        return INESPECIFICO
    # Un control que "calla" sin que haya vuelto ninguna respuesta no
    # callo: no se midio.
    if not ataque_dispara or control_respuestas <= 0:
        return NO_EJERCIDO
    return ESPECIFICO


def medir_vector(base_url: str, target_file: str, target: str,
                 key: str, limpiar: Optional[Callable[[], None]] = None,
                 ) -> ControlResult:
    """Control y ataque de un vector contra una instancia ya levantada."""
    from attacks.vectors import VECTORS

    v = CATALOG[key]
    res = ControlResult(target=target, key=key, name=v.name)
    cargas = CONTROLES[key].valores(base_url)
    res.control_cargas = [str(c) for c in cargas]

    try:
        # 1. Control, sobre estado limpio: lo que deje el ataque (una
        #    sesion de admin, una shell subida) no debe contaminarlo.
        if limpiar:
            limpiar()
        atk = _nuevo_atacante(base_url, target_file, {key: cargas})
        r = VECTORS[key].run(atk)
        res.control_dispara = bool(r.success)
        res.control_respuestas = int(getattr(atk, "_resp_count", 0))
        if r.success:
            res.control_evidencia = (
                f"carga={r.payload!r} · {r.description} · "
                f"{(r.response_snippet or '')[:200]}")

        # 2. Ataque, con las cargas del catalogo: prueba que el
        #    criterio esta vivo en ESTA instancia.
        if limpiar:
            limpiar()
        atk2 = _nuevo_atacante(base_url, target_file)
        r2 = VECTORS[key].run(atk2)
        res.ataque_dispara = bool(r2.success)
    except Exception as e:                       # noqa: BLE001
        res.error = f"{type(e).__name__}: {e}"

    res.veredicto = juzgar(res.ataque_dispara, res.control_dispara,
                           res.control_respuestas)
    return res


@dataclass
class ControlReport:
    timestamp: str
    targets: List[str]
    results: List[ControlResult] = field(default_factory=list)
    errores: List[str] = field(default_factory=list)

    def resumen(self) -> Dict[str, int]:
        out = {ESPECIFICO: 0, INESPECIFICO: 0, NO_EJERCIDO: 0}
        for r in self.results:
            out[r.veredicto] = out.get(r.veredicto, 0) + 1
        return out

    @property
    def ok(self) -> bool:
        """Ningun control disparo y no hubo objetivo que no levantara."""
        return (not self.errores
                and all(r.veredicto != INESPECIFICO for r in self.results))

    def to_dict(self) -> dict:
        return {
            "timestamp": self.timestamp,
            "targets": self.targets,
            "cobertura": cobertura(),
            "no_aplica": dict(NO_APLICA),
            "controles": {k: {"motivo": c.motivo} for k, c in CONTROLES.items()},
            "resumen": self.resumen(),
            "errores": list(self.errores),
            "results": [r.to_dict() for r in self.results],
        }


def run_controls(targets: Sequence[str] = ("cms", "kirby"),
                 say: Callable[[str], None] = print) -> ControlReport:
    """Levanta cada objetivo en estado VULNERABLE y mide sus controles.

    Reutiliza la maquinaria del arnes del Capitulo IV (puertos, limpieza
    de estado, restauracion del codigo) en vez de duplicarla.
    """
    from lab import validation as V

    report = ControlReport(
        timestamp=datetime.now().isoformat(timespec="seconds"),
        targets=list(targets))

    for target in targets:
        cfg = V.TARGETS[target]
        path = snapshots.TARGETS[target]
        default_port = cfg["default_port"]
        if procutil.port_open(default_port):
            report.errores.append(
                f"{target}: el puerto {default_port} esta ocupado; apaga "
                f"la instancia de desarrollo antes de medir")
            continue

        original = path.read_text(encoding="utf-8")
        fuente = original
        if snapshots.has_pristine(target) and snapshots.is_patched(target):
            say(f"  {target}: el target esta parcheado, uso el .pristine")
            fuente = snapshots._pristine_path(target).read_text(
                encoding="utf-8")

        port = procutil.free_port(cfg["preferred_port"] + 10)
        base_url = f"http://127.0.0.1:{port}"
        proc = None
        try:
            V._clean_state(cfg)
            proc, up = procutil.launch_source(path, fuente, port,
                                              default_port, cwd=path.parent)
            if not up:
                report.errores.append(
                    f"{target}: el objetivo vulnerable no levanto en :{port}")
                continue

            def _limpiar(base=base_url):
                # Borra DATOS (comentarios, sesiones, subidas) sin tocar
                # el codigo. Si el objetivo no lo ofrece, se sigue.
                try:
                    import requests
                    requests.post(f"{base}/lab/reset", timeout=5)
                except Exception:                # noqa: BLE001
                    pass

            for key in KEYS:
                if key not in CONTROLES:
                    continue
                r = medir_vector(base_url, cfg["target_file"], target,
                                 key, limpiar=_limpiar)
                report.results.append(r)
                say(f"  {target:<6} {key:<10} {r.veredicto:<13} "
                    f"control={'DISPARA' if r.control_dispara else 'calla'} "
                    f"ataque={'dispara' if r.ataque_dispara else 'no dispara'}")
        except Exception as e:                   # noqa: BLE001
            report.errores.append(f"{target}: {type(e).__name__}: {e}")
        finally:
            if proc is not None:
                procutil.kill_process_tree(proc)
                procutil.wait_port_closed(port)
            # Restaurar SIEMPRE el codigo que habia, sea cual sea.
            path.write_text(original, encoding="utf-8")
            V._clean_state(cfg)
    return report


def export_markdown(report: ControlReport) -> str:
    res = report.resumen()
    cob = cobertura()
    lines = [
        "# Control negativo sobre los vectores del catalogo",
        "",
        f"Generado: {report.timestamp}  ·  "
        f"Objetivos: {', '.join(report.targets)}",
        "",
        "Metodo: cada vector se corre dos veces contra el objetivo en "
        "estado VULNERABLE. Primero con una carga benigna de la misma "
        "forma (control), despues con la carga del catalogo (ataque). "
        "El criterio no se toca: solo cambia la carga. Un criterio "
        "especifico dispara con el ataque y calla con el control.",
        "",
        f"Vectores con control por sustitucion: "
        f"**{len(cob['con_control'])} de {len(KEYS)}**. "
        f"Los {len(cob['sin_control'])} restantes se listan al final con "
        f"el motivo.",
        "",
        "| Objetivo | Vector | Ataque | Control benigno | Veredicto |",
        "|---|---|---|---|---|",
    ]
    for r in report.results:
        lines.append(
            f"| {r.target} | {r.key} | "
            f"{'dispara' if r.ataque_dispara else 'no dispara'} | "
            f"{'**DISPARA**' if r.control_dispara else 'calla'} | "
            f"{r.veredicto} |")
    lines += [
        "",
        f"Resumen: **{res[ESPECIFICO]} especificos**, "
        f"**{res[INESPECIFICO]} inespecificos**, "
        f"{res[NO_EJERCIDO]} no ejercidos, sobre "
        f"{len(report.results)} mediciones.",
        "",
    ]
    malos = [r for r in report.results if r.veredicto == INESPECIFICO]
    if malos:
        lines += ["## Controles que dispararon", ""]
        for r in malos:
            lines.append(f"- **{r.target}/{r.key}**: {r.control_evidencia}")
        lines.append("")
    if report.errores:
        lines += ["## Errores", ""] + [f"- {e}" for e in report.errores] + [""]

    lines += ["## Cargas de control", "",
              "| Vector | Cargas benignas | Por que son benignas |",
              "|---|---|---|"]
    for k in cob["con_control"]:
        ejemplo = next((r.control_cargas for r in report.results
                        if r.key == k), [])
        cargas = "; ".join(f"`{c}`" for c in ejemplo) or "--"
        lines.append(f"| {k} | {cargas} | {CONTROLES[k].motivo} |")
    lines += ["", "## Vectores sin control por sustitucion", ""]
    for k in cob["sin_control"]:
        lines.append(f"- **{k}** — {NO_APLICA[k]}")
    lines.append("")
    return "\n".join(lines)


def write_reports(report: ControlReport,
                  out_dir: Optional[Path] = None) -> Dict[str, Path]:
    out = Path(out_dir) if out_dir else (
        Path(__file__).resolve().parent.parent / "reports")
    out.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    paths = {"md": out / f"control_{stamp}.md",
             "json": out / f"control_{stamp}.json"}
    paths["md"].write_text(export_markdown(report), encoding="utf-8")
    paths["json"].write_text(
        json.dumps(report.to_dict(), indent=2, ensure_ascii=False),
        encoding="utf-8")
    return paths


def main(argv: Optional[Sequence[str]] = None) -> int:
    p = argparse.ArgumentParser(
        description="Control negativo sobre los vectores del catalogo.")
    p.add_argument("--target", choices=["cms", "kirby", "all"],
                   default="all")
    p.add_argument("--out", default=None,
                   help="directorio de salida (por defecto reports/)")
    a = p.parse_args(argv)
    targets = ["cms", "kirby"] if a.target == "all" else [a.target]

    print(f"Control negativo: targets={','.join(targets)}")
    report = run_controls(targets)
    res = report.resumen()
    print()
    print(f"  especificos    {res[ESPECIFICO]}")
    print(f"  inespecificos  {res[INESPECIFICO]}")
    print(f"  no ejercidos   {res[NO_EJERCIDO]}")
    for e in report.errores:
        print(f"  ERROR  {e}")
    paths = write_reports(report, a.out)
    print()
    for kind, path in paths.items():
        print(f"  {kind:<5} {path}")
    return 0 if report.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
