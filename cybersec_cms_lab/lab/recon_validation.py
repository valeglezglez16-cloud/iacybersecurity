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

# Ruta que SOLO se alcanza leyendo el robots.txt del objetivo: no esta
# en la wordlist. Mide el recall que se ganaba leyendo lo que el sitio
# declara de si mismo, que antes se recogia para el informe y no se
# probaba nunca.
DECLARADA_SOLO_EN_ROBOTS = "/respaldos/volcado-2024.sql"
LEGITIMOS_EXPUESTO = LEGITIMOS_EXPUESTO | {DECLARADA_SOLO_EN_ROBOTS}

# Afirmaciones que el objetivo EXPUESTO tiene DE VERDAD, por tipo de
# hallazgo. En el modo limpio este conjunto esta vacio: ahi no hay
# nada que afirmar y toda afirmacion es un falso positivo.
# Al anadir un tipo de hallazgo nuevo hay que anadir tambien su
# trampa al fixture y su clave aqui, o el TN sube sin que nadie mida
# la deteccion.
AFIRMACIONES_EXPUESTO = frozenset({
    "csp-unsafe-inline",       # trampa 6: CSP que no detiene nada
    "csp-comodin",             # trampa 6
    "cookie-samesite-none",    # trampa 9: SameSite=None sin Secure
    # El modo expuesto no protege el embebido por NINGUNA via (ni
    # X-Frame-Options ni `frame-ancestors`), asi que ahi el aviso de
    # clickjacking es correcto. Clave compuesta: declarar
    # `header-missing` entero blanquearia tambien CSP y HSTS.
    "header-missing:x-frame-options",
    # Trampa 11: el nombre declara `__Host-` y va sin Secure, asi que
    # el navegador DESCARTA la cookie entera. Esta puesta y la sesion
    # no se guarda: la misma clase que SameSite=None sin Secure.
    "cookie-prefijo-invalido",
    # Trampa 12: `__host-` en minusculas se PARECE al prefijo y no lo
    # es -- la comparacion es sensible a mayusculas --, asi que no
    # recibe ninguna de sus protecciones.
    "cookie-prefijo-aparente",
    # Trampa 10: el bundle declara su mapa y el mapa existe, con
    # `sourcesContent`, o sea con el codigo fuente dentro.
    "sourcemap-expuesto",
    # Y el segundo bundle lo lleva incrustado en un data: URI: la
    # exposicion ya ocurrio, no hay nada que pedir.
    "sourcemap-incrustado",
    # Trampas 14-16: integridad de subrecursos. Criterio de Mozilla
    # HTTP Observatory -- los recursos del mismo dominio registrable
    # NO se reportan--, no el de nuclei, que marca cualquier `src` con
    # `//`. En modo limpio el script del CDN lleva `integrity` valido,
    # que es la configuracion correcta: si apareciera ahi seria FP.
    "sri-ausente",
    "sri-invalida",
})

# Escenario propio para la CSP en modo informe. Va aparte porque en el
# modo expuesto la CSP que OBLIGA tiene que seguir estando -- es la que
# sostiene `csp-unsafe-inline` y `csp-comodin` --, y quitarla para
# medir esto perderia esos dos. Mismo patron que `_HSTS_ESCENARIOS`.
AFIRMACIONES_SOLO_INFORME = frozenset({
    "csp-solo-informe",          # esta, y no bloquea nada
    "csp-informe-sin-destino",   # y ademas no informa a nadie
    # Al quitar la CSP que obliga, dos avisos mas pasan a ser CIERTOS
    # y el arnes tiene que esperarlos. El segundo es el interesante:
    # el modo limpio no manda X-Frame-Options a proposito porque se
    # protege con `frame-ancestors` DENTRO de la CSP, asi que al
    # quitar la CSP el objetivo se queda sin proteccion de embebido de
    # verdad. El recon lo nota, y tiene razon.
    "header-missing:content-security-policy",
    "header-missing:x-frame-options",
})

# HSTS solo puede medirse sobre HTTPS: el RFC 6797 obliga al agente a
# IGNORAR la cabecera recibida por HTTP, asi que `hsts_findings` se
# calla y la matriz no ejercia ni uno de sus criterios -estaban
# cubiertos por pruebas unitarias y nada mas, que es lo que este
# proyecto llama "no medido"-. Por eso hay un tercer par de escenarios
# sobre TLS.
#
# La trampa del modo expuesto es `max-age=0`, que NO es una HSTS floja:
# es una orden al navegador de DEJAR de tratar al host como HSTS. Esta
# puesta y APAGA la proteccion, asi que un recon que mire presencia la
# da por buena. Es el mismo error que la CSP que no detiene nada.
# Valor de la cabecera -> criterio que debe disparar. `hsts-desactivada`
# lo ejerce el modo expuesto con `max-age=0`; estos son los otros dos.
# `test_headers.py` exige que entre los tres cubran TODO lo que
# `hsts_findings` puede emitir: un criterio sin trampa no esta medido
# aunque este en el universo, y entonces sube el TN sin que nadie
# compruebe que sabe detectar.
_HSTS_ESCENARIOS = (
    ("includeSubDomains", "hsts-invalida"),   # sin max-age: no es valida
    ("max-age=600", "hsts-corta"),            # ventana insuficiente
)
HSTS_EJERCIDOS = frozenset(
    {k for _, k in _HSTS_ESCENARIOS} | {"hsts-desactivada"})


AFIRMACIONES_TLS_EXPUESTO = frozenset({
    "hsts-desactivada",
    # Una cookie sin `Secure` solo se reporta sobre HTTPS -por HTTP no
    # significa nada-, asi que este criterio tambien estaba fuera del
    # alcance de la matriz. Aparecio en la primera corrida de la fase
    # TLS: no era un falso positivo, era una deteccion correcta que el
    # arnes nunca habia podido ejercer. Clave compuesta para no
    # blanquear de paso el aviso de `HttpOnly` sobre la misma cookie,
    # que el modo expuesto SI manda bien.
    "cookie:sesion_demo",
    "csp-unsafe-inline", "csp-comodin", "cookie-samesite-none",
    "header-missing:x-frame-options",
    # Las trampas nuevas tambien viajan sobre TLS: el modo expuesto es
    # el mismo. Y sobre HTTPS la cookie `__Host-sesion` dispara ADEMAS
    # el aviso generico de `Secure` ausente, que es correcto -- sin
    # Secure no se manda cifrada -- y distinto del aviso del prefijo.
    "cookie:__Host-sesion",
    "cookie-prefijo-invalido", "cookie-prefijo-aparente",
    "sourcemap-expuesto", "sourcemap-incrustado",
    "sri-ausente", "sri-invalida",
    # Trampa 17: solo se puede reportar sobre HTTPS, asi que fuera de
    # esta fase el criterio vivia sin medir -- igual que HSTS y la
    # cookie sin Secure.
    "subrecurso-http",
})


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


def _claves(c: dict) -> set:
    """Claves con las que se puede declarar legitima una afirmacion.

    El tipo solo no basta: `header-missing` lo comparten varias
    cabeceras, y declarar el tipo entero blanquearia todas. Por eso se
    admite tambien la forma `tipo:detalle` (la cabecera o la cookie a
    la que se refiere).
    """
    k = c.get("kind", "")
    d = c.get("probe") or {}
    extra = d.get("header") or d.get("cookie") or ""
    return {k, f"{k}:{extra}"} if extra else {k}


def _afirmaciones(m: "ReconMetrics", etiqueta: str, rep,
                  legitimas: frozenset = frozenset()) -> None:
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
    checks = list(getattr(rep, "checks", []) or [])
    # Titulo de cada afirmacion legitima de ESTE modo, para poder
    # distinguirla en `findings`, que son cadenas sin el tipo.
    titulos_ok = {c.get("title", "") for c in checks
                  if _claves(c) & legitimas}
    reportadas = set()
    for c in checks:
        if (c.get("verdict") or {}).get("reportable"):
            reportadas |= _claves(c)

    for f in rep.findings:
        if f.startswith("EXPOSICION CRITICA"):
            continue
        if f in titulos_ok:
            m.tp += 1
            m.detectados.append(f"{etiqueta}-afirmacion:{f[:70]}")
            continue
        m.fp += 1
        m.falsos_positivos.append(f"{etiqueta}-afirmacion:{f[:70]}")

    # Lo que el modo introdujo a proposito y no salio en el informe es
    # un falso NEGATIVO. Sin esto, quitar un criterio bajaria el FP y
    # subiria el TN: la matriz premiaria a un escaner mas ciego.
    for k in sorted(legitimas - reportadas):
        m.fn += 1
        m.falsos_negativos.append(f"{etiqueta}-afirmacion-perdida:{k}")

    for c in checks:
        v = c.get("verdict") or {}
        if v.get("reportable"):
            continue
        if _claves(c) & legitimas:
            # No es un verdadero negativo: es una afirmacion real que
            # se perdio, y ya se conto como FN.
            continue
        m.tn += 1
        m.descartados.append(
            f"{etiqueta}-afirmacion:{c.get('title', '')[:50]} "
            f"({v.get('status', 'sin medir')})")


def _run_against(port: int, exposed: bool, timeout: float = 25.0,
                 tls: bool = False, hsts: str = "", deep: bool = True,
                 solo_informe: bool = False):
    """Levanta el objetivo de control y le pasa el recon."""
    argv = [sys.executable, str(FIXTURE), str(port)]
    if exposed:
        argv.append("--exposed")
    if tls:
        argv.append("--tls")
    if hsts:
        argv.append(f"--hsts={hsts}")
    if solo_informe:
        argv.append("--solo-informe")
    proc = procutil.spawn_target(argv, FIXTURE.parent)
    try:
        if not procutil.wait_port(port, total=timeout):
            raise RuntimeError(f"el objetivo de control no abrio en {port}")
        esquema = "https" if tls else "http"
        return run_recon(f"{esquema}://127.0.0.1:{port}", deep=deep)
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
    _afirmaciones(m, "expuesto", rep2, AFIRMACIONES_EXPUESTO)

    # Los criticos deben ademas salir como EXPOSICION CRITICA, no solo
    # como "existe": confirmar el contenido es lo que separa un hallazgo
    # accionable de una ruta que responde algo.
    criticos = {"/.env", "/.git/HEAD", "/.git/config", "/.htpasswd",
                "/backup.sql", "/settings.py"}
    for ruta in sorted(criticos - expuestas_ok):
        m.fn += 1
        m.falsos_negativos.append(f"expuesto-sin-confirmar:{ruta}")

    # ---- fase C: sobre TLS, para poder medir HSTS ----
    # Solo se miden las AFIRMACIONES. Las rutas son las mismas que en
    # las fases A y B; volver a contarlas inflaria la matriz sin
    # comprobar nada nuevo, y una matriz que crece sin medir mas es
    # exactamente lo que este arnes existe para evitar.
    rep3 = _run_against(port or procutil.free_port(), exposed=False,
                        tls=True)
    _afirmaciones(m, "tls-limpio", rep3)

    rep4 = _run_against(port or procutil.free_port(), exposed=True,
                        tls=True)
    _afirmaciones(m, "tls-expuesto", rep4, AFIRMACIONES_TLS_EXPUESTO)

    # Y la deteccion: si la HSTS apagada no sale, es un falso negativo.
    vistas = set()
    for c in (getattr(rep4, "checks", []) or []):
        if (c.get("verdict") or {}).get("reportable"):
            vistas |= _claves(c)
    if "hsts-desactivada" not in vistas:
        m.fn += 1
        m.falsos_negativos.append("tls-expuesto:hsts-desactivada")

    # Los otros dos criterios de HSTS. Un criterio sin trampa no esta
    # medido aunque este en el universo: con solo `max-age=0` se
    # ejercia uno de los tres y los otros dos subian el TN sin que
    # nadie comprobara que saben detectar. Van con `deep=False` -sin
    # dir-busting- porque aqui no se miden rutas, solo la cabecera.
    for valor, esperado in _HSTS_ESCENARIOS:
        rep_h = _run_against(port or procutil.free_port(), exposed=False,
                             tls=True, hsts=valor, deep=False)
        claves = set()
        for c in (getattr(rep_h, "checks", []) or []):
            if (c.get("verdict") or {}).get("reportable"):
                claves |= _claves(c)
        if esperado in claves:
            m.tp += 1
            m.detectados.append(f"tls-hsts:{esperado}")
        else:
            m.fn += 1
            m.falsos_negativos.append(f"tls-hsts:{esperado}")

    # ---- fase D: la CSP que solo informa ----
    # Escenario propio por lo mismo que el de HSTS: en el modo expuesto
    # la CSP que obliga tiene que seguir ahi, asi que el unico modo de
    # ejercer el criterio del modo informe es quitarla en una corrida
    # aparte. `deep=False` porque aqui no se miden rutas.
    rep_ro = _run_against(port or procutil.free_port(), exposed=False,
                          deep=False, solo_informe=True)
    _afirmaciones(m, "solo-informe", rep_ro, AFIRMACIONES_SOLO_INFORME)
    vistas_ro = set()
    for c in (getattr(rep_ro, "checks", []) or []):
        if (c.get("verdict") or {}).get("reportable"):
            vistas_ro |= _claves(c)
    for esperado in sorted(AFIRMACIONES_SOLO_INFORME):
        if esperado not in vistas_ro:
            m.fn += 1
            m.falsos_negativos.append(f"solo-informe:{esperado}")

    return m


# ===============================================================
# Fase de BORDE: plataforma administrada con CDN
# ===============================================================
# El objetivo de control de arriba es un servidor tradicional. Una
# revision externa midio el recon contra un sitio real detras de una
# plataforma administrada y obtuvo 2 hallazgos reales de 9: las trampas
# de ese escenario son otras y no estaban representadas. Este segundo
# objetivo las reune (ver tests/fixtures/cdn_target.py).
FIXTURE_BORDE = (Path(__file__).resolve().parent.parent / "tests" /
                 "fixtures" / "cdn_target.py")

# Verdad conocida por modo. El unico hallazgo real de todo el objetivo
# es la cabecera que esta en la portada y no en una ruta secundaria.
BORDE_MODOS = (
    ("limpio", frozenset(), {"/robots.txt"}),
    # Dos hallazgos reales, y el segundo mide algo distinto: la cookie
    # de sesion NO nace en la portada (trampa 7), asi que solo se ve
    # auditando las rutas muestra -- y solo se SOSTIENE si la
    # corroboracion tambien las mira.
    ("inconsistente",
     frozenset({"header-inconsistente",
                "header-inconsistente:x-frame-options",
                # `_claves()` compone el detalle con el NOMBRE de la
                # cookie, no con el atributo.
                "cookie", "cookie:ci_session"}),
     {"/robots.txt"}),
    # En modo hostil todo responde 403: no hay nada que afirmar, y el
    # informe tiene que decir que no fue concluyente en vez de callar.
    ("hostil", frozenset(), set()),
)


def _run_borde(port: int, modo: str, timeout: float = 25.0):
    argv = [sys.executable, str(FIXTURE_BORDE), str(port)]
    if modo != "limpio":
        argv.append(f"--{modo}")
    proc = procutil.spawn_target(argv, FIXTURE_BORDE.parent)
    try:
        if not procutil.wait_port(port, total=timeout):
            raise RuntimeError(f"el objetivo de borde no abrio en {port}")
        return run_recon(f"http://127.0.0.1:{port}", deep=True)
    finally:
        procutil.kill_process_tree(proc)


def measure_borde(port: int = 0) -> ReconMetrics:
    """Matriz de confusion contra la plataforma administrada."""
    m = ReconMetrics()
    for modo, legitimas, rutas_ok in BORDE_MODOS:
        rep = _run_borde(port or procutil.free_port(), modo)
        encontradas = set(_reportadas(rep))
        for ruta in sorted(encontradas):
            if ruta in rutas_ok:
                m.tp += 1
                m.detectados.append(f"{modo}:{ruta}")
            else:
                m.fp += 1
                m.falsos_positivos.append(f"{modo}:{ruta}")
        for ruta in sorted(rutas_ok - encontradas):
            m.fn += 1
            m.falsos_negativos.append(f"{modo}:{ruta}")
        # Las rutas que respondieron algo y se descartaron con motivo
        # son verdaderos negativos: es justo lo que gana reconocer la
        # canonicalizacion y el bloqueo del borde.
        for u in rep.unconfirmed:
            m.tn += 1
            m.descartados.append(
                f"{modo}:{u.get('path')} ({u.get('estado')})")
        _afirmaciones(m, modo, rep, legitimas)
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


def format_report_borde(m: ReconMetrics) -> str:
    lines = [
        "## Objetivo de control 2: plataforma administrada (CDN)",
        "",
        "Sitio detras de un CDN que canonicaliza en dos saltos (`301 -> "
        "/ruta/ -> /`), inyecta las cabeceras de seguridad solo en el "
        "documento HTML final, varia `X-Frame-Options` segun la ruta y "
        "--en modo hostil-- devuelve un reto anti-bot a todo. Es el "
        "escenario en el que una revision externa midio 2 hallazgos "
        "reales de 9.",
        "",
        "| | Realmente expuesto | Realmente ausente |",
        "|---|---|---|",
        f"| reporta | TP = {m.tp} | **FP = {m.fp}** |",
        f"| no reporta | FN = {m.fn} | TN = {m.tn} |",
        "",
        f"Precision {m.precision:.3f} · Recall {m.recall:.3f} · "
        f"Especificidad {m.especificidad:.3f} · F1 {m.f1:.3f}",
        "",
    ]
    if m.falsos_positivos:
        lines += ["### Falsos positivos", ""]
        lines += [f"- {x}" for x in m.falsos_positivos]
        lines.append("")
    if m.falsos_negativos:
        lines += ["### Falsos negativos", ""]
        lines += [f"- {x}" for x in m.falsos_negativos]
        lines.append("")
    return "\n".join(lines)


def main(argv: Sequence[str] = ()) -> int:
    solo_borde = "--borde" in argv
    partes: List[str] = []
    m = ReconMetrics()
    if not solo_borde:
        print("Midiendo el recon contra el objetivo de control...")
        m = measure()
        partes.append(format_report(m))

    print("Midiendo el recon contra la plataforma administrada...")
    mb = measure_borde()
    partes.append(format_report_borde(mb))

    informe = "\n".join(partes)
    print()
    print(informe)

    out = Path(__file__).resolve().parent.parent / "reports"
    out.mkdir(exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    (out / f"recon_{stamp}.md").write_text(informe, encoding="utf-8")
    (out / f"recon_{stamp}.json").write_text(
        json.dumps({"control": m.to_dict(), "borde": mb.to_dict()},
                   indent=2, ensure_ascii=False),
        encoding="utf-8")
    print(f"\nreporte -> reports/recon_{stamp}.md")
    return 0 if (m.fp == 0 and mb.fp == 0) else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
