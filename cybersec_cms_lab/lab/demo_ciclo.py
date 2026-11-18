"""Ciclo completo de demostracion: atacar, corregir, limpiar y verificar.

Para presentar en vivo. Dos cosas lo separan del `pipeline` normal:

**No toca la red.** El analizador se construye con `api_key=""`, que en
`llm_analyzer` significa "sin clave a proposito" y fuerza el catalogo
local. No es "si no hay internet, degrada": es que NO HAY llamada que
degradar. La diferencia importa en una sala ajena, donde el modo de
fallo caro no es quedarse sin internet (el DNS falla en milisegundos)
sino una red que acepta el paquete y no lo entrega: ahi una sola
llamada cuesta 87 s y las doce, 35 minutos. Ya paso, y esta medido.

**Parchea los doce y DESPUES verifica.** Verificar vulnerabilidad por
vulnerabilidad paga una espera de recarga de Flask por cada una. Al
aplicar los doce y esperar una sola vez, esa espera se paga una vez en
lugar de doce.

Lo que NO se relaja: los parches pasan por las mismas guardas de
`apply_patch`, se limpia el estado entre fases (sin eso la medicion
miente, y esta medido: 1 de 12 sin limpiar, 0 de 12 limpiando), y la
regresion funcional se mide con el denominador honesto, o sea solo
sobre los flujos que YA funcionaban antes de parchear.

Uso:
    python -m lab.demo_ciclo                      # contra la tienda
    python -m lab.demo_ciclo --url http://127.0.0.1:5000
    python -m lab.demo_ciclo --sin-flujos         # mas rapido aun
"""
from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from lab import functional, snapshots

RAIZ = Path(__file__).resolve().parent.parent.parent   # contiene tienda_kirby

# Margen para que el auto-reloader de Flask relea el archivo parcheado.
# Se paga UNA vez por corrida, no una por parche.
ESPERA_RECARGA = 2.5


def _objetivo(url: str) -> str:
    return "kirby" if "8000" in url else "cms"


def _target_file(url: str) -> str:
    return ("../tienda_kirby/app.py" if "8000" in url else "cms/app.py")


def _nada(_msg: str) -> None:
    pass


def _salud(url: str) -> Dict[str, bool]:
    """{endpoint: ok}. Vacio si el objetivo no responde."""
    from attacks.cms_attacker import CMSAttacker

    try:
        h = CMSAttacker(url, fast=True).health_check()
    except Exception:                                   # noqa: BLE001
        return {}
    return {k: bool(v.get("ok"))
            for k, v in (h.get("endpoints") or {}).items()}


def correr(url: str = "http://127.0.0.1:8000",
           log: Optional[Callable[[str], None]] = None,
           con_flujos: bool = True,
           fast: bool = True) -> Dict[str, Any]:
    """Corre el lazo entero y devuelve el informe. Nunca llama a la API.

    `fast=True` desactiva la segunda ola (mutaciones de evasion y el
    refuerzo blind por latencia). Eso NO relaja ningun criterio de
    exito: son peticiones extra que buscan lo mismo por otro camino, y
    en la demostracion cuestan segundos que no compran nada visible.
    """
    from ai_patcher.llm_analyzer import LLMSecurityAnalyzer
    from attacks.cms_attacker import CMSAttacker
    from lab import target_policy

    say = log or _nada
    url = target_policy.normalize(url).rstrip("/")
    objetivo = _objetivo(url)
    tfile = _target_file(url)
    ruta = snapshots.resolve_target_path(objetivo)

    inf: Dict[str, Any] = {
        "url": url, "objetivo": objetivo, "archivo": str(ruta),
        "sin_red": True, "tiempos": {}, "errores": [],
    }
    t_total = time.time()

    # ---- 0. estado limpio antes de medir nada -------------------------
    functional.reset_datos(url)

    flujos_antes: List[functional.FlowResult] = []
    if con_flujos:
        t = time.time()
        flujos_antes = functional.run_flows(url)
        inf["tiempos"]["flujos_antes"] = round(time.time() - t, 2)
        say(f"flujos legitimos antes del parche: "
            f"{sum(1 for f in flujos_antes if f.ok)}/{len(flujos_antes)}")

    salud_antes = _salud(url)

    # ---- 1. atacar ----------------------------------------------------
    t = time.time()
    atacante = CMSAttacker(url, target_file=tfile, fast=fast)
    resultados = atacante.run_all_attacks()
    aciertos = [r for r in resultados if r.success]
    inf["tiempos"]["ataque"] = round(time.time() - t, 2)
    inf["antes"] = {
        "total": len(resultados),
        "hits": len(aciertos),
        "postura": round(atacante.security_posture_score(), 1),
        "detalle": [{"key": r.key, "nombre": r.attack_type,
                     "severidad": r.severity, "hit": r.success}
                    for r in resultados],
    }
    say(f"ataque: {len(aciertos)}/{len(resultados)} aciertos "
        f"en {inf['tiempos']['ataque']} s")

    if not aciertos:
        inf["ok"] = False
        inf["errores"].append("ningun ataque acerto: el objetivo no esta "
                              "en estado vulnerable")
        inf["tiempos"]["total"] = round(time.time() - t_total, 2)
        return inf

    # ---- 2. dossiers del catalogo (sin red) ---------------------------
    t = time.time()
    analizador = LLMSecurityAnalyzer(api_key="")   # "" = sin clave, a proposito
    dossiers = []
    for r in aciertos:
        try:
            dossiers.append(analizador.analyze_vulnerability(r))
        except Exception as e:                      # noqa: BLE001
            inf["errores"].append(f"dossier {r.key}: {e}")
    inf["tiempos"]["dossiers"] = round(time.time() - t, 2)
    fuentes = {d.source for d in dossiers}
    inf["dossiers"] = {"n": len(dossiers), "fuentes": sorted(fuentes)}
    say(f"dossiers: {len(dossiers)} desde {sorted(fuentes)} "
        f"en {inf['tiempos']['dossiers']} s")

    # ---- 3. parchear los doce -----------------------------------------
    t = time.time()
    aplicados, fallidos, por_fuente = 0, [], {}
    for d in dossiers:
        try:
            ok, fuente = analizador.apply_patch_con_catalogo(
                str(ruta), d, project_root=str(RAIZ))
        except Exception as e:                      # noqa: BLE001
            ok, fuente = False, f"error: {e}"
        if ok:
            aplicados += 1
            por_fuente[fuente] = por_fuente.get(fuente, 0) + 1
        else:
            fallidos.append(getattr(d, "key", "") or d.vulnerability_name)
    inf["tiempos"]["parches"] = round(time.time() - t, 2)
    inf["parches"] = {"aplicados": aplicados, "fallidos": fallidos,
                      "por_fuente": por_fuente}
    say(f"parches: {aplicados} aplicados, {len(fallidos)} fallidos "
        f"en {inf['tiempos']['parches']} s")

    # ---- 4. una sola espera de recarga, y limpiar ---------------------
    time.sleep(ESPERA_RECARGA)
    functional.reset_datos(url)

    # ---- 5. re-atacar los doce ----------------------------------------
    t = time.time()
    atacante2 = CMSAttacker(url, target_file=tfile, fast=fast)
    resultados2 = atacante2.run_all_attacks()
    abiertas = [r for r in resultados2 if r.success]
    inf["tiempos"]["verificacion"] = round(time.time() - t, 2)

    # Sobre los que ACERTARON antes: es el denominador honesto. Un vector
    # que nunca acerto no se puede "cerrar".
    previos = {r.key for r in aciertos}
    siguen = sorted(r.key for r in abiertas if r.key in previos)
    inf["despues"] = {
        "total": len(resultados2),
        "abiertas": len(abiertas),
        "cerradas": len(previos) - len(siguen),
        "de": len(previos),
        "siguen_abiertas": siguen,
        "postura": round(atacante2.security_posture_score(), 1),
    }
    say(f"re-ataque: {inf['despues']['cerradas']}/{len(previos)} cerradas "
        f"en {inf['tiempos']['verificacion']} s")

    # ---- 6. que no se haya roto nada ----------------------------------
    salud_despues = _salud(url)
    rotos = sorted(e for e, ok in salud_antes.items()
                   if ok and not salud_despues.get(e, False))
    inf["endpoints"] = {
        "antes": sum(1 for v in salud_antes.values() if v),
        "despues": sum(1 for v in salud_despues.values() if v),
        "total": len(salud_antes),
        "rotos": rotos,
    }

    if con_flujos:
        functional.reset_datos(url)
        t = time.time()
        flujos_despues = functional.run_flows(url)
        inf["tiempos"]["flujos_despues"] = round(time.time() - t, 2)
        inf["flujos"] = functional.resumen(flujos_antes, flujos_despues)
        inf["flujos"].pop("detalle", None)         # no cabe en pantalla
        say(f"flujos legitimos tras el parche: "
            f"{inf['flujos']['conservados']}/{inf['flujos']['ok_antes']} "
            f"conservados")

    inf["tiempos"]["total"] = round(time.time() - t_total, 2)
    inf["ok"] = (not siguen and not rotos
                 and not inf.get("flujos", {}).get("regresiones"))

    # Los objetos vivos, para que el tablero deje cargadas las pestanas de
    # Ataques, Analisis IA y Parches en vez de obligar a repetir el
    # trabajo pestana por pestana delante del jurado. Van con guion bajo
    # porque son objetos, no parte del informe que se imprime o exporta.
    inf["_resultados"] = resultados
    inf["_dossiers"] = dossiers
    inf["_resultados_despues"] = resultados2
    return inf


def _cli() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", default="http://127.0.0.1:8000")
    ap.add_argument("--sin-flujos", action="store_true")
    ap.add_argument("--completo", action="store_true",
                    help="segunda ola de evasion y blind (mas lento)")
    a = ap.parse_args()

    print(f"  ciclo de demostracion contra {a.url} (sin red)\n")
    inf = correr(a.url, log=lambda m: print(f"  {m}"),
                 con_flujos=not a.sin_flujos, fast=not a.completo)

    print()
    if inf.get("errores"):
        for e in inf["errores"]:
            print(f"  ! {e}")
    t = inf["tiempos"]
    print(f"  {'fase':<18}{'segundos':>9}")
    for k in ("flujos_antes", "ataque", "dossiers", "parches",
              "verificacion", "flujos_despues", "total"):
        if k in t:
            print(f"  {k:<18}{t[k]:>9.2f}")
    d = inf.get("despues", {})
    print(f"\n  vulnerabilidades  {inf['antes']['hits']} abiertas -> "
          f"{d.get('abiertas', '?')} abiertas")
    print(f"  cerradas          {d.get('cerradas', '?')}/{d.get('de', '?')}")
    e = inf.get("endpoints", {})
    print(f"  endpoints         {e.get('despues', '?')}/{e.get('total', '?')}"
          f"{'  rotos: ' + str(e['rotos']) if e.get('rotos') else ''}")
    if "flujos" in inf:
        f = inf["flujos"]
        print(f"  flujos legitimos  {f['conservados']}/{f['ok_antes']} "
              f"conservados"
              f"{'  regresiones: ' + str(f['regresiones']) if f['regresiones'] else ''}")
    print(f"\n  {'LISTO' if inf['ok'] else 'REVISAR'}: "
          f"{'el ciclo cerro todo sin romper nada' if inf['ok'] else 'ver arriba'}")
    print("  para repetirlo, pulsa Reiniciar laboratorio en el tablero")
    return 0 if inf["ok"] else 1


if __name__ == "__main__":
    sys.exit(_cli())
