"""Corroboracion de los hallazgos del recon.

El fuzzer ya corrobora los suyos (`attacks/verify.py`): relanza el
payload N veces y manda ademas un control benigno. El recon no lo hacia,
asi que sus afirmaciones mas fuertes —"EXPOSICION CRITICA: /web.config"—
descansaban en una sola peticion.

Una sola peticion no basta para ponerlo en un informe que alguien va a
pagar. Hacen falta las dos mismas senales:

  1. REPRODUCIBILIDAD. El archivo tiene que seguir ahi. Un 200 que no se
     repite es un balanceador respondiendo raro, no una exposicion.

  2. CONTROL NEGATIVO. Aqui el control es una RUTA ALEATORIA: se pide
     algo que no puede existir y se le aplica EL MISMO criterio. Si el
     cuerpo de una ruta inventada tambien pasa la firma de `.env`, el
     servidor devuelve ese contenido para todo y el hallazgo es falso.
     Es la version por rutas del mismo principio.

Ademas se guarda EVIDENCIA: el fragmento real del cuerpo que hizo cumplir
la firma. Un informe que dice "tienes web.config expuesto" sin ensenar
las dos lineas que lo prueban no se sostiene frente a un cliente que
responde "eso no es cierto".

El modulo no habla HTTP: recibe un `fetch`. Igual que el resto, la
logica se prueba sin red.
"""
from __future__ import annotations

from typing import Callable, Dict, List, Optional

from attacks import verify
from attacks.discovery import _random_path, content_confirms, signature_for

# Cuanto cuerpo se guarda como evidencia. Suficiente para reconocer el
# artefacto, corto para no arrastrar secretos completos al informe ni a
# la base de datos del lab.
EVIDENCE_CHARS = 220


def _body_of(resp) -> str:
    return (getattr(resp, "text", "") or "") if resp is not None else ""


def evidence_for(path: str, body: str, chars: int = EVIDENCE_CHARS) -> str:
    """Fragmento del cuerpo que demuestra el hallazgo.

    Se ancla en la coincidencia de la firma, no en el principio del
    archivo: en un `web.config` la parte interesante puede estar a mitad
    del documento, y cortar los primeros caracteres mostraria solo la
    cabecera XML.
    """
    sig = signature_for(path)
    texto = body or ""
    if not texto:
        return ""
    if sig is not None:
        m = sig.pattern.search(texto)
        if m:
            ini = max(0, m.start() - 40)
            return texto[ini:ini + chars].strip()
    return texto[:chars].strip()


def verify_exposure(fetch: Callable[[str], Optional[object]],
                    path: str, reps: int = 3) -> verify.Verdict:
    """Corrobora que una ruta esta REALMENTE expuesta.

    `fetch(ruta)` devuelve la respuesta o None.

    El control es una ruta aleatoria distinta en cada intento: si el
    criterio del artefacto se cumple tambien ahi, no esta midiendo el
    archivo — esta midiendo algo que el servidor devuelve siempre.
    """
    def probe(ruta_pedida):
        resp = fetch(ruta_pedida)
        if resp is None:
            return None
        if int(getattr(resp, "status_code", 0)) != 200:
            return False
        # Se aplica SIEMPRE la firma del artefacto reclamado, tambien al
        # control: la pregunta es "este cuerpo parece un <path>?".
        confirmado, _ = content_confirms(path, _body_of(resp))
        return confirmado

    # Un control nuevo por repeticion evitaria que una ruta aleatoria
    # desafortunada (cacheada, por ejemplo) decidiera el veredicto. Como
    # `corroborate` usa un control fijo, se genera uno aqui y se acepta
    # ese compromiso: basta con que no exista.
    return verify.corroborate(probe, path, control=_random_path(),
                              reps=reps)


def verify_leak(fetch_url: Callable[[str], Optional[object]],
                url: str, detector: Callable[[str], str],
                reps: int = 3) -> verify.Verdict:
    """Corrobora una fuga de informacion (stack trace, ruta, secreto).

    Aqui NO hay control negativo util: la fuga se provoca pidiendo una
    URL concreta, y no existe un "valor benigno de la misma forma". Se
    mide solo reproducibilidad, y el veredicto lo deja constar — mejor
    decir que la prueba fue parcial que fingir que fue completa.
    """
    def probe(u):
        resp = fetch_url(u)
        if resp is None:
            return None
        return bool(detector(_body_of(resp)))

    hits = att = errores = 0
    for _ in range(max(1, reps)):
        got = probe(url)
        if got is None:
            errores += 1
            continue
        att += 1
        if got:
            hits += 1
    return verify.judge(hits, att, 0, 0, errors=errores)


def verify_findings(fetch: Callable[[str], Optional[object]],
                    fetch_url: Callable[[str], Optional[object]],
                    sensitive: List[Dict],
                    leaks: List[Dict],
                    leak_detector: Callable[[str], str],
                    reps: int = 3,
                    progress=None) -> Dict[str, int]:
    """Corrobora exposiciones y fugas, anotando el veredicto en cada una.

    Muta las entradas de `sensitive` y `leaks` anadiendo `verdict` y,
    cuando procede, `evidence`. Devuelve el resumen por estado.
    """
    def _say(msg):
        if progress:
            try:
                progress(msg)
            except Exception:
                pass

    veredictos: List[verify.Verdict] = []

    for item in sensitive:
        raw = (item.get("path") or "").lstrip("/")
        if not raw:
            continue
        v = verify_exposure(fetch, raw, reps=reps)
        item["verdict"] = v.to_dict()
        if v.reportable:
            resp = fetch(raw)
            item["evidence"] = evidence_for(raw, _body_of(resp))
        veredictos.append(v)
        _say(f"  {v.status}: /{raw}")

    for lk in leaks:
        url = lk.get("url") or ""
        if not url:
            continue
        v = verify_leak(fetch_url, url, leak_detector, reps=reps)
        lk["verdict"] = v.to_dict()
        veredictos.append(v)
        _say(f"  {v.status}: fuga {lk.get('type')}")

    return verify.summarize(veredictos)


def reportable(items: List[Dict]) -> List[Dict]:
    """Los que superaron la verificacion (o no se verificaron)."""
    return [i for i in items
            if not i.get("verdict") or i["verdict"].get("reportable")]
