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

import random
import string
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Sequence

from attacks import perimetro, verify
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
                    progress=None,
                    baseline: Optional[Callable[[], object]] = None
                    ) -> Dict[str, int]:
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
        # Con `baseline` se descarta ademas que el marcador sea
        # CONTENIDO del sitio (ver verify_leak_with_baseline).
        v = verify_leak_with_baseline(
            fetch_url, url, leak_detector, str(lk.get("type") or ""),
            baseline=baseline, reps=reps)
        lk["verdict"] = v.to_dict()
        veredictos.append(v)
        _say(f"  {v.status}: fuga {lk.get('type')}")

    return verify.summarize(veredictos)


def reportable(items: List[Dict], require_verdict: bool = True) -> List[Dict]:
    """Los que superaron la corroboracion.

    `require_verdict=True` (por defecto) significa que un hallazgo SIN
    veredicto NO se reporta. Antes se reportaba, y ese "por defecto
    optimista" era la via por la que entraba al informe todo lo que no
    se habia llegado a comprobar. Un hallazgo es una afirmacion: sin
    prueba, no sale.
    """
    out = []
    for i in items:
        v = i.get("verdict")
        if not v:
            if not require_verdict:
                out.append(i)
            continue
        if v.get("reportable"):
            out.append(i)
    return out


# ===============================================================
# Corroboracion del RESTO del informe
# ===============================================================
# Hasta aqui se corroboraban las exposiciones y las fugas. Todo lo
# demas —cabeceras ausentes, metodos peligrosos, WAF, CORS, CVEs por
# banner— se afirmaba a partir de UNA observacion, y ahi estaban los
# falsos positivos que aparecen contra un dominio real.
#
# Medido contra el objetivo de control, que no tiene NADA:
# 7 hallazgos, los 7 falsos. Uno por familia:
#
#   · CVE deducido del banner. Casi ningun sistema cambia el numero de
#     version al parchear: Red Hat y Debian hacen backport y el banner
#     sigue diciendo 2.4.49. Un CVE asi es una HIPOTESIS.
#   · Metodo peligroso leido del `Allow`. El `Allow` de una respuesta
#     405 lista lo que el servidor esta RECHAZANDO. La OWASP WSTG lo
#     dice claro: hay que probar el metodo.
#   · Fuga de informacion que estaba en el contenido del sitio (una
#     pagina de ayuda que CITA un traceback).
#   · "Posible WAF" deducido de un 403 que el servidor da a cualquier
#     peticion con parametros, lleve payload o no.
#
# Todas se cierran igual: con el control negativo que corresponde a
# cada afirmacion.

_STATUS_BLOQUEO = (403, 406, 419, 429)
# Verbo que ningun servidor implementa. Si lo "acepta", acepta
# cualquier cosa y el Allow no significa nada.
_VERBO_INVENTADO = "ZZTOP"


def _status(resp) -> int:
    try:
        return int(getattr(resp, "status_code", 0))
    except (TypeError, ValueError):
        return 0


def _headers_of(resp) -> Dict[str, str]:
    try:
        return {str(k).lower(): str(v)
                for k, v in (getattr(resp, "headers", {}) or {}).items()}
    except Exception:
        return {}


def _token(n: int = 12) -> str:
    alfabeto = string.ascii_uppercase + string.digits
    return "RCN" + "".join(random.choice(alfabeto) for _ in range(n))


@dataclass
class ReconProbes:
    """Acceso a la red que necesita la corroboracion del informe.

    Se inyecta para que la decision se pruebe sin red, igual que en el
    resto del proyecto. Lo que falte deja ese tipo de hallazgo como
    INCONCLUSIVE — nunca reportado por omision.
    """

    fetch_root: Optional[Callable[[], object]] = None
    fetch_url: Optional[Callable[[str], object]] = None
    fetch_path: Optional[Callable[[str], object]] = None
    send_method: Optional[Callable[..., object]] = None
    fetch_origin: Optional[Callable[[str], object]] = None
    # Cuerpo que el servidor devuelve para algo que NO existe. Es el
    # control de los criterios que miran contenido.
    not_found_body: str = ""
    # Esquema del objetivo. HSTS solo se evalua sobre HTTPS: la norma
    # dice que el agente ignora la cabecera recibida por HTTP, asi que
    # afirmar algo de ella seria hablar de lo que el navegador
    # descarto. Campo nuevo al final, por compatibilidad.
    scheme: str = "https"
    # Devuelve {url: respuesta} de las rutas MUESTRA del sitio, para
    # que una ausencia de cabecera se corrobore sobre varias rutas y no
    # solo sobre la raiz. Sin esto, `header-missing` se comporta como
    # antes: mide la raiz, que es justo donde una plataforma
    # administrada SI inyecta las cabeceras.
    fetch_matriz: Optional[Callable[[], Dict[str, object]]] = None
    # Pide UNA url con sesion limpia (sin tarro). Es lo que permite
    # corroborar una cookie de sesion: el servidor solo manda
    # `Set-Cookie` cuando el cliente no la trae ya, asi que reusar la
    # sesion hacia que el sondeo no viera la cookie en ninguna
    # repeticion -- 0 intentos, INCONCLUSIVE, hallazgo perdido.
    fetch_limpio: Optional[Callable[[str], object]] = None


# ---------------------------------------------------------------
# Metodos HTTP
# ---------------------------------------------------------------
def verify_method(send: Callable[..., object], metodo: str,
                  reps: int = 3) -> verify.Verdict:
    """Comprueba que el metodo se acepta DE VERDAD.

    Control: un verbo inventado. Si el servidor tambien lo "acepta",
    no esta discriminando metodos y el hallazgo no vale.
    """
    def probe(m):
        r = send(m)
        if r is None:
            return None
        return _status(r) < 400

    return verify.corroborate(probe, metodo, control=_VERBO_INVENTADO,
                              reps=reps)


def verify_trace(send: Callable[..., object],
                 reps: int = 3) -> verify.Verdict:
    """TRACE solo cuenta si DEVUELVE lo que se le manda.

    Un 200 a TRACE no prueba nada; lo que prueba el eco (y lo que lo
    hace explotable) es ver la cabecera propia reflejada en el cuerpo.
    Control: la misma cabecera por GET, que no debe aparecer.
    """
    marca = _token()

    def probe(metodo):
        r = send(metodo, {"X-Recon-Echo": marca})
        if r is None:
            return None
        if _status(r) >= 400:
            return False
        return marca in (getattr(r, "text", "") or "")

    return verify.corroborate(probe, "TRACE", control="GET", reps=reps)


# ---------------------------------------------------------------
# Cabeceras de seguridad ausentes
# ---------------------------------------------------------------
def _confianza_de(resp) -> perimetro.Confianza:
    return perimetro.clasificar_respuesta(
        _status(resp), getattr(resp, "headers", {}) or {},
        getattr(resp, "text", "") or "")


def _es_documento(resp) -> bool:
    """Solo los documentos HTML entran en la auditoria de cabeceras.

    Un `/api/algo` que devuelve JSON no lleva X-Frame-Options y no tiene
    por que llevarlo: meterlo en la muestra inventa una inconsistencia
    donde no hay ninguna.
    """
    ctype = _headers_of(resp).get("content-type", "").lower()
    return "html" in ctype or not ctype


def respuestas_auditables(fetch_root: Optional[Callable[[], object]],
                          fetch_matriz=None) -> List[object]:
    """Las respuestas de las que SI se pueden afirmar cabeceras.

    Filtra tres cosas, y cada filtro evito un falso positivo medido:

      · lo que no es 200 (una redireccion o un 403 son la pagina de
        otro);
      · lo que el borde contesto por el servidor -- reto anti-bot,
        bloqueo, limite de tasa --, que es de donde salia el trio
        "sin CSP, sin HSTS, sin X-Frame-Options" de una sentada;
      · lo que no es un documento HTML.
    """
    crudas: List[object] = []
    if fetch_root:
        r = fetch_root()
        if r is not None:
            crudas.append(r)
    if fetch_matriz:
        try:
            crudas.extend(v for v in (fetch_matriz() or {}).values()
                          if v is not None)
        except Exception:
            pass
    return [r for r in crudas
            if _status(r) == 200 and _confianza_de(r).auditable
            and _es_documento(r)]


def _url_de(resp, i: int) -> str:
    return str(getattr(resp, "url", "") or f"muestra-{i}")


def verify_header_absence(fetch_root: Callable[[], object],
                          cabecera: str,
                          reps: int = 3,
                          fetch_matriz=None) -> verify.Verdict:
    """Corrobora que una cabecera de seguridad NO esta.

    Tres condiciones antes de afirmarlo:

      · La respuesta tiene que ser la PAGINA REAL (200) y no la de un
        borde. Auditar las cabeceras de un 403 de WAF, de un reto
        anti-bot o de una redireccion es describir la pagina de otro;
        de ahi salen tres hallazgos falsos de golpe (sin CSP, sin
        HSTS, sin X-Frame-Options).
      · La ausencia tiene que darse en TODAS las rutas auditadas, no
        solo en la raiz. Una plataforma administrada inyecta cabeceras
        segun la ruta, asi que afirmar la ausencia desde una sola
        muestra es generalizar desde una muestra de uno. Cuando varia
        por ruta no es una ausencia: es `header-inconsistente`, que es
        otro hallazgo.
      · Control: el criterio se aplica a una cabecera que la respuesta
        SI trae. Si tambien la da por ausente, no esta leyendo
        cabeceras.
    """
    r0 = fetch_root() if fetch_root else None
    if r0 is None:
        return verify.judge(0, 0, 0, 0)
    conf = _confianza_de(r0)
    if not conf.auditable:
        v = verify.judge(0, 0, 0, 0)
        v.reasons.append(
            f"no se audito: {conf.motivo or conf.estado}"
            + (f" [{conf.proveedor}]" if conf.proveedor else ""))
        return v
    if _status(r0) != 200:
        return verify.judge(0, 0, 0, 0)
    presentes = sorted(_headers_of(r0))
    if not presentes:
        return verify.judge(0, 0, 0, 0)

    def probe(nombre):
        rs = respuestas_auditables(fetch_root, fetch_matriz)
        if not rs:
            return None
        return all(nombre.lower() not in _headers_of(r) for r in rs)

    return verify.corroborate(probe, cabecera, control=presentes[0],
                              reps=reps)


def verify_header_inconsistency(fetch_root: Callable[[], object],
                                cabecera: str,
                                reps: int = 3,
                                fetch_matriz=None) -> verify.Verdict:
    """Corrobora que una cabecera esta en unas rutas y no en otras.

    Es el hallazgo que faltaba. La revision externa encontro la
    discrepancia al evaluar una ruta secundaria: la cabecera se
    inyectaba tras el enrutamiento, asi que estaba en la portada y no
    en esa ruta. Llamar a eso "ausente" es falso; callarlo tambien,
    porque la proteccion no cubre el sitio entero.

    Hacen falta dos rutas auditables como minimo -- con una no hay
    inconsistencia posible, y el veredicto queda INCONCLUSIVE en vez de
    afirmar nada.

    El control es el CRITERIO: se le pasa una cabecera que esta en
    TODAS las muestras y se exige que no la marque. Si tambien la marca,
    esta midiendo otra cosa.
    """
    rs = respuestas_auditables(fetch_root, fetch_matriz)
    if len(rs) < 2:
        v = verify.judge(0, 0, 0, 0)
        v.reasons.append(
            "hace falta mas de una ruta auditable para poder hablar de "
            "inconsistencia")
        return v

    def probe(nombre):
        muestras = respuestas_auditables(fetch_root, fetch_matriz)
        if len(muestras) < 2:
            return None
        matriz = {_url_de(r, i): _headers_of(r)
                  for i, r in enumerate(muestras)}
        estado, _ev = perimetro.consistencia_cabecera(matriz, nombre)
        return estado == perimetro.INCONSISTENTE

    comunes = set(_headers_of(rs[0]))
    for r in rs[1:]:
        comunes &= set(_headers_of(r))
    comunes.discard(cabecera.lower())
    if comunes:
        return verify.corroborate(probe, cabecera,
                                  control=sorted(comunes)[0], reps=reps)
    hits = att = err = 0
    for _ in range(max(1, reps)):
        got = probe(cabecera)
        if got is None:
            err += 1
            continue
        att += 1
        hits += bool(got)
    return verify.judge(hits, att, 0, 0, errors=err)


# Marca que le dice al sondeo "lee la cabecera VIVA". No puede ser un
# valor de cabecera plausible, porque `corroborate` pasa cadenas y hay
# que distinguir el caso vivo del control.
_VIVO = "\x00__cabecera-viva__"


def verify_header_quality(fetch_root: Callable[[], object],
                          cabecera: str, kind: str,
                          scheme: str = "https",
                          reps: int = 3) -> verify.Verdict:
    """Corrobora un hallazgo de CALIDAD de una cabecera presente.

    El control negativo aqui no es otra peticion: el criterio es puro,
    asi que lo que se controla es EL CRITERIO. Se le da una cabecera
    que se sabe bien configurada y se exige que NO dispare. Si tambien
    dispara con la buena, el criterio no mide lo que afirma medir y el
    hallazgo cae, por mas que se reproduzca.

    Es la misma regla que ya se aplica en todo el modulo -- el control
    se evalua antes que la reproducibilidad -- pero llevada a un
    criterio que se resuelve sin red.

    Se exige ademas que la respuesta sea la PAGINA REAL (200): las
    cabeceras de un 403 de WAF o de una redireccion son las de otra
    pagina, y de ahi ya salieron tres hallazgos falsos una vez.
    """
    from attacks import headers as headers_mod

    if cabecera == "content-security-policy":
        def criterio(v):
            return headers_mod.csp_findings(v)
        control = headers_mod.CSP_CONTROL
    elif cabecera == "strict-transport-security":
        def criterio(v):
            return headers_mod.hsts_findings(v, scheme)
        control = headers_mod.HSTS_CONTROL
    else:
        return verify.judge(0, 0, 0, 0)

    def probe(valor):
        if valor == _VIVO:
            r = fetch_root()
            # El valor de una cabecera lo pone quien contesta. Si
            # contesto el borde con un reto o un bloqueo, la cabecera
            # que se leeria es la del borde: no se puede juzgar su
            # calidad como si fuera del sitio.
            if (r is None or _status(r) != 200
                    or not _confianza_de(r).auditable):
                return None
            valor = _headers_of(r).get(cabecera, "")
            if not valor:
                return False          # ya no esta: el hallazgo no se sostiene
        return kind in {h["kind"] for h in criterio(valor)}

    return verify.corroborate(probe, _VIVO, control=control, reps=reps)


def respuestas_con_cookies(fetch_root: Optional[Callable[[], object]],
                           fetch_matriz=None) -> List[object]:
    """Respuestas en las que se puede buscar una cookie DEL SITIO.

    Mas permisiva que `respuestas_auditables` a proposito, y la
    diferencia esta razonada: una cookie de sesion insegura emitida en
    un 302 de login es un hallazgo real, y exigir 200 y HTML la
    descartaria. Lo unico que se exige es que la respuesta no sea del
    BORDE -- un reto anti-bot o un bloqueo--, porque las cookies que
    pone un filtro (`__cf_bm`, `incap_ses`) no son del sitio.
    """
    crudas: List[object] = []
    if fetch_root:
        r = fetch_root()
        if r is not None:
            crudas.append(r)
    if fetch_matriz:
        try:
            crudas.extend(v for v in (fetch_matriz() or {}).values()
                          if v is not None)
        except Exception:
            pass
    return [r for r in crudas
            if _confianza_de(r).estado not in (
                perimetro.RETO, perimetro.BLOQUEADA, perimetro.LIMITADA)]


def _buscar_cookie(nombre: str, fetch_root=None, fetch_matriz=None,
                   fetch_limpio=None, url_origen: str = ""):
    """La cookie `nombre`, buscada donde de verdad se puede encontrar.

    Dos pasos, en este orden, y cada uno cierra un agujero medido:

      1. **Sesion LIMPIA contra la ruta que la emitio.** Una cookie de
         sesion se manda UNA vez: si el cliente ya la trae, el servidor
         no repite el `Set-Cookie`, asi que reusar la sesion del recon
         hacia que la respuesta no la trajera nunca. El sondeo devolvia
         None en las tres repeticiones, el veredicto salia INCONCLUSIVE
         y el hallazgo se perdia -- con el motivo "no se pudo lanzar
         ninguna peticion de prueba", que encima enganaba: peticiones
         hubo, lo que no hubo fue cookie que mirar.
      2. **La raiz y las rutas muestra**, como respaldo. Cubre las
         cookies que no son de sesion y el caso en que no se supiera de
         que ruta vino.
    """
    if fetch_limpio and url_origen:
        r = fetch_limpio(url_origen)
        if r is not None:
            c = _cookie_en([r], nombre)
            if c is not None:
                return c
    return _cookie_en(respuestas_con_cookies(fetch_root, fetch_matriz),
                      nombre)


def _cookie_en(respuestas: Sequence[object], nombre: str):
    """La cookie `nombre` en la primera respuesta que la emita, o None.

    Buscar solo en la raiz era un falso negativo SILENCIOSO: una cookie
    de sesion se emite en el acceso, no en la portada, asi que el
    sondeo no la encontraba, devolvia None y el veredicto quedaba
    INCONCLUSIVE -- que no es reportable. El hallazgo se detectaba y
    desaparecia. Es el agujero de MTA-STS otra vez, esta vez en las
    cookies.
    """
    for r in respuestas:
        for c in getattr(r, "cookies", []) or []:
            if c.name == nombre:
                return c
    return None


def verify_cookie_flag(fetch_root: Callable[[], object], nombre: str,
                       flag: str, reps: int = 3,
                       fetch_matriz=None, fetch_limpio=None,
                       url_origen: str = "") -> verify.Verdict:
    """Corrobora que una cookie se emite sin ese atributo.

    Sin control negativo util: o el atributo esta en el Set-Cookie o no
    esta. Se mide reproducibilidad y el veredicto lo hace constar.

    Se busca en la raiz Y en las rutas muestra: la cookie de sesion de
    cualquier framework (`ci_session`, `laravel_session`, `PHPSESSID`)
    nace en el acceso.
    """
    def probe(_):
        c = _buscar_cookie(nombre, fetch_root, fetch_matriz,
                           fetch_limpio, url_origen)
        if c is None:
            return None
        if flag == "secure":
            return not c.secure
        rest = {str(k).lower() for k in (getattr(c, "_rest", {}) or {})}
        return flag.lower() not in rest

    hits, att, err = 0, 0, 0
    for _ in range(max(1, reps)):
        got = probe(nombre)
        if got is None:
            err += 1
            continue
        att += 1
        hits += bool(got)
    return verify.judge(hits, att, 0, 0, errors=err)


def verify_cookie_samesite(fetch_root: Callable[[], object], nombre: str,
                           reps: int = 3,
                           fetch_matriz=None, fetch_limpio=None,
                           url_origen: str = "") -> verify.Verdict:
    """Corrobora que una cookie sale con SameSite=None y sin Secure.

    El control es el CRITERIO, como en las cabeceras: se le pasa una
    cookie que se sabe bien puesta (`None` CON `Secure`) y se exige
    que no dispare. Si tambien dispara con esa, esta marcando el
    valor `None` en vez de la combinacion invalida, que es otra cosa.
    """
    from attacks import headers as headers_mod

    def probe(valor):
        if valor != _VIVO:
            # Control: la combinacion correcta, resuelta sin red.
            return bool(headers_mod.cookie_findings(nombre, "None", True))
        c = _buscar_cookie(nombre, fetch_root, fetch_matriz,
                           fetch_limpio, url_origen)
        if c is None:
            return None
        rest = {str(k).lower(): v
                for k, v in (getattr(c, "_rest", {}) or {}).items()}
        ss = rest.get("samesite") or ""
        return bool(headers_mod.cookie_findings(
            nombre, str(ss), bool(c.secure)))

    return verify.corroborate(probe, _VIVO, control="control", reps=reps)


def verify_csp_report_only(fetch_root: Callable[[], object], kind: str,
                           reps: int = 3) -> verify.Verdict:
    """Corrobora que la CSP viaja SOLO en modo informe.

    Necesita rama propia porque el criterio mira DOS cabeceras a la
    vez, y `verify_header_quality` pasa una sola. Enrutarlo por ahi lo
    dejaria sin veredicto, y lo no corroborado no entra al informe:
    seria el mismo falso negativo silencioso que ya dieron MTA-STS y
    TLS-RPT al colgarse de una comprobacion que medía otra cosa.

    El control es la pauta BIEN hecha -- politica que obliga Y politica
    en pruebas a la vez --, que es exactamente a quien no se puede
    marcar.
    """
    from attacks import headers as headers_mod

    def probe(valor):
        if valor != _VIVO:
            enforce, ro = headers_mod.CSP_RO_CONTROL
            return kind in {h["kind"] for h in
                            headers_mod.csp_report_only_findings(enforce, ro)}
        r = fetch_root()
        if r is None or _status(r) != 200:
            return None
        H = _headers_of(r)
        return kind in {h["kind"] for h in headers_mod.csp_report_only_findings(
            H.get("content-security-policy", ""),
            H.get("content-security-policy-report-only", ""))}

    return verify.corroborate(probe, _VIVO, control="control", reps=reps)


def verify_cookie_prefix(fetch_root: Callable[[], object], nombre: str,
                         kind: str, reps: int = 3,
                         fetch_matriz=None, fetch_limpio=None,
                         url_origen: str = "") -> verify.Verdict:
    """Corrobora un prefijo `__Host-`/`__Secure-` incumplido.

    Control: una cookie con el prefijo BIEN acompanado. Si el criterio
    tambien dispara con esa, esta marcando el nombre y no las
    condiciones, que es justo lo que no debe hacer.
    """
    from attacks import headers as headers_mod

    def probe(valor):
        if valor != _VIVO:
            return bool(headers_mod.cookie_prefix_findings(
                *headers_mod.COOKIE_PREFIJO_CONTROL))
        c = _buscar_cookie(nombre, fetch_root, fetch_matriz,
                           fetch_limpio, url_origen)
        if c is None:
            return None
        return kind in {h["kind"] for h in
                        headers_mod.cookie_prefix_findings(
                            c.name, bool(c.secure),
                            bool(getattr(c, "domain_specified", False)),
                            getattr(c, "path", "/") or "/")}

    return verify.corroborate(probe, _VIVO, control="control", reps=reps)


def verify_sourcemap(fetch_path: Callable[[str], object], ruta: str,
                     reps: int = 3) -> verify.Verdict:
    """Corrobora que un `.js.map` sirve de verdad un mapa de fuentes.

    El control es una ruta `.js.map` ALEATORIA del mismo host: si el
    cuerpo de algo que no existe tambien pasa la firma del mapa, el
    servidor devuelve ese contenido para todo y el hallazgo no dice
    nada del archivo. Es la misma regla que la ruta aleatoria de
    `verify_exposure`.
    """
    from attacks import discovery

    def probe(p):
        r = fetch_path(p)
        if r is None:
            return None
        if _status(r) != 200:
            return False
        ok, _ = discovery.sourcemap_confirma(_body_of(r))
        return ok

    aleatoria = "/" + "".join(
        random.choice(string.ascii_lowercase) for _ in range(14)) + ".js.map"
    return verify.corroborate(probe, ruta, control=aleatoria, reps=reps)


def verify_sourcemap_incrustado(fetch_path: Callable[[str], object],
                                ruta: str, reps: int = 3) -> verify.Verdict:
    """Corrobora que un bundle lleva el mapa dentro, en un `data:` URI.

    Aqui no hay segunda peticion que hacer: la exposicion esta en el
    javascript que ya se sirve. El control es el CRITERIO -- un cuerpo
    de javascript sin `sourceMappingURL` -- y se exige que no dispare.
    """
    from attacks import discovery

    def probe(p):
        if p != _VIVO:
            _, incrustados = discovery.sourcemaps_referenciados(
                "console.log('sin mapa');\n", "http://x/a.js", "http://x")
            return bool(incrustados)
        r = fetch_path(ruta)
        if r is None:
            return None
        if _status(r) != 200:
            return False
        _, incrustados = discovery.sourcemaps_referenciados(
            _body_of(r), "http://x" + ruta, "http://x")
        return bool(incrustados)

    return verify.corroborate(probe, _VIVO, control="control", reps=reps)


def verify_subrecurso(fetch_root: Callable[[], object], kind: str,
                      recurso: str, url_base: str,
                      reps: int = 3) -> verify.Verdict:
    """Corrobora un hallazgo de integridad de subrecursos.

    No hay segunda peticion que inventar: la afirmacion es sobre lo que
    la pagina DECLARA, asi que se vuelve a pedir la pagina y se vuelve
    a aplicar el criterio. Eso da la reproducibilidad.

    El control es el CRITERIO contra un cuerpo que NO debe dispararlo
    -- una pagina cuyos unicos recursos son del propio origen y con SRI
    valido -- y se exige que calle. Si disparara, el criterio estaria
    marcando cualquier cosa y el hallazgo no diria nada de esta pagina.
    Es la forma de `verify_sourcemap_incrustado`.
    """
    from attacks import subrecursos

    _LIMPIO = (
        '<script src="/propio.js"></script>'
        '<link rel="stylesheet" href="/estilo.css">')

    def probe(p):
        if p != _VIVO:
            halla = subrecursos.sri_findings(
                _LIMPIO, url_base, "text/html")
            return any(h["kind"] == kind for h in halla)
        r = fetch_root()
        if r is None:
            return None
        ct = ""
        try:
            ct = (r.headers or {}).get("Content-Type", "")
        except Exception:                        # noqa: BLE001
            ct = ""
        halla = subrecursos.sri_findings(_body_of(r), url_base, ct)
        return any(h["kind"] == kind and recurso in h.get("evidence", "")
                   for h in halla)

    return verify.corroborate(probe, _VIVO, control="control", reps=reps)


# ---------------------------------------------------------------
# Fugas de informacion
# ---------------------------------------------------------------
def verify_leak_with_baseline(fetch_url: Callable[[str], object], url: str,
                              detector: Callable[[str], str], tipo: str,
                              baseline: Optional[Callable[[], object]] = None,
                              reps: int = 3) -> verify.Verdict:
    """Corrobora una fuga y descarta que sea CONTENIDO del sitio.

    Control: la pagina normal. Una seccion de ayuda que cita un
    traceback hace que el mismo patron aparezca en toda respuesta; si
    el marcador ya esta en la pagina base, la peticion no provoco
    nada. (Si la pagina base de verdad filtra, eso se reporta por su
    cuenta como hallazgo propio, asi que no se pierde nada.)
    """
    def probe(u):
        r = fetch_url(u)
        if r is None:
            return None
        return detector(getattr(r, "text", "") or "") == tipo

    def control():
        if baseline is None:
            return None
        r = baseline()
        if r is None:
            return None
        return detector(getattr(r, "text", "") or "") == tipo

    p_hits = p_att = err = 0
    for _ in range(max(1, reps)):
        got = probe(url)
        if got is None:
            err += 1
            continue
        p_att += 1
        p_hits += bool(got)

    c_hits = c_att = 0
    for _ in range(max(1, reps)):
        got = control()
        if got is None:
            break
        c_att += 1
        c_hits += bool(got)

    return verify.judge(p_hits, p_att, c_hits, c_att, errors=err)


# ---------------------------------------------------------------
# WAF y CORS
# ---------------------------------------------------------------
def verify_block(fetch_url: Callable[[str], object], url_payload: str,
                 url_benigna: str, reps: int = 3) -> verify.Verdict:
    """Corrobora que el bloqueo es POR EL PAYLOAD.

    Control: la misma URL con un valor inofensivo. Si tambien la
    bloquea, el filtro rechaza cualquier peticion con parametros y no
    se ha detectado nada sobre el payload.
    """
    def probe(u):
        r = fetch_url(u)
        if r is None:
            return None
        return _status(r) in _STATUS_BLOQUEO

    return verify.corroborate(probe, url_payload, control=url_benigna,
                              reps=reps)


def _mismo_host(acao: str, origin: str) -> bool:
    from urllib.parse import urlparse
    try:
        a = urlparse((acao or "").strip()).hostname
        o = urlparse((origin or "").strip()).hostname
    except ValueError:
        return False
    return bool(a and o and a.lower() == o.lower())


def verify_cors_reflection(fetch_origin: Callable[[str], object],
                           reps: int = 3) -> verify.Verdict:
    """Corrobora que el servidor refleja CUALQUIER Origin.

    Cada repeticion usa un origen ALEATORIO distinto: reflejar uno
    puede ser una lista blanca que coincide; reflejar tres inventados
    seguidos, no. Control: comprobar si el ACAO devuelto coincide con
    un origen que NUNCA se envio — si coincide, la comparacion esta
    rota.
    """
    def _origen():
        return ("https://" + "".join(random.choice(string.ascii_lowercase)
                                     for _ in range(12)) + ".example.net")

    p_hits = p_att = err = 0
    c_hits = c_att = 0
    for _ in range(max(1, reps)):
        enviado = _origen()
        jamas = _origen()
        r = fetch_origin(enviado)
        if r is None:
            err += 1
            continue
        acao = _headers_of(r).get("access-control-allow-origin", "")
        p_att += 1
        p_hits += bool(_mismo_host(acao, enviado))
        c_att += 1
        c_hits += bool(_mismo_host(acao, jamas))
    return verify.judge(p_hits, p_att, c_hits, c_att, errors=err)


def verify_cors_wildcard(fetch_origin: Callable[[str], object],
                         reps: int = 3) -> verify.Verdict:
    """Corrobora el wildcard '*' junto con credentials.

    Es un hecho de cabeceras: no hay control negativo posible, solo
    reproducibilidad. El veredicto deja constancia de que la prueba
    fue parcial.
    """
    def probe():
        r = fetch_origin("https://evil.example.com")
        if r is None:
            return None
        H = _headers_of(r)
        return (H.get("access-control-allow-origin", "").strip() == "*"
                and H.get("access-control-allow-credentials", ""
                          ).strip().lower() == "true")

    hits, att, err = 0, 0, 0
    for _ in range(max(1, reps)):
        got = probe()
        if got is None:
            err += 1
            continue
        att += 1
        hits += bool(got)
    return verify.judge(hits, att, 0, 0, errors=err)


# ---------------------------------------------------------------
# Paneles y banner
# ---------------------------------------------------------------
def verify_panel(fetch_path: Callable[[str], object], ruta: str,
                 not_found_body: str, reps: int = 3) -> verify.Verdict:
    """Corrobora que una ruta sirve un panel de acceso.

    Control: la pagina de "no encontrado" del propio servidor. Si esa
    tambien parece un panel —basta un formulario de login en la
    cabecera del sitio, que es lo normal en una tienda— entonces
    cualquier ruta lo pareceria.
    """
    from attacks.discovery import looks_like_admin_panel

    def probe(valor):
        if valor == "__control__":
            return (looks_like_admin_panel(not_found_body)
                    if not_found_body else None)
        r = fetch_path(valor)
        if r is None:
            return None
        return looks_like_admin_panel(getattr(r, "text", "") or "")

    return verify.corroborate(probe, ruta, control="__control__", reps=reps)


def verify_banner(fetch_root: Callable[[], object], banner: str,
                  reps: int = 2) -> verify.Verdict:
    """Corrobora que el banner es ESTABLE.

    No prueba la vulnerabilidad: desde fuera no se puede, porque el
    backport deja el numero de version viejo. Solo asegura que la
    inferencia descansa en un dato que se repite.
    """
    def probe(esperado):
        r = fetch_root()
        if r is None:
            return None
        return _headers_of(r).get("server", "") == esperado

    hits, att, err = 0, 0, 0
    for _ in range(max(1, reps)):
        got = probe(banner)
        if got is None:
            err += 1
            continue
        att += 1
        hits += bool(got)
    return verify.judge(hits, att, 0, 0, errors=err)


# ---------------------------------------------------------------
# Despachador
# ---------------------------------------------------------------
def verify_checks(checks: Sequence[Dict], probes: ReconProbes,
                  reps: int = 3, progress=None) -> Dict[str, int]:
    """Corrobora cada afirmacion del informe segun su tipo.

    Muta cada entrada anadiendo `verdict`. Un tipo sin procedimiento
    de corroboracion queda INCONCLUSIVE, que NO es reportable: antes
    que inventar una prueba, se deja constancia de que no se probo.
    """
    def _say(msg):
        if progress:
            try:
                progress(msg)
            except Exception:
                pass

    veredictos: List[verify.Verdict] = []
    for c in checks:
        kind = c.get("kind", "")
        datos = c.get("probe") or {}
        v = verify.judge(0, 0, 0, 0)

        if kind == "header-missing" and probes.fetch_root:
            v = verify_header_absence(probes.fetch_root,
                                      str(datos.get("header", "")), reps,
                                      fetch_matriz=probes.fetch_matriz)
        elif kind == "header-inconsistente" and probes.fetch_root:
            v = verify_header_inconsistency(
                probes.fetch_root, str(datos.get("header", "")), reps,
                fetch_matriz=probes.fetch_matriz)
        elif kind in ("csp-solo-informe", "csp-informe-sin-destino") \
                and probes.fetch_root:
            # Antes del `csp-` generico: este criterio mira dos
            # cabeceras y la rama generica solo sabe pasar una.
            v = verify_csp_report_only(probes.fetch_root, kind, reps)
        elif kind.startswith(("csp-", "hsts-")) and probes.fetch_root:
            v = verify_header_quality(probes.fetch_root,
                                      str(datos.get("header", "")),
                                      kind, probes.scheme, reps)
        elif kind.startswith("cookie-prefijo") and probes.fetch_root:
            v = verify_cookie_prefix(
                probes.fetch_root, str(datos.get("cookie", "")), kind,
                reps, fetch_matriz=probes.fetch_matriz,
                fetch_limpio=probes.fetch_limpio,
                url_origen=str(datos.get("url_origen", "")))
        elif kind in ("sri-ausente", "sri-invalida",
                      "subrecurso-http") and probes.fetch_root:
            v = verify_subrecurso(probes.fetch_root, kind,
                                  str(datos.get("recurso", "")),
                                  str(datos.get("url_base", "")), reps)
        elif kind == "sourcemap-expuesto" and probes.fetch_path:
            v = verify_sourcemap(probes.fetch_path,
                                 str(datos.get("path", "")), reps)
        elif kind == "sourcemap-incrustado" and probes.fetch_path:
            v = verify_sourcemap_incrustado(probes.fetch_path,
                                            str(datos.get("path", "")), reps)
        elif kind == "method" and probes.send_method:
            metodo = str(datos.get("method", ""))
            v = (verify_trace(probes.send_method, reps) if metodo == "TRACE"
                 else verify_method(probes.send_method, metodo, reps))
        elif kind == "leak" and probes.fetch_url:
            v = verify_leak_with_baseline(
                probes.fetch_url, str(datos.get("url", "")),
                datos.get("detector"), str(datos.get("type", "")),
                baseline=probes.fetch_root, reps=reps)
        elif kind == "waf-block" and probes.fetch_url:
            v = verify_block(probes.fetch_url,
                             str(datos.get("url", "")),
                             str(datos.get("control_url", "")), reps)
        elif kind == "cors" and probes.fetch_origin:
            v = verify_cors_reflection(probes.fetch_origin, reps)
        elif kind == "cors-wildcard" and probes.fetch_origin:
            v = verify_cors_wildcard(probes.fetch_origin, reps)
        elif kind == "panel" and probes.fetch_path:
            v = verify_panel(probes.fetch_path, str(datos.get("path", "")),
                             probes.not_found_body, reps)
        elif kind == "cookie-samesite-none" and probes.fetch_root:
            v = verify_cookie_samesite(
                probes.fetch_root, str(datos.get("cookie", "")), reps,
                fetch_matriz=probes.fetch_matriz,
                fetch_limpio=probes.fetch_limpio,
                url_origen=str(datos.get("url_origen", "")))
        elif kind == "cookie" and probes.fetch_root:
            v = verify_cookie_flag(
                probes.fetch_root, str(datos.get("cookie", "")),
                str(datos.get("flag", "")), reps,
                fetch_matriz=probes.fetch_matriz,
                fetch_limpio=probes.fetch_limpio,
                url_origen=str(datos.get("url_origen", "")))
        elif kind == "banner" and probes.fetch_root:
            v = verify_banner(probes.fetch_root,
                              str(datos.get("banner", "")), reps)

        c["verdict"] = v.to_dict()
        veredictos.append(v)
        _say(f"  {v.status}: {c.get('title', kind)}")

    return verify.summarize(veredictos)
