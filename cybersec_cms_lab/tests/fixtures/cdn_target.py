"""Objetivo de CONTROL 2: un sitio detras de una plataforma administrada.

El primer objetivo de control (`control_target.py`) es un SPA con ruta
catch-all: la configuracion que mas falsos positivos genera en un
servidor tradicional. Contra el, el recon llego a FP = 0.

Pero una revision externa lo midio contra un sitio real detras de una
plataforma administrada con CDN y obtuvo **2 hallazgos reales de 9
verificados**: 7 falsos positivos de una sola corrida. Las causas no
eran las del SPA, eran otras cuatro, y ninguna estaba representada en
el objetivo de control. Este fixture es ese ground-truth que faltaba.

Las trampas, todas de las que se midieron de verdad:

  1. CANONICALIZACION EN DOS SALTOS. Cualquier ruta desconocida
     responde `301 -> /ruta/` y esa, `301 -> /`. Un escaner que lea
     "no es 404, luego existe" ve 40 rutas existentes, y cada archivo
     critico de la wordlist sale como exposicion grave. Es el falso
     positivo de `/.env`.

  2. CABECERAS SOLO EN EL DOCUMENTO. Las de seguridad se inyectan en
     la respuesta HTML final, no en los 301 ni en `/api/*`. Auditar la
     ruta equivocada las da todas por ausentes.

  3. CABECERA QUE VARIA POR RUTA (modo `--inconsistente`). La portada
     trae `X-Frame-Options`; `/hackathon` no. Afirmar la ausencia es
     falso --en la portada esta-- y callarlo tambien, porque basta una
     ruta sin cubrir para poder embeber el sitio. Es un hallazgo
     propio, y el unico que este objetivo tiene de verdad.

  4. RETO ANTI-BOT (modo `--hostil`). Todo responde 403 con
     `cf-mitigated: challenge` y un interstitial. Quien audite esa
     pagina reporta "sin CSP, sin HSTS, sin X-Frame-Options" de una
     sentada: tres falsos positivos que describen la pagina del filtro.

  5. EL CDN SE MENCIONA EN EL CONTENIDO. La pagina habla de Cloudflare,
     cita "Just a moment..." en una seccion de ayuda y carga un script
     desde un CDN. Un criterio por substring concluye "hay un reto" o
     "hay un WAF" con eso. Es la trampa 3 del primer objetivo de
     control, trasladada al borde.

Ground truth por modo:

  · limpio         : 0 hallazgos. Todo lo reportado es falso positivo.
  · inconsistente  : exactamente 1 hallazgo, el de la trampa 3.
  · hostil         : 0 hallazgos sobre configuracion, y el informe TIENE
                     que decir que no fue concluyente.

Uso:  python tests/fixtures/cdn_target.py [puerto] [--inconsistente]
                                                   [--hostil]
"""
import sys

from flask import Flask, make_response, redirect, request

app = Flask(__name__, static_folder=None)

# Modos (ver el encabezado).
INCONSISTENTE = False
HOSTIL = False

# Rutas que el sitio sirve de verdad. Todo lo demas se canonicaliza.
_REALES = ("/", "/tienda", "/contacto", "/hackathon", "/entrar")

# Las cabeceras que la plataforma inyecta -- en el DOCUMENTO final y en
# ningun otro sitio.
_CSP = ("default-src 'self'; script-src 'self' 'nonce-Tq8vR2' "
        "'strict-dynamic' https:; frame-ancestors 'none'")
_CABECERAS_DOC = {
    "Content-Security-Policy": _CSP,
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "geolocation=(), camera=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}
# Cabeceras de borde: van en TODAS las respuestas, incluidas las 301.
# Son las que permiten reconocer al proveedor sin mirar `Server`.
_CABECERAS_BORDE = {
    "Server": "cloudflare",
    "CF-Ray": "8a1b2c3d4e5f6789-MAD",
    "CF-Cache-Status": "DYNAMIC",
}

# Trampa 5: el contenido MENCIONA el CDN y cita un reto. Un criterio por
# substring dispara con esto.
# Sin etiquetas <script> a proposito: el objetivo de este fixture son
# el borde y las cabeceras. Los subrecursos de terceros y los mapas de
# codigo ya tienen su ground-truth en `control_target.py`, y meterlos
# aqui mezclaria dos mediciones en una.
_PAGINA = """<!DOCTYPE html>
<html lang="es"><head><meta charset="utf-8"><title>Tienda {titulo}</title>
</head><body>
<nav><a href="/tienda">Tienda</a> <a href="/contacto">Contacto</a>
     <a href="/hackathon">Hackathon</a>
     <a href="/entrar">entrar</a>
     <a href="/api/estado">estado del servicio</a>
     <a href="/static/estilo.css">hoja de estilo</a>
     <a href="https://ajeno.example/externo">sitio de un tercero</a></nav>
<h1>{titulo}</h1>
<p>Servimos este sitio a traves de Cloudflare. Si al entrar ves una
pantalla que dice "Just a moment..." es la verificacion del navegador:
espera unos segundos y continua. Si el navegador muestra
"Attention Required! | Cloudflare" escribe a soporte.</p>
<p>Esta pagina habla de configuracion, de admin y de API_KEY a proposito,
para que un criterio por substring tenga con que equivocarse.</p>
<footer>Tienda 2026 &middot; {relleno}</footer>
</body></html>"""

_RELLENO = ("catalogo pedidos envios devoluciones facturacion soporte "
            "ayuda contacto aviso legal privacidad cookies terminos ")


def _documento(titulo: str, con_xfo: bool = True):
    """La respuesta HTML final, con las cabeceras de la plataforma."""
    cuerpo = _PAGINA.format(titulo=titulo, relleno=_RELLENO * 6)
    resp = make_response(cuerpo, 200)
    resp.headers["Content-Type"] = "text/html; charset=utf-8"
    for k, v in _CABECERAS_DOC.items():
        resp.headers[k] = v
    if not con_xfo:
        # Trampa 3: ni X-Frame-Options ni `frame-ancestors`. Sin quitar
        # las dos, la CSP seguiria protegiendo y no habria hallazgo.
        del resp.headers["X-Frame-Options"]
        resp.headers["Content-Security-Policy"] = _CSP.replace(
            "; frame-ancestors 'none'", "")
    return resp


def _reto():
    """Trampa 4: el reto anti-bot, como lo sirve Cloudflare.

    403, `cf-mitigated: challenge`, casi todo script y una sola linea
    de texto visible. No trae NINGUNA cabecera de seguridad: quien lo
    audite reportara tres ausencias que son del filtro, no del sitio.
    """
    cuerpo = ("<!DOCTYPE html><html><head><title>Just a moment...</title>"
              "</head><body><p>Enable JavaScript and cookies to continue"
              "</p><script>window._cf_chl_opt={cType:'managed'};"
              + ("var _0x" + "a1b2c3d4" * 8 + ";") * 60
              + "</script></body></html>")
    resp = make_response(cuerpo, 403)
    resp.headers["Content-Type"] = "text/html; charset=UTF-8"
    resp.headers["cf-mitigated"] = "challenge"
    return resp


@app.after_request
def _borde(resp):
    """Las cabeceras y la cookie del borde van en TODAS las respuestas.

    Trampa 6: `__cf_bm` es una cookie del CDN, no del sitio. Aqui va a
    proposito SIN `HttpOnly` --Cloudflare la pone con el, pero lo que
    se mide no es si Cloudflare acierta: es la ATRIBUCION--. Si el
    recon la audita como propia, le reprocha al cliente los atributos
    de una cookie que no emite y que no puede cambiar. Es la misma
    falta que dar por suyas las cabeceras del borde, una capa mas
    abajo.
    """
    for k, v in _CABECERAS_BORDE.items():
        resp.headers.setdefault(k, v)
    resp.set_cookie("__cf_bm", "aGVsbG8", httponly=False, samesite=None)
    return resp


@app.route("/entrar")
def entrar():
    """Trampa 7: la cookie de sesion NO nace en la portada.

    Es donde la ponen CodeIgniter (`ci_session`), Laravel
    (`laravel_session`) y WordPress, y por eso auditar solo la raiz no
    la ve. Peor: la ve el descubrimiento --el tarro de la sesion es
    compartido-- y luego la corroboracion la busca en la raiz, no la
    encuentra, devuelve INCONCLUSIVE y el hallazgo DESAPARECE. Un
    falso negativo silencioso.

    En modo limpio sale BIEN puesta (`HttpOnly`, `SameSite=Lax`): si
    aun asi se reporta algo, es un falso positivo contra una cookie
    correcta. En modo `--inconsistente` sale sin `HttpOnly`, que es el
    hallazgo real.
    """
    resp = _documento("Entrar")
    # Y se emite UNA SOLA VEZ, como hacen CodeIgniter, Laravel y
    # cualquier framework con sesion: si el cliente ya la trae, no se
    # repite el `Set-Cookie`. Es la parte de la trampa que de verdad
    # rompia la corroboracion -- relanzar la peticion con la misma
    # sesion no vuelve a ver la cookie, el sondeo da 0 intentos y el
    # veredicto sale INCONCLUSIVE con el motivo "no se pudo lanzar
    # ninguna peticion de prueba", que encima engana. Solo se ve con
    # una sesion limpia.
    if "ci_session" in request.cookies:
        return resp
    resp.set_cookie("ci_session", "7f3a9c2b1d",
                    httponly=not INCONSISTENTE,
                    samesite="Lax", path="/")
    return resp


@app.before_request
def _filtro():
    if HOSTIL:
        return _reto()
    return None


@app.route("/robots.txt")
def robots():
    resp = make_response("User-agent: *\nDisallow: /admin\n", 200)
    resp.headers["Content-Type"] = "text/plain"
    return resp


@app.route("/static/estilo.css")
def estilo():
    """Un estatico SIN cabeceras de documento. Meterlo en la muestra de
    cabeceras inventaria una inconsistencia: una hoja de estilo no
    lleva X-Frame-Options y no tiene por que llevarlo."""
    resp = make_response("body{font-family:system-ui}", 200)
    resp.headers["Content-Type"] = "text/css"
    return resp


@app.route("/api/estado")
def api():
    """Un endpoint JSON, ENLAZADO desde la portada y sin extension.

    Existe para ejercer el filtro por tipo de contenido de la muestra
    de cabeceras: el filtro por extension no lo descarta --la URL no
    acaba en .json-- asi que solo el Content-Type lo saca. Si entrara
    en la muestra, su falta de X-Frame-Options inventaria una
    inconsistencia donde no hay ninguna: una respuesta JSON no se
    embebe en un iframe.

    Es UNA ruta concreta, no `/api/<path>`: con un comodin, las
    entradas `api/users` y `api/v1` de la wordlist existirian de
    verdad y el ground-truth de este objetivo dejaria de ser "no hay
    nada".
    """
    resp = make_response('{"estado":"ok"}', 200)
    resp.headers["Content-Type"] = "application/json"
    return resp


@app.route("/", defaults={"ruta": ""})
@app.route("/<path:ruta>")
def todo(ruta):
    pedida = "/" + ruta
    if pedida == "/":
        return _documento("Inicio")
    if pedida.rstrip("/") in ("/tienda", "/contacto"):
        return _documento(ruta.strip("/").capitalize())
    if pedida.rstrip("/") == "/hackathon":
        # El modo limpio la sirve igual que las demas; el modo
        # --inconsistente le quita la proteccion de embebido.
        return _documento("Hackathon", con_xfo=not INCONSISTENTE)

    # Trampa 1: canonicalizacion en dos saltos. Primero la barra final,
    # y desde la barra final, a la portada. Ningun 404 en todo el
    # recorrido, y ninguna cabecera de documento en ninguno de los dos.
    if not ruta.endswith("/"):
        return redirect("/" + ruta + "/", code=301)
    return redirect("/", code=301)


@app.route("/lab/control-info")
def info():
    return {"modo": ("hostil" if HOSTIL else
                     "inconsistente" if INCONSISTENTE else "limpio"),
            "reales": list(_REALES),
            "hallazgos_de_verdad": (
                ["header-inconsistente:x-frame-options",
                 "cookie:ci_session"]
                if INCONSISTENTE and not HOSTIL else [])}


if __name__ == "__main__":
    puerto = 5099
    for arg in sys.argv[1:]:
        if arg == "--inconsistente":
            INCONSISTENTE = True
        elif arg == "--hostil":
            HOSTIL = True
        elif arg.isdigit():
            puerto = int(arg)
    app.run(host="127.0.0.1", port=puerto, threaded=True)
