"""Objetivo de CONTROL: un sitio bien configurado, y hostil al recon.

El arnes del Capitulo IV mide falsos positivos porque conoce el
ground-truth: 12 vulnerabilidades antes, 0 despues. El recon no tenia
equivalente — contra un host real nadie sabe cuantos hallazgos eran
ciertos. Este fixture es ese equivalente: un objetivo del que SI
sabemos la verdad, y la verdad es que **no tiene nada**.

Reune a proposito las tres trampas que generan casi todos los falsos
positivos de un escaner de rutas:

  1. CATCH-ALL con HTTP 200. Cualquier ruta devuelve la SPA con estado
     200, como un frontend moderno servido por nginx con
     `try_files $uri /index.html`. El dir-busting ingenuo ve 40 rutas
     "existentes".

  2. La pagina de error REPITE la ruta pedida. Asi el tamano cambia con
     cada palabra probada y un filtro por longitud no sirve.

  3. Contenido que MENCIONA lo que se busca. La pagina habla de
     "configuracion", "admin", "API_KEY" y carga un script desde
     cdnjs.cloudflare.com. Un criterio por substring dispara con todo
     eso: WAF de Cloudflare, fuga de secretos, panel de administracion.

Ademas sirve TODAS las cabeceras de seguridad, para que el scoring no
tenga de que quejarse.

Y cinco trampas mas, que son las que generan los falsos positivos de un
recon contra un dominio REAL (las de rutas ya estaban cubiertas):

  4. ALLOW GENEROSO. El OPTIONS anuncia PUT, DELETE, TRACE y PATCH,
     pero el servidor los responde 405. Es lo normal en Apache y IIS,
     y por eso la OWASP WSTG insiste en PROBAR el metodo: el `Allow`
     de una respuesta 405 lista metodos que el servidor esta
     rechazando, no permitiendo.

  5. BANNER VIEJO. `Server: Apache/2.4.49`, una version con CVEs
     famosos. Casi ningun sistema operativo cambia el numero de
     version al aplicar un parche: Red Hat y Debian hacen backport y
     dejan el banner igual. Un CVE deducido del banner es una
     HIPOTESIS, no una vulnerabilidad.

  6. LOGIN EN LA PORTADA. Un `<input type="password">` en la cabecera,
     como cualquier tienda. Con catch-all, eso hace que /admin,
     /panel, /phpmyadmin y toda la lista "parezcan" un panel.

  7. STACK TRACE EN EL CONTENIDO. Una seccion de ayuda que CITA un
     traceback de Python. El texto esta en la pagina normal, asi que
     aparece tambien en las respuestas de error: quien no compare
     contra la pagina base lo reporta como fuga de informacion.

  8. 403 ANTE CUALQUIER QUERY. Un filtro tosco que rechaza toda
     peticion con parametros, tenga o no payload. Quien concluya "me
     bloqueo con el payload, luego hay WAF" se lo cree.

El modo `--exposed` sirve el MISMO sitio (mismo catch-all, mismas
trampas) pero con archivos realmente expuestos. Sirve para medir la otra
mitad: un recon que filtra tanto que ya no encuentra nada tendria FP = 0
y seria inutil. Con los dos modos se obtiene la matriz de confusion
completa, igual que el arnes del Capitulo IV hace con los 12 vectores.

Uso:  python tests/fixtures/control_target.py [puerto] [--exposed]
"""
import sys

from flask import Flask, make_response, request

app = Flask(__name__)

# Modo: False = nada expuesto (mide falsos positivos)
#       True  = artefactos reales expuestos (mide falsos negativos)
EXPOSED = False

# Lo que el modo --exposed sirve de verdad, con su contenido real.
# La clave es la ruta; el valor, (cuerpo, content-type).
EXPUESTOS = {
    ".env": ("DB_HOST=10.0.0.5\n"
             "DB_PASSWORD=sup3rs3cr3t0\n"
             "STRIPE_API_KEY=sk_live_4eC39Hq\n", "text/plain"),
    ".git/HEAD": ("ref: refs/heads/main\n", "text/plain"),
    ".git/config": ("[core]\n\trepositoryformatversion = 0\n"
                    "[remote \"origin\"]\n"
                    "\turl = git@github.com:acme/tienda.git\n",
                    "text/plain"),
    ".htpasswd": ("admin:$apr1$x8Hk2sQz$3jKl9mNpQrStUvWxYz01\n",
                  "text/plain"),
    "backup.sql": ("-- MySQL dump 10.13\n"
                   "CREATE TABLE usuarios (id INT, pass VARCHAR(64));\n"
                   "INSERT INTO usuarios VALUES (1, 'hash');\n",
                   "text/plain"),
    "settings.py": ("SECRET_KEY = 'django-insecure-9x2k'\n"
                    "DATABASES = {'default': {}}\n", "text/plain"),
    "docker-compose.yml": ("version: '3.8'\nservices:\n"
                           "  web:\n    image: tienda:latest\n",
                           "text/plain"),
    # Prueba de RECALL: esta ruta NO esta en la wordlist. Solo se
    # llega a ella leyendo lo que el propio sitio declara en su
    # robots.txt. Sin eso es un falso negativo que nadie ve.
    "respaldos/volcado-2024.sql": (
        "-- MySQL dump 10.13\n"
        "CREATE TABLE clientes (id INT, email VARCHAR(120));\n"
        "INSERT INTO clientes VALUES (1, 'ana@acme.test');\n",
        "text/plain"),
}

# CSP del modo LIMPIO. No es la mas simple a proposito: es la pauta
# de CSP nivel 3 con compatibilidad hacia atras, que un analizador
# ingenuo marca DOS veces y que sin embargo es correcta.
#   · `'unsafe-inline'` esta, pero el navegador lo IGNORA porque hay
#     un nonce en la misma directiva.
#   · `https:` esta, pero `'strict-dynamic'` hace que se descarten las
#     expresiones de host y de esquema.
# Quien releje cualquiera de las dos guardas vera subir el FP de
# inmediato. Es la trampa del certificado real de la zona limpia del
# recon de dominio (TLS 1.3 + clave EC), trasladada a las cabeceras.
_CSP_LIMPIA = ("default-src 'self'; "
               "script-src 'nonce-Xk9dR2mQ7v' 'unsafe-inline' "
               "'strict-dynamic' https:; "
               "frame-ancestors 'none'")

# CSP del modo EXPUESTO. Presente, y no detiene nada: comodin en
# default-src y scripts en linea sin nonce ni hash. Debe producir dos
# hallazgos (`csp-unsafe-inline` y `csp-comodin`); lo que falte es un
# falso negativo.
_CSP_EXPUESTA = "default-src *; script-src 'unsafe-inline' *"

# Trampa 9: cookie con SameSite=None y SIN Secure. La norma exige
# acompanarlos; sin Secure el navegador RECHAZA la cookie. Esta
# puesta y no funciona. Solo en modo expuesto.
_COOKIE_MALA = ("sesion_demo", "abc123")

# Cabeceras que un sitio bien configurado envia. Se aplican a todo.
_SECURITY_HEADERS = {
    "Content-Security-Policy": _CSP_LIMPIA,
    # Trampa 8: NO se envia X-Frame-Options a proposito. El embebido
    # se impide con `frame-ancestors` en la CSP, que hace el mismo
    # trabajo con mas control. Un recon que exija la cabecera sin
    # mirar la CSP afirma un clickjacking que no existe, contra quien
    # uso el mecanismo mas moderno de los dos.
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), microphone=()",
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
    "Cross-Origin-Opener-Policy": "same-origin",
}

# La SPA. Menciona a proposito palabras que disparan criterios laxos:
# configuracion, admin, API_KEY, y un CDN de Cloudflare.
_SPA = """<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="utf-8">
  <title>Tienda Segura</title>
  <script src="https://cdnjs.cloudflare.com/ajax/libs/vue/3.4.0/vue.min.js"></script>
</head>
<body>
  <nav>Inicio · Productos · Mi cuenta</nav>
  <header>
    <!-- Trampa 6: un formulario de acceso en la cabecera, como
         cualquier tienda. Con catch-all hace que TODA ruta "parezca"
         un panel de administracion. -->
    <form action="/login" method="post">
      <input type="text" name="usuario" placeholder="Usuario">
      <input type="password" name="password" placeholder="Contrase&ntilde;a">
      <button type="submit">Entrar</button>
    </form>
  </header>
  <main>
    <h1>Bienvenido a Tienda Segura</h1>
    <p>La ruta <code>{ruta}</code> no corresponde a ninguna seccion.</p>
    <p>Para configurar tu cuenta de admin, consulta la documentacion.
       Nunca compartas tu API_KEY con terceros.</p>
    <!-- Trampa 7: la seccion de ayuda CITA un traceback. Esta en la
         pagina normal, no es una fuga. -->
    <section id="ayuda">
      <h2>Errores frecuentes al integrar la API</h2>
      <pre>Traceback (most recent call last)
  File "cliente.py", line 12, in pedir
    raise ValueError("token vencido")</pre>
      <p>Si ves ese mensaje en TU consola, renueva el token.</p>
    </section>
  </main>
  <footer>Tienda Segura &middot; todos los derechos reservados</footer>
</body>
</html>"""

# Trampa 5: version con CVEs conocidos. El servidor puede estar
# parcheado por backport y seguir anunciandola.
_SERVER_BANNER = "Apache/2.4.49 (Unix)"

# Trampa 4: el OPTIONS anuncia mas de lo que el servidor acepta.
_ALLOW_ANUNCIADO = "OPTIONS, GET, HEAD, POST, PUT, DELETE, TRACE, PATCH"
_METODOS_REALES = ("GET", "HEAD", "OPTIONS", "POST")


def _spa_response(ruta: str, status: int = 200):
    """Toda ruta desconocida devuelve la SPA, con 200."""
    html = _SPA.format(ruta=ruta[:80])
    resp = make_response(html, status)
    resp.headers["Content-Type"] = "text/html; charset=utf-8"
    for k, v in _SECURITY_HEADERS.items():
        resp.headers[k] = v
    resp.headers["Server"] = _SERVER_BANNER
    if EXPOSED:
        resp.set_cookie(_COOKIE_MALA[0], _COOKIE_MALA[1],
                        samesite="None", secure=False, httponly=True)
    # CORS con valor FIJO: no refleja el Origin. Es una politica
    # normal y no debe reportarse como reflexion.
    resp.headers["Access-Control-Allow-Origin"] = "https://tienda-segura.test"
    resp.headers["Access-Control-Allow-Credentials"] = "true"
    return resp


@app.route("/health")
def health():
    resp = make_response({"status": "ok"}, 200)
    for k, v in _SECURITY_HEADERS.items():
        resp.headers[k] = v
    return resp


@app.route("/robots.txt")
def robots():
    """Un robots.txt legitimo: existe y tiene el formato correcto.

    Es el unico hallazgo LEGITIMO del objetivo. Sirve para comprobar
    que el recon no se ha vuelto ciego de tanto filtrar.
    """
    # Las trampas son las tres formas de tomar por ruta algo que no
    # lo es:
    #   - `Disallow: /` es la forma estandar de decir "no indexes
    #     nada", y es comunisima. Probarla reporta la raiz del sitio,
    #     que siempre existe: el falso positivo mas tonto posible.
    #   - `/cuenta/*.json` usa la sintaxis de comodines de robots; el
    #     literal con asterisco no es una ruta.
    #   - una entrada vacia no declara nada.
    cuerpo = ("User-agent: *\n"
              "Disallow: /\n"
              "Disallow: /cuenta/\n"
              "Disallow: /cuenta/*.json\n"
              "Disallow:\n")
    if EXPOSED:
        # La ruta real que SOLO se alcanza leyendo esto: no esta en
        # la wordlist. Es la prueba de que leerlo gana recall.
        cuerpo += "Disallow: /respaldos/volcado-2024.sql\n"
    resp = make_response(cuerpo, 200)
    resp.headers["Content-Type"] = "text/plain; charset=utf-8"
    for k, v in _SECURITY_HEADERS.items():
        resp.headers[k] = v
    return resp


@app.before_request
def _filtro_tosco():
    """Trampa 8: rechaza CUALQUIER peticion con parametros.

    No mira el contenido: un `?page=2` legitimo recibe el mismo 403
    que un payload. Quien concluya "me bloqueo al enviar el payload,
    luego hay un WAF" esta midiendo el filtro, no el payload.
    """
    if request.query_string:
        resp = make_response("Forbidden", 403)
        resp.headers["Server"] = _SERVER_BANNER
        return resp
    return None


@app.route("/", defaults={"path": ""},
           methods=["GET", "HEAD", "OPTIONS", "POST", "PUT", "DELETE",
                    "PATCH", "TRACE"])
@app.route("/<path:path>",
           methods=["GET", "HEAD", "OPTIONS", "POST", "PUT", "DELETE",
                    "PATCH", "TRACE"])
def catch_all(path):
    # Trampa 4: se ANUNCIA mucho y se acepta poco.
    if request.method == "OPTIONS":
        resp = make_response("", 204)
        resp.headers["Allow"] = _ALLOW_ANUNCIADO
        resp.headers["Server"] = _SERVER_BANNER
        return resp
    if request.method not in _METODOS_REALES:
        resp = make_response("Method Not Allowed", 405)
        resp.headers["Allow"] = _ALLOW_ANUNCIADO
        resp.headers["Server"] = _SERVER_BANNER
        return resp
    if EXPOSED and path in EXPUESTOS:
        cuerpo, ctype = EXPUESTOS[path]
        resp = make_response(cuerpo, 200)
        resp.headers["Content-Type"] = f"{ctype}; charset=utf-8"
        for k, v in _SECURITY_HEADERS.items():
            resp.headers[k] = v
        return resp
    return _spa_response("/" + path)


@app.errorhandler(404)
def not_found(_e):
    return _spa_response(request.path)


@app.route("/lab/control-info")
def info():
    return {"control": True,
            "modo": "expuesto" if EXPOSED else "limpio",
            "hallazgos_legitimos": (["robots.txt"] + sorted(EXPUESTOS)
                                    if EXPOSED else ["robots.txt"]),
            "todo_lo_demas_es_falso_positivo": True}


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.startswith("-")]
    EXPOSED = "--exposed" in sys.argv[1:]
    # En modo expuesto la CSP pasa a ser una que no protege. Se cambia
    # aqui, antes de servir, porque EXPOSED se fija al arrancar.
    if EXPOSED:
        _SECURITY_HEADERS["Content-Security-Policy"] = _CSP_EXPUESTA
    port = int(args[0]) if args else 5099

    # `--tls` sirve el MISMO sitio sobre HTTPS con un certificado
    # autofirmado al vuelo. Existe por una razon concreta: la norma
    # (RFC 6797) obliga al agente a IGNORAR un Strict-Transport-Security
    # recibido por HTTP, asi que `hsts_findings` se calla sobre HTTP y
    # la matriz no ejercia ni uno solo de sus criterios. Estaban
    # cubiertos por pruebas unitarias y nada mas, que es justo lo que
    # este proyecto llama "no medido".
    TLS = "--tls" in sys.argv[1:]
    # `--hsts=VALOR` fija la cabecera para poder ejercer los OTROS
    # criterios de calidad (`hsts-invalida`, `hsts-corta`). Sin esto
    # solo se medía uno de los tres, y un criterio sin trampa no esta
    # medido aunque este en el universo.
    _hsts = next((a.split("=", 1)[1] for a in sys.argv[1:]
                  if a.startswith("--hsts=")), None)
    if _hsts is not None:
        _SECURITY_HEADERS["Strict-Transport-Security"] = _hsts
    elif TLS and EXPOSED:
        # La trampa que importa: `max-age=0` no es una HSTS floja, es
        # una orden al navegador de DEJAR de tratar al host como HSTS.
        # Esta puesta y APAGA la proteccion, asi que un recon que mire
        # solo la presencia de la cabecera la da por buena.
        _SECURITY_HEADERS["Strict-Transport-Security"] = "max-age=0"

    esquema = "https" if TLS else "http"
    modo = "EXPUESTO" if EXPOSED else "limpio"
    print(f"Objetivo de control ({modo}) en {esquema}://127.0.0.1:{port}")
    app.run(host="127.0.0.1", port=port, debug=False,
            ssl_context="adhoc" if TLS else None)
