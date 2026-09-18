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
}

# Cabeceras que un sitio bien configurado envia. Se aplican a todo.
_SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'",
    "X-Frame-Options": "DENY",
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
  <main>
    <h1>Bienvenido a Tienda Segura</h1>
    <p>La ruta <code>{ruta}</code> no corresponde a ninguna seccion.</p>
    <p>Para configurar tu cuenta de admin, consulta la documentacion.
       Nunca compartas tu API_KEY con terceros.</p>
  </main>
  <footer>Tienda Segura &middot; todos los derechos reservados</footer>
</body>
</html>"""


def _spa_response(ruta: str, status: int = 200):
    """Toda ruta desconocida devuelve la SPA, con 200."""
    html = _SPA.format(ruta=ruta[:80])
    resp = make_response(html, status)
    resp.headers["Content-Type"] = "text/html; charset=utf-8"
    for k, v in _SECURITY_HEADERS.items():
        resp.headers[k] = v
    # Sin cabecera Server delatora ni X-Powered-By.
    resp.headers["Server"] = "nginx"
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
    resp = make_response("User-agent: *\nDisallow: /cuenta/\n", 200)
    resp.headers["Content-Type"] = "text/plain; charset=utf-8"
    for k, v in _SECURITY_HEADERS.items():
        resp.headers[k] = v
    return resp


@app.route("/", defaults={"path": ""})
@app.route("/<path:path>")
def catch_all(path):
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
    port = int(args[0]) if args else 5099
    modo = "EXPUESTO" if EXPOSED else "limpio"
    print(f"Objetivo de control ({modo}) en http://127.0.0.1:{port}")
    app.run(host="127.0.0.1", port=port, debug=False)
