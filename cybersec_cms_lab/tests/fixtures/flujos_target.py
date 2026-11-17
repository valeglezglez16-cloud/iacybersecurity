"""Objetivo minimo y BIEN HECHO para medir la bateria de flujos.

`lab.functional` se corre contra los dos objetivos del laboratorio, pero
ahi todos los flujos pasan: una bateria que solo se ha visto en verde no
ha demostrado que sepa ponerse en rojo. Es la regla del arnes de
dominio —«un criterio sin trampa no esta medido»— aplicada a los
flujos.

Esta aplicacion implementa lo justo para que los quince flujos pasen, y
acepta un `modo` que rompe UNA funcion legitima cada vez, de la manera
en que la romperia un parche torpe. `test_functional_e2e.py` exige que
cada modo tumbe su flujo y solo ese.

No tiene ninguna vulnerabilidad a proposito ni forma parte de los
objetivos del catalogo: es instrumental de prueba, y solo escucha en
127.0.0.1 mientras dura la prueba.
"""
from __future__ import annotations

import html
import secrets
import threading
from contextlib import contextmanager

from flask import Flask, abort, jsonify, redirect, request, session
from werkzeug.serving import make_server

# modo -> flujos que DEBEN caer. El primero es el que vigila esa
# funcion; los demas son arrastre legitimo (si nadie puede entrar, caen
# todos los flujos de administracion) y se declaran para que la prueba
# exija el conjunto exacto, no «al menos uno».
_ADMIN = ("api-usuarios", "admin-edita", "admin-crea", "sube-descarga")
MODOS = {
    "sano": (),
    "login-abierto": ("login-rechaza", "login-apostrofo"),
    "login-cerrado": ("login-valido",) + _ADMIN,
    "apostrofo-500": ("login-apostrofo",),
    "busqueda-500": ("busqueda",),
    "comentarios-apagados": ("comentario", "comentario-signos"),
    "doble-escape": ("comentario-signos",),
    "ping-solo-rechaza": ("ping-ip",),
    "vista-previa-vacia": ("vista-previa", "vista-previa-nombre"),
    "saludo-roto": ("vista-previa-nombre",),
    "redirect-al-inicio": ("redireccion-interna",),
    "api-cerrada": ("api-usuarios",),
    "editor-prohibido": ("admin-edita",),
    "csrf-rechaza-todo": ("admin-crea",),
    "descarga-alterada": ("sube-descarga",),
}

_RELLENO = "<p>" + "Contenido de la pagina de inicio. " * 12 + "</p>"


def crear_app(modo: str = "sano") -> Flask:
    app = Flask(__name__)
    app.secret_key = secrets.token_hex(16)
    estado = {"comentarios": [], "paginas": {"home"}, "archivos": {}}
    token = secrets.token_hex(8)

    def _con_sesion() -> bool:
        return bool(session.get("user"))

    @app.get("/")
    def inicio():
        return f"<h1>Inicio</h1>{_RELLENO}"

    @app.post("/login")
    def login():
        usuario = request.form.get("username", "")
        clave = request.form.get("password", "")
        if modo == "apostrofo-500" and "'" in usuario:
            abort(500)
        valido = (usuario, clave) == ("admin", "admin123")
        if modo == "login-abierto":
            valido = bool(usuario)
        if modo == "login-cerrado":
            valido = False
        if valido:
            session["user"] = usuario
            return redirect("/admin")
        return "Credenciales invalidas", 401

    @app.get("/admin")
    def admin():
        if not _con_sesion():
            return redirect("/")
        return "<h1>Panel</h1>"

    @app.get("/search")
    def buscar():
        if modo == "busqueda-500" and "'" in request.args.get("q", ""):
            abort(500)
        return f"<p>Resultados para {html.escape(request.args.get('q', ''))}</p>"

    @app.post("/comment/<int:pid>")
    def comentar(pid):
        if modo == "comentarios-apagados":
            return redirect("/page/home")
        texto = html.escape(request.form.get("content", ""))
        if modo == "doble-escape":
            texto = html.escape(texto)
        estado["comentarios"].append(texto)
        return redirect("/page/home")

    @app.get("/page/<slug>")
    def pagina(slug):
        if slug not in estado["paginas"]:
            abort(404)
        cuerpo = "".join(f"<li>{c}</li>" for c in estado["comentarios"])
        return f"<h1>{html.escape(slug)}</h1><ul>{cuerpo}</ul>"

    @app.post("/tools/ping")
    def ping():
        if modo == "ping-solo-rechaza":
            return "<pre>IP invalida</pre>"
        return "<pre>3 paquetes enviados, 3 recibidos</pre>"

    @app.get("/preview")
    def vista_previa():
        plantilla = request.args.get("template", "Hola {{ name }}")
        nombre = request.args.get("name", "visitante")
        if modo == "vista-previa-vacia":
            return "<h2>Vista previa</h2><pre></pre>"
        seguro = html.escape(plantilla)
        if modo != "saludo-roto":
            seguro = seguro.replace("{{ name }}", html.escape(nombre))
        return f"<h2>Vista previa</h2><pre>{seguro}</pre>"

    @app.get("/redirect")
    def redirigir():
        destino = request.args.get("next", "/")
        if modo == "redirect-al-inicio" or not destino.startswith("/") \
                or destino.startswith("//"):
            return redirect("/")
        return redirect(destino)

    @app.get("/api/users")
    def usuarios():
        if not _con_sesion() or modo == "api-cerrada":
            abort(401)
        return jsonify(users=[{"id": 1, "username": "admin",
                               "role": "admin"}])

    @app.get("/admin/pages/edit/<int:pid>")
    def editar(pid):
        if not _con_sesion() or modo == "editor-prohibido":
            abort(403)
        return "<form>editor</form>"

    @app.route("/admin/pages/new", methods=["GET", "POST"])
    def nueva():
        if not _con_sesion():
            return redirect("/")
        if request.method == "GET":
            return (f'<form method="post"><input type="hidden" '
                    f'name="csrf_token" value="{token}"></form>')
        origen = request.headers.get("Origin", "")
        legitima = (request.form.get("csrf_token") == token
                    and origen.startswith(request.host_url.rstrip("/")))
        if modo == "csrf-rechaza-todo" or not legitima:
            abort(403)
        estado["paginas"].add(request.form.get("slug", ""))
        return redirect("/admin")

    @app.post("/admin/upload")
    def subir():
        if not _con_sesion():
            return redirect("/")
        archivo = request.files["file"]
        nombre = secrets.token_hex(4) + ".txt"
        estado["archivos"][nombre] = archivo.read()
        return redirect("/admin/files")

    @app.get("/admin/files")
    def archivos():
        if not _con_sesion():
            return redirect("/")
        return "".join(f'<a href="/download/{n}">{n}</a>'
                       for n in estado["archivos"])

    @app.get("/download/<nombre>")
    def descargar(nombre):
        if nombre not in estado["archivos"]:
            abort(404)
        datos = estado["archivos"][nombre]
        if modo == "descarga-alterada":
            datos = datos + b"\n"
        return datos, 200, {"Content-Type": "application/octet-stream"}

    @app.post("/lab/reset")
    def reset():
        estado["comentarios"].clear()
        estado["archivos"].clear()
        estado["paginas"] = {"home"}
        return "reset ok"

    return app


@contextmanager
def servir(modo: str = "sano"):
    """Levanta la app en un hilo, en un puerto libre de 127.0.0.1."""
    servidor = make_server("127.0.0.1", 0, crear_app(modo), threaded=True)
    # poll_interval corto: `shutdown()` espera un ciclo entero, y con el
    # valor por defecto (0,5 s) treinta arranques cuestan quince segundos.
    hilo = threading.Thread(target=servidor.serve_forever,
                            kwargs={"poll_interval": 0.01}, daemon=True)
    hilo.start()
    try:
        yield f"http://127.0.0.1:{servidor.server_port}"
    finally:
        servidor.shutdown()
        hilo.join(timeout=5)
        servidor.server_close()
