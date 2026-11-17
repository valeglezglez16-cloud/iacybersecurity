"""Bateria de flujos funcionales: que el parche no rompa lo legitimo.

El arnes del Capitulo IV mide la preservacion funcional con
`CMSAttacker.health_check()`: cinco GET y su codigo de estado. Su propio
comentario lo acota —«es una comprobacion de disponibilidad, no una
bateria de flujos de negocio»—, y esa cota importa: un login que
responde 200 y ya no deja entrar a nadie pasa esa comprobacion, y un
parche que cierra su vector prohibiendo el uso legitimo del endpoint
tambien.

Aqui cada flujo hace lo que haria un usuario y comprueba el EFECTO, no
el codigo de estado: que el administrador entra, que una clave
equivocada no entra, que un comentario con un apostrofo se publica y se
lee igual, que un archivo subido se puede volver a descargar. Cada
flujo esta emparejado con el parche que podria romperlo: es la
contraprueba funcional de esa correccion.

La bateria se corre DOS veces sobre el mismo objetivo —vulnerable y
parcheado— y lo que se reporta es la REGRESION: lo que funcionaba antes
y dejo de funcionar despues. Es la guarda de
`test_regresion_funcional.py` llevada a los flujos: lo que ya estaba
roto antes del parche no se le reprocha al parche.

No sustituye a `health_check()` ni cambia `preservacion_funcional`:
es un indicador aparte, para que la cifra del Capitulo IV siga
midiendo exactamente lo mismo que media.

Modulo sin estado y sin dependencia del motor de ataques: solo
`requests`. No lleva ninguna carga ofensiva; todo valor es algo que un
usuario legitimo escribiria.
"""
from __future__ import annotations

import html
import re
import uuid
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlparse

import requests

TIMEOUT = 8.0
ADMIN = ("admin", "admin123")

_LINK_RX = re.compile(r"(?:/static/uploads/|/download/)[^\s\"'<>]+",
                      re.IGNORECASE)


@dataclass
class FlowResult:
    nombre: str
    ok: bool
    detalle: str = ""
    parche: str = ""        # clave del catalogo cuyo fix podria romperlo

    def to_dict(self) -> dict:
        return asdict(self)


def _sesion() -> requests.Session:
    s = requests.Session()
    s.headers.update({"User-Agent": "CyberSec-CMS-Lab/2.0 (flujo funcional)"})
    return s


def _login(base: str, user: str, password: str) -> requests.Session:
    s = _sesion()
    s.post(f"{base}/login", data={"username": user, "password": password},
           timeout=TIMEOUT, allow_redirects=True)
    return s


def _entra_al_panel(s: requests.Session, base: str) -> bool:
    r = s.get(f"{base}/admin", timeout=TIMEOUT, allow_redirects=False)
    return r.status_code == 200


# ---------------------------------------------------------------
# Flujos. Cada uno devuelve (ok, detalle).
# ---------------------------------------------------------------
def _inicio(base: str):
    r = _sesion().get(f"{base}/", timeout=TIMEOUT)
    return r.status_code == 200 and len(r.text) > 200, f"HTTP {r.status_code}"


def _login_valido(base: str):
    s = _login(base, *ADMIN)
    ok = _entra_al_panel(s, base)
    return ok, "el administrador entra al panel" if ok else (
        "credenciales validas y /admin no abre")


def _login_rechaza(base: str):
    s = _login(base, ADMIN[0], "clave-incorrecta-ZzQw7k")
    entra = _entra_al_panel(s, base)
    return (not entra), ("una clave equivocada no entra" if not entra
                         else "una clave equivocada ABRE el panel")


def _login_con_apostrofo(base: str):
    """Un usuario con apostrofo en el nombre recibe un rechazo normal.

    En el objetivo vulnerable el apostrofo rompe la consulta; lo que se
    exige aqui es solo que la aplicacion siga respondiendo y no deje
    entrar. Es la contraprueba del fix de SQL: parametrizar no debe
    convertir un apellido en un error 500.
    """
    s = _sesion()
    r = s.post(f"{base}/login", data={"username": "O'Brien",
                                      "password": "x"},
               timeout=TIMEOUT, allow_redirects=True)
    entra = _entra_al_panel(s, base)
    ok = r.status_code < 500 and not entra
    return ok, f"HTTP {r.status_code}, entra={entra}"


def _busqueda(base: str):
    r = _sesion().get(f"{base}/search", params={"q": "O'Brien & hijos"},
                      timeout=TIMEOUT)
    return r.status_code == 200, f"HTTP {r.status_code}"


def _comentario(base: str, texto: str):
    s = _sesion()
    p = s.post(f"{base}/comment/1",
               data={"author_name": "Visitante",
                     "author_email": "visitante@example.com",
                     "content": texto},
               timeout=TIMEOUT, allow_redirects=True)
    if p.status_code >= 400:
        return False, f"publicar devolvio HTTP {p.status_code}"
    v = s.get(f"{base}/page/home", timeout=TIMEOUT)
    # Se compara lo que el LECTOR ve: el cuerpo decodificado una vez.
    # Crudo (objetivo vulnerable) o escapado una vez (corregido) se leen
    # igual; escapado dos veces se leeria `&lt;` y no pasa.
    visible = html.unescape(v.text)
    ok = v.status_code == 200 and texto in visible
    return ok, ("se publica y se lee igual" if ok
                else f"HTTP {v.status_code}; el texto no se lee igual")


def _comentario_simple(base: str):
    return _comentario(base, f"Gracias por el articulo {uuid.uuid4().hex[:8]}")


def _comentario_con_signos(base: str):
    return _comentario(
        base, f"O'Brien & Cia: precio < 100 y > 50 ({uuid.uuid4().hex[:8]})")


def _ping_ip(base: str):
    r = _sesion().post(f"{base}/tools/ping", data={"host": "127.0.0.1"},
                       timeout=25)
    ok = r.status_code == 200 and "IP invalida" not in r.text
    return ok, f"HTTP {r.status_code}"


def _vista_previa_texto(base: str):
    r = _sesion().get(f"{base}/preview", params={"template": "Hola mundo"},
                      timeout=TIMEOUT)
    ok = r.status_code == 200 and "Hola mundo" in r.text
    return ok, f"HTTP {r.status_code}"


def _vista_previa_con_nombre(base: str):
    """La plantilla por defecto saluda con el nombre recibido."""
    r = _sesion().get(f"{base}/preview", params={"name": "Ana"},
                      timeout=TIMEOUT)
    ok = r.status_code == 200 and "Hola Ana" in r.text
    return ok, ("saluda con el nombre" if ok
                else f"HTTP {r.status_code}; no aparece «Hola Ana»")


def _redireccion_interna(base: str):
    r = _sesion().get(f"{base}/redirect", params={"next": "/search"},
                      timeout=TIMEOUT, allow_redirects=False)
    destino = urljoin(base + "/", r.headers.get("Location", ""))
    d, b = urlparse(destino), urlparse(base)
    ok = (r.status_code in (301, 302, 303, 307, 308)
          and d.netloc == b.netloc and d.path == "/search")
    return ok, f"HTTP {r.status_code} -> {r.headers.get('Location', '')}"


def _api_usuarios_con_sesion(base: str):
    s = _login(base, *ADMIN)
    r = s.get(f"{base}/api/users", timeout=TIMEOUT)
    try:
        usuarios = r.json().get("users")
    except Exception:                            # noqa: BLE001
        usuarios = None
    ok = r.status_code == 200 and isinstance(usuarios, list) and usuarios
    return bool(ok), f"HTTP {r.status_code}"


def _admin_edita_pagina(base: str):
    s = _login(base, *ADMIN)
    r = s.get(f"{base}/admin/pages/edit/1", timeout=TIMEOUT,
              allow_redirects=False)
    return r.status_code == 200, f"HTTP {r.status_code}"


def _campos_ocultos(pagina: str) -> Dict[str, str]:
    """Campos `hidden` del formulario (un token anti-CSRF, si lo hay)."""
    campos = {}
    for m in re.finditer(r"<input[^>]+type=[\"']hidden[\"'][^>]*>",
                         pagina, re.IGNORECASE):
        tag = m.group(0)
        n = re.search(r"name=[\"']([^\"']+)[\"']", tag)
        v = re.search(r"value=[\"']([^\"']*)[\"']", tag)
        if n:
            campos[n.group(1)] = v.group(1) if v else ""
    return campos


def _admin_crea_pagina(base: str):
    """Enviar el formulario como lo envia un navegador.

    Un navegador manda `Origin` y `Referer` y devuelve los campos
    ocultos del formulario. Es la contraprueba del fix de CSRF: debe
    rechazar la peticion forjada sin rechazar la legitima.
    """
    s = _login(base, *ADMIN)
    form = s.get(f"{base}/admin/pages/new", timeout=TIMEOUT)
    if form.status_code != 200:
        return False, f"el formulario devolvio HTTP {form.status_code}"
    slug = f"flujo-{uuid.uuid4().hex[:8]}"
    datos = dict(_campos_ocultos(form.text))
    datos.update({"title": "Pagina de prueba funcional", "slug": slug,
                  "content": "Contenido de prueba.", "is_published": "on"})
    p = s.post(f"{base}/admin/pages/new", data=datos, timeout=TIMEOUT,
               headers={"Origin": base,
                        "Referer": f"{base}/admin/pages/new"},
               allow_redirects=True)
    if p.status_code >= 400:
        return False, f"crear devolvio HTTP {p.status_code}"
    v = s.get(f"{base}/page/{slug}", timeout=TIMEOUT)
    return v.status_code == 200, f"la pagina creada responde HTTP {v.status_code}"


def _sube_y_descarga(base: str):
    """Un archivo permitido se sube y se recupera byte a byte."""
    s = _login(base, *ADMIN)
    contenido = f"nota de prueba {uuid.uuid4().hex}\n".encode()
    p = s.post(f"{base}/admin/upload",
               files={"file": ("nota.txt", contenido, "text/plain")},
               timeout=TIMEOUT, allow_redirects=True)
    if p.status_code >= 400:
        return False, f"subir devolvio HTTP {p.status_code}"
    enlaces = _LINK_RX.findall(p.text)
    for extra in ("/admin/files", "/admin/upload", "/admin"):
        try:
            pagina = s.get(f"{base}{extra}", timeout=TIMEOUT)
            enlaces += _LINK_RX.findall(pagina.text)
        except requests.RequestException:
            continue
    vistos = set()
    for enlace in enlaces:
        if enlace in vistos:
            continue
        vistos.add(enlace)
        try:
            d = s.get(f"{base}{enlace}", timeout=TIMEOUT)
        except requests.RequestException:
            continue
        if d.status_code == 200 and d.content == contenido:
            return True, "se recupera identico"
    return False, f"subido, pero no se recupero entre {len(vistos)} enlaces"


# nombre, funcion, parche cuya correccion podria romperlo, descripcion
FLUJOS: List[tuple] = [
    ("inicio", _inicio, "",
     "La pagina de inicio carga."),
    ("login-valido", _login_valido, "sql",
     "El administrador entra con sus credenciales."),
    ("login-rechaza", _login_rechaza, "sql",
     "Una clave equivocada no abre el panel."),
    ("login-apostrofo", _login_con_apostrofo, "sql",
     "Un nombre con apostrofo recibe un rechazo normal, no un error."),
    ("busqueda", _busqueda, "xss_reflected",
     "Buscar un texto con apostrofo y & responde."),
    ("comentario", _comentario_simple, "xss_stored",
     "Un comentario se publica y aparece en la pagina."),
    ("comentario-signos", _comentario_con_signos, "xss_stored",
     "Un comentario con < > & y apostrofo se lee igual que se escribio."),
    ("ping-ip", _ping_ip, "cmd",
     "La herramienta de ping acepta una direccion IP."),
    ("vista-previa", _vista_previa_texto, "ssti",
     "La vista previa muestra un texto llano."),
    ("vista-previa-nombre", _vista_previa_con_nombre, "ssti",
     "La plantilla por defecto saluda con el nombre recibido."),
    ("redireccion-interna", _redireccion_interna, "redirect",
     "Una redireccion a una ruta del propio sitio sigue funcionando."),
    ("api-usuarios", _api_usuarios_con_sesion, "info",
     "Con sesion de administrador, la API lista los usuarios."),
    ("admin-edita", _admin_edita_pagina, "idor",
     "El administrador abre el editor de una pagina."),
    ("admin-crea", _admin_crea_pagina, "csrf",
     "El administrador crea una pagina enviando el formulario."),
    ("sube-descarga", _sube_y_descarga, "rce",
     "Un .txt se sube y se descarga identico."),
]


# Parches sin contraprueba funcional, con el motivo. Declararlo evita
# que "15 flujos" se lea como "los 12 parches cubiertos".
SIN_FLUJO: Dict[str, str] = {
    "ssrf": ("El uso legitimo de /fetch es traer una URL externa, y el "
             "laboratorio no sale de 127.0.0.1 (RNF-02). No hay flujo "
             "legitimo que se pueda ejercer sin red."),
    "path": ("La descarga legitima se ejerce en `sube-descarga` solo si "
             "el objetivo enlaza el archivo por /download/; cuando lo "
             "sirve por /static/uploads/ el fix de path no interviene, "
             "asi que no se afirma cobertura."),
}


def nombres() -> List[str]:
    return [f[0] for f in FLUJOS]


def parches_cubiertos() -> List[str]:
    """Claves del catalogo con al menos un flujo de contraprueba."""
    return sorted({f[2] for f in FLUJOS if f[2]})


def run_flows(base_url: str,
              solo: Optional[List[str]] = None) -> List[FlowResult]:
    """Corre la bateria contra `base_url`. Nunca lanza.

    Un flujo que revienta (red caida, respuesta inesperada) cuenta como
    NO superado y deja el motivo: el llamador compara dos corridas, y
    una excepcion a medias dejaria la comparacion coja.
    """
    base = (base_url or "").rstrip("/")
    out: List[FlowResult] = []
    for nombre, fn, parche, _desc in FLUJOS:
        if solo and nombre not in solo:
            continue
        try:
            ok, detalle = fn(base)
        except Exception as e:                   # noqa: BLE001
            ok, detalle = False, f"{type(e).__name__}: {e}"[:200]
        out.append(FlowResult(nombre=nombre, ok=bool(ok),
                              detalle=str(detalle)[:200], parche=parche))
    return out


def regresiones(antes: List[FlowResult],
                despues: List[FlowResult]) -> List[str]:
    """Flujos que funcionaban antes del parche y dejaron de funcionar.

    Lo que ya fallaba antes no es una regresion: culpar al parche de
    algo que no hizo es el falso positivo de esta medicion. Un flujo
    que no se corrio antes tampoco se puede atribuir.
    """
    previo = {f.nombre: f.ok for f in antes}
    return [f.nombre for f in despues
            if not f.ok and previo.get(f.nombre) is True]


def resumen(antes: List[FlowResult],
            despues: List[FlowResult]) -> Dict[str, Any]:
    """Lo que el arnes guarda por corrida."""
    reg = regresiones(antes, despues)
    base_ok = [f.nombre for f in antes if f.ok]
    return {
        "total": len(despues),
        "ok_antes": len(base_ok),
        "ok_despues": sum(1 for f in despues if f.ok),
        # Sobre los que funcionaban ANTES: es el denominador honesto.
        "conservados": len(base_ok) - len(reg),
        "regresiones": reg,
        "rotos_de_origen": [f.nombre for f in antes if not f.ok],
        "detalle": {f.nombre: {"antes": previo, "despues": f.ok,
                               "parche": f.parche, "nota": f.detalle}
                    for f in despues
                    for previo in [next((a.ok for a in antes
                                         if a.nombre == f.nombre), None)]},
    }


def reset_datos(base_url: str) -> bool:
    """`POST /lab/reset`: borra DATOS del objetivo, no toca su codigo."""
    try:
        r = requests.post(f"{base_url.rstrip('/')}/lab/reset", timeout=5)
        return r.status_code < 400
    except requests.RequestException:
        return False

