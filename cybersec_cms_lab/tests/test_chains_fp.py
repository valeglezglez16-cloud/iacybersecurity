"""Cadenas de explotacion: blindaje del criterio de exito.

Una cadena que declara "TAKEOVER COMPLETO" es la afirmacion mas fuerte
que hace todo el proyecto. Si la da contra un objetivo bien protegido,
no queda nada del reporte en pie. El criterio vive aislado en
`_is_admin_panel` justamente para poder fijarlo aqui.
"""

from attacks.chains import _extract_secret, _is_admin_panel, _looks_like_login

PANEL = ("<html><h1>Panel de administracion</h1>"
         "<nav>Dashboard</nav><p>Usuarios: 12</p></html>")
LOGIN = ("<html><h1>Admin</h1><form action='/login' method='post'>"
         "<input name='username'><input type='password' name='password'>"
         "</form></html>")


# ---------------------------------------------------------------
# El falso positivo que motiva el criterio
# ---------------------------------------------------------------
def test_login_de_admin_no_es_takeover():
    """El caso peligroso: un objetivo BIEN protegido que devuelve 200
    con el formulario de acceso. La pagina dice "Admin", asi que el
    criterio viejo (200 + la palabra admin) la contaba como panel."""
    assert _is_admin_panel(200, "http://127.0.0.1:5000/admin", LOGIN) is False


def test_panel_real_si_es_takeover():
    assert _is_admin_panel(200, "http://127.0.0.1:5000/admin", PANEL) is True


def test_campo_password_descarta_aunque_diga_dashboard():
    cuerpo = "<h1>Dashboard</h1><input type=\"password\" name=\"pass\">"
    assert _is_admin_panel(200, "/admin", cuerpo) is False


def test_mensaje_de_acceso_denegado_no_es_panel():
    cuerpo = "<h1>Admin</h1><div class='flash'>Acceso denegado</div>"
    assert _is_admin_panel(200, "/admin", cuerpo) is False


# ---------------------------------------------------------------
# Las otras dos condiciones
# ---------------------------------------------------------------
def test_redireccion_no_es_panel():
    """302 hacia el login es el comportamiento correcto tras parchear."""
    assert _is_admin_panel(302, "/admin", "") is False


def test_403_no_es_panel():
    assert _is_admin_panel(403, "/admin", PANEL) is False


def test_url_final_de_login_descarta():
    """Cuando se siguen redirecciones, la URL final delata el rebote."""
    assert _is_admin_panel(200, "http://h/login?next=/admin", PANEL) is False


def test_pagina_sin_marcadores_de_panel_no_cuenta():
    assert _is_admin_panel(200, "/admin", "<h1>Bienvenido</h1>") is False


def test_cuerpo_vacio_no_cuenta():
    assert _is_admin_panel(200, "/admin", "") is False


def test_looks_like_login_detecta_variantes_de_comillas():
    assert _looks_like_login('<input type="password">') is True
    assert _looks_like_login("<input type='password'>") is True
    assert _looks_like_login("<input type=password>") is True
    assert _looks_like_login("<h1>Iniciar sesion</h1>") is True
    assert _looks_like_login("<h1>Dashboard</h1>") is False


# ---------------------------------------------------------------
# Exfiltracion del SECRET_KEY
# ---------------------------------------------------------------
def test_extrae_secret_key_con_comillas_dobles():
    assert _extract_secret('SECRET_KEY = "clave-larga-123"') == "clave-larga-123"


def test_extrae_secret_key_minuscula():
    assert _extract_secret("app.secret_key = 'otra-clave-99'") == "otra-clave-99"


def test_mencion_sin_valor_no_es_secreto():
    """La palabra en documentacion no exfiltra nada."""
    assert _extract_secret("Recorda definir SECRET_KEY antes de desplegar") is None


def test_valor_demasiado_corto_se_descarta():
    """Menos de 6 caracteres es casi seguro un placeholder."""
    assert _extract_secret('SECRET_KEY = "abc"') is None


def test_texto_vacio():
    assert _extract_secret("") is None
    assert _extract_secret(None) is None
