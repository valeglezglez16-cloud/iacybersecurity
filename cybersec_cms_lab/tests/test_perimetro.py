"""Blindaje del BORDE: los tres fallos que midio la revision externa.

Contra un servidor tradicional el recon acertaba 8 de 10; contra un
sitio detras de una plataforma administrada, 2 de 9. Cada test de aqui
fija una de las causas para que no vuelva:

  · un 301 de canonicalizacion no es un archivo expuesto
  · una cabecera que esta en unas rutas y no en otras no es "ausente"
  · la pagina de un reto anti-bot no es la pagina del objetivo
  · `Server` no nombra un CDN, ni para bien ni para mal
"""

from attacks import perimetro as per

BASE = "https://tienda.example"


# ---------------------------------------------------------------
# 1. Confianza: que respuesta estoy auditando
# ---------------------------------------------------------------
def test_pagina_normal_es_auditable():
    c = per.clasificar_respuesta(
        200, {"Content-Type": "text/html", "X-Frame-Options": "DENY"},
        "<html><body><h1>Tienda</h1>" + "contenido " * 200 + "</body></html>")
    assert c.estado == per.AUDITABLE
    assert c.auditable is True


def test_cf_mitigated_decide_solo():
    """Cloudflare documenta `cf-mitigated: challenge` como la senal
    fiable, presente en todos los tipos de reto. Es la unica cabecera
    que decide sin necesitar nada mas."""
    c = per.clasificar_respuesta(
        403, {"cf-mitigated": "challenge", "server": "cloudflare"},
        "<html>...</html>")
    assert c.estado == per.RETO
    assert c.proveedor == "cloudflare"
    assert not c.auditable


def test_reto_con_200_no_se_audita():
    """El caso peligroso: un reto servido con estado 200 pasa cualquier
    guarda que mire solo el status."""
    cuerpo = ("<html><head><title>Just a moment...</title></head><body>"
              "<p>Enable JavaScript and cookies to continue</p>"
              "<script>window._cf_chl_opt={cType:'managed'};"
              + "x".ljust(9000, "x") + "</script></body></html>")
    c = per.clasificar_respuesta(200, {"cf-ray": "8a1b2c3d4e5f"}, cuerpo)
    assert c.estado == per.RETO
    assert not c.auditable


def test_turnstile_en_formulario_propio_si_se_audita():
    """El falso positivo simetrico. Un sitio puede usar Turnstile en SU
    formulario de acceso: eso es un widget en una pagina normal, no un
    interstitial. Marcarlo como reto dejaria sin auditar justo al que
    puso una proteccion de mas."""
    cuerpo = ("<html><body><h1>Entrar</h1>"
              + ("Texto real de la pagina, con contenido de verdad. " * 40)
              + '<div class="cf-turnstile" data-sitekey="0x4"></div>'
              + '<script src="https://challenges.cloudflare.com/turnstile/v0/'
                'api.js"></script></body></html>')
    c = per.clasificar_respuesta(200, {"cf-ray": "8a1b"}, cuerpo)
    assert c.estado == per.AUDITABLE


def test_frase_de_bloqueo_en_pagina_200_no_es_bloqueo():
    """Una pagina de ayuda que CITE una frase de bloqueo sigue siendo
    la pagina del sitio. Es la trampa 7 del objetivo de control,
    trasladada al borde."""
    cuerpo = ("<html><body><h2>Errores frecuentes</h2><p>Si ves "
              "'The requested URL was rejected' consulta a tu "
              "administrador.</p>" + "texto " * 200 + "</body></html>")
    c = per.clasificar_respuesta(200, {"cf-ray": "8a1b"}, cuerpo)
    assert c.estado == per.AUDITABLE


def test_bloqueo_de_f5_con_estado_de_error():
    cuerpo = ("<html><head><title>Request Rejected</title></head><body>"
              "The requested URL was rejected. Please consult with your "
              "administrator.<br/>Your support ID is 0fc60a5c</body></html>")
    c = per.clasificar_respuesta(403, {"Content-Type": "text/html"}, cuerpo)
    assert c.estado == per.BLOQUEADA
    assert c.proveedor == "f5-bigip"


def test_limite_de_tasa_se_distingue_del_bloqueo():
    c = per.clasificar_respuesta(429, {"Retry-After": "60",
                                       "cf-ray": "8a1b"}, "")
    assert c.estado == per.LIMITADA
    assert not c.auditable


def test_redireccion_no_es_auditable():
    c = per.clasificar_respuesta(301, {"Location": "https://www.x.test/"},
                                 "")
    assert c.estado == per.REDIRECCION
    assert not c.auditable


def test_sin_respuesta_es_error_de_borde():
    assert per.clasificar_respuesta(0, {}, "").estado == per.ERROR_BORDE


def test_cookie_de_akamai_nombra_al_proveedor():
    cuerpo = ("<html><body>Reference #18.abcd</body></html>")
    c = per.clasificar_respuesta(
        403, {"Server": "AkamaiGHost", "Set-Cookie": "_abck=xyz; Path=/"},
        cuerpo)
    assert c.estado == per.BLOQUEADA


# ---------------------------------------------------------------
# 2. CDN: nunca por `Server`
# ---------------------------------------------------------------
def test_server_no_nombra_un_cdn():
    """`Server` nombra software de servidor y no promete nombrar un
    CDN: bbc.com sale por Fastly y su Server dice BBC-GTM. Usarlo da
    etiquetas falsas en los dos sentidos."""
    prov, _ = per.cdn_por_cabeceras({"Server": "cloudflare"})
    assert prov == ""


def test_cdn_por_cabecera_documentada():
    prov, ev = per.cdn_por_cabeceras({"CF-Ray": "8a1b-MAD"})
    assert prov == "cloudflare"
    assert "cf-ray" in ev


def test_cdn_de_shopify_por_su_cabecera():
    prov, _ = per.cdn_por_cabeceras({"x-shopify-stage": "production",
                                     "x-shardid": "12"})
    assert prov == "shopify"


def test_cdn_por_cname():
    prov, ev = per.cdn_por_cname(["tienda.example.cdn.cloudflare.net."])
    assert prov == "cloudflare"
    assert "CNAME" in ev


def test_sin_senales_no_hay_cdn():
    assert per.cdn_por_cabeceras({"Server": "nginx"}) == ("", "")
    assert per.cdn_por_cname([]) == ("", "")


def test_borde_fija_la_atribucion_y_la_salvedad():
    """Con un CDN delante, lo observado puede ser del borde. El informe
    tiene que decirlo en vez de atribuirle al cliente la configuracion
    de su proveedor."""
    b = per.describir_borde({"cf-ray": "8a1b"}, [])
    assert b.proveedor == "cloudflare"
    assert b.es_waf is True
    assert b.atribucion == "borde"
    assert "borde" in b.salvedad.lower()
    assert "filtro" in b.salvedad.lower()     # la prueba paso por un WAF


def test_sin_cdn_la_atribucion_es_al_origen():
    b = per.describir_borde({"Server": "nginx"}, [])
    assert b.proveedor == ""
    assert b.atribucion == "origen"
    assert b.salvedad == ""


# ---------------------------------------------------------------
# 3. Redirecciones de canonicalizacion: el falso positivo de .env
# ---------------------------------------------------------------
def test_barra_final_no_prueba_existencia():
    """La regla de feroxbuster: un 3XX cuyo Location es la misma URL
    mas '/' es canonicalizacion de directorio."""
    forma, motivo = per.redireccion_canonica(".env", "/.env/", BASE)
    assert forma == per.CANONICA_BARRA
    assert "existencia" in motivo


def test_canonicalizacion_de_host_no_prueba_existencia():
    forma, _ = per.redireccion_canonica(
        ".env", "https://www.tienda.example/.env", BASE)
    assert forma == per.CANONICA_HOST


def test_canonicalizacion_de_esquema_no_prueba_existencia():
    forma, _ = per.redireccion_canonica(
        ".env", "https://tienda.example/.env", "http://tienda.example")
    assert forma == per.CANONICA_ESQUEMA


def test_redireccion_a_la_portada_no_prueba_existencia():
    """Shopify y cualquier catch-all de borde mandan a la portada todo
    lo que no reconocen. Es la respuesta generica, no un hallazgo."""
    forma, _ = per.redireccion_canonica(".env", "/", BASE)
    assert forma == per.CANONICA_PORTADA


def test_redireccion_fuera_del_sitio_no_prueba_existencia():
    forma, _ = per.redireccion_canonica(
        "admin", "https://login.microsoftonline.com/x", BASE)
    assert forma == per.CANONICA_FUERA


def test_redireccion_a_otra_ruta_del_sitio_si_es_informativa():
    """Un /admin que manda a /admin/login si dice algo: no es
    canonicalizacion, es la aplicacion enrutando."""
    forma, _ = per.redireccion_canonica("admin", "/admin/login", BASE)
    assert forma == ""


def test_sin_location_no_hay_veredicto():
    assert per.redireccion_canonica(".env", "", BASE) == ("", "")


# ---------------------------------------------------------------
# 4. Cadena de redirecciones (criterio del HTTP Observatory)
# ---------------------------------------------------------------
def test_cadena_correcta_http_a_https_mismo_host():
    v = per.veredicto_cadena(["http://x.test/", "https://x.test/",
                              "https://x.test/es/"])
    assert v["resultado"] == per.CADENA_OK
    assert v["saltos"] == 2
    assert v["destino"] == "https://x.test/es/"


def test_cadena_primer_salto_fuera_de_host_impide_el_hsts():
    v = per.veredicto_cadena(["http://x.test/", "https://www.otro.test/"])
    assert v["resultado"] == per.CADENA_FUERA_DE_HOST
    assert "HSTS" in v["nota"]


def test_cadena_primer_salto_sigue_en_http():
    v = per.veredicto_cadena(["http://x.test/", "http://x.test/es/",
                              "https://x.test/es/"])
    assert v["resultado"] == per.CADENA_NO_HTTPS_INICIAL


def test_cadena_que_termina_en_http():
    v = per.veredicto_cadena(["http://x.test/", "http://x.test/es/"])
    assert v["resultado"] == per.CADENA_DESTINO_NO_HTTPS


def test_sin_redireccion_no_es_un_defecto():
    v = per.veredicto_cadena(["https://x.test/"])
    assert v["resultado"] == per.CADENA_SIN
    assert v["saltos"] == 0


# ---------------------------------------------------------------
# 5. Cabeceras por ruta: decidir sobre la matriz
# ---------------------------------------------------------------
def test_ausente_en_todas_se_puede_afirmar():
    matriz = {"/": {"server": "nginx"}, "/es/": {"server": "nginx"}}
    estado, ev = per.consistencia_cabecera(matriz, "X-Frame-Options")
    assert estado == per.AUSENTE_EN_TODAS
    assert "2 rutas" in ev


def test_presente_en_todas_no_es_hallazgo():
    matriz = {"/": {"x-frame-options": "DENY"},
              "/es/": {"X-Frame-Options": "SAMEORIGIN"}}
    estado, _ = per.consistencia_cabecera(matriz, "x-frame-options")
    assert estado == per.PRESENTE_EN_TODAS


def test_inconsistente_no_es_ausencia():
    """La discrepancia que encontro la revision externa: evaluar una
    ruta secundaria y afirmar la ausencia en el sitio. Que la cabecera
    este en unas rutas y no en otras es un hallazgo DISTINTO -- la
    proteccion existe pero no cubre todo --, no la ausencia."""
    matriz = {"https://x.test/": {"x-frame-options": "DENY"},
              "https://x.test/hackathon": {"server": "nginx"}}
    estado, ev = per.consistencia_cabecera(matriz, "x-frame-options")
    assert estado == per.INCONSISTENTE
    assert "hackathon" in ev


def test_sin_muestra_no_se_afirma_nada():
    estado, _ = per.consistencia_cabecera({}, "x-frame-options")
    assert estado == per.SIN_MUESTRA
