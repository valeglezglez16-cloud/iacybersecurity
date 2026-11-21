"""Descubrimiento de rutas: la logica anti-falsos-positivos, sin red.

El dir-busting ingenuo —"si no es 404, existe"— daba 94 falsos
positivos contra el objetivo de control (un SPA con ruta catch-all).
Cada regla que lo cerro se fija aqui.

La medicion end-to-end vive en `python -m lab.recon_validation`.
"""
import pytest

from attacks.discovery import (
    CANONICA,
    FAM_DIRECTORIO,
    FAM_OCULTO,
    FAM_PLANA,
    FOUND,
    INVERIFICABLE,
    NOT_FOUND,
    PROTECTED,
    UNCONFIRMED,
    Calibration,
    calibrate,
    classify_path,
    content_confirms,
    familia_de,
    fingerprint,
    looks_like_admin_panel,
    looks_like_html,
    looks_like_not_found,
    normalize_body,
    signature_for,
    similar,
    similarity,
    sondas_calibracion,
    summarize,
)
from attacks.recon import _CRITICAL_FILES

SPA = ("<!DOCTYPE html><html><head><title>Tienda</title></head>"
       "<body><nav>Inicio Productos</nav><h1>Bienvenido</h1>"
       "<p>La ruta {ruta} no existe. Configura tu admin y tu API_KEY.</p>"
       "<footer>Tienda 2026</footer></body></html>")


class _Resp:
    def __init__(self, text="", status=200, ctype="text/html", location=None):
        self.text = text
        self.status_code = status
        self.headers = {"Content-Type": ctype}
        if location:
            self.headers["Location"] = location


def _spa(ruta):
    return _Resp(SPA.format(ruta=ruta))


# ---------------------------------------------------------------
# Huella: normalizar lo que varia entre peticiones equivalentes
# ---------------------------------------------------------------
def test_normalize_quita_la_ruta_probada():
    """La pagina de error repite la ruta pedida, asi que sin quitarla
    dos errores equivalentes parecen paginas distintas."""
    limpio = normalize_body("no existe: /abc123xyz", "abc123xyz")
    assert "abc123xyz" not in limpio


def test_normalize_quita_numeros_largos_y_hex():
    """Timestamps y tokens CSRF cambian en cada peticion."""
    limpio = normalize_body("id=1758231044 token=a3f9c2e81b4d")
    assert "1758231044" not in limpio
    assert "a3f9c2e81b4d" not in limpio


def test_dos_paginas_de_error_son_la_misma():
    a = fingerprint(SPA.format(ruta="/abc123def"), "abc123def")
    b = fingerprint(SPA.format(ruta="/xyz789ghi"), "xyz789ghi")
    assert similarity(a, b) == 1.0
    assert similar(a, b)


def test_la_pagina_real_difiere_de_la_de_error():
    """Comparten cabecera, menu y pie, pero no son la misma pagina.
    Si el umbral las fusionara, el recon se volveria ciego."""
    err = fingerprint(SPA.format(ruta="/nada"))
    real = fingerprint("<!DOCTYPE html><html><head><title>Tienda</title>"
                       "</head><body><nav>Inicio Productos</nav>"
                       "<h1>Panel de control</h1><table>"
                       "<tr><td>Pedidos pendientes</td><td>42</td></tr>"
                       "</table><footer>Tienda 2026</footer></body></html>")
    assert not similar(err, real)


def test_un_archivo_no_se_parece_a_la_pagina_de_error():
    err = fingerprint(SPA.format(ruta="/env"))
    env = fingerprint("DB_PASSWORD=x\nAPI_KEY=y\n")
    assert similarity(err, env) < 0.2


def test_similitud_de_cuerpos_vacios():
    assert similarity(fingerprint(""), fingerprint("")) == 1.0


# ---------------------------------------------------------------
# Calibracion
# ---------------------------------------------------------------
def test_calibra_servidor_sano():
    """`samples` cuenta las rutas BASE; de cada una se derivan variantes.

    La calibracion ya no pide solo rutas peladas: pide tambien
    directorios (barra final) y rutas con extension, porque el servidor
    no las atiende con el mismo manejador. Por eso `samples` -- las
    observaciones tomadas -- es mayor que `bases`.
    """
    cal = calibrate(lambda p: _Resp("no encontrado", status=404), samples=3)
    assert cal.bases == 3
    assert cal.samples == len(sondas_calibracion(3))
    assert cal.samples > cal.bases
    assert cal.statuses == {404}
    assert cal.catch_all is False


def test_calibra_por_familia():
    """Hay muestras de cada familia: pelada, directorio, extension y
    oculta. Sin la muestra de `.env`, un 301 de canonicalizacion sobre
    `/.env` se queda sin explicar."""
    cal = calibrate(lambda p: _Resp("nope", status=404), samples=2)
    familias = {m.familia for m in cal.muestras}
    assert FAM_PLANA in familias
    assert FAM_DIRECTORIO in familias
    assert "ext:.env" in familias
    assert FAM_OCULTO in familias


def test_calibra_servidor_con_catch_all():
    cal = calibrate(lambda p: _spa(p), samples=3)
    assert cal.statuses == {200}
    assert cal.catch_all is True


def test_calibracion_usa_rutas_distintas_cada_vez():
    """Ninguna sonda se repite: una ruta cacheada no debe poder decidir
    la calibracion por si sola."""
    vistas = []
    calibrate(lambda p: (vistas.append(p), _Resp("x"))[1], samples=4)
    assert len(set(vistas)) == len(vistas)
    assert sum(1 for p in vistas if familia_de(p) == FAM_PLANA) == 4


def test_calibracion_tolera_fallos_de_red():
    cal = calibrate(lambda p: None, samples=3)
    assert cal.samples == 0
    assert cal.catch_all is False


def test_to_dict_es_serializable():
    import json
    cal = calibrate(lambda p: _spa(p), samples=2)
    json.dumps(cal.to_dict())      # los frozenset no deben filtrarse


# ---------------------------------------------------------------
# Deteccion del "no encontrado"
# ---------------------------------------------------------------
def test_404_siempre_es_no_encontrado():
    assert looks_like_not_found(_Resp("x", status=404), Calibration()) is True


def test_catch_all_se_reconoce_por_contenido():
    """El caso que daba 94 falsos positivos: 200 para todo."""
    cal = calibrate(lambda p: _spa(p), samples=3)
    assert looks_like_not_found(_spa("/admin"), cal, probe="admin") is True
    assert looks_like_not_found(_spa("/.env"), cal, probe=".env") is True


def test_contenido_distinto_no_es_no_encontrado():
    cal = calibrate(lambda p: _spa(p), samples=3)
    real = _Resp("DB_PASSWORD=secreto\nAPI_KEY=abc\n", ctype="text/plain")
    assert looks_like_not_found(real, cal, probe=".env") is False


def test_redireccion_siempre_al_mismo_sitio_es_no_encontrado():
    cal = calibrate(
        lambda p: _Resp("", status=302, location="/inicio"), samples=3)
    resp = _Resp("", status=302, location="/inicio")
    assert looks_like_not_found(resp, cal, probe="admin") is True


def test_sin_calibracion_no_se_adivina():
    """Sin muestras no hay con que comparar: no se afirma nada."""
    assert looks_like_not_found(_Resp("x", status=200), Calibration()) is False


# ---------------------------------------------------------------
# Firmas de contenido
# ---------------------------------------------------------------
def test_env_con_html_no_es_un_env():
    """El corazon del problema: 200 + HTML no es el archivo."""
    ok, motivo = content_confirms(".env", SPA.format(ruta="/.env"))
    assert ok is False
    assert "HTML" in motivo


def test_env_real_se_confirma():
    ok, motivo = content_confirms(".env", "DB_PASSWORD=x\nAPI_KEY=y\n")
    assert ok is True and "CLAVE=valor" in motivo


def test_git_head_exige_el_formato_de_git():
    assert content_confirms(".git/HEAD", "ref: refs/heads/main")[0] is True
    assert content_confirms(".git/HEAD", "cualquier texto")[0] is False


def test_git_config_exige_secciones():
    assert content_confirms(".git/config", "[core]\n\tbare = false")[0] is True


def test_dump_sql_exige_sentencias():
    assert content_confirms("backup.sql", "CREATE TABLE x (id INT);")[0] is True
    assert content_confirms("backup.sql", "hola mundo")[0] is False


def test_htpasswd_exige_usuario_y_hash():
    assert content_confirms(".htpasswd", "admin:$apr1$abc12345")[0] is True
    assert content_confirms(".htpasswd", "solo texto")[0] is False


def test_cuerpo_vacio_no_confirma():
    assert content_confirms(".env", "")[0] is False
    assert content_confirms(".env", "   ")[0] is False


def test_artefacto_que_si_es_html_lo_permite():
    """phpinfo y server-status SON html: no se les puede aplicar la
    regla de 'si es html, es la pagina de la app'."""
    # Salida real de phpinfo(): una tabla, no un <h1>.
    real = ('<html><body><table><tr class="h"><td>PHP Version </td>'
            '<td class="v">8.1.2</td></tr></table></body></html>')
    assert content_confirms("phpinfo.php", real)[0] is True
    # Una pagina que solo MENCIONA la frase no es phpinfo.
    assert content_confirms(
        "phpinfo.php", "<p>consulta tu PHP Version aqui</p>")[0] is False


def test_looks_like_html():
    assert looks_like_html("<!DOCTYPE html><html>") is True
    assert looks_like_html("<body class=x>") is True
    assert looks_like_html("DB_PASSWORD=x") is False


def test_todo_archivo_critico_tiene_firma():
    """Invariante: si un archivo puede reclamarse como EXPOSICION
    CRITICA, tiene que haber forma de confirmar su contenido. Sin firma
    volveria a bastar un 200, que es de donde venian los falsos."""
    faltan = [f for f in _CRITICAL_FILES if signature_for(f) is None]
    assert faltan == [], f"criticos sin firma de contenido: {faltan}"


# ---------------------------------------------------------------
# Veredicto compuesto
# ---------------------------------------------------------------
def test_catch_all_no_produce_hallazgos():
    cal = calibrate(lambda p: _spa(p), samples=3)
    for ruta in (".env", ".git/HEAD", "admin", "backup.sql", "phpmyadmin"):
        v = classify_path(ruta, _spa("/" + ruta), cal)
        assert v.state == NOT_FOUND, f"{ruta} deberia descartarse"
        assert v.exposed is False


def test_archivo_real_expuesto_se_confirma():
    cal = calibrate(lambda p: _spa(p), samples=3)
    resp = _Resp("DB_PASSWORD=secreto\n", ctype="text/plain")
    v = classify_path(".env", resp, cal)
    assert v.state == FOUND
    assert v.content_verified is True
    assert v.critical_ready is True


def test_ruta_con_firma_que_no_cumple_queda_sin_confirmar():
    """Servidor sano (404 para lo inexistente) que devuelve 200 en /.env
    pero con HTML: existe algo, pero no es el .env."""
    cal = calibrate(lambda p: _Resp("nope", status=404), samples=3)
    v = classify_path(".env", _Resp(SPA.format(ruta="/.env")), cal)
    assert v.state == UNCONFIRMED
    assert v.critical_ready is False


def test_ruta_sin_firma_que_difiere_del_404_si_existe():
    """/debug y /console no tienen firma posible, pero si difieren de la
    respuesta calibrada existen de verdad. Exigirles firma tiraba
    hallazgos reales del CMS."""
    cal = calibrate(lambda p: _Resp("nope", status=404), samples=3)
    v = classify_path("debug", _Resp("<h1>Werkzeug Debugger</h1>"), cal)
    assert v.state == FOUND
    assert v.content_verified is False      # existe, pero no confirmado
    assert v.critical_ready is False        # no se reclama como critico


def test_401_y_403_significan_que_existe_pero_protegido():
    cal = calibrate(lambda p: _Resp("nope", status=404), samples=3)
    for status in (401, 403):
        v = classify_path("admin", _Resp("Denegado", status=status), cal)
        assert v.state == PROTECTED
        assert v.exposed is False


def test_500_no_prueba_existencia():
    cal = calibrate(lambda p: _Resp("nope", status=404), samples=3)
    v = classify_path("admin", _Resp("boom", status=500), cal)
    assert v.state == NOT_FOUND


def test_sin_respuesta_no_es_hallazgo():
    v = classify_path("admin", None, Calibration())
    assert v.state == NOT_FOUND


def test_summarize_cuenta_por_estado():
    cal = calibrate(lambda p: _Resp("nope", status=404), samples=3)
    vs = [classify_path("debug", _Resp("<h1>Debug</h1>"), cal),
          classify_path("admin", _Resp("x", status=403), cal),
          classify_path(".env", _Resp(SPA.format(ruta="/.env")), cal),
          classify_path("nada", _Resp("nope", status=404), cal)]
    got = summarize(vs)
    assert got[FOUND] == 1 and got[PROTECTED] == 1
    assert got[UNCONFIRMED] == 1 and got[NOT_FOUND] == 1


# ---------------------------------------------------------------
# Paneles de administracion
# ---------------------------------------------------------------
def test_panel_exige_formulario_de_acceso():
    """Que /admin devuelva 200 no prueba que haya un panel."""
    assert looks_like_admin_panel(SPA.format(ruta="/admin")) is False


def test_panel_con_campo_de_contrasena_si_cuenta():
    assert looks_like_admin_panel(
        '<form><input type="password" name="pass"></form>') is True


def test_panel_por_producto_conocido():
    assert looks_like_admin_panel("<title>phpMyAdmin</title>") is True
    assert looks_like_admin_panel("Django administration") is True


@pytest.mark.parametrize("cuerpo", [
    "", "<h1>Hola</h1>", "<p>El admin del sitio escribe aqui</p>",
])
def test_panel_no_dispara_con_menciones_sueltas(cuerpo):
    assert looks_like_admin_panel(cuerpo) is False


# ---------------------------------------------------------------
# Rutas que el propio objetivo declara
# ---------------------------------------------------------------
# `robots.txt` y `sitemap.xml` son la fuente mas autorizada que hay
# sobre que rutas tiene un sitio: las escribio quien lo monto. El recon
# ya las leia y las dejaba en el informe SIN probarlas, que es recall
# tirado a la basura. Es lo que hace `--extract-links` de feroxbuster,
# que pide `/robots.txt` y mete sus `Allow` y `Disallow` en el barrido.
#
# Van por la MISMA tuberia calibrada que la wordlist: que el sitio
# declare una ruta no prueba que exista -un `Disallow` puede llevar
# anos apuntando a algo que se borro-.
from attacks import discovery  # noqa: E402


def test_disallow_barra_no_es_una_ruta():
    """Es la forma estandar de decir "no indexes nada" y es
    comunisima. Probarla reporta la raiz del sitio, que siempre
    existe: el falso positivo mas tonto posible."""
    assert discovery.declared_paths("User-agent: *\nDisallow: /\n") == []


def test_un_loc_de_otro_host_no_se_toca():
    """Los sitemaps apuntan a CDNs y a dominios de terceros. Seguirlos
    seria escanear a alguien que no es el objetivo, y eso lo prohibe
    RNF-02 antes incluso que el criterio de falsos positivos."""
    sm = ("<urlset><loc>https://propio.test/interno/a</loc>"
          "<loc>https://cdn.ajeno.test/x</loc></urlset>")
    rutas = discovery.declared_paths("", sm, "https://propio.test")
    assert rutas == ["interno/a"]


def test_los_comodines_de_robots_no_son_literales():
    """`/admin/*.php` usa la sintaxis de robots, no es una ruta. Se
    prueba el prefijo, que si lo es."""
    r = "Disallow: /admin/*.php\nDisallow: /tmp/$\n"
    assert discovery.declared_paths(r) == ["admin", "tmp"]


def test_un_disallow_vacio_no_se_come_la_linea_siguiente():
    r"""El bug que destapo la trampa del fixture. `\s` incluye el salto
    de linea, asi que `(?:Disallow|Allow):\s*(\S+)` sobre un
    `Disallow:` VACIO -legal y comun: significa "permite todo"- cruzaba
    a la linea de abajo, se quedaba con la palabra `Disallow:` como si
    fuera una ruta y PERDIA la ruta de verdad. Silenciosamente."""
    r = "Disallow:\nDisallow: /respaldos/volcado.sql\n"
    rutas = discovery.declared_paths(r)
    assert "respaldos/volcado.sql" in rutas
    assert not any("disallow" in x.lower() for x in rutas)


def test_no_se_sale_del_sitio():
    r = "Disallow: ../../etc/passwd\nDisallow: https://otro.test/x\n"
    assert discovery.declared_paths(r) == []


def test_el_limite_acota_un_robots_enorme():
    r = "".join(f"Disallow: /r{i}\n" for i in range(200))
    assert len(discovery.declared_paths(r, limite=40)) == 40


# ---------------------------------------------------------------
# Mapas de codigo fuente
# ---------------------------------------------------------------
# Dos etapas, como hace Escape, y cada una protege de algo distinto:
# la etapa 1 (que el bundle DECLARE su mapa) evita el falso positivo
# contra un catch-all; la firma del cuerpo evita que la corroboracion
# de por bueno cualquier 200.
def test_un_mapa_de_fuentes_real_se_confirma():
    ok, motivo = discovery.sourcemap_confirma(
        '{"version":3,"mappings":"AAAA","sources":["a.ts","b.ts"]}')
    assert ok and "2 archivos" in motivo


def test_un_mapa_con_sourcescontent_lo_dice():
    """Cambia la gravedad: no son los nombres, es el codigo."""
    ok, motivo = discovery.sourcemap_confirma(
        '{"version":3,"mappings":"A","sources":["a.ts"],'
        '"sourcesContent":["const CLAVE = 1;"]}')
    assert ok and "sourcesContent" in motivo


def test_la_pagina_del_catch_all_no_es_un_mapa():
    """La trampa principal: un SPA devuelve 200 y HTML a todo."""
    ok, _ = discovery.sourcemap_confirma(
        "<!DOCTYPE html><html><body>Tienda</body></html>")
    assert not ok


@pytest.mark.parametrize("cuerpo", [
    '{"version":3}',                       # faltan mappings y sources
    '{"mappings":"A","sources":[]}',       # falta version
    '[1,2,3]',                             # JSON que no es objeto
    'no soy json',
    '',
])
def test_un_cuerpo_que_no_es_mapa_no_se_confirma(cuerpo):
    ok, _ = discovery.sourcemap_confirma(cuerpo)
    assert not ok


def test_solo_se_piden_los_mapas_que_el_bundle_declara():
    pedir, incrustados = discovery.sourcemaps_referenciados(
        "var a=1;\n//# sourceMappingURL=app.js.map\n",
        "http://h/static/app.js", "http://h")
    assert pedir == ["/static/app.js.map"]
    assert incrustados == []


def test_un_bundle_sin_mapa_no_hace_pedir_nada():
    """Sin etapa 1 se pediria `/app.js.map` igual, y contra un
    catch-all eso siempre devuelve 200."""
    pedir, incrustados = discovery.sourcemaps_referenciados(
        "var a=1;\n", "http://h/static/app.js", "http://h")
    assert pedir == [] and incrustados == []


def test_un_mapa_de_otro_host_no_se_toca():
    """RNF-02 antes que el criterio: seria escanear a un tercero."""
    pedir, _ = discovery.sourcemaps_referenciados(
        "//# sourceMappingURL=https://cdn.ajeno.test/a.js.map",
        "http://h/static/app.js", "http://h")
    assert pedir == []


def test_el_mapa_incrustado_se_reporta_sin_pedir_nada():
    """Va dentro del javascript que ya se sirve: ya esta expuesto."""
    pedir, incrustados = discovery.sourcemaps_referenciados(
        "//# sourceMappingURL=data:application/json;base64,eyJ2IjozfQ==",
        "http://h/static/app.js", "http://h")
    assert pedir == []
    assert incrustados == ["http://h/static/app.js"]


def test_los_scripts_de_otro_host_no_entran():
    """Un bundle de un CDN no es del sitio que se audita."""
    html = ('<script src="https://cdnjs.cloudflare.com/vue.js"></script>'
            '<script src="/static/app.js"></script>')
    assert discovery.scripts_de(html, "http://h/", "http://h") == [
        "/static/app.js"]


# ---------------------------------------------------------------
# Plataforma administrada: el 301 que no prueba nada
# ---------------------------------------------------------------
# Las tres trampas que midio la revision externa contra un sitio detras
# de una plataforma administrada: 2 hallazgos reales de 9 verificados.
BASE = "https://tienda.example"


def test_301_a_la_misma_ruta_con_barra_no_es_exposicion():
    """El falso positivo de `/.env`. La plataforma canonicaliza y
    responde 301 a `/.env/`; leer eso como existencia convierte cada
    archivo critico de la wordlist en 'exposicion critica'."""
    resp = _Resp("", status=301, location="https://tienda.example/.env/")
    v = classify_path(".env", resp, Calibration(), url_base=BASE)
    assert v.state == CANONICA
    assert v.exposed is False
    assert v.critical_ready is False
    assert "existencia" in v.reason


def test_301_a_la_portada_no_es_exposicion():
    resp = _Resp("", status=301, location="https://tienda.example/")
    v = classify_path("backup.sql", resp, Calibration(), url_base=BASE)
    assert v.state == CANONICA


def test_301_a_www_no_es_exposicion():
    resp = _Resp("", status=301,
                 location="https://www.tienda.example/wp-config.php")
    v = classify_path("wp-config.php", resp, Calibration(), url_base=BASE)
    assert v.state == CANONICA


def test_301_a_otra_ruta_del_sitio_sigue_sin_confirmar():
    """No es canonicalizacion, pero un 30x tampoco prueba el artefacto:
    queda fuera de los hallazgos igual, con su motivo."""
    resp = _Resp("", status=301, location="https://tienda.example/entrar")
    v = classify_path("admin", resp, Calibration(), url_base=BASE)
    assert v.state == NOT_FOUND
    assert v.exposed is False


def test_403_de_waf_no_es_una_ruta_protegida():
    """Un 403 de WAF no es 'existe pero pide autenticacion': es el
    filtro contestando por el servidor. Leerlo como existencia hace que
    toda la wordlist 'exista'."""
    cuerpo = ("<html><head><title>Attention Required! | Cloudflare</title>"
              "</head><body>Sorry, you have been blocked</body></html>")
    resp = _Resp(cuerpo, status=403)
    resp.headers["cf-ray"] = "8a1b2c3d"
    v = classify_path(".git/config", resp, Calibration(), url_base=BASE)
    assert v.state == INVERIFICABLE
    assert v.exposed is False


def test_403_normal_sigue_siendo_ruta_protegida():
    """Sin firma de borde, un 403 sigue significando lo que significaba:
    hay algo ahi y pide permisos. Blanquear todos los 403 seria cambiar
    un falso positivo por un falso negativo."""
    resp = _Resp("Forbidden", status=403, ctype="text/plain")
    v = classify_path("admin", resp, Calibration(), url_base=BASE)
    assert v.state == PROTECTED


def test_reto_anti_bot_deja_la_ruta_inverificable():
    resp = _Resp("<html>...</html>", status=200)
    resp.headers["cf-mitigated"] = "challenge"
    v = classify_path(".env", resp, Calibration(), url_base=BASE)
    assert v.state == INVERIFICABLE


def test_catch_all_que_canonicaliza_se_reconoce_por_plantilla():
    """Un catch-all que redirige a la MISMA ruta da un Location distinto
    por sonda, asi que la comparacion literal falla. La plantilla --el
    Location con la ruta sustituida por un marcador-- los iguala."""
    def fetch(p):
        return _Resp("", status=302,
                     location=f"https://tienda.example/{p}?lang=es")

    cal = calibrate(fetch, samples=3)
    resp = _Resp("", status=302,
                 location="https://tienda.example/.env?lang=es")
    assert looks_like_not_found(resp, cal, probe=".env") is True


def test_familia_de_rutas():
    assert familia_de("admin") == FAM_PLANA
    assert familia_de("uploads/") == FAM_DIRECTORIO
    assert familia_de(".env") == "ext:.env"
    assert familia_de("wp-config.php") == "ext:.php"
    assert familia_de(".git/HEAD") == FAM_OCULTO
    assert familia_de(".DS_Store") == FAM_OCULTO


# ---------------------------------------------------------------
# El WAF que responde 403 a TODO, con tamano por familia
# ---------------------------------------------------------------
# La forma que se midio contra un sitio real: 403 a cualquier ruta
# desconocida, y el tamano del bloqueo DEPENDE de la familia -- un
# cuerpo para los dotfiles, otro para las extensiones bloqueadas.
# Calibrando solo con rutas peladas, ninguno de los dos se parece a la
# muestra y las 13 rutas de la wordlist salian "existe pero responde
# 403". Es el mismo error del catch-all con 200, con otro codigo.
_CUERPO_DOT = "<html><body>" + "x" * 1200 + "</body></html>"
_CUERPO_EXT = "<html><body>" + "y" * 40140 + "</body></html>"
_CUERPO_PLANO = "<html><body>no encontrado</body></html>"


def _waf_403(ruta):
    fam = familia_de(ruta)
    if fam == FAM_OCULTO:
        return _Resp(_CUERPO_DOT, status=403)
    if fam.startswith("ext:"):
        return _Resp(_CUERPO_EXT, status=403)
    return _Resp(_CUERPO_PLANO, status=403)


@pytest.mark.parametrize("ruta", [".env", "backup.sql", "web.config",
                                  ".git/config", ".htpasswd", "admin"])
def test_el_403_generico_del_waf_no_es_una_ruta_protegida(ruta):
    """Sin la calibracion por familia estas 13 rutas se reportaban.

    Lo que lo cierra es que la calibracion pida tambien sondas con
    extension y sondas ocultas: asi aprende los DOS cuerpos de bloqueo
    y los reconoce. Y el 403 generico no lleva firma de proveedor, asi
    que `perimetro` no puede ayudar aqui: tiene que resolverlo la
    calibracion.
    """
    cal = calibrate(_waf_403, samples=3)
    v = classify_path(ruta, _waf_403(ruta), cal,
                      url_base="https://objetivo.example")
    assert v.state == NOT_FOUND, (
        f"/{ruta} se reporta como {v.state}: un 403 que el servidor da "
        f"a cualquier ruta no prueba que exista")
    assert v.exposed is False


def test_pero_un_403_distinto_del_bloqueo_si_existe():
    """La direccion simetrica, para no cambiar un falso positivo por un
    falso negativo: si el 403 de una ruta NO se parece al del bloqueo
    generico, ahi hay algo."""
    cal = calibrate(_waf_403, samples=3)
    real = _Resp("<html><body><h1>Panel privado</h1>"
                 "<p>Area restringida: identifiquese para continuar con "
                 "la administracion del sitio.</p></body></html>",
                 status=403)
    v = classify_path("admin", real, cal, url_base="https://objetivo.example")
    assert v.state == PROTECTED
