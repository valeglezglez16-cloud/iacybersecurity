"""Configuracion y conexion con la API, sin red.

Dos cosas se fijan aqui, y las dos venian de la misma raiz: el
laboratorio DECIA cosas sobre la API sin comprobarlas.

  · `.env` no se cargaba nunca —`python-dotenv` estaba en
    requirements y `.env.example` lo documentaba, pero nadie llamaba a
    `load_dotenv()`—, asi que la clave solo llegaba si se exportaba a
    mano o se pegaba en la barra lateral en CADA arranque.
  · El LED "Groq: online" se encendia con `bool(api_key)`: con una
    clave revocada, sin el paquete `groq` o sin red daba verde igual,
    y el usuario se enteraba cuando el analisis salia del catalogo
    local sin decir por que.

Ninguna prueba de aqui toca la red: el cliente se sustituye por un
doble, igual que en el resto del proyecto.
"""
import pytest

from ai_patcher import llm_analyzer as LA
from ai_patcher.llm_analyzer import (
    API_AUTH,
    API_BAD_KEY,
    API_ERROR,
    API_MODEL,
    API_NETWORK,
    API_NO_KEY,
    API_ONLINE,
    API_RATE_LIMIT,
    ApiHealth,
    LLMSecurityAnalyzer,
    _es_cuota_diaria,
    _espera_sugerida,
    _ids_de_modelos,
    _status_de_error,
)
from lab import config

CLAVE = "gsk_" + "a" * 45


# ---------------------------------------------------------------
# .env: la clave tiene que llegar sola
# ---------------------------------------------------------------
@pytest.fixture
def env_limpio(monkeypatch, tmp_path):
    """Aisla el estado global del modulo de configuracion."""
    monkeypatch.delenv(config.GROQ_KEY_VAR, raising=False)
    monkeypatch.setattr(config, "_estado",
                        {"cargado": False, "path": None, "vars": 0})
    monkeypatch.setattr(config, "_CANDIDATES", (tmp_path / ".env",))
    return tmp_path


def test_la_clave_se_carga_sola_desde_el_env(env_limpio, monkeypatch):
    """Es EL fallo que hacia que 'la API no se conectara sola'."""
    (env_limpio / ".env").write_text(f"{config.GROQ_KEY_VAR}={CLAVE}\n",
                                     encoding="utf-8")
    assert config.groq_api_key() == CLAVE


def test_una_variable_exportada_gana_sobre_el_archivo(env_limpio,
                                                      monkeypatch):
    """Quien lanza con `GROQ_API_KEY=... python start.py` manda."""
    (env_limpio / ".env").write_text(f"{config.GROQ_KEY_VAR}=gsk_delarchivo\n",
                                     encoding="utf-8")
    monkeypatch.setenv(config.GROQ_KEY_VAR, CLAVE)
    assert config.groq_api_key() == CLAVE


def test_sin_env_no_revienta(env_limpio):
    assert config.groq_api_key() == ""
    assert config.summary()["env_exists"] is False


def test_el_parser_propio_entiende_comillas_y_comentarios(env_limpio):
    """Sin python-dotenv el lab tiene que arrancar igual."""
    datos = config._parse(
        '# comentario\n'
        'VACIA=\n'
        'CLAVE="con espacios"\n'
        "OTRA='simple'\n"
        'SUELTA=valor  # nota al final\n'
        'export EXPORTADA=si\n'
        'basura sin igual\n')
    assert datos["CLAVE"] == "con espacios"
    assert datos["OTRA"] == "simple"
    assert datos["SUELTA"] == "valor"
    assert datos["EXPORTADA"] == "si"
    assert datos["VACIA"] == ""
    assert "basura" not in datos


def test_guardar_conserva_el_resto_del_archivo(env_limpio, monkeypatch):
    monkeypatch.setattr(config, "PROJECT_ROOT", env_limpio)
    monkeypatch.setattr(config, "REPO_ROOT", env_limpio)
    destino = env_limpio / ".env"
    destino.write_text("CMS_PORT=5000\nGROQ_API_KEY=vieja\nOTRA=1\n",
                       encoding="utf-8")
    config.save_groq_key(CLAVE, path=destino)
    texto = destino.read_text(encoding="utf-8")
    assert f"{config.GROQ_KEY_VAR}={CLAVE}" in texto
    assert "CMS_PORT=5000" in texto and "OTRA=1" in texto
    assert "vieja" not in texto


def test_guardar_crea_el_archivo_si_no_existe(env_limpio, monkeypatch):
    monkeypatch.setattr(config, "PROJECT_ROOT", env_limpio)
    monkeypatch.setattr(config, "REPO_ROOT", env_limpio)
    destino = config.save_groq_key(CLAVE, path=env_limpio / ".env")
    assert destino.is_file()
    assert CLAVE in destino.read_text(encoding="utf-8")


def test_guardar_rechaza_rutas_fuera_del_proyecto(tmp_path):
    """Un secreto no se escribe en cualquier sitio del disco."""
    with pytest.raises(ValueError):
        config.save_groq_key(CLAVE, path=tmp_path / "fuera.env")


def test_guardar_rechaza_clave_vacia():
    with pytest.raises(ValueError):
        config.save_groq_key("")


def test_la_clave_nunca_se_muestra_entera():
    """Ni en pantalla ni en logs: solo prefijo y ultimos cuatro."""
    m = config.mask(CLAVE)
    assert CLAVE not in m
    assert m.startswith("gsk_") and m.endswith(CLAVE[-4:])
    assert config.mask("") == "(sin clave)"
    assert config.mask(None) == "(sin clave)"


def test_el_formato_se_valida_pero_no_basta():
    assert config.is_valid_groq_key(CLAVE)
    assert not config.is_valid_groq_key("sk-otra-cosa")
    assert not config.is_valid_groq_key("")
    # El criterio es UNO solo: el analizador reexporta el de config.
    assert LA.is_valid_groq_key is config.is_valid_groq_key


# ---------------------------------------------------------------
# health_check: comprobar, no suponer
# ---------------------------------------------------------------
class _Modelo:
    def __init__(self, mid):
        self.id = mid


class _Listado:
    def __init__(self, ids):
        self.data = [_Modelo(i) for i in ids]


def _cliente(ids=None, error=None):
    class _Models:
        def list(self):
            if error is not None:
                raise error
            return _Listado(ids or [])

    class _C:
        models = _Models()

        def with_options(self, **kw):
            return self
    return _C()


def _analizador(client=None, key=CLAVE):
    a = LLMSecurityAnalyzer(api_key=key)
    a.client = client
    return a


def test_sin_clave_no_dice_online():
    assert LLMSecurityAnalyzer(api_key="").health_check().status == API_NO_KEY


def test_clave_con_formato_invalido_se_detecta_sin_gastar_red():
    a = LLMSecurityAnalyzer(api_key="no-es-una-clave")
    assert a.health_check().status == API_BAD_KEY
    assert a.client is None


def test_online_exige_que_la_api_conteste():
    a = _analizador(_cliente(["llama-3.3-70b-versatile"]))
    h = a.health_check()
    assert h.status == API_ONLINE and h.ok
    assert h.model == "llama-3.3-70b-versatile"


def test_si_falta_el_modelo_preferido_se_cambia_al_de_respaldo():
    """Antes esto aparecia a mitad de un analisis, no al conectar."""
    a = _analizador(_cliente(["llama-3.1-8b-instant"]))
    preferido = a.model
    h = a.health_check()
    assert h.ok
    assert a.model == "llama-3.1-8b-instant"
    # El detalle tiene que nombrar el que NO estaba, o el cambio pasa
    # desapercibido en el informe.
    assert preferido in h.detail


def test_sin_ningun_modelo_conocido_no_se_dice_online():
    a = _analizador(_cliente(["otro-modelo-cualquiera"]))
    assert a.health_check().status == API_MODEL


@pytest.mark.parametrize("nombre,esperado", [
    ("AuthenticationError", API_AUTH),
    ("PermissionDeniedError", API_AUTH),
    ("RateLimitError", API_RATE_LIMIT),
    ("APIConnectionError", API_NETWORK),
    ("APITimeoutError", API_NETWORK),
    ("NotFoundError", API_MODEL),
    ("CosaRara", API_ERROR),
])
def test_cada_fallo_dice_su_motivo(nombre, esperado):
    """Un LED rojo sin motivo no ayuda a nadie a arreglarlo."""
    exc = type(nombre, (Exception,), {})()
    assert _status_de_error(exc) == esperado
    a = _analizador(_cliente(error=exc))
    h = a.health_check()
    assert h.status == esperado
    assert not h.ok
    assert h.mensaje()


def test_el_motivo_tambien_sale_del_codigo_http():
    exc = type("RaroError", (Exception,), {"status_code": 429})()
    assert _status_de_error(exc) == API_RATE_LIMIT


def test_la_salud_no_revela_la_clave():
    a = _analizador(_cliente(["llama-3.3-70b-versatile"]))
    d = a.health_check().to_dict()
    assert CLAVE not in str(d)
    assert d["key_hint"].endswith(CLAVE[-4:])


def test_ids_de_modelos_tolera_formatos():
    assert _ids_de_modelos(_Listado(["a", "b"])) == {"a", "b"}
    assert _ids_de_modelos({"data": [{"id": "c"}]}) == {"c"}
    assert _ids_de_modelos(None) == set()


def test_mensaje_de_estado_para_cada_caso():
    for estado in (API_NO_KEY, API_BAD_KEY, API_AUTH, API_RATE_LIMIT,
                   API_NETWORK, API_MODEL, API_ERROR, API_ONLINE):
        assert ApiHealth(status=estado).mensaje()


# ---------------------------------------------------------------
# El analizador y la clave automatica
# ---------------------------------------------------------------
def test_cadena_vacia_significa_sin_clave_aunque_haya_env(monkeypatch):
    """Los tests del fallback piden `api_key=""` y tienen que seguir
    obteniendo el catalogo local, no la clave del entorno."""
    monkeypatch.setenv(config.GROQ_KEY_VAR, CLAVE)
    a = LLMSecurityAnalyzer(api_key="")
    assert a.api_key == ""
    assert a.client is None


def test_none_significa_automatico(monkeypatch):
    monkeypatch.setenv(config.GROQ_KEY_VAR, CLAVE)
    monkeypatch.setattr(config, "_estado",
                        {"cargado": True, "path": "", "vars": 0})
    assert LLMSecurityAnalyzer().api_key == CLAVE


def test_verify_api_no_llama_al_modelo_si_la_conexion_no_esta(monkeypatch):
    """No tiene sentido gastar una peticion de analisis contra una API
    que ni siquiera autentica."""
    llamado = []
    monkeypatch.setattr(LLMSecurityAnalyzer, "health_check",
                        lambda self, timeout=8.0: ApiHealth(status=API_AUTH))
    monkeypatch.setattr(LLMSecurityAnalyzer, "analyze_vulnerability",
                        lambda self, r: llamado.append(1))
    out = LA.verify_api(verbose=False)
    assert out["ok"] is False
    assert out["analysis"] is None
    assert not llamado


def test_verify_api_exige_que_el_analisis_venga_del_modelo(monkeypatch):
    """Una clave puede autenticar y aun asi devolver JSON inservible:
    hasta que no sale un analisis completo, la API no 'sirve'."""
    from ai_patcher.llm_analyzer import SecurityAnalysis

    monkeypatch.setattr(LLMSecurityAnalyzer, "health_check",
                        lambda self, timeout=8.0: ApiHealth(
                            status=API_ONLINE, model="m", latency_ms=1))

    def _fallback(self, r):
        return SecurityAnalysis(
            vulnerability_name="x", severity="HIGH", cvss_score=7.0,
            explanation="e", impact="i", vulnerable_code="v",
            fixed_code="f", mitigation_steps=["m"], owasp_category="A03",
            references=[], timestamp="", source="fallback")
    monkeypatch.setattr(LLMSecurityAnalyzer, "analyze_vulnerability",
                        _fallback)
    assert LA.verify_api(verbose=False)["ok"] is False


# ---------------------------------------------------------------
# Eleccion de modelo: Groq retira modelos
# ---------------------------------------------------------------
# Medido contra una cuenta real: `llama-3.3-70b-versatile` y
# `llama-3.1-8b-instant` —los dos que el proyecto tenia fijos— ya no
# existen. Con nombres fijos, la retirada de un modelo solo se nota a
# mitad de un analisis; con lista de preferencia, al conectar.
def test_se_elige_el_primero_de_la_preferencia_que_exista():
    disponibles = {"openai/gpt-oss-20b", "qwen/qwen3.8-27b",
                   "whisper-large-v3"}
    assert LA.elegir_modelo(disponibles) == "openai/gpt-oss-20b"


def test_sin_ningun_modelo_soportado_se_dice_que_no_hay():
    assert LA.elegir_modelo({"whisper-large-v3", "allam-2-7b"}) == ""
    assert LA.elegir_modelo(set()) == ""
    assert LA.elegir_modelo(None) == ""


def test_la_preferencia_solo_lleva_modelos_de_chat():
    """Whisper transcribe audio y prompt-guard clasifica: ninguno
    redacta un dossier."""
    for m in LA.MODEL_PREFERENCE:
        assert "whisper" not in m
        assert "prompt-guard" not in m


def test_health_check_cambia_al_modelo_que_la_cuenta_si_tiene():
    a = _analizador(_cliente(["openai/gpt-oss-120b", "whisper-large-v3"]))
    a.model = "llama-3.3-70b-versatile"      # el retirado
    h = a.health_check()
    assert h.ok
    assert a.model == "openai/gpt-oss-120b"
    assert "no esta en esta cuenta" in h.detail


def test_health_check_avisa_si_no_hay_ningun_modelo_utilizable():
    a = _analizador(_cliente(["whisper-large-v3", "allam-2-7b"]))
    v = a.health_check()
    assert v.status == API_MODEL
    assert not v.ok


# ---------------------------------------------------------------
# Un 429 no dice lo mismo que otro 429
# ---------------------------------------------------------------
# Medido en la corrida de los 12 vectores contra la API real: un
# limite POR MINUTO ("try again in 5.3s") se leyo como cuota diaria
# agotada, se descarto `gpt-oss-20b` -que habria respondido seis
# segundos despues- y el resto de la corrida se sirvio de un modelo
# peor. El caso inverso es igual de malo: insistir contra un modelo
# sin cuota diaria solo produce dossiers del catalogo local.
_MSG_TPM = ("Error code: 429 - Rate limit reached for model "
            "`openai/gpt-oss-20b` on tokens per minute (TPM): Limit 8000, "
            "Used 6632, Requested 2075. Please try again in 5.302499999s.")
_MSG_TPD = ("Error code: 429 - Rate limit reached for model "
            "`openai/gpt-oss-120b` on tokens per day (TPD): Limit 200000, "
            "Used 199223, Requested 1200. Please try again in 3h24m12s.")


def _err(msg, code=429):
    e = Exception(msg)
    e.status_code = code
    return e


def test_el_limite_por_minuto_no_cuenta_como_cuota_agotada():
    assert _es_cuota_diaria(_err(_MSG_TPM)) is False
    assert _status_de_error(_err(_MSG_TPM)) == API_RATE_LIMIT


def test_el_limite_por_dia_si_cuenta_como_cuota_agotada():
    assert _es_cuota_diaria(_err(_MSG_TPD)) is True


def test_un_429_sin_detalle_se_lee_como_transitorio():
    """La lectura conservadora es la que NO descarta un modelo bueno:
    reintentar cuesta una espera, degradar cuesta toda la corrida."""
    assert _es_cuota_diaria(_err("Error code: 429 - Too Many Requests")) \
        is False


def test_un_error_que_no_es_429_nunca_degrada_el_modelo():
    assert _es_cuota_diaria(_err("json_validate_failed", 400)) is False
    assert _es_cuota_diaria(_err("invalid api key", 401)) is False


def test_se_espera_lo_que_pide_groq_y_solo_si_lo_pide():
    assert _espera_sugerida(_err(_MSG_TPM)) == pytest.approx(5.8, abs=0.1)
    assert _espera_sugerida(_err("Error code: 429")) == 0.0


def test_la_espera_esta_acotada_para_no_dormir_horas():
    """Un limite diario puede pedir 3 horas: ahi no se espera, se baja
    de modelo. El tope evita que un mensaje asi cuelgue el analisis."""
    assert _espera_sugerida(_err("try again in 12000s")) == 30.0
    assert _espera_sugerida(_err(_MSG_TPD)) == 0.0


# ---------------------------------------------------------------
# La degradacion tiene que funcionar donde de verdad se usa
# ---------------------------------------------------------------
# Medido corriendo el arnes del Capitulo IV contra la API real: con la
# cuota diaria de `gpt-oss-120b` agotada, insistio contra ese modelo
# durante toda la corrida sin bajar nunca, hasta agotar el limite de
# tiempo. Dos causas, ninguna visible desde un test que llamara antes
# a `health_check()`:
#
#   · `_bajar_de_modelo()` exigia `modelos_disponibles`, que solo
#     rellena `health_check()`. `lab/validation.py` no lo llama, asi
#     que la lista estaba vacia, no habia candidatos y devolvia False:
#     la degradacion existia solo si alguien se habia acordado de
#     comprobar la API antes.
#   · el conjunto de modelos agotados era POR INSTANCIA, y el arnes
#     crea un analizador en cada repeticion, asi que lo aprendido se
#     perdia y se volvia a empezar por el modelo agotado.
@pytest.fixture(autouse=True)
def _limpiar_agotados():
    """El conjunto de agotados es de modulo: aislarlo entre tests."""
    LA._AGOTADOS.clear()
    yield
    LA._AGOTADOS.clear()


def test_degrada_sin_haber_llamado_a_health_check():
    """El caso del arnes: nadie comprobo la API antes."""
    a = LLMSecurityAnalyzer(api_key=CLAVE)
    assert a.modelos_disponibles == []
    inicial = a.model
    assert a._bajar_de_modelo() is True
    assert a.model != inicial
    assert a.model in LA.MODEL_PREFERENCE


def test_la_cuota_agotada_es_de_la_cuenta_no_de_la_instancia():
    """Un analizador nuevo no repite el modelo que ya se sabe agotado:
    en el arnes eso eran 12 peticiones tiradas por repeticion."""
    a = LLMSecurityAnalyzer(api_key=CLAVE)
    agotado = a.model
    a._bajar_de_modelo()
    otro = LLMSecurityAnalyzer(api_key=CLAVE)
    assert otro.model != agotado
    assert agotado in otro._modelos_agotados


def test_si_la_cuenta_declara_sus_modelos_se_respeta_esa_lista():
    """Cuando `health_check()` si corrio, la lista real manda: no se
    baja a un modelo que la cuenta no tiene habilitado."""
    a = LLMSecurityAnalyzer(api_key=CLAVE)
    a.modelos_disponibles = [LA.MODEL_PREFERENCE[0]]
    assert a._bajar_de_modelo() is False
    assert a.model == LA.MODEL_PREFERENCE[0]


def test_cuando_no_queda_ningun_modelo_se_rinde_al_catalogo():
    a = LLMSecurityAnalyzer(api_key=CLAVE)
    while a._bajar_de_modelo():
        pass
    assert a._bajar_de_modelo() is False
    assert set(LA.MODEL_PREFERENCE) - {a.model} <= a._modelos_agotados
