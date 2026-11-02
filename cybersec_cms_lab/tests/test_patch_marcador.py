"""Un parche puede COMPILAR y romper la aplicacion igualmente.

El caso medido, visto en el tablero la vispera de una presentacion: el
modelo devolvio el fix de SQL con marcadores `%s`, que es sintaxis de
MySQL. El objetivo usa `sqlite3`, donde el marcador es `?`.

Eso pasa el AST sin pestanear y lanza en EJECUCION. Si se hubiera
aplicado, el resultado seria el peor posible: la vulnerabilidad cerrada
y el login roto -- "mitigacion" con la funcionalidad destruida. El
arnes lo habria contado como mitigado y la preservacion funcional
habria bajado sin que el informe dijera por que.

Las guardas de `apply_patch` miraban SINTAXIS (compila, conserva las
firmas `def`, el respaldo coincide). Esta mira SEMANTICA, y por eso es
estrecha a proposito: solo dispara si el archivo de verdad usa SQLite.
Contra un objetivo MySQL, `%s` es lo correcto y marcarlo seria el falso
positivo de siempre -- reprochar la configuracion bien hecha.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from ai_patcher.llm_analyzer import LLMSecurityAnalyzer

FIX_MYSQL = (
    '        query = "SELECT * FROM user WHERE username=%s AND password=%s"\n'
    '        cursor.execute(query, (username, password))\n')

FIX_SQLITE = (
    '        query = "SELECT * FROM user WHERE username = ? AND password = ?"\n'
    '        cursor.execute(query, (username, password))\n')

VULN = (
    '        query = f"SELECT * FROM user WHERE username=\'{username}\'"\n'
    '        cursor.execute(query)\n')


def _objetivo(tmp_path: Path, motor: str) -> Path:
    """Un archivo que importa el motor indicado."""
    f = tmp_path / "app.py"
    f.write_text(f"import {motor}\n\n\ndef login():\n    pass\n",
                 encoding="utf-8")
    return f


@pytest.fixture
def guarda():
    return LLMSecurityAnalyzer._placeholder_incompatible


# ------------------------------------------------------------ dispara

def test_rechaza_porciento_s_contra_sqlite(guarda, tmp_path):
    motivo = guarda(_objetivo(tmp_path, "sqlite3"), VULN, FIX_MYSQL)
    assert motivo, "acepto un parche que reventaria en ejecucion"
    assert "?" in motivo, "el motivo deberia decir cual es el correcto"


def test_el_motivo_nombra_el_problema(guarda, tmp_path):
    motivo = guarda(_objetivo(tmp_path, "sqlite3"), VULN, FIX_MYSQL)
    assert "sqlite" in motivo.lower()
    assert "%s" in motivo


# ------------------------------------------------------------- calla

def test_acepta_el_marcador_correcto(guarda, tmp_path):
    assert guarda(_objetivo(tmp_path, "sqlite3"), VULN, FIX_SQLITE) == ""


def test_no_marca_un_objetivo_que_no_es_sqlite(guarda, tmp_path):
    """La guarda estrecha: contra MySQL, `%s` es LO CORRECTO.

    Es la regla ya pagada de este proyecto -- al anadir un criterio,
    preguntarse primero a quien marcaria el que esta BIEN configurado.
    """
    assert guarda(_objetivo(tmp_path, "pymysql"), VULN, FIX_MYSQL) == ""


def test_no_marca_un_porciento_s_que_no_es_un_marcador(guarda, tmp_path):
    """`%s` en un formato de texto normal no tiene nada que ver."""
    fix = ('        log.info("usuario %s entro", username)\n'
           '        cursor.execute(query, (username,))\n'
           '        # el marcador real va con ?\n'
           '        q = "SELECT 1 WHERE a = ?"\n')
    assert guarda(_objetivo(tmp_path, "sqlite3"), VULN, fix) == ""


def test_no_revienta_si_el_archivo_no_se_puede_leer(guarda, tmp_path):
    """RNF-03: una guarda que no puede medir no bloquea el parche."""
    assert guarda(tmp_path / "no-existe.py", VULN, FIX_MYSQL) == ""


# ------------------------------------------------- integrada en apply

def test_apply_patch_rechaza_el_parche_con_marcador_ajeno(tmp_path):
    """Extremo a extremo: el archivo queda INTACTO.

    No basta con que devuelva False; lo que importa es que no escriba.
    """
    raiz = tmp_path / "proyecto"
    (raiz / "cms").mkdir(parents=True)
    destino = raiz / "cms" / "app.py"
    original = (
        "import sqlite3\n\n\n"
        "def login(username, password, cursor):\n"
        '        query = f"SELECT * FROM user WHERE username=\'{username}\'"\n'
        "        cursor.execute(query)\n"
    )
    destino.write_text(original, encoding="utf-8")

    an = LLMSecurityAnalyzer(api_key="")
    ok = an.apply_patch(str(destino), VULN, FIX_MYSQL,
                        project_root=str(raiz))

    assert ok is False, "aplico un parche que rompe la aplicacion"
    assert destino.read_text(encoding="utf-8") == original, (
        "el archivo se modifico pese a rechazar el parche")
    rep = getattr(an, "last_patch_report", {}) or {}
    assert "sqlite" in str(rep.get("reason", "")).lower()


def test_apply_patch_acepta_el_marcador_correcto(tmp_path):
    raiz = tmp_path / "proyecto"
    (raiz / "cms").mkdir(parents=True)
    destino = raiz / "cms" / "app.py"
    destino.write_text(
        "import sqlite3\n\n\n"
        "def login(username, password, cursor):\n"
        '        query = f"SELECT * FROM user WHERE username=\'{username}\'"\n'
        "        cursor.execute(query)\n",
        encoding="utf-8")

    an = LLMSecurityAnalyzer(api_key="")
    ok = an.apply_patch(str(destino), VULN, FIX_SQLITE,
                        project_root=str(raiz))
    assert ok is True, (
        f"rechazo el parche correcto: "
        f"{getattr(an, 'last_patch_report', {})}")
    assert "?" in destino.read_text(encoding="utf-8")
