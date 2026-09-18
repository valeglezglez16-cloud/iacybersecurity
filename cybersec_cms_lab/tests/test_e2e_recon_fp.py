"""E2E: el recon contra el objetivo de control no inventa hallazgos.

Los tests de `test_discovery.py` fijan la logica sin red. Este levanta
de verdad el objetivo de control —un SPA con ruta catch-all, la
configuracion que mas falsos positivos provoca— y comprueba el
resultado end-to-end, igual que `test_e2e_patch_closes` hace con los 12
vectores.

Medido antes de calibrar: **94 falsos positivos** contra un objetivo que
no expone nada. Este test existe para que eso no vuelva.
"""
import pytest

from lab.recon_validation import measure

pytestmark = pytest.mark.slow


@pytest.fixture(scope="module")
def metrics():
    return measure()


def test_sin_falsos_positivos(metrics):
    """La condicion principal: contra un objetivo que no expone nada,
    el recon no reporta nada de mas."""
    assert metrics.fp == 0, (
        f"{metrics.fp} falsos positivos: {metrics.falsos_positivos}")


def test_sin_falsos_negativos(metrics):
    """La otra mitad. Un recon que no reporta nada tendria FP = 0 y
    seria inutil: hay que comprobar que sigue viendo lo que si existe."""
    assert metrics.fn == 0, (
        f"{metrics.fn} falsos negativos: {metrics.falsos_negativos}")


def test_encuentra_los_artefactos_expuestos(metrics):
    """Los archivos que el modo --exposed sirve de verdad tienen que
    salir, y confirmados por contenido."""
    assert metrics.tp >= 8, f"solo {metrics.tp} verdaderos positivos"


def test_descarta_la_mayoria_de_la_wordlist(metrics):
    """Los verdaderos negativos son lo que gana el filtrado: sin ellos
    el FP = 0 podria venir de no haber probado nada."""
    assert metrics.tn > 50, f"solo {metrics.tn} verdaderos negativos"


def test_metricas_perfectas(metrics):
    assert metrics.precision == 1.0
    assert metrics.recall == 1.0
    assert metrics.especificidad == 1.0
