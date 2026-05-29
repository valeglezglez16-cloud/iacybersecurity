"""Implementaciones de los vectores de ataque, uno por modulo.

Cada vector exporta:
    - KEY:   str con la clave del catalogo
    - SHARED_SESSION: bool. Si True, el ataque depende del estado de auth
      de la sesion (no se puede paralelizar arbitrariamente).
    - run(attacker) -> AttackResult
"""
from . import (
    sql, xss_stored, xss_reflected, rce, idor,
    path, cmd, info, ssrf, ssti, redirect, csrf,
)


VECTORS = {
    sql.KEY: sql,
    xss_stored.KEY: xss_stored,
    xss_reflected.KEY: xss_reflected,
    rce.KEY: rce,
    idor.KEY: idor,
    path.KEY: path,
    cmd.KEY: cmd,
    info.KEY: info,
    ssrf.KEY: ssrf,
    ssti.KEY: ssti,
    redirect.KEY: redirect,
    csrf.KEY: csrf,
}
