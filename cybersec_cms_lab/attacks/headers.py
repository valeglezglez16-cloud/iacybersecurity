"""Calidad de las cabeceras de seguridad, no solo su presencia.

El recon comprobaba si `Content-Security-Policy` y
`Strict-Transport-Security` ESTABAN. Nada mas. Una CSP puede estar
presente y no detener absolutamente nada:

    Content-Security-Policy: default-src *; script-src 'unsafe-inline' *

Eso pasaba el filtro. Es un falso NEGATIVO silencioso, que es peor que
uno positivo porque nadie lo ve: el informe dice que la cabecera esta y
el lector concluye que hay proteccion.

Este modulo es PURO -- no toca la red. Recibe el valor de la cabecera y
devuelve los hallazgos. Vive aparte por la misma razon que
`domain.marcador_en_txt`: lo usan los DOS lados, el que descubre
(`recon.py`) y el que corrobora (`recon_verify.py`). Con dos
implementaciones, relajar una no movia la matriz porque la otra la
tapaba, y una correccion en una dejaba a la otra midiendo lo de antes.

LO QUE NO SE REPORTA, Y POR QUE
-------------------------------
Tres criterios que un analizador ingenuo marcaria y que aqui se
excluyen a proposito, porque marcarian como insegura una
configuracion CORRECTA -- el falso positivo mas caro de todos:

  · `'unsafe-inline'` ACOMPANADO de un nonce o un hash. En CSP nivel 3
    el navegador IGNORA `'unsafe-inline'` cuando hay un nonce-source o
    un hash-source en la misma directiva. Ponerlo es la pauta de
    compatibilidad hacia atras recomendada: los navegadores modernos
    usan el nonce, los antiguos caen a `'unsafe-inline'`. Marcarlo
    seria penalizar justo a quien siguio la recomendacion.
    Es el mismo error que ya costo caro dos veces en este proyecto:
    buscar `ECDHE` en el nombre de una suite TLS 1.3, y aplicar el
    umbral de RSA a una clave EC de 256 bits.

  · Comodines y esquemas sueltos CUANDO hay `'strict-dynamic'`. Con
    `'strict-dynamic'` el navegador descarta las expresiones de host y
    de esquema, y solo vale la confianza propagada desde el nonce. Un
    `https:` ahi tampoco es lo que parece: es compatibilidad, no
    permisividad.

  · `includeSubDomains` ausente en HSTS. Puede ser deliberado: un
    subdominio que todavia sirve HTTP por una razon legitima. Sin
    saber la topologia del dominio no hay como distinguir el descuido
    de la decision, asi que no se afirma.

Referencias leidas para fijar estos criterios (28/09/2026):
  · Content Security Policy Level 3, W3C -- interaccion de
    `'unsafe-inline'` con nonce/hash y efecto de `'strict-dynamic'`.
  · RFC 6797 (HSTS) -- `max-age` es obligatoria; `max-age=0` ordena al
    agente DEJAR de tratar al host como HSTS; la norma no fija un
    minimo recomendado, solo ejemplifica seis meses y un ano.
"""

from __future__ import annotations

import re
from typing import Dict, List, Tuple

# RFC 6797 no fija un minimo. Ejemplifica dos valores: 31536000 (un
# ano) y 15768000 (seis meses). Se toma el MENOR de los dos que la
# propia norma ilustra, para no inventar un umbral mas estricto que su
# fuente. Por debajo de eso la ventana de proteccion es tan corta que
# un usuario que no vuelva en ese plazo queda expuesto otra vez.
HSTS_MINIMO = 15_768_000

_NONCE_RE = re.compile(r"^'nonce-[A-Za-z0-9+/_=-]+'$", re.I)
_HASH_RE = re.compile(r"^'sha(256|384|512)-[A-Za-z0-9+/_=-]+'$", re.I)
# Un esquema suelto ("https:", "data:") permite CUALQUIER origen que lo
# use. `data:` en script-src es peor: permite incrustar el script en la
# propia URL, que es un bypass directo.
_ESQUEMA_RE = re.compile(r"^[a-z][a-z0-9+.-]*:$", re.I)


def parse_csp(valor: str) -> Dict[str, List[str]]:
    """Descompone una CSP en {directiva: [fuentes]}.

    Sin validar: una CSP malformada se lee lo mejor que se pueda. Lo
    que importa aqui es si una directiva CONCRETA permite algo, no si
    la politica entera es sintacticamente impecable.
    """
    directivas: Dict[str, List[str]] = {}
    for trozo in (valor or "").split(";"):
        partes = trozo.split()
        if not partes:
            continue
        nombre = partes[0].lower()
        if nombre not in directivas:      # la primera gana (asi lo hace el navegador)
            directivas[nombre] = [p for p in partes[1:]]
    return directivas


def _script_efectivo(directivas: Dict[str, List[str]]) -> Tuple[str, List[str]]:
    """Que directiva gobierna los scripts, con su respaldo.

    `script-src` manda; si no esta, `script-src-elem`; si tampoco,
    `default-src`. Si no hay ninguna, la politica no restringe scripts.
    Devuelve el nombre de la directiva que aplico, para poder decirlo
    en el hallazgo.
    """
    for nombre in ("script-src", "script-src-elem", "default-src"):
        if nombre in directivas:
            return nombre, directivas[nombre]
    return "", []


def _tiene_nonce_o_hash(fuentes: List[str]) -> bool:
    return any(_NONCE_RE.match(f) or _HASH_RE.match(f) for f in fuentes)


def csp_findings(valor: str) -> List[Dict[str, str]]:
    """Hallazgos de calidad de una CSP presente.

    Devuelve [] cuando la politica hace su trabajo. No se llama si la
    cabecera falta: esa ausencia ya la reporta `header-missing`.
    """
    hallazgos: List[Dict[str, str]] = []
    directivas = parse_csp(valor)
    if not directivas:
        return hallazgos

    nombre, fuentes = _script_efectivo(directivas)

    # Sin script-src NI default-src la politica puede estar regulando
    # otras cosas (imagenes, marcos) y dejar los scripts libres.
    if not nombre:
        hallazgos.append({
            "kind": "csp-sin-script-src",
            "title": "CSP sin script-src ni default-src",
            "severity": "MEDIUM",
            "detail": "La politica no declara de donde pueden venir los "
                      "scripts, asi que no limita su origen. Anadir "
                      "`default-src 'self'` como minimo.",
            "evidence": valor[:200],
        })
        return hallazgos

    minusculas = [f.lower() for f in fuentes]

    # 'none' es lo mas restrictivo que hay: nada que reportar.
    if "'none'" in minusculas:
        return hallazgos

    tiene_nonce = _tiene_nonce_o_hash(fuentes)
    strict_dynamic = "'strict-dynamic'" in minusculas

    # -- unsafe-inline SIN nonce ni hash --------------------------
    # Con nonce o hash el navegador lo ignora (CSP3). Sin ellos, la
    # CSP no detiene un XSS reflejado, que es justo para lo que se
    # pone.
    if "'unsafe-inline'" in minusculas and not tiene_nonce:
        hallazgos.append({
            "kind": "csp-unsafe-inline",
            "title": f"CSP permite scripts en linea ({nombre} con "
                     f"'unsafe-inline')",
            "severity": "HIGH",
            "detail": "Con 'unsafe-inline' y sin nonce ni hash, la "
                      "politica no impide que se ejecute un script "
                      "inyectado en la pagina: no protege contra XSS "
                      "reflejado ni almacenado. Sustituir por un nonce "
                      "por peticion o por hashes de los scripts "
                      "legitimos.",
            "evidence": f"{nombre} {' '.join(fuentes)}"[:200],
        })

    # -- comodin o esquema suelto SIN strict-dynamic ---------------
    if not strict_dynamic:
        abiertas = [f for f in fuentes
                    if f == "*" or _ESQUEMA_RE.match(f)]
        if abiertas:
            hallazgos.append({
                "kind": "csp-comodin",
                "title": f"CSP con origen abierto en {nombre} "
                         f"({', '.join(abiertas[:3])})",
                "severity": "HIGH",
                "detail": "Una fuente comodin o un esquema suelto "
                          "autoriza a cargar scripts desde cualquier "
                          "servidor que lo cumpla, lo que vuelve la "
                          "lista de permitidos irrelevante. Enumerar "
                          "los origenes concretos o usar "
                          "'strict-dynamic' con nonce.",
                "evidence": f"{nombre} {' '.join(fuentes)}"[:200],
            })

    return hallazgos


def hsts_findings(valor: str, scheme: str = "https") -> List[Dict[str, str]]:
    """Hallazgos de calidad de un HSTS presente.

    Solo tiene sentido sobre HTTPS: la norma dice que el agente debe
    ignorar la cabecera recibida por HTTP, asi que afirmar algo sobre
    ella seria hablar de lo que el navegador ya descarto.
    """
    hallazgos: List[Dict[str, str]] = []
    if scheme != "https" or not valor:
        return hallazgos

    m = re.search(r"max-age\s*=\s*\"?(\d+)\"?", valor, re.I)

    # `max-age` es OBLIGATORIA (RFC 6797). Sin ella la cabecera no es
    # valida y el navegador no la aplica: esta, pero no hace nada.
    if not m:
        hallazgos.append({
            "kind": "hsts-invalida",
            "title": "HSTS sin directiva max-age",
            "severity": "MEDIUM",
            "detail": "max-age es obligatoria (RFC 6797). Sin ella la "
                      "cabecera no es valida y el navegador no aplica "
                      "la politica.",
            "evidence": valor[:200],
        })
        return hallazgos

    edad = int(m.group(1))

    # max-age=0 no es un descuido de configuracion: la norma dice que
    # ordena al agente DEJAR de tratar al host como HSTS. Es la forma
    # documentada de apagarlo.
    if edad == 0:
        hallazgos.append({
            "kind": "hsts-desactivada",
            "title": "HSTS desactivada (max-age=0)",
            "severity": "HIGH",
            "detail": "max-age=0 ordena al navegador dejar de tratar "
                      "al sitio como host HSTS (RFC 6797). La cabecera "
                      "esta presente pero apaga la proteccion.",
            "evidence": valor[:200],
        })
    elif edad < HSTS_MINIMO:
        hallazgos.append({
            "kind": "hsts-corta",
            "title": f"HSTS con ventana corta (max-age={edad})",
            "severity": "LOW",
            "detail": f"La proteccion caduca en {edad // 86400} dias. "
                      f"Un usuario que no vuelva en ese plazo queda "
                      f"expuesto de nuevo a la degradacion a HTTP. "
                      f"RFC 6797 ejemplifica seis meses "
                      f"({HSTS_MINIMO}) y un ano.",
            "evidence": valor[:200],
        })

    return hallazgos


def clickjacking_protegido(headers: Dict[str, str]) -> bool:
    """¿El sitio impide ser embebido, por cualquiera de las dos vias?

    `X-Frame-Options` NO esta obsoleto y sigue siendo valido. Lo que
    esta mal es AFIRMAR clickjacking por su ausencia sin mirar la CSP:
    `frame-ancestors` hace el mismo trabajo y con mas control, y un
    sitio que la usa esta protegido. Reportarlo seria decir que hay
    una exposicion que no existe -- y contra quien uso el mecanismo
    mas moderno de los dos.

    Es la misma guarda que `'unsafe-inline'` con nonce: preguntar
    siempre a quien marcaria el que esta BIEN configurado.

    `frame-ancestors` no hereda de `default-src`: o esta declarada o
    no protege, asi que aqui no hay respaldo que mirar.
    """
    if headers.get("x-frame-options", "").strip():
        return True
    csp = headers.get("content-security-policy", "")
    if not csp:
        return False
    fa = parse_csp(csp).get("frame-ancestors")
    # Declarada pero vacia no restringe nada.
    return bool(fa)


def cookie_findings(nombre: str, samesite: str,
                    secure: bool) -> List[Dict[str, str]]:
    """Hallazgos del atributo SameSite de una cookie.

    NO se reporta la AUSENCIA de SameSite. Los navegadores actuales
    aplican `Lax` por omision, asi que una cookie sin el atributo
    sigue sin viajar en una peticion de otro sitio. Marcarla seria un
    falso positivo contra el comportamiento por defecto, que es justo
    el error que este modulo existe para no cometer.

    Lo que si se reporta es `SameSite=None` sin `Secure`: la norma
    exige acompanarlos, y sin `Secure` el navegador RECHAZA la cookie.
    Esta puesta, y no funciona.
    """
    valor = (samesite or "").strip().lower()
    if valor == "none" and not secure:
        return [{
            "kind": "cookie-samesite-none",
            "title": f"Cookie '{nombre}' con SameSite=None sin Secure",
            "severity": "MEDIUM",
            "detail": "SameSite=None exige el atributo Secure. Sin el, "
                      "el navegador rechaza la cookie: la sesion no se "
                      "mantiene y el atributo no surte efecto. Anadir "
                      "Secure, o usar SameSite=Lax si la cookie no "
                      "necesita viajar entre sitios.",
            "evidence": f"{nombre}: SameSite=None (sin Secure)",
        }]
    return []


def header_quality_findings(headers: Dict[str, str],
                            scheme: str = "https") -> List[Dict[str, str]]:
    """Todos los hallazgos de calidad de las cabeceras presentes.

    `headers` con las claves ya en minusculas.
    """
    salida: List[Dict[str, str]] = []
    csp = headers.get("content-security-policy")
    if csp:
        salida.extend(csp_findings(csp))
    hsts = headers.get("strict-transport-security")
    if hsts:
        salida.extend(hsts_findings(hsts, scheme))
    return salida


# Valores de CONTROL para la corroboracion. El control negativo de un
# hallazgo de cabecera no es otra peticion -- el criterio es puro, asi
# que se controla el CRITERIO: se le da una cabecera que se sabe
# correcta y se exige que NO dispare. Si dispara, no esta midiendo lo
# que afirma.
CSP_CONTROL = "default-src 'self'; script-src 'nonce-r4nd0m1234' 'strict-dynamic'"
HSTS_CONTROL = "max-age=31536000; includeSubDomains"
