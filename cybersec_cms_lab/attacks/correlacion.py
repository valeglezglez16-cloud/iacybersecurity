"""Cadenas de hallazgos: lo que juntos significan mas que por separado.

Un informe de recon es una lista plana, y una lista plana esconde lo
unico que de verdad decide la prioridad: que tres defectos LOW puedan
componer un escenario HIGH. "Sin HSTS" se lee como un aviso de
cumplimiento; "sin HTTPS obligatorio + sin HSTS + cookie de sesion sin
`Secure`" se lee como lo que es -- la sesion viaja en claro en
cualquier wifi, y basta estar en la misma red.

LA REGLA DURA, y es toda la disciplina del modulo: esto NO detecta
nada. Recibe las etiquetas de los hallazgos **ya corroborados** y las
agrupa. No lanza una peticion, no reevalua un criterio, no toca la
severidad de ningun eslabon y no puede crear un hallazgo que no
estuviera. Es la misma disciplina de `exploit.attach()` y del triage
del modelo, y existe por la misma razon simetrica: si pudiera ascender
un hallazgo meteria falsos positivos, y si pudiera borrarlo meteria
falsos negativos.

De eso se sigue algo que conviene decir en voz alta: **una cadena no
puede introducir un falso positivo que no estuviera ya en sus
eslabones**. Lo que SI puede hacer es exagerar -- afirmar un impacto
que la combinacion no tiene --, y contra eso hay dos guardas:

  1. **Hacen falta TODOS los eslabones.** Una cadena a la que le falta
     uno no se reporta, ni como parcial ni como "posible". Un escenario
     con un hueco es una especulacion, y la especulacion es justo lo
     que este proyecto lleva veinte lecciones quitando del informe.
  2. **El impacto se escribe en terminos de lo observado**, no de lo
     que un atacante "podria" hacer despues. "La cookie viaja en
     claro" es observable; "el atacante tomara la cuenta" es un relato.

Las tres cadenas de aqui no son una ocurrencia: cada eslabon es un
`kind` que el motor ya emite y ya corrobora, y la composicion sale de
lo que dicen las propias normas (RFC 6797 para HSTS, RFC 7208 y 7489
para SPF/DMARC, RFC 8461 para MTA-STS).
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Dict, FrozenSet, Iterable, List, Sequence, Set, Tuple


@dataclass
class Cadena:
    """Un escenario compuesto, con los eslabones que lo sostienen."""

    clave: str
    titulo: str
    severidad: str
    impacto: str
    remedio: str
    # Las etiquetas CONCRETAS que lo sostienen, en el orden de la
    # definicion. Un escenario sin sus eslabones a la vista no se puede
    # auditar, que es la misma regla que la evidencia de un hallazgo.
    eslabones: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class _Def:
    clave: str
    titulo: str
    severidad: str
    impacto: str
    remedio: str
    # Un conjunto por eslabon: hace falta AL MENOS UNA etiqueta de cada
    # conjunto. Dentro de un conjunto son alternativas equivalentes
    # (da igual si el HSTS falta o esta con `max-age=0`: en los dos
    # casos el navegador no fuerza HTTPS).
    requiere: Tuple[FrozenSet[str], ...]


CADENAS: Tuple[_Def, ...] = (
    _Def(
        clave="secuestro-de-sesion",
        titulo="Sesion interceptable en red compartida",
        severidad="HIGH",
        impacto="La cookie de sesion viaja sin cifrar y nada obliga al "
                "navegador a usar HTTPS: en una wifi compartida basta "
                "estar en la misma red para leerla y reutilizarla. Los "
                "tres defectos por separado son avisos de "
                "configuracion; juntos son una sesion ajena.",
        remedio="En este orden, porque cada paso depende del anterior: "
                "1) redirigir todo el trafico a HTTPS con un 301; "
                "2) emitir `Strict-Transport-Security` con `max-age` de "
                "al menos seis meses en TODAS las respuestas https, "
                "tambien en las redirecciones; 3) marcar la cookie de "
                "sesion con `Secure` (y `HttpOnly`).",
        requiere=(
            frozenset({"no-https", "no-https-redirect"}),
            frozenset({"header-missing:strict-transport-security",
                       "hsts-desactivada", "hsts-invalida"}),
            frozenset({"cookie:secure"}),
        )),
    _Def(
        clave="suplantacion-de-correo",
        titulo="Correo suplantable desde el dominio oficial",
        severidad="HIGH",
        impacto="El dominio no dice de forma util quien puede enviar en "
                "su nombre, y no pide que se rechace a quien no lo "
                "cumpla. Un correo de phishing con el dominio real en "
                "el remitente llega a la bandeja de entrada, y el "
                "titular no recibe ningun informe de que esta "
                "ocurriendo.",
        remedio="Publicar un SPF unico que termine en `-all`, y un "
                "DMARC con `p=quarantine` y luego `p=reject`, con "
                "`rua=` para recibir los informes. El orden importa: "
                "con `p=reject` antes de revisar los informes se "
                "pierde correo legitimo.",
        requiere=(
            frozenset({"spf-missing", "spf-permissive", "spf-multiple",
                       "spf-no-all", "spf-lookups"}),
            frozenset({"dmarc-missing", "dmarc-none", "dmarc-sp-none"}),
        )),
    _Def(
        clave="transporte-de-correo-sin-vigilancia",
        titulo="Entrega de correo degradable y sin forma de notarlo",
        severidad="MEDIUM",
        impacto="STARTTLS es oportunista por diseno, asi que quien este "
                "en la ruta puede suprimirlo y hacer que el correo "
                "entre en claro. Sin MTA-STS no hay politica que lo "
                "impida, y sin TLS-RPT no hay informe que lo delate: no "
                "es solo que se pueda degradar, es que nadie se "
                "enteraria.",
        remedio="Publicar la politica MTA-STS (`_mta-sts` en TXT y el "
                "fichero en `https://mta-sts.<dominio>/.well-known/"
                "mta-sts.txt`) empezando en modo `testing`, y un "
                "TLS-RPT con `rua=` para leer los informes antes de "
                "pasar a `enforce`.",
        requiere=(
            frozenset({"mta-sts-missing"}),
            frozenset({"tls-rpt-missing"}),
        )),
)


def etiquetas_de(checks: Iterable[Dict], solo_reportables: bool = True
                 ) -> Set[str]:
    """Etiquetas `kind` y `kind:detalle` de una lista de afirmaciones.

    Misma forma compuesta que usa el arnes de medicion: el tipo solo no
    basta, porque `header-missing` lo comparten varias cabeceras y
    `cookie` varios atributos. Sin el detalle, la cadena del secuestro
    de sesion dispararia con una cookie sin `HttpOnly`, que no hace que
    nada viaje en claro.

    `solo_reportables=True` es el unico modo correcto para alimentar
    `correlacionar`: una cadena construida con eslabones sin corroborar
    hereda la incertidumbre de todos ellos a la vez.
    """
    fuera: Set[str] = set()
    for c in checks or ():
        if solo_reportables and not (c.get("verdict") or {}).get(
                "reportable"):
            continue
        kind = str(c.get("kind") or "")
        if not kind:
            continue
        fuera.add(kind)
        datos = c.get("probe") or {}
        detalle = (datos.get("header") or datos.get("cookie")
                   or datos.get("flag") or "")
        if detalle:
            fuera.add(f"{kind}:{detalle}")
        # Una cookie trae las dos cosas: el nombre y el atributo. La
        # cadena necesita el ATRIBUTO (`cookie:secure`), no el nombre.
        flag = datos.get("flag")
        if kind == "cookie" and flag:
            fuera.add(f"cookie:{flag}")
    return fuera


def correlacionar(etiquetas: Iterable[str],
                  definiciones: Sequence[_Def] = CADENAS) -> List[Cadena]:
    """Las cadenas cuyos eslabones estan TODOS presentes.

    No hay cadenas parciales a proposito: ver la regla 1 del encabezado.
    """
    presentes = {str(e) for e in (etiquetas or ()) if e}
    fuera: List[Cadena] = []
    for d in definiciones:
        eslabones: List[str] = []
        completa = True
        for grupo in d.requiere:
            coincidencias = sorted(grupo & presentes)
            if not coincidencias:
                completa = False
                break
            eslabones.append(coincidencias[0])
        if completa:
            fuera.append(Cadena(
                clave=d.clave, titulo=d.titulo, severidad=d.severidad,
                impacto=d.impacto, remedio=d.remedio,
                eslabones=eslabones))
    return fuera


def universo_de_eslabones(definiciones: Sequence[_Def] = CADENAS
                          ) -> Set[str]:
    """Todas las etiquetas que alguna cadena puede necesitar.

    La usa el test estructural: un eslabon que el motor ya no emite
    deja su cadena muerta para siempre, y una cadena muerta no avisa de
    nada -- es la version compuesta de "un criterio sin trampa no esta
    medido".
    """
    return {e for d in definiciones for g in d.requiere for e in g}
