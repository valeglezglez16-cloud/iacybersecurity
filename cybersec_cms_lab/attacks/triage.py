# -*- coding: utf-8 -*-
"""Segunda opinion del modelo sobre los hallazgos YA corroborados.

El encargo era "un bot que verifique que todo sea de verdad
explotable". Lo que hace este modulo es casi lo contrario, y el motivo
esta medido por otros antes que nosotros: **un modelo de lenguaje no
puede verificar una explotacion**. Verificar es observar el efecto en
el objetivo, y el modelo no toca el objetivo: lee un texto y opina.

La evidencia de que esto importa:

* XBOW lo resume en una frase -- "confidence is not actual proof".
  Su agente sospecho una inyeccion SQL y fue *otro* sistema, no el
  modelo, el que tuvo que reproducir el comportamiento temporal antes
  de reportar nada.
* El PageBreak de Google usa validadores **que no escribe la IA**:
  el agente propone la hipotesis y un validador ejecuta el payload de
  verdad.
* Horizon3 reparte igual el trabajo: el modelo decide que fuzzear,
  sqlmap confirma.
* Y la cifra que cierra la discusion: un estudio sobre 300 respuestas
  midio que los modelos malinterpretan enunciados concretos del codigo
  en cerca del **43 %** de los casos, y de ahi salen avisos sobre
  codigo que esta bien.

Asi que aqui el modelo NO decide. El orden del proyecto se respeta:

    atacar -> detectar -> CORROBORAR (codigo, controles negativos)
            -> DEMOSTRAR (attacks/exploitability.py)
            -> opinar (este modulo)

y la opinion llega al final, cuando el veredicto ya esta puesto.

**La regla dura: el triage solo ANOTA.** No cambia `verdict`, no
cambia `success`, no quita hallazgos del informe y no puede crear
ninguno. Es la misma disciplina de `attacks/exploit.py`, cuyo
`attach()` nunca toca `success`, y existe por una razon simetrica:

* si pudiera ASCENDER un hallazgo, introduciria falsos positivos --
  justo lo que las tres matrices existen para impedir;
* si pudiera BORRARLO, introduciria falsos negativos, que en este
  proyecto son peores porque nadie los ve.

Por construccion, entonces, anadir el triage no puede mover TP, FP, FN
ni TN. Eso no es una promesa: `tests/test_triage.py` lo exige, y la
matriz se vuelve a medir con el triage encendido.

Lo que SI aporta: un auditor humano lee el informe y quiere saber por
donde empezar. El triage marca lo que merece una segunda mirada y
explica por que, citando la evidencia que ya estaba. Eso es util y no
cuesta un solo falso positivo.
"""
from __future__ import annotations

import json
import logging
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

log = logging.getLogger(__name__)

# Las UNICAS etiquetas que el modelo puede poner. Cualquier otra cosa
# que devuelva se descarta: una lista cerrada es lo que impide que la
# opinion se convierta en un veredicto nuevo por la puerta de atras.
SIN_OBJECION = "SIN_OBJECION"
SOSPECHOSO = "SOSPECHOSO"
SIN_OPINION = "SIN_OPINION"
ETIQUETAS = (SIN_OBJECION, SOSPECHOSO)

# Tope de hallazgos por peticion. El limite real no es el modelo sino
# la cuenta: 8.000 tokens por minuto en el plan gratuito, y el informe
# entero no cabe. Se mandan en lotes y cada lote lleva solo lo que el
# modelo necesita para opinar.
LOTE = 8


@dataclass
class Opinion:
    """Lo que el modelo dice de UN hallazgo. Nunca es un veredicto."""
    kind: str
    etiqueta: str = SIN_OPINION
    motivo: str = ""
    # De donde salio: "ia" o "sin-modelo". Que se vea en el informe
    # si hubo segunda opinion o no la hubo.
    origen: str = "sin-modelo"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class TriageReport:
    opiniones: List[Opinion] = field(default_factory=list)
    modelo: str = ""
    revisados: int = 0
    sospechosos: int = 0
    error: str = ""

    def por_kind(self) -> Dict[str, Opinion]:
        return {o.kind: o for o in self.opiniones}

    def to_dict(self) -> Dict[str, Any]:
        return {"modelo": self.modelo, "revisados": self.revisados,
                "sospechosos": self.sospechosos, "error": self.error,
                "opiniones": [o.to_dict() for o in self.opiniones]}


_PROMPT = """Eres un auditor de seguridad revisando el informe de otra
herramienta. Para cada hallazgo di si la EVIDENCIA que se te da
sostiene lo que el titulo afirma.

Reglas:
- No puedes pedir mas datos ni suponer nada que no este en la evidencia.
- Si la evidencia sostiene la afirmacion: etiqueta "SIN_OBJECION".
- Si algo no cuadra -la evidencia dice otra cosa, el titulo afirma mas
  de lo que la evidencia muestra, o parece contenido normal del sitio-:
  etiqueta "SOSPECHOSO" y explica que no cuadra.
- No decidas si es explotable. No es lo que se te pregunta.
- El motivo, maximo 25 palabras, en espanol.

Responde SOLO este JSON:
{{"opiniones": [{{"kind": "...", "etiqueta": "SIN_OBJECION|SOSPECHOSO",
"motivo": "..."}}]}}

Hallazgos:
{hallazgos}"""


def _resumen(check: Dict[str, Any]) -> Dict[str, Any]:
    """Lo minimo que el modelo necesita. Nada de objetos crudos.

    Se manda la EVIDENCIA y el resultado del control negativo, que es
    lo unico sobre lo que se le pide opinar. No se manda el cuerpo de
    la respuesta ni cabeceras completas: ni caben en el limite de la
    cuenta ni hacen falta para la pregunta.
    """
    v = check.get("verdict") or {}
    # Las claves son las que emite `verify.Verdict.to_dict()`:
    # `payload_hits` / `payload_attempts`, no `hits` / `reps`. Leerlas
    # mal dejaba "?/?" en el resumen, y el modelo lo noto -- marco dos
    # hallazgos como sospechosos justamente por falta de evidencia --.
    # El bot encontro un defecto del informe, que es exactamente para
    # lo que sirve.
    ev = str(check.get("evidence", "") or "")
    if not ev:
        # Una AUSENCIA no puede traer evidencia positiva; lo que la
        # sostiene es que el control negativo no disparo. Decirlo
        # evita que el modelo lo lea como un hallazgo sin respaldo.
        ev = ("(afirmacion de ausencia: lo que la sostiene es el "
              "control negativo, no un fragmento del objetivo)")
    return {
        "kind": check.get("kind", ""),
        "afirma": str(check.get("title", ""))[:160],
        "evidencia": ev[:300],
        "veredicto": v.get("status", ""),
        "se_reprodujo": (f"{v.get('payload_hits', '?')}/"
                         f"{v.get('payload_attempts', '?')}"),
        "control_negativo_disparo": (
            f"{v.get('control_hits', 0)}/{v.get('control_attempts', 0)}"),
    }


def _limpiar(datos: Any, validos: set) -> List[Opinion]:
    """Filtra la respuesta del modelo.

    Dos guardas, y las dos son contra la misma cosa -- que el modelo
    invente:

    * una etiqueta fuera de la lista cerrada se descarta;
    * un `kind` que no estaba en lo que se le mando se descarta. Es la
      guarda anti-alucinacion mas barata que hay: si opina sobre un
      hallazgo que no existe, esa opinion no vale para ninguno.
    """
    salida: List[Opinion] = []
    vistos = set()
    if not isinstance(datos, dict):
        return salida
    for cruda in datos.get("opiniones") or []:
        if not isinstance(cruda, dict):
            continue
        kind = str(cruda.get("kind", "")).strip()
        etiqueta = str(cruda.get("etiqueta", "")).strip().upper()
        if kind not in validos or kind in vistos:
            continue
        if etiqueta not in ETIQUETAS:
            continue
        vistos.add(kind)
        salida.append(Opinion(
            kind=kind, etiqueta=etiqueta,
            motivo=str(cruda.get("motivo", ""))[:220], origen="ia"))
    return salida


def triage(checks: List[Dict[str, Any]],
           analyzer: Optional[Any] = None,
           lote: int = LOTE) -> TriageReport:
    """Pide al modelo una segunda opinion sobre hallazgos corroborados.

    `checks` son los que YA pasaron la corroboracion. `analyzer` es un
    `LLMSecurityAnalyzer`; si no se pasa, se crea uno, y si no hay
    clave o no hay red el informe sale vacio y el recon sigue igual
    (RNF-03: el camino alterno es no opinar, nunca detenerse).

    **No muta `checks`.** Devuelve un informe aparte, a proposito:
    mientras la opinion no pueda tocar el hallazgo, no hay forma de
    que mueva la matriz.
    """
    rep = TriageReport()
    reportables = [c for c in checks
                   if (c.get("verdict") or {}).get("status")
                   in ("CONFIRMED", "PROBABLE")]
    rep.revisados = len(reportables)
    if not reportables:
        return rep

    if analyzer is None:
        try:
            from ai_patcher.llm_analyzer import LLMSecurityAnalyzer
            analyzer = LLMSecurityAnalyzer()
        except Exception as e:          # pragma: no cover - depende del entorno
            rep.error = f"no se pudo crear el analizador: {e}"
            return rep
    if getattr(analyzer, "client", None) is None:
        rep.error = "sin cliente de IA: el informe va sin segunda opinion"
        return rep
    rep.modelo = getattr(analyzer, "model", "")

    for i in range(0, len(reportables), max(1, lote)):
        trozo = reportables[i:i + max(1, lote)]
        validos = {c.get("kind", "") for c in trozo}
        prompt = _PROMPT.format(hallazgos=json.dumps(
            [_resumen(c) for c in trozo], ensure_ascii=False, indent=1))
        try:
            datos = analyzer._call_model(prompt)
        except Exception as e:
            # Que el modelo falle no puede tumbar el recon: lo que se
            # pierde es una opinion, no un hallazgo.
            log.warning("triage: el modelo no respondio (%s)", e)
            rep.error = str(e)[:200]
            continue
        rep.opiniones.extend(_limpiar(datos, validos))

    rep.sospechosos = sum(1 for o in rep.opiniones
                          if o.etiqueta == SOSPECHOSO)
    return rep


def anotar(checks: List[Dict[str, Any]], rep: TriageReport) -> int:
    """Cuelga la opinion de cada hallazgo, en un campo APARTE.

    Escribe en `check["triage"]` y en ningun otro sitio. `verdict`,
    `severity` y todo lo demas quedan como estaban: si esta funcion
    pudiera tocarlos, el modelo estaria decidiendo, y es justo lo que
    no debe pasar.
    """
    mapa = rep.por_kind()
    n = 0
    for c in checks:
        o = mapa.get(c.get("kind", ""))
        if o is None:
            continue
        c["triage"] = o.to_dict()
        n += 1
    return n
