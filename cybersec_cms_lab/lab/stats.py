"""Intervalos de confianza para las tasas del Capitulo IV.

Una tasa del 100 % sobre 24 casos y una del 100 % sobre 2 400 se
escriben igual y no dicen lo mismo. El arnes reportaba el punto
(`tasa_deteccion = 100.0`) sin el intervalo, asi que el informe no
permitia distinguirlas: un lector no podia saber cuanto de ese 100 %
sostiene la medicion y cuanto es el tamano de la muestra.

Dos decisiones que conviene tener a la vista:

1. **La unidad es el CASO, no la repeticion.** El arnes corre cada
   escenario `reps` veces contra el mismo codigo y con el camino del
   catalogo, que es determinista: tres repeticiones del mismo caso no
   son tres ensayos independientes, son el mismo ensayo observado tres
   veces. Sirven para medir estabilidad (ver `lab.metrics.dispersion`),
   no para inflar n. Por eso el intervalo se calcula sobre los casos
   distintos (objetivo x vector) y un caso cuenta como acierto solo si
   acerto en TODAS sus repeticiones. Con 2 objetivos y 12 vectores,
   n = 24, no 72.

2. **Clopper-Pearson, no la aproximacion normal.** Con proporciones en
   el borde (0 % o 100 %) el intervalo de Wald colapsa a ancho cero y
   afirma una certeza que la muestra no da. Clopper-Pearson es exacto
   (sale de la binomial, no de una aproximacion) y conservador: su
   cobertura real nunca baja del nivel nominal. Se ofrece Wilson como
   referencia porque es el que suelen pedir los revisores.

Modulo puro: sin red, sin IO y sin dependencias fuera de la biblioteca
estandar (no usa scipy; la cola binomial se suma con `math.comb` y el
limite se busca por biseccion, que para los n de este proyecto es
exacto a efectos practicos).
"""
from __future__ import annotations

import math
from dataclasses import asdict, dataclass
from typing import Any, Dict, Iterable, Tuple

# z para los niveles habituales; evita depender de scipy para un cuantil.
_Z = {0.90: 1.6448536269514722, 0.95: 1.959963984540054,
      0.99: 2.5758293035489004}


def _validar(k: int, n: int) -> None:
    if n < 0 or k < 0 or k > n:
        raise ValueError(f"proporcion invalida: k={k}, n={n}")


def _cola_superior(k: int, n: int, p: float) -> float:
    """P(X >= k) con X ~ Binomial(n, p)."""
    if k <= 0:
        return 1.0
    return sum(math.comb(n, i) * (p ** i) * ((1.0 - p) ** (n - i))
               for i in range(k, n + 1))


def _cola_inferior(k: int, n: int, p: float) -> float:
    """P(X <= k) con X ~ Binomial(n, p)."""
    if k >= n:
        return 1.0
    return sum(math.comb(n, i) * (p ** i) * ((1.0 - p) ** (n - i))
               for i in range(0, k + 1))


def _biseccion(f, objetivo: float, creciente: bool,
               iteraciones: int = 80) -> float:
    """Raiz de f(p) = objetivo en [0, 1], con f monotona."""
    lo, hi = 0.0, 1.0
    for _ in range(iteraciones):
        mid = (lo + hi) / 2.0
        if (f(mid) < objetivo) == creciente:
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2.0


def clopper_pearson(k: int, n: int, nivel: float = 0.95) -> Tuple[float, float]:
    """Intervalo exacto (bilateral) para una proporcion binomial.

    Devuelve `(bajo, alto)` en [0, 1]. Con n = 0 no hay informacion y el
    intervalo es el trivial (0, 1): devolver otra cosa seria inventar.
    """
    _validar(k, n)
    if n == 0:
        return 0.0, 1.0
    alfa = 1.0 - nivel
    # Limite inferior: el p para el que ver k o mas aciertos tiene
    # probabilidad alfa/2. P(X >= k) crece con p.
    bajo = 0.0 if k == 0 else _biseccion(
        lambda p: _cola_superior(k, n, p), alfa / 2.0, creciente=True)
    # Limite superior: el p para el que ver k o menos tiene probabilidad
    # alfa/2. P(X <= k) decrece con p.
    alto = 1.0 if k == n else _biseccion(
        lambda p: _cola_inferior(k, n, p), alfa / 2.0, creciente=False)
    return bajo, alto


def wilson(k: int, n: int, nivel: float = 0.95) -> Tuple[float, float]:
    """Intervalo de Wilson (score). Referencia, no el que se reporta."""
    _validar(k, n)
    if n == 0:
        return 0.0, 1.0
    z = _Z.get(round(nivel, 2))
    if z is None:
        raise ValueError(f"nivel no soportado: {nivel} (usa 0.90, 0.95 o 0.99)")
    p = k / n
    den = 1.0 + z * z / n
    centro = (p + z * z / (2 * n)) / den
    mitad = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return max(0.0, centro - mitad), min(1.0, centro + mitad)


def cota_superior_cero(n: int, nivel: float = 0.95) -> float:
    """Cota superior (unilateral) de una tasa cuando se observaron 0 de n.

    Es la "regla del tres" en su forma exacta: 1 - alfa**(1/n). Con
    n = 24 y 95 % da 11,7 %: no haber visto ningun falso positivo en 24
    casos es compatible con una tasa real de hasta ese valor. Decir
    "0 falsos positivos" sin esta cota se lee como "tasa cero".
    """
    if n <= 0:
        return 1.0
    return 1.0 - (1.0 - nivel) ** (1.0 / n)


@dataclass
class Proporcion:
    """Una tasa con su intervalo, lista para ir a una tabla."""

    aciertos: int
    total: int
    porcentaje: float
    ic_bajo: float          # en porcentaje
    ic_alto: float          # en porcentaje
    nivel: float = 0.95
    metodo: str = "Clopper-Pearson"

    def to_dict(self) -> dict:
        return asdict(self)

    def texto(self) -> str:
        """`100,0 % (IC 95 %: 85,8 a 100,0 %; 24 de 24)`."""
        if self.total == 0:
            return "sin datos"
        return (f"{self.porcentaje:.1f} % (IC {self.nivel * 100:.0f} %: "
                f"{self.ic_bajo:.1f} a {self.ic_alto:.1f} %; "
                f"{self.aciertos} de {self.total})")


def proporcion(k: int, n: int, nivel: float = 0.95) -> Proporcion:
    """Tasa k/n con su intervalo de Clopper-Pearson, en porcentaje."""
    bajo, alto = clopper_pearson(k, n, nivel)
    pct = (100.0 * k / n) if n else 0.0
    return Proporcion(aciertos=k, total=n, porcentaje=round(pct, 1),
                      ic_bajo=round(100.0 * bajo, 1),
                      ic_alto=round(100.0 * alto, 1), nivel=nivel)


def casos_independientes(escenarios: Iterable) -> Dict[tuple, list]:
    """Agrupa los escenarios por caso: (objetivo, vector) -> repeticiones.

    Acepta objetos con atributos `target` y `key` o diccionarios con
    esas claves, igual que `lab.metrics`.
    """
    casos: Dict[tuple, list] = {}
    for s in escenarios:
        if isinstance(s, dict):
            clave = (s.get("target", ""), s.get("key", ""))
        else:
            clave = (getattr(s, "target", ""), getattr(s, "key", ""))
        casos.setdefault(clave, []).append(s)
    return casos


def _campo(s, nombre: str) -> bool:
    if isinstance(s, dict):
        return bool(s.get(nombre))
    return bool(getattr(s, nombre, False))


def intervalos_del_ciclo(escenarios: Iterable,
                         nivel: float = 0.95) -> Dict[str, Any]:
    """Deteccion, mitigacion y falsas alarmas, por CASO y con intervalo.

    Reglas de conteo (todas conservadoras):

    - un caso esta DETECTADO si resulto explotable en todas sus
      repeticiones sobre el objetivo vulnerable;
    - un caso esta MITIGADO si se le aplico parche y dejo de ser
      explotable en todas sus repeticiones; el denominador son los
      casos con parche aplicado;
    - una FALSA ALARMA es un caso con parche aplicado que el detector
      siguio marcando en alguna repeticion. Es el complemento de la
      mitigacion visto desde el detector, y se reporta aparte porque es
      la cifra que se cita como "0 falsos positivos".
    """
    casos = casos_independientes(escenarios)
    n = len(casos)
    detectados = sum(
        1 for reps in casos.values()
        if all(_campo(s, "explotable_antes") for s in reps))
    con_parche = [reps for reps in casos.values()
                  if all(_campo(s, "parche_aplicado") for s in reps)]
    mitigados = sum(
        1 for reps in con_parche
        if all(_campo(s, "mitigado_despues") for s in reps))
    falsas = len(con_parche) - mitigados
    reps_por_caso = sorted({len(r) for r in casos.values()})

    fa = proporcion(falsas, len(con_parche), nivel)
    return {
        "nivel": nivel,
        "metodo": "Clopper-Pearson (exacto, bilateral)",
        "unidad": "caso (objetivo x vector)",
        "casos": n,
        "repeticiones_por_caso": reps_por_caso,
        "deteccion": proporcion(detectados, n, nivel).to_dict(),
        "mitigacion": proporcion(mitigados, len(con_parche), nivel).to_dict(),
        "falsas_alarmas": fa.to_dict(),
        # Solo tiene sentido como "cota" cuando se observaron cero.
        "falsas_alarmas_cota_superior_unilateral": (
            round(100.0 * cota_superior_cero(len(con_parche), nivel), 1)
            if falsas == 0 and con_parche else None),
    }


def format_intervalos_markdown(ic: Dict[str, Any]) -> str:
    """Tabla 12 del informe de validacion."""
    if not ic or not ic.get("casos"):
        return "_Sin casos validos para calcular intervalos._"

    def _fila(nombre: str, d: dict) -> str:
        p = Proporcion(**d)
        return (f"| {nombre} | {p.aciertos} de {p.total} | "
                f"{p.porcentaje:.1f} % | "
                f"{p.ic_bajo:.1f} a {p.ic_alto:.1f} % |")

    nivel = float(ic.get("nivel", 0.95)) * 100
    lineas = [
        f"| Indicador | Casos | Tasa | IC {nivel:.0f} % |",
        "|---|---|---|---|",
        _fila("Deteccion", ic["deteccion"]),
        _fila("Mitigacion verificada", ic["mitigacion"]),
        _fila("Falsas alarmas tras el parche", ic["falsas_alarmas"]),
    ]
    cota = ic.get("falsas_alarmas_cota_superior_unilateral")
    if cota is not None:
        lineas += [
            "",
            f"Con cero falsas alarmas observadas, la tasa real es menor "
            f"que **{cota:.1f} %** con {nivel:.0f} % de confianza "
            f"(cota unilateral exacta). Cero observadas no es tasa cero.",
        ]
    return "\n".join(lineas)
