# -*- coding: utf-8 -*-
"""Genera las dos figuras del triptico.

La regla que las define: **el lienzo se declara en pulgadas al tamano final
impreso**, de modo que un punto de matplotlib es un punto sobre el carton.
La primera version se dibujo a 14 pulgadas y se coloco a 26 cm: todo quedo
escalado al 0.6, la letra interior bajo a 2.5 mm y no se leia ni de cerca,
mucho menos a los dos metros que exige el checklist. El tamano de la letra
de una figura no se puede elegir sin saber a que tamano se va a imprimir.

ANCHO_CM tiene que coincidir con ANCHO_FIG_CM de construir.py.
"""
from __future__ import annotations

from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt                      # noqa: E402
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch, Rectangle  # noqa: E402

NAVY = "#1F3864"
TEAL = "#0E7C7B"
AMBER = "#E09F3E"
BG = "#F4F6F8"
BORDE = "#C4CCD6"
GRIS = "#5A6370"

ANCHO_CM = 26.0
ANCHO_IN = ANCHO_CM / 2.54          # un punto aqui = un punto impreso
SALIDA = Path(__file__).parent.parent / "figuras"
plt.rcParams["font.family"] = "Calibri"


def figura_ciclo() -> None:
    alto_in = 2.95
    fig, ax = plt.subplots(figsize=(ANCHO_IN, alto_in), dpi=300)
    ax.set_xlim(-1.6, 101.6); ax.set_ylim(-2, 102); ax.axis("off")

    # Las cajas van anchas y la letra justa: con cuatro cuerpos repartiendo
    # 26 cm, un titulo como «CORROBORAR» a 21 pt no cabe y se sale por los
    # dos lados. Se mide al revés que en pantalla: primero cuanto mide la
    # palabra mas larga, despues cuanto puede medir la caja.
    pasos = [("1 · ATACAR",     "12 vectores reales\ndel OWASP Top 10"),
             ("2 · CORROBORAR", "se repite con un\nvalor inofensivo"),
             ("3 · CORREGIR",   "la IA propone;\nel catálogo valida"),
             ("4 · VERIFICAR",  "se vuelve a atacar\ny se prueba la web")]
    w, gap = 22.75, 3.0
    y0, h, cab = 26, 62, 19
    for i, (tit, txt) in enumerate(pasos):
        x = i * (w + gap)
        ax.add_patch(FancyBboxPatch((x, y0), w, h,
                     boxstyle="round,pad=0.3,rounding_size=1.4",
                     fc="white", ec=TEAL, lw=2.4))
        ax.add_patch(Rectangle((x, y0 + h - cab), w, cab, fc=TEAL, ec="none"))
        ax.text(x + w / 2, y0 + h - cab / 2, tit, ha="center", va="center",
                color="white", fontsize=17, fontweight="bold")
        ax.text(x + w / 2, y0 + (h - cab) / 2, txt, ha="center", va="center",
                color=NAVY, fontsize=15, linespacing=1.4)
        if i < 3:
            ax.add_patch(FancyArrowPatch((x + w + 0.4, y0 + (h - cab) / 2),
                                         (x + w + gap - 0.4, y0 + (h - cab) / 2),
                         arrowstyle="-|>", mutation_scale=20, color=AMBER, lw=3))
    # carril de retorno, por debajo: no cruza ninguna caja
    xi, xd, yr = w / 2, 3 * (w + gap) + w / 2, 13
    ax.plot([xd, xd], [y0 - 0.4, yr], color=NAVY, lw=2.2, ls=(0, (4, 2.6)))
    ax.plot([xd, xi], [yr, yr], color=NAVY, lw=2.2, ls=(0, (4, 2.6)))
    ax.add_patch(FancyArrowPatch((xi + 0.3, yr), (xi, y0 - 0.4),
                 arrowstyle="-|>", mutation_scale=20, color=NAVY, lw=2.2,
                 ls=(0, (4, 2.6))))
    ax.text(50, yr - 4.5, "si la falla sigue abierta, el ciclo se repite",
            ha="center", va="top", color=NAVY, fontsize=16, style="italic")
    fig.savefig(SALIDA / "fig1_ciclo.png", dpi=300, facecolor="white",
                bbox_inches="tight", pad_inches=0.04)
    plt.close(fig)


def figura_resultados() -> None:
    alto_in = 4.15
    fig = plt.figure(figsize=(ANCHO_IN, alto_in), dpi=300)
    # wspace holgado: las etiquetas del eje y de las barras se dibujan FUERA
    # de su area, hacia la izquierda, y con poco hueco se montan sobre la
    # matriz. Paso por eso al agrandar la letra.
    gs = fig.add_gridspec(1, 2, width_ratios=[1, 1.0], wspace=0.55,
                          left=0.005, right=0.985, top=0.95, bottom=0.17)

    axm = fig.add_subplot(gs[0, 0]); axm.axis("off")
    axm.set_xlim(0, 100); axm.set_ylim(0, 100)
    axm.text(50, 100, "Matriz de confusión del ciclo", ha="center", va="top",
             fontsize=20, fontweight="bold", color=NAVY)
    axm.text(50, 86, "72 escenarios  ·  2 objetivos × 12 vectores × 3 repeticiones",
             ha="center", va="top", fontsize=13.5, color=NAVY)
    axm.text(24, 73, "objetivo vulnerable", ha="center", fontsize=14,
             color=NAVY, fontweight="bold")
    axm.text(76, 73, "objetivo corregido", ha="center", fontsize=14,
             color=NAVY, fontweight="bold")
    # Los dos ceros son el MEJOR resultado posible. El ambar es el color de
    # aviso, asi que ahi no va: en gris neutro, y los aciertos en verde.
    celdas = [((0, 35), "VP", "72", "acierta donde hay falla", TEAL, BG, NAVY),
              ((52, 35), "FP", "0", "no inventa ninguna", BORDE, "white", GRIS),
              ((0, 0), "FN", "0", "no se le escapa ninguna", BORDE, "white", GRIS),
              ((52, 0), "VN", "72", "acierta donde ya no hay", TEAL, BG, NAVY)]
    for (x, y), sig, val, txt, ec, fc, ct in celdas:
        axm.add_patch(FancyBboxPatch((x, y), 48, 32,
                      boxstyle="round,pad=0.3,rounding_size=1.4",
                      fc=fc, ec=ec, lw=2.6))
        axm.text(x + 24, y + 21, val, ha="center", va="center",
                 fontsize=42, fontweight="bold", color=ct)
        axm.text(x + 24, y + 10.5, sig, ha="center", va="center",
                 fontsize=17, fontweight="bold", color=GRIS if ec == BORDE else ec)
        axm.text(x + 24, y + 4, txt, ha="center", va="center",
                 fontsize=11.5, color=ct)

    axb = fig.add_subplot(gs[0, 1])
    crit = ["Detección", "Mitigación\nverificada", "Funcionalidad\npreservada"]
    obt, umb = [100, 100, 100], [80, 80, 100]
    ypos = list(range(len(crit)))[::-1]
    axb.barh(ypos, obt, height=.44, color=TEAL, zorder=3)
    for i, (o, u) in enumerate(zip(obt, umb)):
        y = ypos[i]
        axb.plot([u, u], [y - .30, y + .30], color=AMBER, lw=3.4, zorder=4)
        axb.text(o + 3, y, f"{o} %", va="center", fontsize=18,
                 fontweight="bold", color=NAVY)
        axb.text(u - 2, y - .40, f"umbral {u} %", va="top", ha="right",
                 fontsize=12, color=AMBER, zorder=5)
    axb.set_yticks(ypos); axb.set_yticklabels(crit, fontsize=15, color=NAVY)
    axb.set_xlim(0, 124); axb.set_xticks([0, 50, 100])
    axb.set_ylim(-0.55, len(crit) - 0.35)
    axb.tick_params(axis="x", labelsize=13, colors=NAVY)
    for s in ("top", "right"):
        axb.spines[s].set_visible(False)
    for s in ("left", "bottom"):
        axb.spines[s].set_color(BORDE)
    axb.grid(axis="x", color=BORDE, lw=.8, zorder=0)
    axb.set_title("Criterios de éxito frente al umbral", fontsize=20,
                  fontweight="bold", color=NAVY, pad=12)
    # El pie va al pie de la FIGURA, no dentro del area de las barras: ahi
    # cruzaba el eje.
    fig.text(0.5, 0.045,
             "Detección por vector: 0.67 s (umbral < 5 s)      ·      "
             "Análisis con IA: 24.7 a 40.7 s (umbral < 20 s, NO cumplido)",
             ha="center", va="center", fontsize=13.5, color=NAVY)
    fig.savefig(SALIDA / "fig2_resultados.png", dpi=300, facecolor="white",
                bbox_inches="tight", pad_inches=0.05)
    plt.close(fig)


if __name__ == "__main__":
    from PIL import Image
    SALIDA.mkdir(exist_ok=True)
    figura_ciclo()
    figura_resultados()
    for nombre in ("fig1_ciclo", "fig2_resultados"):
        im = Image.open(SALIDA / f"{nombre}.png")
        asp = im.size[0] / im.size[1]
        print(f"{nombre:18s} {im.size[0]}x{im.size[1]}  aspecto {asp:.3f}  "
              f"-> {ANCHO_CM:.1f} x {ANCHO_CM / asp:.1f} cm impresos")
