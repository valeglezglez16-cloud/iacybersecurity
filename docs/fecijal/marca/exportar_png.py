"""Exporta la marca IACIBERSECURITY a PNG, sin dependencias nuevas.

El formulario del poster acepta JPG/PNG/GIF/WEBP, no SVG. Aqui no hay
cairosvg ni Inkscape, asi que la marca se dibuja con Pillow desde la
MISMA geometria del SVG, no se convierte. Se dibuja a 8x y se reduce
con LANCZOS porque `ImageDraw.arc` no suaviza bordes.

Uso:
    python exportar_png.py
"""

from __future__ import annotations

import math
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

AQUI = Path(__file__).parent
AZUL = (10, 132, 255, 255)          # --accent del proyecto
SS = 8                               # supermuestreo


def _fuente(px: int, negrita: bool = True):
    """SF donde exista, Inter o Segoe UI en el resto."""
    candidatas = ([
        "C:/Windows/Fonts/segoeuisb.ttf", "C:/Windows/Fonts/seguisb.ttf",
        "C:/Windows/Fonts/segoeuib.ttf", "C:/Windows/Fonts/arialbd.ttf",
    ] if negrita else [
        "C:/Windows/Fonts/segoeui.ttf", "C:/Windows/Fonts/arial.ttf",
    ])
    for ruta in candidatas:
        try:
            return ImageFont.truetype(ruta, px)
        except Exception:
            continue
    return ImageFont.load_default()


def dibujar_icono(lado: int, tinta=(11, 11, 12, 255)) -> Image.Image:
    """El anillo del ciclo y la comprobacion del cierre.

    Geometria identica al SVG: circulo de radio 24 en un lienzo de 64.
    Los angulos de Pillow van desde las 3 en punto y crecen en el
    sentido del reloj, que es justo como se recorre el ciclo.
    """
    n = lado * SS
    img = Image.new("RGBA", (n, n), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    e = n / 64.0                              # escala respecto al SVG
    caja = [8 * e, 8 * e, 56 * e, 56 * e]     # circulo r=24 centrado
    grosor = max(1, round(5 * e))

    # Tres cuartos en gris: atacar, detectar, parchear.
    d.arc(caja, 270, 180, fill=tinta[:3] + (90,), width=grosor)
    # El ultimo tramo, en azul: verificar el cierre.
    d.arc(caja, 180, 242, fill=AZUL, width=grosor)

    # Punta de flecha en el extremo del tramo azul, cerrando el ciclo.
    ang = math.radians(242)
    px, py = 32 * e + 24 * e * math.cos(ang), 32 * e + 24 * e * math.sin(ang)
    for giro in (150, 250):                   # dos trazos en V
        a2 = ang + math.radians(giro)
        d.line([px, py, px + 9 * e * math.cos(a2), py + 9 * e * math.sin(a2)],
               fill=AZUL, width=grosor, joint="curve")

    # El trazo interior: palomita de verificacion Y V de Vale. El
    # brazo izquierdo se alarga y se levanta hasta que lee como V; el
    # derecho queda mas alto, que es lo que lo mantiene legible como
    # palomita. Una sola forma, dos lecturas.
    vertices = [(21.5 * e, 24.5 * e), (30 * e, 40 * e), (44 * e, 21.5 * e)]
    d.line(vertices, fill=tinta, width=max(1, round(5.5 * e)), joint="curve")
    # Extremos redondeados: Pillow no tiene stroke-linecap.
    r = round(2.75 * e)
    for cx, cy in (vertices[0], vertices[2]):
        d.ellipse([cx - r, cy - r, cx + r, cy + r], fill=tinta)

    return img.resize((lado, lado), Image.LANCZOS)


def dibujar_horizontal(ancho: int, tinta=(11, 11, 12, 255)) -> Image.Image:
    alto = round(ancho * 72 / 420)
    icono_lado = round(alto * 56 / 72)
    img = Image.new("RGBA", (ancho, alto), (0, 0, 0, 0))
    img.alpha_composite(dibujar_icono(icono_lado, tinta),
                        (round(alto * 4 / 72), round(alto * 4 / 72)))
    d = ImageDraw.Draw(img)
    x = round(ancho * 84 / 420)
    f1 = _fuente(round(alto * 27 / 72), True)
    f2 = _fuente(round(alto * 11 / 72), False)
    # "IA" en azul: el unico acento del sistema.
    d.text((x, round(alto * 40 / 72)), "IA", font=f1, fill=AZUL, anchor="ls")
    ancho_ia = d.textlength("IA", font=f1)
    d.text((x + ancho_ia, round(alto * 40 / 72)), "CIBERSECURITY",
           font=f1, fill=tinta, anchor="ls")
    d.text((x + 1, round(alto * 58 / 72)), "A U D I T O R I A   V E R I F I C A D A",
           font=f2, fill=tinta[:3] + (140,), anchor="ls")
    return img


def main() -> None:
    claro = (11, 11, 12, 255)
    oscuro = (245, 245, 247, 255)
    salidas = []
    for lado in (512, 256, 128, 64):
        p = AQUI / f"icono-{lado}.png"
        dibujar_icono(lado, claro).save(p)
        salidas.append(p)
    p = AQUI / "icono-512-oscuro.png"
    dibujar_icono(512, oscuro).save(p)
    salidas.append(p)

    p = AQUI / "horizontal-1260.png"
    dibujar_horizontal(1260, claro).save(p)
    salidas.append(p)
    p = AQUI / "horizontal-1260-oscuro.png"
    dibujar_horizontal(1260, oscuro).save(p)
    salidas.append(p)

    # Version sobre blanco: algunos formularios no manejan bien la
    # transparencia y la rellenan de negro.
    base = Image.new("RGBA", (1260, 216), (255, 255, 255, 255))
    marca = dibujar_horizontal(1260, claro)
    base.alpha_composite(marca, (0, (216 - marca.height) // 2))
    p = AQUI / "horizontal-1260-fondo-blanco.png"
    base.convert("RGB").save(p, quality=95)
    salidas.append(p)

    for s in salidas:
        print(f"  {s.name:32s} {s.stat().st_size/1024:7.1f} KB")


if __name__ == "__main__":
    main()
