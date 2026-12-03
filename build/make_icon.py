"""Uygulama ikonunu (ico + png) uretir.

Calistirma:  python build/make_icon.py
"""

from __future__ import annotations

import os

from PIL import Image, ImageDraw

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ASSETS = os.path.join(ROOT, "build", "assets")


def draw_icon(size: int = 512) -> Image.Image:
    img = Image.new("RGBA", (size, size), (13, 17, 23, 255))
    draw = ImageDraw.Draw(img)

    # dikey gradyan
    for y in range(size):
        t = y / max(1, size - 1)
        draw.line(
            [(0, y), (size, y)],
            fill=(int(15 + 14 * t), int(23 + 30 * t), int(42 + 60 * t), 255),
        )

    # yumusak isik
    glow = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    gdraw = ImageDraw.Draw(glow)
    gdraw.ellipse([size * 0.12, size * 0.05, size * 0.72, size * 0.65], fill=(88, 166, 255, 70))
    img = Image.alpha_composite(img, glow)
    draw = ImageDraw.Draw(img)

    # kalkan
    shield = [
        (size * 0.50, size * 0.10),
        (size * 0.82, size * 0.22),
        (size * 0.80, size * 0.58),
        (size * 0.50, size * 0.86),
        (size * 0.20, size * 0.58),
        (size * 0.18, size * 0.22),
    ]
    draw.polygon(shield, fill=(22, 27, 34, 255), outline=(88, 166, 255, 255), width=int(size * 0.022))

    # buyutec cami
    cx, cy, r = size * 0.46, size * 0.45, size * 0.15
    draw.ellipse([cx - r, cy - r, cx + r, cy + r], outline=(126, 231, 135, 255), width=int(size * 0.032))
    handle_w = int(size * 0.075)
    draw.line(
        [(cx + r * 0.72, cy + r * 0.72), (size * 0.70, size * 0.70)],
        fill=(126, 231, 135, 255),
        width=handle_w,
    )
    draw.ellipse([cx - r * 0.42, cy - r * 0.42, cx + r * 0.42, cy + r * 0.42], fill=(126, 231, 135, 110))

    # kalkanin icinde W harfi
    try:
        from PIL import ImageFont

        font = ImageFont.truetype("arialbd.ttf", int(size * 0.20))
        draw.text((size * 0.50, size * 0.30), "W", font=font, fill=(240, 246, 252, 235), anchor="mm")
    except Exception:
        pass

    return img


def main() -> None:
    os.makedirs(ASSETS, exist_ok=True)
    icon = draw_icon(512)
    icon.save(os.path.join(ASSETS, "icon.png"))
    icon.save(
        os.path.join(ASSETS, "icon.ico"),
        sizes=[(16, 16), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
    )
    print("Ikonlar yazildi: {}".format(ASSETS))


if __name__ == "__main__":
    main()
