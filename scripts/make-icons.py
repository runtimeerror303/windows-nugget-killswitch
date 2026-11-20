"""Иконки (assets/nugget.ico, assets/nugget.png) и фигуры интерфейса (ui-kit/shapes.slint).

Исходник иконки — assets/icon.png. Из него вырезается непрозрачная часть,
вписывается в квадрат с небольшим полем и сохраняется:
- nugget.ico — все размеры для exe, панели задач, трея и ярлыков (16…256);
- nugget.png — 256×256 для окна и установщика.

Запуск: python scripts/make-icons.py (нужен Pillow).
"""
import math
from pathlib import Path

from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "assets"
ICO_SIZES = [16, 20, 24, 32, 40, 48, 64, 96, 128, 256]


def square_source():
    """Исходник, обрезанный по непрозрачной части и вписанный в квадрат."""
    src = Image.open(ASSETS / "icon.png").convert("RGBA")
    src = src.crop(src.getchannel("A").getbbox())
    side = int(max(src.size) * 1.04)
    sq = Image.new("RGBA", (side, side), (0, 0, 0, 0))
    sq.paste(src, ((side - src.width) // 2, (side - src.height) // 2), src)
    return sq


def main():
    sq = square_source()
    frames = [sq.resize((n, n), Image.LANCZOS) for n in ICO_SIZES]
    frames[-1].save(ASSETS / "nugget.png")
    # Каждый размер уменьшается из исходника отдельно, а не из соседнего кадра.
    frames[-1].save(
        ASSETS / "nugget.ico",
        format="ICO",
        sizes=[f.size for f in frames],
        append_images=frames[:-1],
    )
    print("assets/nugget.ico, assets/nugget.png")


# --- Фигуры M3 Expressive для интерфейса (ui-kit/shapes.slint) ---

def shape_path(lobes, depth, steps, r=12.0):
    pts = []
    for i in range(steps):
        t = 2 * math.pi * i / steps
        rr = r * (1 - depth + depth * math.cos(lobes * t))
        pts.append((12 + rr * math.cos(t - math.pi / 2), 12 + rr * math.sin(t - math.pi / 2)))
    return "M" + " L".join(f"{x:.2f} {y:.2f}" for x, y in pts) + " Z"


def wave_path(length=480, wavelength=40, amp=4.0, mid=6.0):
    # полуволна синуса ≈ кубическая кривая Безье
    k = wavelength / 2
    d = [f"M0 {mid}"]
    x, sign = 0, -1
    while x < length:
        c = amp * 1.33 * sign
        d.append(f"C{x + k * 0.36:.2f} {mid + c:.2f} {x + k * 0.64:.2f} {mid + c:.2f} {x + k:.2f} {mid}")
        x += k
        sign = -sign
    return " ".join(d)


def write_shapes():
    out = ROOT / "ui-kit" / "shapes.slint"
    out.write_text(
        "// Сгенерировано scripts/make-icons.py — не править вручную.\n"
        "// Фигуры Material 3 Expressive в рамке 24×24 и волна для индикатора прогресса.\n\n"
        "export global Shapes {\n"
        f'    out property <string> cookie9: "{shape_path(9, 0.08, 108)}";\n'
        f'    out property <string> burst12: "{shape_path(12, 0.13, 144)}";\n'
        f'    out property <string> clover4: "{shape_path(4, 0.16, 96)}";\n'
        f'    out property <string> soft-circle: "{shape_path(6, 0.03, 72)}";\n'
        "    // Волна: ширина 480, высота 12, длина волны 40.\n"
        f'    out property <string> wave: "{wave_path()}";\n'
        "}\n",
        encoding="utf-8",
        newline="\n",
    )
    print("ui-kit/shapes.slint")


if __name__ == "__main__":
    main()
    write_shapes()
