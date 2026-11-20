"""Генерация иконки (assets/app.ico, assets/app.png) и фигур интерфейса (ui-kit/shapes.slint).

Форма «cookie» из набора фигур Material 3 Expressive, внутри щит с галочкой.
Запуск: python scripts/make-icons.py (нужен Pillow).
"""
import math
from pathlib import Path

from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parent.parent
S = 1024  # рисуем крупно и уменьшаем — так края сглажены
TEAL = (0, 106, 106, 255)
TEAL_LIGHT = (156, 241, 240, 255)
WHITE = (255, 255, 255, 255)


def cookie(cx, cy, r, lobes=9, depth=0.075, steps=720):
    pts = []
    for i in range(steps):
        t = 2 * math.pi * i / steps
        rr = r * (1 - depth + depth * math.cos(lobes * t))
        pts.append((cx + rr * math.cos(t - math.pi / 2), cy + rr * math.sin(t - math.pi / 2)))
    return pts


def shield(cx, cy, w, h, steps=200):
    # острый верх по центру, бока плавно сходятся к острию внизу
    top = cy - h / 2
    pts = [(cx - w / 2, top + h * 0.14), (cx, top), (cx + w / 2, top + h * 0.14)]
    for i in range(steps + 1):  # правая сторона к острию
        t = i / steps
        x = cx + w / 2 * (1 - t ** 1.6)
        y = top + h * 0.14 + (h * 0.86) * (math.sin(t * math.pi / 2) ** 0.9)
        pts.append((x, y))
    for i in range(steps, -1, -1):  # левая сторона обратно
        t = i / steps
        x = cx - w / 2 * (1 - t ** 1.6)
        y = top + h * 0.14 + (h * 0.86) * (math.sin(t * math.pi / 2) ** 0.9)
        pts.append((x, y))
    return pts


def render(size):
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.polygon(cookie(S / 2, S / 2, S * 0.49), fill=TEAL)
    d.polygon(shield(S / 2, S * 0.51, S * 0.46, S * 0.56), fill=WHITE)
    # галочка цвета фона
    w = S * 0.055
    a, b, c = (S * 0.405, S * 0.515), (S * 0.475, S * 0.585), (S * 0.605, S * 0.445)
    d.line([a, b, c], fill=TEAL, width=int(w), joint="curve")
    for p in (a, c):
        d.ellipse([p[0] - w / 2, p[1] - w / 2, p[0] + w / 2, p[1] + w / 2], fill=TEAL)
    return img.resize((size, size), Image.LANCZOS)


def main():
    big = render(256)
    big.save(ROOT / "assets" / "app.png")
    sizes = [16, 20, 24, 32, 40, 48, 64, 128, 256]
    big.save(ROOT / "assets" / "app.ico", sizes=[(s, s) for s in sizes])
    print("assets/app.ico, assets/app.png")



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
