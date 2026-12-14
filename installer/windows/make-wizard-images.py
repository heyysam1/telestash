#!/usr/bin/env python3
"""Generate the Inno Setup wizard images for Tele Stash.

Inno Setup only accepts BMP wizard images. This script renders the
large side image (welcome/finish pages) and the small header image
(inner pages) at every DPI scale Inno Setup asks for, using the app
logo and its colours: near-black background, red-orange gradient
(#F23A1D to #FF6A2B), off-white text (#F2EFE9).

Run from anywhere:  python3 make-wizard-images.py
Needs Pillow. Output BMPs land next to this script and are committed,
so CI does not need Python to build the installer.
"""

from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

HERE = Path(__file__).resolve().parent
LOGO = HERE / ".." / ".." / "assets" / "logo.png"

BG = (10, 10, 10)            # #0A0A0A
CARD = (23, 23, 23)          # #171717
TEXT = (242, 239, 233)       # #F2EFE9
MUTED = (168, 164, 156)
ACCENT_A = (242, 58, 29)     # #F23A1D
ACCENT_B = (255, 106, 43)    # #FF6A2B

# Inno Setup wizard image sizes per DPI scale (100/125/150/175/200%).
LARGE_SIZES = [(164, 314), (205, 393), (246, 471), (287, 550), (328, 628)]
SMALL_SIZES = [(55, 58), (69, 73), (83, 87), (96, 102), (110, 116)]

FONT_CANDIDATES = [
    Path.home() / ".fonts" / "Inter-Variable.ttf",
    Path("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"),
    Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"),
]


def font(size, bold=True):
    for path in FONT_CANDIDATES:
        if path.exists():
            f = ImageFont.truetype(str(path), size)
            if bold and "Variable" in path.name:
                try:
                    f.set_variation_by_name("Bold")
                except Exception:
                    pass
            return f
    return ImageFont.load_default()


def gradient(width, height, start, end, diagonal=True):
    """Smooth two-colour gradient, top-left to bottom-right."""
    small = Image.new("RGB", (256, 256))
    px = small.load()
    for y in range(256):
        for x in range(256):
            t = (x + y) / 510 if diagonal else y / 255
            px[x, y] = tuple(
                round(start[i] + (end[i] - start[i]) * t) for i in range(3)
            )
    return small.resize((width, height), Image.BILINEAR)


def circle_logo(diameter):
    """The app logo clipped to a circle, as in the app icon."""
    logo = Image.open(LOGO).convert("RGBA")
    logo = logo.resize((diameter, diameter), Image.LANCZOS)
    mask = Image.new("L", (diameter, diameter), 0)
    ImageDraw.Draw(mask).ellipse((0, 0, diameter - 1, diameter - 1), fill=255)
    out = Image.new("RGBA", (diameter, diameter), (0, 0, 0, 0))
    out.paste(logo, (0, 0), mask)
    return out


def large_master():
    """Render at 4x the 100% size, then downscale for each scale."""
    w, h = 164 * 4, 314 * 4
    img = Image.new("RGB", (w, h), BG)
    draw = ImageDraw.Draw(img)

    # Red-orange gradient sweep across the lower half, cut on a diagonal.
    grad = gradient(w, h, ACCENT_A, ACCENT_B)
    sweep = Image.new("L", (w, h), 0)
    ImageDraw.Draw(sweep).polygon(
        [(0, int(h * 0.72)), (w, int(h * 0.52)), (w, h), (0, h)], fill=255
    )
    img.paste(grad, (0, 0), sweep)
    draw = ImageDraw.Draw(img)

    # Thin accent line where the dark area meets the gradient.
    draw.line(
        [(0, int(h * 0.72)), (w, int(h * 0.52))],
        fill=ACCENT_B,
        width=6,
    )

    # Logo, centred in the dark area.
    d = int(w * 0.54)
    logo = circle_logo(d)
    img.paste(logo, ((w - d) // 2, int(h * 0.06)), logo)
    draw = ImageDraw.Draw(img)

    # App name and tagline, centred, above the gradient sweep.
    title = font(96)
    draw.text((w // 2, int(h * 0.395)), "Tele Stash", font=title,
              fill=TEXT, anchor="mm")
    tag = font(40, bold=False)
    draw.text((w // 2, int(h * 0.452)), "Your private channel,", font=tag,
              fill=MUTED, anchor="mm")
    draw.text((w // 2, int(h * 0.488)), "as a drive.", font=tag,
              fill=MUTED, anchor="mm")

    return img


def small_master():
    """The logo itself, centre-cropped to the header image ratio."""
    w, h = 55 * 8, 58 * 8
    logo = Image.open(LOGO).convert("RGB")
    side = min(logo.size)
    left = (logo.width - side) // 2
    top = (logo.height - side) // 2
    logo = logo.crop((left, top, left + side, top + side))
    # Slightly taller than wide: crop width to the 55:58 ratio.
    crop_w = int(side * 55 / 58)
    left = (side - crop_w) // 2
    logo = logo.crop((left, 0, left + crop_w, side))
    return logo.resize((w, h), Image.LANCZOS)


def main():
    large = large_master()
    for width, height in LARGE_SIZES:
        out = HERE / f"wizard-large-{width}.bmp"
        large.resize((width, height), Image.LANCZOS).save(out, "BMP")
        print(out.name, width, height)
    small = small_master()
    for width, height in SMALL_SIZES:
        out = HERE / f"wizard-small-{width}.bmp"
        small.resize((width, height), Image.LANCZOS).save(out, "BMP")
        print(out.name, width, height)


if __name__ == "__main__":
    main()
