#!/usr/bin/env python3
"""Generate the Explorer drive icon for Tele Stash.

A sleek silver disk slab like the one Windows shows for the C:
drive, with the Tele Stash logo small at the top-left, above
the disk, the way Windows puts its own logo on the system drive.
The badge stays small: the disk is the subject, the logo only
says whose disk it is.

Run from anywhere:  python3 make-drive-icon.py
Needs Pillow. Output drive.ico (and a drive.png preview) land
next to this script and are committed, so CI does not need
Python to build the installer.
"""

from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter

HERE = Path(__file__).resolve().parent
LOGO = HERE / "logo.png"

SS = 4            # supersampling factor for smooth edges
S = 1024 * SS     # render canvas; outputs shrink from this


def p(x, y):
    return (x * SS, y * SS)


def lerp(a, b, t):
    return tuple(round(x + (y - x) * t) for x, y in zip(a, b))


def gradient_mask_fill(img, mask, top, bottom):
    """Paste a vertical gradient into img through mask."""
    grad = Image.new("RGBA", img.size)
    gd = ImageDraw.Draw(grad)
    bbox = mask.getbbox()
    y0, y1 = bbox[1], bbox[3]
    for y in range(y0, y1 + 1):
        gd.line([(0, y), (img.width, y)],
                fill=lerp(top, bottom, (y - y0) / max(1, y1 - y0)) + (255,))
    img.paste(grad, (0, 0), mask)


def polygon_mask(points):
    mask = Image.new("L", (S, S), 0)
    ImageDraw.Draw(mask).polygon(points, fill=255)
    return mask


def render():
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))

    # Geometry like the Windows C: drive icon: the top face of
    # the disk dominates, the front is a narrow strip, and the
    # right side shows the thickness.
    fl = (104, 566)    # top face front-left
    bl = (268, 292)    # top face back-left
    br = (924, 292)    # top face back-right
    fr = (760, 566)    # top face front-right
    drop = 118         # front strip height

    # Soft shadow under the disk.
    shadow = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    ImageDraw.Draw(shadow).ellipse(
        [p(96, 640)[0], p(96, 640)[1], p(952, 772)[0], p(952, 772)[1]],
        fill=(15, 23, 42, 110))
    img.alpha_composite(shadow.filter(ImageFilter.GaussianBlur(24 * SS)))

    # Right face (darkest), front strip, then top face (lightest).
    right = [p(*fr), p(*br), p(br[0], br[1] + drop), p(fr[0], fr[1] + drop)]
    gradient_mask_fill(img, polygon_mask(right),
                       (164, 175, 190), (122, 134, 151))

    front = [p(*fl), p(*fr), p(fr[0], fr[1] + drop), p(fl[0], fl[1] + drop)]
    gradient_mask_fill(img, polygon_mask(front),
                       (214, 222, 233), (158, 170, 186))

    top = [p(*fl), p(*bl), p(*br), p(*fr)]
    gradient_mask_fill(img, polygon_mask(top),
                       (248, 250, 252), (203, 213, 225))

    d = ImageDraw.Draw(img)

    # Platter indentation on the top face.
    cx, cy = 514, 429
    for rx, ry, col, w in ((272, 88, (172, 184, 200, 255), 6),
                           (208, 64, (194, 204, 217, 255), 5)):
        d.ellipse([p(cx - rx, cy - ry)[0], p(cx - rx, cy - ry)[1],
                   p(cx + rx, cy + ry)[0], p(cx + rx, cy + ry)[1]],
                  outline=col, width=w * SS)
    d.ellipse([p(cx - 34, cy - 12)[0], p(cx - 34, cy - 12)[1],
               p(cx + 34, cy + 12)[0], p(cx + 34, cy + 12)[1]],
              fill=(172, 184, 200, 255))

    # Bevel highlight along the front edge of the top face.
    d.line([p(fl[0] + 6, fl[1] - 2), p(fr[0] - 6, fr[1] - 2)],
           fill=(255, 255, 255, 240), width=6 * SS)

    # Quiet details on the front strip: a seam and a tiny light.
    d.line([p(fl[0] + 44, fl[1] + drop - 34),
            p(fr[0] - 44, fr[1] + drop - 34)],
           fill=(132, 145, 162, 170), width=4 * SS)
    d.ellipse([p(fl[0] + 44, fl[1] + drop - 24)[0],
               p(fl[0] + 44, fl[1] + drop - 24)[1],
               p(fl[0] + 62, fl[1] + drop - 6)[0],
               p(fl[0] + 62, fl[1] + drop - 6)[1]],
              fill=(56, 189, 248, 255))

    # Hairline outlines so the pale disk holds its shape on a
    # white Explorer background.
    edge = (116, 129, 146, 255)
    d.line([p(*fl), p(*bl), p(*br), p(*fr), p(*fl)],
           fill=edge, width=4 * SS, joint="curve")
    d.line([p(*fl), p(fl[0], fl[1] + drop), p(fr[0], fr[1] + drop),
            p(*fr)], fill=edge, width=4 * SS, joint="curve")
    d.line([p(*br), p(br[0], br[1] + drop), p(fr[0], fr[1] + drop)],
           fill=(104, 117, 133, 255), width=4 * SS, joint="curve")

    # Tele Stash logo small at the top-left, above the disk
    # and only slightly overlapping its top edge, where the
    # Windows logo sits on the C: drive. White ring and soft
    # shadow so it reads over the disk.
    badge = 264
    bx, by = 118, 72
    ring_shadow = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    ImageDraw.Draw(ring_shadow).ellipse(
        [p(bx - 12, by - 4)[0], p(bx - 12, by - 4)[1],
         p(bx + badge + 12, by + badge + 20)[0],
         p(bx + badge + 12, by + badge + 20)[1]],
        fill=(15, 23, 42, 120))
    img.alpha_composite(ring_shadow.filter(ImageFilter.GaussianBlur(12 * SS)))
    d = ImageDraw.Draw(img)
    d.ellipse([p(bx - 11, by - 11)[0], p(bx - 11, by - 11)[1],
               p(bx + badge + 11, by + badge + 11)[0],
               p(bx + badge + 11, by + badge + 11)[1]],
              fill=(255, 255, 255, 255))
    logo = Image.open(LOGO).convert("RGBA").resize(
        (badge * SS, badge * SS), Image.LANCZOS)
    img.alpha_composite(logo, p(bx, by))

    return img.resize((1024, 1024), Image.LANCZOS)


def main():
    img = render()
    img.resize((512, 512), Image.LANCZOS).save(HERE / "drive.png")
    sizes = [(256, 256), (128, 128), (64, 64), (48, 48),
             (32, 32), (24, 24), (16, 16)]
    img.save(HERE / "drive.ico", sizes=sizes)
    print("wrote drive.ico and drive.png")


if __name__ == "__main__":
    main()
