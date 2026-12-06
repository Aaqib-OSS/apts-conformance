# SPDX-License-Identifier: Apache-2.0
"""Build the apts-conformance logo assets from scratch.

Run from any directory, outside the repository checkout so uv does not create a project
environment next to the sources:

    cd "$TMPDIR" && uv run --with fonttools --with uharfbuzz --with cairosvg \
        python /path/to/assets/logo/tools/build_assets.py /path/to/assets/logo

The script writes the SVG files and the PNG renders. The wordmark is Inter (SIL OFL 1.1)
converted to outlines, so the SVG files contain no <text> elements and render the same
everywhere.
"""

from __future__ import annotations

import math
import sys
from pathlib import Path

import cairosvg
import uharfbuzz as hb
from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen
from fontTools.ttLib import TTFont

FONT_DIR = Path("/usr/share/fonts/opentype/inter")
FONT_BOLD = FONT_DIR / "Inter-Bold.otf"
FONT_REGULAR = FONT_DIR / "Inter-Regular.otf"

BRAND = "#0F8B7A"
INK_LIGHT = "#1F2328"
INK_DARK = "#E6EDF3"
MUTED_DARK = "#9198A1"
BG_DARK = "#0D1117"

NAME_STRONG = "apts"
NAME_LIGHT = "-conformance"
TAGLINE = "Executable conformance tests for OWASP APTS"

XMLNS = "http://www.w3.org/2000/svg"


def num(v: float, nd: int = 2) -> str:
    s = f"{v:.{nd}f}"
    if "." in s:
        s = s.rstrip("0").rstrip(".")
    return "0" if s in ("-0", "") else s


# ---------------------------------------------------------------------------------------
# Geometry
# ---------------------------------------------------------------------------------------


def rounded_poly(pts: list[tuple[float, float]], r: float) -> str:
    """Closed path through pts with circular corners of radius r (clamped to the edges)."""
    n = len(pts)
    parts: list[str] = []
    for i in range(n):
        p0, p1, p2 = pts[i - 1], pts[i], pts[(i + 1) % n]
        v1 = (p0[0] - p1[0], p0[1] - p1[1])
        v2 = (p2[0] - p1[0], p2[1] - p1[1])
        l1, l2 = math.hypot(*v1), math.hypot(*v2)
        u1 = (v1[0] / l1, v1[1] / l1)
        u2 = (v2[0] / l2, v2[1] / l2)
        ang = math.acos(max(-1.0, min(1.0, u1[0] * u2[0] + u1[1] * u2[1])))
        d = min(r / math.tan(ang / 2), l1 / 2, l2 / 2)
        rr = d * math.tan(ang / 2)
        a = (p1[0] + u1[0] * d, p1[1] + u1[1] * d)
        b = (p1[0] + u2[0] * d, p1[1] + u2[1] * d)
        cross = (p1[0] - p0[0]) * (p2[1] - p1[1]) - (p1[1] - p0[1]) * (p2[0] - p1[0])
        sweep = 1 if cross > 0 else 0
        parts.append(("M" if i == 0 else "L") + f"{num(a[0])} {num(a[1])}")
        parts.append(f"A{num(rr)} {num(rr)} 0 0 {sweep} {num(b[0])} {num(b[1])}")
    return "".join(parts) + "Z"


def hexagon(cx: float, cy: float, radius: float) -> list[tuple[float, float]]:
    """Pointy-top regular hexagon."""
    return [
        (
            cx + radius * math.cos(math.radians(-90 + 60 * k)),
            cy + radius * math.sin(math.radians(-90 + 60 * k)),
        )
        for k in range(6)
    ]


def check_path(arm_short: float, arm_long: float) -> list[tuple[float, float]]:
    """Centre line of a check mark: down-right for arm_short, then up-right for arm_long."""
    c = math.cos(math.radians(45))
    p0 = (0.0, 0.0)
    p1 = (arm_short * c, arm_short * c)
    p2 = (p1[0] + arm_long * c, p1[1] - arm_long * c)
    return [p0, p1, p2]


def ribbon(
    path: list[tuple[float, float]], spans: list[tuple[float, float, float]]
) -> list[tuple[float, float]]:
    """Outline of a variable-width stroke along a 2-segment polyline.

    spans is a contiguous list of (start, end, half_width) in arc length. A span that
    contains the vertex gets a mitred corner.
    """
    seg = [math.dist(path[i], path[i + 1]) for i in range(len(path) - 1)]
    vertex = seg[0]

    def at(s: float, k: int) -> tuple[float, float, float, float]:
        """Point on segment k at arc length s, plus the unit direction."""
        a, b = path[k], path[k + 1]
        origin = 0.0 if k == 0 else seg[0]
        t = (s - origin) / seg[k]
        ux, uy = (b[0] - a[0]) / seg[k], (b[1] - a[1]) / seg[k]
        return a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t, ux, uy

    left: list[tuple[float, float]] = []
    right: list[tuple[float, float]] = []
    for s0, s1, w in spans:
        k0 = 0 if s0 < vertex else 1
        k1 = 0 if s1 <= vertex else 1
        x, y, ux, uy = at(s0, k0)
        left.append((x - uy * w, y + ux * w))
        right.append((x + uy * w, y - ux * w))
        if k0 == 0 and k1 == 1:
            n1 = (-(path[1][1] - path[0][1]) / seg[0], (path[1][0] - path[0][0]) / seg[0])
            n2 = (-(path[2][1] - path[1][1]) / seg[1], (path[2][0] - path[1][0]) / seg[1])
            den = 1 + n1[0] * n2[0] + n1[1] * n2[1]
            mx, my = (n1[0] + n2[0]) / den * w, (n1[1] + n2[1]) / den * w
            left.append((path[1][0] + mx, path[1][1] + my))
            right.append((path[1][0] - mx, path[1][1] - my))
        x, y, ux, uy = at(s1, k1)
        left.append((x - uy * w, y + ux * w))
        right.append((x + uy * w, y - ux * w))
    return left + right[::-1]


def centre(poly: list[tuple[float, float]], cx: float, cy: float) -> list[tuple[float, float]]:
    xs = [p[0] for p in poly]
    ys = [p[1] for p in poly]
    dx = cx - (min(xs) + max(xs)) / 2
    dy = cy - (min(ys) + max(ys)) / 2
    return [(x + dx, y + dy) for x, y in poly]


def chain_check_polygon(
    block: float, gap: float, half: float, link: float
) -> list[tuple[float, float]]:
    """Four equal blocks joined by thin links, laid along a check mark.

    block is the block length along the path, gap the distance between blocks, half the half
    thickness of a block, link the full thickness of the connecting bar. The second block
    contains the bend of the check mark.
    """
    short = 1.5 * block + gap
    long_ = 2.5 * block + 2 * gap
    total = short + long_
    e = [
        0.0,
        short - block / 2 - gap,
        short - block / 2,
        short + block / 2,
        short + block / 2 + gap,
        short + 1.5 * block + gap,
        short + 1.5 * block + 2 * gap,
        total,
    ]
    w = [half, link / 2, half, link / 2, half, link / 2, half]
    spans = [(e[i], e[i + 1], w[i]) for i in range(7)]
    return ribbon(check_path(short, long_), spans)


def solid_check_polygon(
    arm_short: float, arm_long: float, half: float
) -> list[tuple[float, float]]:
    total = arm_short + arm_long
    return ribbon(check_path(arm_short, arm_long), [(0.0, total, half)])


def mark_path() -> str:
    """Hexagon with the chain-check cut out, in a 64 x 64 box."""
    hexa = rounded_poly(hexagon(32, 32, HEX_RADIUS), 5.2)
    hole = centre(chain_check_polygon(10.4, 2.5, 4.4, 2.0), 32, 32)
    return hexa + rounded_poly(hole, 0.5)


def favicon_path() -> str:
    """Simplified mark for tiny sizes: hexagon with one solid check, no links."""
    hexa = rounded_poly(hexagon(32, 32, 31.5), 6)
    hole = centre(solid_check_polygon(14.0, 26.0, 4.6), 32, 32)
    return hexa + rounded_poly(hole, 1.0)


# ---------------------------------------------------------------------------------------
# Text to outlines
# ---------------------------------------------------------------------------------------


def text_outline(
    text: str,
    font_file: Path,
    size: float,
    x: float,
    baseline: float,
    tracking: float = 0.0,
    nd: int = 2,
) -> tuple[str, float]:
    """Shape text with HarfBuzz (kerning on) and return (path data, advance width)."""
    face = hb.Face(hb.Blob.from_file_path(str(font_file)))
    font = hb.Font(face)
    buf = hb.Buffer()
    buf.add_str(text)
    buf.guess_segment_properties()
    hb.shape(font, buf, {"kern": True, "liga": False})
    tt = TTFont(str(font_file))
    glyphs = tt.getGlyphSet()
    order = tt.getGlyphOrder()
    scale = size / face.upem
    pen_x = 0.0
    out: list[str] = []
    for info, pos in zip(buf.glyph_infos, buf.glyph_positions, strict=True):
        pen = SVGPathPen(glyphs, ntos=lambda v: num(v, nd))
        tp = TransformPen(pen, (scale, 0, 0, -scale, x + (pen_x + pos.x_offset) * scale, baseline))
        glyphs[order[info.codepoint]].draw(tp)
        out.append(pen.getCommands())
        pen_x += pos.x_advance + tracking * face.upem
    return "".join(out), (pen_x - tracking * face.upem) * scale


def wordmark(
    size: float, x: float, baseline: float, tracking: float, nd: int = 2
) -> tuple[str, float]:
    d1, w1 = text_outline(NAME_STRONG, FONT_BOLD, size, x, baseline, tracking, nd)
    x2 = x + w1 + tracking * size
    d2, w2 = text_outline(NAME_LIGHT, FONT_REGULAR, size, x2, baseline, tracking, nd)
    return d1 + d2, w1 + tracking * size + w2


# ---------------------------------------------------------------------------------------
# SVG documents
# ---------------------------------------------------------------------------------------


def svg_doc(view_w: float, view_h: float, title: str, desc: str, body: str, uid: str) -> str:
    return (
        f'<svg xmlns="{XMLNS}" viewBox="0 0 {num(view_w)} {num(view_h)}" role="img" '
        f'aria-labelledby="{uid}-t {uid}-d">\n'
        f'<title id="{uid}-t">{title}</title>\n'
        f'<desc id="{uid}-d">{desc}</desc>\n'
        f"{body}\n</svg>\n"
    )


MARK_DESC = (
    "A teal hexagon with a check mark cut out of it. The check mark is made of four small "
    "blocks joined by thin links, like the blocks of a hash chain."
)
FAVICON_DESC = "A teal hexagon with a solid check mark cut out of it."

# Horizontal lockup geometry (units of the 64 unit mark box).
WORD_SIZE = 41.0
WORD_TRACKING = -0.012
LOCKUP_GAP = 17.0
X_HEIGHT = 0.546
HEX_RADIUS = 31.0
HEX_HALF_WIDTH = HEX_RADIUS * math.cos(math.radians(30))
MARK_LEFT_MARGIN = 32 - HEX_HALF_WIDTH


def lockup_svg(ink: str, uid: str, variant: str) -> str:
    """Mark plus wordmark. The empty side margin of the square mark box is cropped."""
    base = 32 + X_HEIGHT * WORD_SIZE / 2
    text_x = 2 * HEX_HALF_WIDTH + LOCKUP_GAP
    d, width = wordmark(WORD_SIZE, text_x, base, WORD_TRACKING)
    body = (
        f'<path fill="{BRAND}" fill-rule="evenodd" '
        f'transform="translate({num(-MARK_LEFT_MARGIN)} 0)" d="{mark_path()}"/>\n'
        f'<path fill="{ink}" d="{d}"/>'
    )
    return svg_doc(
        text_x + width,
        64,
        "apts-conformance",
        f"The apts-conformance mark followed by the name apts-conformance, for {variant}. "
        + MARK_DESC,
        body,
        uid,
    )


def social_svg() -> str:
    w, h = 1280, 640
    mark_px = 188.0
    mark_top = 112.0
    k = mark_px / 64
    size = 84.0
    base_name = 420.0
    tag_size = 34.0
    base_tag = 504.0
    tag_tracking = 0.004
    _, name_w = wordmark(size, 0, 0, WORD_TRACKING, 1)
    d_name, _ = wordmark(size, (w - name_w) / 2, base_name, WORD_TRACKING, 1)
    _, tag_w = text_outline(TAGLINE, FONT_REGULAR, tag_size, 0, 0, tag_tracking, 1)
    d_tag, _ = text_outline(
        TAGLINE, FONT_REGULAR, tag_size, (w - tag_w) / 2, base_tag, tag_tracking, 1
    )
    mark_x = (w - mark_px) / 2
    body = (
        f'<rect width="{w}" height="{h}" fill="{BG_DARK}"/>\n'
        f'<g transform="translate({num(mark_x)} {num(mark_top)}) scale({num(k, 4)})">'
        f'<path fill="{BRAND}" fill-rule="evenodd" d="{mark_path()}"/></g>\n'
        f'<path fill="{INK_DARK}" d="{d_name}"/>\n'
        f'<path fill="{MUTED_DARK}" d="{d_tag}"/>'
    )
    return svg_doc(
        w,
        h,
        "apts-conformance: Executable conformance tests for OWASP APTS",
        "Social preview card: the apts-conformance mark and name on a dark background, "
        "with the tagline Executable conformance tests for OWASP APTS.",
        body,
        "sp",
    )


def main(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    files = {
        "mark.svg": svg_doc(
            64,
            64,
            "apts-conformance mark",
            MARK_DESC,
            f'<path fill="{BRAND}" fill-rule="evenodd" d="{mark_path()}"/>',
            "mk",
        ),
        "favicon.svg": svg_doc(
            64,
            64,
            "apts-conformance favicon",
            FAVICON_DESC,
            f'<path fill="{BRAND}" fill-rule="evenodd" d="{favicon_path()}"/>',
            "fv",
        ),
        "logo.svg": lockup_svg(INK_LIGHT, "lg", "light backgrounds"),
        "logo-dark.svg": lockup_svg(INK_DARK, "ld", "dark backgrounds"),
    }
    for name, text in files.items():
        (out_dir / name).write_text(text, encoding="utf-8")
    # The social card is only shipped as a PNG: its outlined text is larger than 12 KB.
    social = social_svg()
    cairosvg.svg2png(
        bytestring=files["mark.svg"].encode(),
        write_to=str(out_dir / "mark-512.png"),
        output_width=512,
        output_height=512,
    )
    cairosvg.svg2png(
        bytestring=files["logo.svg"].encode(),
        write_to=str(out_dir / "logo.png"),
        output_width=1600,
    )
    cairosvg.svg2png(
        bytestring=social.encode(),
        write_to=str(out_dir / "social-preview.png"),
        output_width=1280,
        output_height=640,
    )


if __name__ == "__main__":
    main(Path(sys.argv[1]))
