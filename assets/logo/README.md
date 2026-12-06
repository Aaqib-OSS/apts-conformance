# apts-conformance logo and brand assets

This folder holds the logo, the favicon and the social preview card for apts-conformance. Every
file is flat vector art or a render of it. The SVG files hold paths and nothing else: no
`<text>`, no scripts, no external references and no embedded images. Each one stays under
12 KB.

## Files

| File | Use | Notes |
| --- | --- | --- |
| `mark.svg` | Avatar, app icon, small badge | 64 x 64 viewBox, transparent, one color |
| `favicon.svg` | Browser tab, anything under 24 px | Same hexagon with a solid check |
| `logo.svg` | README and docs on light backgrounds | Mark plus wordmark, ink `#1F2328` |
| `logo-dark.svg` | README and docs on dark backgrounds | Same lockup, ink `#E6EDF3` |
| `mark-512.png` | Raster mark | 512 x 512, transparent |
| `logo.png` | Raster lockup | 1600 x 240, transparent, light-background ink |
| `social-preview.png` | GitHub social preview | 1280 x 640, opaque, dark |
| `tools/build_assets.py` | Regenerates every file above | See "Regenerate" |

## Concept

The mark is a hexagon with a check mark cut out of it. Four blocks joined by short links form
the check. The blocks stand for records in an evidence chain, and each link stands for the hash
that ties one record to the next. The picture states what the project does: it tests an
autonomous penetration-testing platform against a requirement and seals the result, so nobody
can edit it afterwards.

Three directions competed:

- **Plain hexagon with one solid check.** It reads at 16 px, and every verification badge looks
  like it. It lives on as `favicon.svg`.
- **A chain with no container that bends into a check.** Dropped before drawing. Without the
  hexagon it has no silhouette, so it fails as an avatar or an app icon.
- **A scale or gauge that reads "verified".** Dropped before drawing. Needle and tick marks
  vanish below 24 px, and a gauge says "measured" while the project's claim is "proved".

The chosen mark has three properties that decided it:

1. The silhouette is one solid hexagon, so the shape holds at 16 px.
2. The check is negative space. It takes the color of whatever sits behind the mark, so the same
   file works on white and on `#0D1117`.
3. Every shape is a flat fill. The mark converts to pure black or pure white and keeps its
   check (rendered both ways at 256, 64, 32 and 16 px).

Known limit: the links between blocks resolve from about 64 px. Between 24 and 48 px the check
reads as four beads. At 16 px it reads as a check inside a hexagon, and `favicon.svg` gives a
cleaner result there.

The mark uses no OWASP artwork or lettering. The color is the project's own.

## Palette

One brand color plus neutrals. Ratios use the WCAG 2.x relative luminance formula on sRGB
values.

| Role | Hex | On `#FFFFFF` | On `#0D1117` | Where it appears |
| --- | --- | --- | --- | --- |
| Brand teal | `#0F8B7A` | 4.20 : 1 | 4.50 : 1 | Hexagon in every file |
| Ink, light mode | `#1F2328` | 15.80 : 1 | 1.20 : 1 | Wordmark in `logo.svg` and `logo.png` |
| Ink, dark mode | `#E6EDF3` | 1.18 : 1 | 16.02 : 1 | Wordmark in `logo-dark.svg` and the social card |
| Muted gray | `#9198A1` | 2.91 : 1 | 6.50 : 1 | Tagline on the social card |
| Card background | `#0D1117` | n/a | n/a | Social card (GitHub dark canvas) |

What the table means:

- A graphic needs 3 : 1 (WCAG 1.4.11). The teal clears it on white (4.20), on `#F6F8FA` (3.95),
  on `#0D1117` (4.50) and on GitHub's dark dimmed canvas `#22272E` (3.57). It misses 4.5 : 1 on
  white, so set no text in teal on a white page.
- Each ink color belongs to one mode. `logo.svg` on `#0D1117` gives 1.20 : 1, and
  `logo-dark.svg` on white gives 1.18 : 1. Pick the file that matches the page.
- Text in the shipped files clears 4.5 : 1 in the placement it ships in: the wordmark at
  15.80 : 1 (light) and 16.02 : 1 (dark), the tagline at 6.50 : 1.

## Typography

The wordmark reads `apts-conformance`, always lowercase. It is set in Inter 4.001: `apts` in
Bold (700) and `-conformance` in Regular (400), tracking -0.012 em, with the font's own kerning
applied through HarfBuzz. The tagline on the social card is Inter Regular.

- Font files: `Inter-Bold.otf` and `Inter-Regular.otf` from the Debian package `fonts-inter`
  4.1+ds-1 (`/usr/share/fonts/opentype/inter/`).
- License: SIL Open Font License 1.1. Copyright 2016 The Inter Project Authors. Upstream:
  https://github.com/rsms/inter.
- The glyphs are converted to outlines with fontTools, so no font needs to be installed to
  render the files, and the repository holds outlines and no font files. The OFL allows artwork
  made from the glyphs.

## Construction

All numbers use the 64 unit grid of `mark.svg`.

- Hexagon: pointy-top, centered at (32, 32), circumradius 31, corner radius 5.2.
- Check: four blocks, each 10.4 long and 8.8 thick, 2.5 apart along the check, joined by links
  2.0 thick. The second block holds the bend. The cut-out corners have radius 0.5.
- `favicon.svg`: circumradius 31.5, corner radius 6, one solid check 9.2 thick.
- Lockup: the wordmark is set at an em size of 41 units, its x-height midline sits on the
  hexagon's center, and the gap from hexagon to wordmark is 17 units. The empty side margin of the square
  mark box is cropped, so the lockup starts at the hexagon's left edge.

## Size and clear space

| File | Minimum size |
| --- | --- |
| `mark.svg` | 24 px. Links between the blocks show from about 64 px. |
| `favicon.svg` | 16 px |
| `logo.svg`, `logo-dark.svg` | 160 px wide. Below that, use the mark alone. |

Keep a clear space of one quarter of the mark's height (16 units of 64) on every side of the
mark and of the lockup. No text, edge or other graphic enters it.

On the social card the content sits 117 px from the top, 135 px from the bottom and 252 px from
each side. A 1.91 : 1 center crop removes about 29 px from each side, so no content is lost.

## Use in a README

```html
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/logo/logo-dark.svg">
  <img alt="apts-conformance" src="assets/logo/logo.svg" width="360">
</picture>
```

A maintainer uploads `social-preview.png` under Settings, General, Social preview. The upload
happens on GitHub and cannot come from this repository.

## Do and don't

Do:

- Use `logo.svg` on light pages and `logo-dark.svg` on dark pages.
- Use `mark.svg` for avatars and app icons, and `favicon.svg` for tab icons and sizes under
  24 px.
- Scale the files uniformly and keep the aspect ratio.
- Place the mark on a solid background that gives the teal at least 3 : 1.

Don't:

- Recolor the hexagon, or add gradients, shadows, outlines or other effects.
- Put `logo.svg` on a dark page or `logo-dark.svg` on a white one.
- Place the mark over a photo or a busy pattern. The check is transparent and shows whatever is
  behind it.
- Rotate or stretch the artwork, or re-set the name in another font or in capitals.
- Show the mark on another product as a certificate or proof of conformance. The check mark
  identifies this project. A test run produces the evidence for a platform.
- Place OWASP marks, the OWASP wolf or OWASP colors next to the logo in a way that suggests
  endorsement.

## Trademark and independence

apts-conformance is an independent open-source project. It is not affiliated with, sponsored by
or endorsed by OWASP or the OWASP Foundation. "OWASP" is a trademark of the OWASP Foundation.
The project name and tagline use the word to name the standard under test, the Autonomous
Penetration Testing Standard (APTS), and the logo contains no OWASP artwork.

The artwork lives in the repository under its license (Apache-2.0, see `LICENSE`). Section 6 of
that license grants no rights to the project's name or mark beyond describing where the work
comes from.

## Regenerate

`tools/build_assets.py` writes every file in this folder. It needs Inter at the path listed
under Typography and three Python packages. Run it from a scratch directory so uv does not
create an environment inside the checkout:

```sh
cd "$(mktemp -d)" && uv run --with fonttools --with uharfbuzz --with cairosvg \
  python /path/to/repo/assets/logo/tools/build_assets.py /path/to/repo/assets/logo
```
