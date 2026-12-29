# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| loupe | git+https://gitlab.gnome.org/GNOME/loupe | 48.1 | 48.1 | GPL-3.0-or-later |

This crate is the model of the Image Viewer of the atomos Desktop, whose
program is a port of **GNOME Image Viewer** (Loupe, by Christopher Davis
and Sophie Herold, <https://gitlab.gnome.org/GNOME/loupe>), roadmap row
M22.27. This crate's first slice is the editor's model the owner asked
for on 2026-12-21 (`research/image-editor.md` of the coordination), which
takes no code of Loupe's.

## Licence

GPL-3.0-or-later, as every crate of the atomos Desktop that belongs to a
port of GNOME is (decision 0103); the text is in
`LICENSES/GPL-3.0-or-later.txt`. Loupe is GPL-3.0-or-later.

### Loupe's notices

The view mode, `src/view/`, is ported from **Loupe** (GPL-3.0-or-later),
its files' own notices kept here: Copyright (c) 2020-2023 Christopher
Davis; Copyright (c) 2022-2025 Sophie Herold; Copyright (c) 2023 Lubosz
Sarnecki; Copyright (c) 2022 Maximiliano Sandoval R.

### Methods implemented from their publications

No code of another program is taken. The methods are written from their
publications, and credited:

- OKLab, its matrices and its lightness, chroma and hue: Björn Ottosson,
  "A perceptual color space for image processing", 2020
  (<https://bottosson.github.io/posts/oklab/>).
- The monotone cubic of the tone curve: F. N. Fritsch and R. E. Carlson,
  "Monotone Piecewise Cubic Interpolation", SIAM Journal on Numerical
  Analysis 17(2), 1980.
- The square-to-quadrilateral mapping of the perspective correction: Paul
  S. Heckbert, "Fundamentals of Texture Mapping and Image Warping",
  University of California, Berkeley, 1989, section 2.2.3.
- The noise reduction: the "a trous" wavelet transform with the B3 spline
  (J.-L. Starck and F. Murtagh, 1994; J.-L. Starck, F. Murtagh and A.
  Bijaoui, "Image Processing and Data Analysis", 1998), and soft
  thresholding (D. L. Donoho, "De-noising by soft-thresholding", IEEE
  Transactions on Information Theory 41(3), 1995).
- The red-eye correction's model -- red against the mean of green and
  blue inside a circle a person places, then desaturated and darkened --
  follows the description of Shotwell's (GNOME, LGPL-2.1-or-later); no
  code of Shotwell's is taken.
- The automatic white balance's grey points: Jun-yan Huo, Yi-lin Chang,
  Jing Wang and Xiao-xia Wei, "Robust automatic white balance algorithm
  using gray color points in images", IEEE Transactions on Consumer
  Electronics 52(2), 2006; their hard bound made a soft band here.
- The automatic exposure's key, the log-average luminance brought to
  middle grey: Erik Reinhard, Michael Stark, Peter Shirley and James
  Ferwerda, "Photographic tone reproduction for digital images", ACM
  SIGGRAPH 2002.
- The exponential of the vibrance's skin weight: the argument reduction
  of W. J. Cody and W. Waite, "Software Manual for the Elementary
  Functions", Prentice-Hall, 1980. The skin weight itself is the von
  Mises distribution on the hue circle (K. V. Mardia and P. E. Jupp,
  "Directional Statistics", Wiley, 2000). The cube root's first estimate
  is W. Kahan's exponent division, refined by Halley's iteration.
- The sRGB transfer function: IEC 61966-2-1:1999. The EXIF tags and their
  structure: CIPA DC-008-2023 (Exif 3.0) and TIFF 6.0. The `eXIf` chunk:
  W3C PNG Specification, third edition.

### Learned from, not taken

The owner's earlier Rust image editor (`ref-image-editor`) was read for
what to keep and what to avoid, as the research's §9 lists; no line of it
is taken.

## What atomos changed

- The zoom, the scrolling and the turns are one value without a widget,
  where Loupe keeps them in its widget's GTK adjustments.
- A folder's pictures are told by the extensions of the formats the decode
  helper reads rather than by GIO's content types, and sorted by the
  desktop's one order of names with the names Files puts last
  (`atomos-matching`), the order GLib documents for the filename collation
  key Loupe sorts by; a folder of more than 100,000 entries shows its
  picture alone (the rulebook's R4.6).
- The photo editor -- the edit as parameters, its render, its draft, its
  styles and what Save writes -- is atomos's own (`research/image-editor.md`
  of the coordination) and takes no code of Loupe's.

## Not taken

None.

## Files

- own -> `src/auto.rs`
- own -> `src/colour.rs`
- own -> `src/curve.rs`
- own -> `src/draft.rs`
- own -> `src/edit.rs`
- own -> `src/geometry.rs`
- own -> `src/histogram.rs`
- own -> `src/history.rs`
- own -> `src/lib.rs`
- own -> `src/notation.rs`
- own -> `src/picture.rs`
- own -> `src/pipeline/convolution.rs`
- own -> `src/pipeline/denoise.rs`
- own -> `src/pipeline/detail.rs`
- own -> `src/pipeline/effects.rs`
- own -> `src/pipeline/mix.rs`
- own -> `src/pipeline/mod.rs`
- own -> `src/pipeline/point.rs`
- own -> `src/pipeline/sampling.rs` -- the red-eye correction after the description of Shotwell's model; no code of Shotwell's is taken
- own -> `src/pipeline/tone.rs`
- own -> `src/saving.rs`
- own -> `src/style.rs`
- `loupe:src/file_model.rs` -> `src/view/folder.rs` -- the opened file's folder listed and sorted by name, the hidden pictures left out, the formats told by their extensions and the order the desktop's one: the decode helper reads JPEG and PNG, Files and the Image Viewer order names alike
- `loupe:src/widgets/image_view.rs` -> `src/view/folder.rs` -- the steps to the previous and the next picture, the first and the last, without wrapping round, a folder of more than 100,000 entries showing its picture alone: R4.6
- own -> `src/view/mod.rs` -- the view mode's modules, whose own files name what they port
- `loupe:src/widgets/image/zoom.rs` -> `src/view/viewport.rs` -- the zoom's bounds and steps, the best fit, the zoom kept around a point and the snap to the best fit, as one value: no widget, the program asks the model (R4.1)
- `loupe:src/widgets/image/scrollable.rs` -> `src/view/viewport.rs` -- the scrolling's bounds, as one value rather than GTK's adjustments: the program asks the model (R4.1)
- `loupe:src/widgets/image/rotation.rs` -> `src/view/viewport.rs` -- the turns, the file's orientation first: as one value with the zoom (R4.1)
- `loupe:src/widgets/image.rs` -> `src/view/viewport.rs` -- the constants `MAX_ZOOM_LEVEL`, `ZOOM_FACTOR_BUTTON` and `ZOOM_FACTOR_SCROLL_WHEEL`: as Loupe has them
