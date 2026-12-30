# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| kurbo | crates.io | 0.13.2 | 0.13.2 | Apache-2.0 OR MIT |

This crate, atomos's one plane geometry (decision 0423 point 5), is adopted
code: **kurbo** 0.13.2 by the Kurbo Authors (repository
<https://github.com/linebender/kurbo>, crates.io's `kurbo-0.13.2.crate`,
SHA-256 `d81955189231c3ba88324091588384f55ff31b2b651958892675a852cc0237ed`),
taken in, trimmed to what atomos calls and held to atomos's rules. The code
is atomos's own from here on, held to atomos's whole standard and compatible
with nothing upstream. Upstream is watched: the CI driver (`cargo xtask
adopted`) fails the `deps` stage where an advisory names the version
followed, and a newer kurbo release that changes a file named below is a
dated work item. The crate's origin is declared in its manifest's
`[package.metadata.atomos.origin]`, the upstream files it follows are hashed
in `ci/adopted/kurbo.sha256`, kurbo's units are listed in
`ci/adopted/kurbo.units`, and stage 1's conformance rule C-ORIGIN-1 holds
them equal.

kurbo's endpoint arcs (`src/svg.rs`) say of themselves that they are
"heavily adapted from" **lyon** (<https://github.com/nical/lyon>, licensed
MIT OR Apache-2.0); the arithmetic of `SvgArc` to `Arc` in `src/arc.rs` is
that adaptation, as kurbo has it, taken under the Apache License, Version
2.0 as kurbo's is.

## Licence

kurbo is licensed "Apache-2.0 OR MIT", at the recipient's option. atomos
takes it under the **Apache License, Version 2.0**, atomos's own licence
(the text is in `LICENSES/Apache-2.0.txt`). The MIT notice travels with the
crate all the same, word for word from `LICENSE-MIT` in that release:

    Copyright (c) 2018 Raph Levien

    Permission is hereby granted, free of charge, to any
    person obtaining a copy of this software and associated
    documentation files (the "Software"), to deal in the
    Software without restriction, including without
    limitation the rights to use, copy, modify, merge,
    publish, distribute, sublicense, and/or sell copies of
    the Software, and to permit persons to whom the Software
    is furnished to do so, subject to the following
    conditions:

    The above copyright notice and this permission notice
    shall be included in all copies or substantial portions
    of the Software.

    THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF
    ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED
    TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
    PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT
    SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
    CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
    OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR
    IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
    DEALINGS IN THE SOFTWARE.

Every source file says in its header which file of kurbo it follows and
what of it is atomos's own; atomos's changes are licensed Apache-2.0.

## What was taken

The types the display list, the PDF engine's fonts, the scene and the SVG
reader call, and nothing else: `Point`, `Vec2`, `Rect`, `RoundedRect`,
`Circle`, `Ellipse`, `Arc` and `SvgArc`, `Line`, `QuadBez`, `CubicBez`,
`BezPath` and `PathEl` with the segments of a path, `Affine`, the `Shape`
answers a caller draws by (its path, its area, its bounds), the parametric
curve answers the stroker needs (points, pieces, derivative, arc length,
signed area, extrema), the root solvers and quadrature tables of
`src/common.rs`, the stroker with its joins, caps and miter limit, the dash,
and the offset curves of a cubic the stroker draws its sides with.

## What is atomos's own

- **Bounds on everything input reaches.** An arc is cut into at most 1024
  segments, a circle into at most 414, the ITP method takes at most 128
  steps and an arc length subdivides at most 16 deep; a stroke and a dash
  take an output bound (at most 2^22 elements) and the caller's budget, and
  refuse naming the bound (`Refusal`), where kurbo grows without end.
- **No panic on any input.** A path that does not begin with a move, a
  close before any point, a curve of a non-finite point and an endpoint arc
  of no finite centre are each read without a panic; kurbo's `arrayvec`
  lists are bounded lists of the crate's own.
- **The scene's fixed point.** `Affine::from_fixed` and `Affine::to_fixed`,
  the one conversion between the scene's fixed-point transform and this
  geometry (the coordinator's ruling R5).
- **An endpoint arc of no finite centre taken as a line**, as one of a
  radius within 1e-5 of nought already is in kurbo; SVG's appendix F.6.6
  would scale a radius above nought up, and draw an arc of radii past what
  the centre's arithmetic holds -- not yet done (roadmap M22.708).
- **An ellipse's path closed**, as a circle's is; a rounded rectangle of
  one radius for its four corners.
- **British spelling** of the names atomos calls: `centre`, `normalise`.

## Upstream's tests, and the tests that port them

kurbo's tests are inline, a `mod tests` at the end of each file; each file
here ports those of the file it follows that exercise what was kept, and
adds its own until every line is covered:

- `src/affine.rs`, `src/arc.rs`, `src/bezpath.rs`, `src/circle.rs`,
  `src/cubicbez.rs`, `src/ellipse.rs`, `src/line.rs`, `src/point.rs`,
  `src/quadbez.rs`, `src/rect.rs`, `src/rounded_rect.rs`, `src/vec2.rs`:
  kurbo's tests of the same file, those of removed functions left out;
- `src/roots.rs`: the tests of `src/common.rs`'s solvers;
- `src/stroke/offset/mod.rs`: the tests of `src/offset.rs`;
- `tests/stroke.rs`: the tests of `src/stroke.rs`, its dash's among them;
- `tests/geometry.rs`: atomos's own property tests -- an affine's
  composition and inverse, a stroked rectangle's outline area, a dash's
  phase;
- `tests/stroke_differential.rs`: the stroker and the dash held to kurbo
  0.13.2's own output for 240 cases, frozen as the goldens of
  `tests/golden/stroke/` while kurbo was a development dependency, and read
  without it since;
- `tests/stroke_hostile.rs`: inputs that would grow without end, each
  refused within its bound, with the times measured.

`src/param_curve.rs`, `src/shape.rs` and `src/lib.rs` have no tests
upstream.

## Not taken

- `kurbo:src/axis.rs` -- an axis of a rectangle; no caller needs one.
- `kurbo:src/expand.rs` -- a rectangle's expansion to integers; the card's
  scan converter bins on its own grid.
- `kurbo:src/fit.rs` -- curve fitting; no caller fits curves.
- `kurbo:src/insets.rs` -- insets of a rectangle; no caller insets one.
- `kurbo:src/interop_euclid.rs` -- conversions to `euclid`, which atomos
  does not use.
- `kurbo:src/measured_curve.rs` -- curves measured by arc length for
  fitting; goes with `fit.rs`.
- `kurbo:src/mindist.rs` -- the minimum distance of two curves; no caller.
- `kurbo:src/moments.rs` -- the moments of an area; no caller.
- `kurbo:src/offset_oracle.rs` -- a slow reference offset kurbo's own
  tests compare against; the differential against kurbo's output takes its
  place.
- `kurbo:src/quadspline.rs` -- quadratic splines of font outlines; the
  engine's fonts write their outlines as paths.
- `kurbo:src/rounded_rect_radii.rs` -- four radii of a rounded rectangle;
  every caller draws one radius.
- `kurbo:src/simplify.rs` -- path simplification; no caller.
- `kurbo:src/size.rs` -- a width and a height as a type; the callers use
  `Rect` and `Vec2`.
- `kurbo:src/translate_scale.rs` -- a transform of translation and uniform
  scale; `Affine` is the one transform.
- `kurbo:src/triangle.rs` -- a triangle; no caller.

## Files

- `kurbo:src/lib.rs` -> `src/lib.rs` -- the crate's description and its re-exports; the bounds and the scene's fixed point atomos's own
- `kurbo:src/affine.rs` -> `src/affine.rs` -- trimmed; `from_fixed` and `to_fixed` atomos's own
- `kurbo:src/arc.rs` -> `src/arc.rs` -- trimmed, `center` named `centre`; the bound on segments and on the tolerance atomos's own
- `kurbo:src/svg.rs` -> `src/arc.rs` -- `SvgArc` and its conversion to `Arc` alone (SVG 1.1's F.6.5 and F.6.6.2); the path data reader is `atomos-svg`'s own
- `kurbo:src/bezpath.rs` -> `src/bezpath.rs` -- trimmed; paths without a first move and closes before any point read without a panic
- `kurbo:src/circle.rs` -> `src/circle.rs` -- trimmed, `center` named `centre`; the bound on segments atomos's own
- `kurbo:src/cubicbez.rs` -> `src/cubicbez.rs` -- trimmed; the bound on subdivision and non-finite points atomos's own
- `kurbo:src/common.rs` -> `src/cubicbez.rs` -- the Gauss-Legendre quadrature tables
- `kurbo:src/common.rs` -> `src/roots.rs` -- the quadratic and cubic solvers and the ITP method; the bounded list of roots and the bound on steps atomos's own
- `kurbo:src/ellipse.rs` -> `src/ellipse.rs` -- trimmed; its path closed
- `kurbo:src/line.rs` -> `src/line.rs` -- trimmed; its inverse arc length bounded to the line
- `kurbo:src/param_curve.rs` -> `src/param_curve.rs` -- trimmed; extrema held without `arrayvec`
- `kurbo:src/point.rs` -> `src/point.rs` -- trimmed
- `kurbo:src/quadbez.rs` -> `src/quadbez.rs` -- trimmed; extrema held without `arrayvec`
- `kurbo:src/rect.rs` -> `src/rect.rs` -- trimmed, `center` named `centre`; its alternate `Debug` written without `Size`
- `kurbo:src/rounded_rect.rs` -> `src/rounded_rect.rs` -- trimmed to one radius
- `kurbo:src/shape.rs` -> `src/shape.rs` -- trimmed; its iterator returned as `impl Iterator`
- `kurbo:src/vec2.rs` -> `src/vec2.rs` -- trimmed, `normalize` named `normalise`
- `kurbo:src/stroke.rs` -> `src/stroke/mod.rs` -- the stroker, its joins and caps; its bound, refusals and budget atomos's own
- `kurbo:src/stroke.rs` -> `src/stroke/dash.rs` -- the dash iterator; its bound, refusals and budget atomos's own
- `kurbo:src/offset.rs` -> `src/stroke/offset/mod.rs` -- the offset of a cubic on both sides and its recursion, stopped by the stroke's bound
- `kurbo:src/offset.rs` -> `src/stroke/offset/estimate.rs` -- its error estimate, as it is
- `kurbo:src/offset.rs` -> `src/stroke/offset/fits.rs` -- its fits and geometric bounds, the hull's directions without a fixed-capacity vector
