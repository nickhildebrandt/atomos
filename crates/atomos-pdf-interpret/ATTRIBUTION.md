# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| hayro-interpret | crates.io | 0.10.0 | 0.10.0 | Apache-2.0 OR MIT |

This crate, the interpreter of atomos's PDF engine, is adopted code: the
interpreter of **hayro** (repository <https://github.com/LaurenzV/hayro>),
its crate `hayro-interpret`, taken in, restructured and held to atomos's
whole standard, as [decision
0254](../../docs/decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md)
records. hayro is named here as the origin only; the code is atomos's own,
and compatible with nothing upstream.

**The code was read at upstream commit
`abc33a272b68c018b12c9f56b918925fe97e54d4`** of hayro's `main`, the commit
`atomos-pdf-syntax` and `atomos-pdf-font` were taken at, so that the
engine's crates follow one state of upstream. The watch follows releases:
the manifest's origin names **`hayro-interpret` 0.10.0** (crates.io's
`hayro-interpret-0.10.0.crate`, SHA-256
`dfbe7770c59913e595be4ac3b3b05b1330d3dd9a36506f79aa38f6d42bf87d5b`), and
`ci/adopted/hayro-interpret.sha256` keeps the release's files followed.
The commit moved the release's flat shading files into a directory
(`shading/`, `shading/raster/`) and its function files' contents; the
lines below name the release's files, and the next release's watch flags
every one of them upstream changed.

The interpreter is upstream's turned inside out (decision 0254 section
3): hayro's `Device` trait, which every drawing went through, is gone, and
with it every second drawing path. A page is interpreted once into
`atomos-paint`'s display list, kept in the document's store per page and
purpose; each item carries the provenance of the operation that made it --
its content stream, its bytes, its marked content -- and every construct
not drawn as written is a finding of the engine's one catalogue. Content
streams are read by `atomos-pdf-syntax`'s `content` module (from
hayro-syntax's `content`), colours stay in their source spaces for the
list, ICC profiles go through `atomos-colour` by `atomos-paint`'s
`IccSpace`, never `moxcms` directly, and every cache -- the list, a Type 3
glyph's list, a profile's transform -- is an entry of the store.

## Licence

hayro is licensed "Apache-2.0 OR MIT", at the recipient's option (its root
`Cargo.toml`). atomos takes it under the **Apache License, Version 2.0**,
atomos's own licence; upstream's `LICENSE-APACHE` is that licence's text,
which is in `LICENSES/Apache-2.0.txt`. Its MIT notice, word for word from
`LICENSE-MIT` at that commit, travels with the crate too:

    Copyright (c) The Hayro Authors

    Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the “Software”), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

    The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

    THE SOFTWARE IS PROVIDED “AS IS”, WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

Its authors, as its manifest names them: Laurenz Stampfl, with The Hayro
Authors. Every source file of this crate says in its header which part of
hayro it follows and what is atomos's own (Apache-2.0 section 4(b)).

### The notices that apply

hayro's `NOTICE.md` names code it adapted from other projects, each under
the Apache License, Version 2.0. The one entry that pertains to this
crate travels with it, word for word from `NOTICE.md`:

    The following parts of code have been adapted/translated from [pdf.js](https://github.com/mozilla/pdf.js), available
    under the Apache 2.0 license:
    - The CalRGB and CalGray conversion code.

- **pdf.js's** CalRGB and CalGray conversion is `colour::cie`'s: hayro's
  `color/cal_rgb.rs` and `color/cal_gray.rs` follow pdf.js's
  `src/core/colorspace.js`, and this crate follows hayro's, the Bradford
  adaptation to D65 and the sRGB matrix written anew from their
  published coefficients.

The other entries pertain to nothing here: PDFBox's encodings and keys
travel with `atomos-pdf-font` and `atomos-pdf-syntax`, and pdf.js's flate
decoder and cryptography and the png crate's predictors are taken by no
crate of atomos.

## Not taken

What of its upstream's `src/` the crate did not take, a unit each, and why
(CONTRIBUTING §5d rule 47; the units are `ci/adopted/hayro-interpret.units`).

- `hayro-interpret:src/device.rs` -- the `Device` trait every drawing went through: a page is interpreted into the one display list, and no second device exists (decision 0254 section 3)
- `hayro-interpret:src/types.rs` -- the `Device`'s types (its clip paths, stencil and raster images, glyphs): the display list's items stand for them
- `hayro-interpret:src/canvas.rs` -- the shading rasteriser's canvas: `atomos-paint` rasterises, the interpreter evaluates
- `hayro-interpret:src/cache.rs` -- an unbounded cache behind a mutex: every cache is an entry of the document's one store, bounded by its budget (decision 0254)
- `hayro-interpret:src/convert.rs` -- conversions of hayro-syntax's types to kurbo's: the syntax and the list share no such types
- `hayro-interpret:src/util.rs` -- float helpers and an unbounded memo; the comparisons are written where they are made

## Files

- `hayro-interpret:src/lib.rs` -> `src/lib.rs` -- the crate root
- `hayro-interpret:src/lib.rs` -> `src/page.rs` -- a page interpreted for a purpose, kept in the store; annotations drawn by their flags for the purpose, fitted by Algorithm 8.1
- `hayro-interpret:src/context.rs` -> `src/interpreter.rs` -- the interpreter's state, its budget's work spent per operation
- `hayro-interpret:src/context.rs` -> `src/builder.rs` -- its clip and group stacks: the list built scope by scope, its bytes reserved
- `hayro-interpret:src/interpret/mod.rs` -> `src/interpreter.rs` -- every operator of Annex A onto the list, each operation's provenance
- `hayro-interpret:src/interpret/stack.rs` -> `src/interpreter.rs` -- the saved states, their bytes reserved of the budget
- `hayro-interpret:src/interpret/state.rs` -> `src/state.rs`
- `hayro-interpret:src/interpret/path.rs` -> `src/path.rs`
- `hayro-interpret:src/interpret/text.rs` -> `src/text.rs` -- glyph runs with their Unicode and boxes
- `hayro-interpret:src/font/mod.rs` -> `src/text.rs`
- `hayro-interpret:src/font/type3.rs` -> `src/type3.rs` -- a glyph a display list kept in the store, placed where it is shown
- `hayro-interpret:src/x_object/mod.rs` -> `src/interpreter.rs`
- `hayro-interpret:src/x_object/form.rs` -> `src/interpreter.rs` -- forms past 40 and forms drawing themselves left out and said
- `hayro-interpret:src/x_object/image.rs` -> `src/image.rs` -- an image a source of the list, decoded at the size it is drawn
- `hayro-interpret:src/x_object/decode/mod.rs` -> `src/image.rs`
- `hayro-interpret:src/x_object/decode/image.rs` -> `src/image.rs` -- the one rule of a refused and a part-decoded image
- `hayro-interpret:src/x_object/decode/mask.rs` -> `src/image.rs`
- `hayro-interpret:src/x_object/soft_mask.rs` -> `src/paint.rs`
- `hayro-interpret:src/pattern.rs` -> `src/paint.rs` -- a tiling pattern's cell a list of its own, its cells counted
- `hayro-interpret:src/color/pattern.rs` -> `src/paint.rs`
- `hayro-interpret:src/color/mod.rs` -> `src/colour/mod.rs` -- the source space kept for the list
- `hayro-interpret:src/color/device_gray.rs` -> `src/colour/mod.rs`
- `hayro-interpret:src/color/device_rgb.rs` -> `src/colour/mod.rs`
- `hayro-interpret:src/color/device_cmyk.rs` -> `src/colour/mod.rs`
- `hayro-interpret:src/color/icc.rs` -> `src/colour/mod.rs` -- through `atomos-paint`'s `IccSpace`, never `moxcms`
- `hayro-interpret:src/color/cal_gray.rs` -> `src/colour/cie.rs`
- `hayro-interpret:src/color/cal_rgb.rs` -> `src/colour/cie.rs`
- `hayro-interpret:src/color/lab.rs` -> `src/colour/cie.rs`
- `hayro-interpret:src/color/indexed.rs` -> `src/colour/tint.rs`
- `hayro-interpret:src/color/separation.rs` -> `src/colour/tint.rs`
- `hayro-interpret:src/color/device_n.rs` -> `src/colour/tint.rs`
- `hayro-interpret:src/ocg.rs` -> `src/optional.rs` -- the usage of the purpose's event
- `hayro-interpret:src/function/mod.rs` -> `src/function/mod.rs` -- typed refusals, bounds as consts, held bytes and spent work
- `hayro-interpret:src/function/type0.rs` -> `src/function/sampled.rs` -- samples read by bit offset, Order 3 as linear
- `hayro-interpret:src/function/type2.rs` -> `src/function/exponential.rs`
- `hayro-interpret:src/function/type3.rs` -> `src/function/stitching.rs` -- the nesting bound
- `hayro-interpret:src/function/type4.rs` -> `src/function/calculator/mod.rs` -- read with the syntax's lexer, never compiled
- `hayro-interpret:src/function/type4.rs` -> `src/function/calculator/machine.rs` -- a bounded stack and fuel
- `hayro-interpret:src/function/type4.rs` -> `src/function/calculator/operator.rs`
- `hayro-interpret:src/shading.rs` -> `src/shading/mod.rs` -- types 1 to 7 as paints of the list
- `hayro-interpret:src/shading.rs` -> `src/shading/packed.rs` -- a mesh's packed vertices
- `hayro-interpret:src/shading.rs` -> `src/shading/patch.rs` -- the patches' points, Coons as tensor
- `hayro-interpret:src/encode.rs` -> `src/shading/surface.rs` -- a function sampled once, never per point
- `hayro-interpret:src/encode.rs` -> `src/shading/ramp.rs`
- `hayro-interpret:src/function_shading.rs` -> `src/shading/surface.rs`
- `hayro-interpret:src/gradient.rs` -> `src/shading/ramp.rs` -- an axial or radial shading as the list's gradient where its stops express it
- `hayro-interpret:src/mesh.rs` -> `src/shading/mesh.rs` -- triangles found through a grid, later ones over earlier
- own -> `src/provenance.rs`
- own -> `src/finding.rs`
- own -> `src/function/error.rs`
