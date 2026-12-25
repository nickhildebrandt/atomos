# Attribution

This crate, the syntax of atomos's PDF engine, is adopted code: the syntax
and the PostScript lexer of **hayro** (repository
<https://github.com/LaurenzV/hayro>), its crates `hayro-syntax` and
`hayro-postscript`, taken in, restructured and held to atomos's whole
standard, as [decision
0254](../../docs/decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md)
and decision 0149 record. hayro is named here as the origin only; the code
is atomos's own, and compatible with nothing upstream.

**The code was taken at upstream commit
`abc33a272b68c018b12c9f56b918925fe97e54d4`** of hayro's `main`
(2026-12-22, "hayro-syntax: Remove the type parameter of `MaybeRef`
(#2178)"), 188 commits after the release hayro 0.10.0, for what those
commits carry: BrotliDecode (#2175), inline images found in linear time
(#1979), self-invoking content streams skipped (#2171) and `XRef` without
locks (#2177). The watch follows releases, as crates.io publishes them:
`ci/adopted.tsv` names **`hayro-syntax` 0.10.0** (crates.io's
`hayro-syntax-0.10.0.crate`, SHA-256
`c55fe29b7de834c2dd0f248c06ac6f2d67e6943ddfecfc409bdba7d58fdc4f9e`) and
**`hayro-postscript` 0.2.0**, the release hayro-interpret 0.10.0 depends on
(`hayro-postscript-0.2.0.crate`, SHA-256
`bc2d80da85f31c3fdc0366431f44cfd645a9da1e242ed1f4a61f213d9765660f`), as
both the version taken from and the version followed. The commit is newer
than both releases, so the next release's watch flags every file named
below that upstream changed since 0.10.0 and 0.2.0 -- the commits this
crate already took among them -- and each is read against what is here:
`ci/adopted.py` fails the `deps` stage where a newer release changes a
file named below, or where an advisory names the version followed. The
watch reads upstream's commit subjects too (Q13): hayro writes
`<crate>: <summary>`, and those of `hayro-syntax:` and
`hayro-postscript:` are this crate's to read.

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

hayro's `NOTICE.md` names code it adapted from three projects, each under
the Apache License, Version 2.0. Apache-2.0 section 4(d) asks that the
notices which pertain to a derived work travel with it; these do, word for
word from `NOTICE.md`:

    The following parts of code have been adapted/translated from [PDFBox](https://github.com/apache/pdfbox), available
    under the Apache 2.0 license.
     - The list of common dictionary keys.

- **PDFBox's** list of common dictionary keys is `object::keys`.

The other entries pertain to nothing here, so they do not travel with it:

- PDFBox's encoding maps of the standard fonts go with the fonts
  (`atomos-pdf-font`, M22.190), which carry them.
- pdf.js's CalRGB and CalGray conversion goes with the interpreter
  (`atomos-pdf-interpret`, M22.192).
- pdf.js's AES, MD5, SHA and RC4 are not taken: hayro's `crypto` module is
  deleted (cryptography is OpenSSL's alone, CONTRIBUTING §4).
- The png crate's PNG predictors are not taken: `filter::predictor` is
  written anew from the PNG specification (filter types 0 to 4) and from
  TIFF 6.0 (predictor 2), so hayro's `filter/png` files are not kept.
- pdf.js's flate decoder is stale upstream: hayro inflates by `miniz_oxide`
  and `zlib-rs` at that commit, and this crate by `flate2` on the
  system's C zlib.

hayro's `transform` module carries "Copyright 2018 the Kurbo Authors";
it is not taken (below), so that line is not needed here either.

## What was taken, file by file

One line per upstream file and the module of this crate that follows it,
the module named by its path in the crate (`xref::repair` is the file
src/xref/repair.rs). The upstream files are named as the release
followed has them; where upstream moved a file between that release and
the commit taken, the line says so. What is atomos's own throughout: the
document's budget (`atomos-budget`) asked before every allocation larger
than a small fixed amount, the context that carries it, typed errors
(`error`) and identified diagnostics with byte offsets (`diagnostic`, its
catalogue `docs/pdf/diagnostics.md`) in place of hayro's silent `None`,
`#![forbid(unsafe_code)]`, the standard library's SipHash in place of
FxHash on keys a document chooses, checked arithmetic on every size read
from a file, and the code base's names.

hayro-syntax:

- `src/lib.rs` -> the crate root: the crate's description and its modules;
  the root re-exports none of another crate's items.
- `src/pdf.rs` -> `document`: a document opened from its bytes and a
  context; encryption recognised and refused by name (M22.189) in place of
  hayro's decryption; the page index.
- `src/xref.rs` -> `xref`, `xref::section`, `xref::repair` and
  `xref::revision`: cross-reference tables (entries of 19, 20 and 21
  bytes), streams and hybrids, object streams, `/Prev` walked with a cycle
  check; hayro's repair rebuilt as one deterministic pass with scored
  candidates, each choice a diagnostic; the revisions of a file with their
  byte offsets atomos's own.
- `src/reader.rs` and `src/byte_reader.rs` -> `reader` (upstream merged
  the two into its `reader` after 0.10.0).
- `src/trivia.rs` -> `trivia`.
- `src/bit_reader.rs` -> `bit_reader`.
- `src/data.rs` -> `data`: the file's bytes held once and shared.
- `src/util.rs` -> `scan`: the needle searches, by `memchr`'s two-way
  search alone; its float and byte-buffer helpers went where they are used.
- `src/page.rs` -> `page`: the page tree walked with a cycle check; the
  self-referential page cache (a `transmute` to `&'static XRef`) replaced
  by a page index resolved per call.
- `src/object/mod.rs`, `src/object/bool.rs` and `src/object/indirect.rs`
  -> `object` (upstream folded the latter two into its `object` after
  0.10.0); `src/object/array.rs` -> `object::array`; `src/object/date.rs`
  -> `object::date`; `src/object/dict.rs` -> `object::dict` and `object::keys`;
  `src/object/name.rs` -> `object::name`; `src/object/null.rs` ->
  `object::null`; `src/object/number.rs` -> `object::number`;
  `src/object/rect.rs` -> `object::rect`; `src/object/ref.rs` ->
  `object::ref`; `src/object/stream.rs` -> `object::stream`;
  `src/object/string.rs` -> `object::string`. `object::origin` follows the
  commit's `object::origin`, which is new since 0.10.0.
- `src/filter/mod.rs` -> `filter`: the filter chain, each stage writing
  into the one budgeted output (`filter::output`, atomos's own); the image
  filters handed to the codec interface M22.188 implements.
- `src/filter/ascii_hex.rs` -> `filter::ascii_hex`;
  `src/filter/ascii_85.rs` -> `filter::ascii_85`;
  `src/filter/run_length.rs` -> `filter::run_length`.
- `src/filter/lzw_flate.rs` -> `filter::lzw` (LZW with `EarlyChange`) and
  `filter::flate` (on `flate2`, in place of `miniz_oxide` and `zlib-rs`).
- `src/filter/dct.rs`, `src/filter/jpx.rs`, `src/filter/jbig2.rs` and
  `src/filter/ccitt.rs` -> not in this crate: the image filters are
  `atomos-pdf-image`'s `dct`, `jpx`, `jbig2` and `ccitt` (M22.188), behind
  the codec interface `filter` defines, so that a reader of a PDF's objects
  holds no image decoder. They are named here because the record keeps
  one list of followed files per upstream crate (`ci/adopted.tsv`), and
  this crate's row is hayro-syntax's; `atomos-pdf-image`'s
  `ATTRIBUTION.md` says what of them it took, and `atomos-ccitt`'s that its
  packed rows follow `filter::ccitt`'s `BitPackDecoder`.
- `src/filter/predictor.rs` -> `filter::predictor` (its parameters; the
  predictors themselves written anew, above).
- `filter::brotli` follows the commit's `filter::brotli` (BrotliDecode,
  #2175), which is new since 0.10.0, on `brotli-decompressor` without its
  `unsafe` feature.

hayro-postscript:

- `src/lib.rs` -> `postscript`: the lexer of the PostScript that CMaps and
  Type 4 functions are written in, here so that the fonts and the
  interpreter reach it in the lowest crate both depend on.
- `src/reader.rs` -> `postscript::reader`; `src/token.rs` ->
  `postscript::token`; `src/error.rs` -> `postscript::error`.
- `src/name.rs` -> `postscript::name`; `src/number.rs` ->
  `postscript::number`; `src/procedure.rs` -> `postscript::procedure`.
- `src/string.rs` -> `postscript::string`; `src/string/literal.rs` ->
  `postscript::string::literal`; `src/string/ascii_hex.rs` ->
  `postscript::string::ascii_hex`; `src/string/ascii_85.rs` ->
  `postscript::string::ascii_85`.

Atomos's own, with no upstream file: `context`, `diagnostic`, `error` and
`filter::output`.

Not taken, each named by its upstream module:

- `content` (the content stream's operators, their generated table and its
  generator): the interpreter's, M22.192.
- `crypto` (AES, MD5, RC4, SHA-256, SHA-384, SHA-512, ported from pdf.js):
  deleted; PDF's security handlers are M22.189's, on the purpose-bound PDF
  module of `atomos-cryptography` (decision 0254 section 4).
- `sync`: its lock types served the `XRef` that upstream itself made
  lock-free (#2177); where this crate shares state between threads, it
  uses the standard library's types.
- `metadata`: the document's Info dictionary is read by the crates that
  show it, from the trailer this crate gives.
- `transform`: a page's transform is the interpreter's (M22.192).
- `object::tuple`: removed upstream after 0.10.0, with the type parameter
  of `MaybeRef`.
- the `unsafe` feature and every path it switched on (`zlib-rs`, the
  codecs' SIMD, `memchr`'s search under that feature alone), and
  `rustc-hash` and `smallvec` (decision 0254, its dependencies).
