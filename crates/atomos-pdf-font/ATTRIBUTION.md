# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| hayro-font | git+https://github.com/LaurenzV/hayro | abc33a272b68c018b12c9f56b918925fe97e54d4 | abc33a272b68c018b12c9f56b918925fe97e54d4 | Apache-2.0 OR MIT |
| hayro-cmap | git+https://github.com/LaurenzV/hayro | abc33a272b68c018b12c9f56b918925fe97e54d4 | abc33a272b68c018b12c9f56b918925fe97e54d4 | Apache-2.0 OR MIT |

This crate, the font layer of atomos's PDF engine, is adopted code: the
fonts and the CMaps of **hayro** (repository
<https://github.com/LaurenzV/hayro>), its crates `hayro-font` and
`hayro-cmap`, taken in, restructured and held to atomos's whole standard,
as [decision
0254](../../docs/decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md)
and decision 0149 record. hayro is named here as the origin only; the code
is atomos's own, and compatible with nothing upstream.

**The code was taken at upstream commit
`abc33a272b68c018b12c9f56b918925fe97e54d4`** of hayro's `main`
(2026-12-22, "hayro-syntax: Remove the type parameter of `MaybeRef`
(#2178)"), the commit `atomos-pdf-syntax` was taken at, so that the
engine's crates follow one state of upstream, and that commit is what the
manifest's origin names as both the version taken and the version
followed. The files kept in `ci/adopted/hayro-font.sha256` and
`ci/adopted/hayro-cmap.sha256`, and the units in their `.units`, are those
of the commit's `hayro-font/` and `hayro-cmap/`, each by its path from that
crate's directory. The commit is newer than both crates' releases: upstream
split three modules out of `hayro-font`'s crate root after 0.6.0 (the
commit's `glyph_name`, `query` and `simple`, each followed below), and
changed every other file of `hayro-font` this crate follows and every file
of `hayro-cmap` but its data. No advisory database names a commit, so the
`deps` stage judges each upstream by the release the manifest names as
published nearest below the commit: **`hayro-font` 0.6.0** (crates.io's
`hayro-font-0.6.0.crate`, SHA-256
`7280853684e279fa21a972f6d7da39df7a4833a055c27fa5af95412b721a6c08`) and
**`hayro-cmap` 0.1.2** (`hayro-cmap-0.1.2.crate`, SHA-256
`06be914cba56425c59b792fcfbb8af6ffa1e9c75c8bdb0fbca56037459c182e3`), the
newest of each in the registry's index as read on 2026-12-24.
`cargo xtask adopted compare` holds the kept files to any later release or
commit, a line each file it changed. The upstream watch (`upstream-watch`,
decision 0125 §6) reads an upstream's commit subjects where a crate
follows a commit (Q13), as this one does: hayro writes `<crate>:
<summary>`, and those of `hayro-font:` and `hayro-cmap:` after the commit
are this crate's to read.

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
notices which pertain to a derived work travel with it; this one does, word
for word from `NOTICE.md`:

    The following parts of code have been adapted/translated from [PDFBox](https://github.com/apache/pdfbox), available
    under the Apache 2.0 license.
     - The encoding maps for some of the standard fonts.

- **PDFBox's** encoding maps are `tables::mac_expert`, `tables::mac_roman`,
  `tables::mac_os_roman` and `tables::win_ansi`: hayro generated its tables
  from PDFBox's `org.apache.pdfbox.pdmodel.font.encoding` classes at commit
  `4438b8fdc67a3a9ebfb194595d0e81f88b708a37`, and atomos generates them
  from the same four classes, kept unchanged with their Apache-2.0 headers
  in `data/pdfbox/` (`tests/tables.rs`, below).

The other entries pertain to nothing here: PDFBox's list of common
dictionary keys travels with `atomos-pdf-syntax`, which carries it;
pdf.js's CalRGB and CalGray conversion goes with the interpreter
(`atomos-pdf-interpret`, M22.192); pdf.js's flate decoder and its AES, MD5,
SHA and RC4, and the png crate's predictors, are not taken by any crate of
atomos (`atomos-pdf-syntax`'s ATTRIBUTION.md says why).

## The data and their licences

Two sets of data are compiled into the crate as they are, each under its
own licence, which is not hayro's: the Foxit faces and the predefined
CMaps. Each licence's file stands beside its data in the crate
(`data/standard/LICENSE`, `data/cmaps/LICENSE`) and its text below, word
for word, so that it travels with every binary that links the crate and
with the image's licence notices.

The fixed tables -- the glyph list, the encodings and the standard 14's
widths -- are compiled in as Rust tables that `tests/tables.rs` generates
from their published sources and holds every row to (CONTRIBUTING section
5d rule 7); the sources lie unchanged in `data/agl/`, `data/pdfjs/`,
`data/core14/` and `data/pdfbox/`, each with its notice, and are named
under "The fixed tables' sources" below.

### The standard 14: PDFium's Foxit faces

`data/standard/` holds the fourteen Type 1 faces (`Foxit*.pfb`) the
standard 14 fonts are drawn from (decision 0254 section 5): metric-compatible
faces that Foxit Software made and gave to PDFium. hayro took them from
PDFium; this crate takes them from hayro at the commit above (its
`hayro-font/assets/`), byte for byte. hayro's `assets/README.md` says,
word for word:

    The pfb files in this directory were extracted from Pdfium

    Original copyright notice:

    ```
    Copyright 2014 PDFium Authors. All rights reserved.
     Use of this source code is governed by a BSD-style license that can be
     found in the LICENSE file.

    Original code copyright 2014 Foxit Software Inc. http://www.foxitsoftware.com
    ```

Their licence, the BSD 3-Clause licence, word for word from hayro's
`assets/LICENSE_FOXIT` (`data/standard/LICENSE`):

    // Copyright 2014 PDFium Authors. All rights reserved.
    //
    // Redistribution and use in source and binary forms, with or without
    // modification, are permitted provided that the following conditions are
    // met:
    //
    //    * Redistributions of source code must retain the above copyright
    // notice, this list of conditions and the following disclaimer.
    //    * Redistributions in binary form must reproduce the above
    // copyright notice, this list of conditions and the following disclaimer
    // in the documentation and/or other materials provided with the
    // distribution.
    //    * Neither the name of Google Inc. nor the names of its
    // contributors may be used to endorse or promote products derived from
    // this software without specific prior written permission.
    //
    // THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
    // "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
    // LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
    // A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
    // OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
    // SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
    // LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
    // DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
    // THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
    // (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
    // OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

### The predefined CMaps: Adobe's

`data/cmaps/cmaps.brotli` holds the predefined CMaps of ISO 32000-2
section 9.7.5.2, Adobe's, in the binary form hayro's author generated from
them (hayro-cmap's `assets/README.md`: "See
https://github.com/LaurenzV/cmap-resources/tree/hayro for information on how
this blob was generated and how it can be parsed."), Brotli-compressed and
taken byte for byte. Their licence, the BSD 3-Clause licence, word for word
from hayro-cmap's `assets/LICENSE.txt` (`data/cmaps/LICENSE`):

    Copyright 1990-2023 Adobe. All rights reserved.

    Redistribution and use in source and binary forms, with or without
    modification, are permitted provided that the following conditions are
    met:

    Redistributions of source code must retain the above copyright notice,
    this list of conditions and the following disclaimer.

    Redistributions in binary form must reproduce the above copyright
    notice, this list of conditions and the following disclaimer in the
    documentation and/or other materials provided with the distribution.

    Neither the name of Adobe nor the names of its contributors may be
    used to endorse or promote products derived from this software without
    specific prior written permission.

    THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
    "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
    LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
    A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
    HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
    SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
    LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
    DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
    THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
    (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
    OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

### The fixed tables' sources

Each is kept as published, unchanged; `tests/tables.rs` reads them and
writes the modules `tables::glyphs`, `tables::encodings` and
`tables::metrics` under `ATOMOS_BLESS=1`, and otherwise fails where a row is not its source's.
hayro's own tables (`src/generated/*`, below) are not copied: each is
generated anew from the source it came from, and their readers follow
hayro's.

- **The Adobe Glyph List and the ITC Zapf Dingbats Glyph List**, version
  2.0 (September 20, 2002), `data/agl/glyphlist.txt` and
  `data/agl/zapfdingbats.txt`, from github.com/adobe-type-tools/agl-aglfn
  at commit `4036a9ca80a62f64f9de4f7321a9a045ad0ecfd6` (SHA-256
  `a3b2f61ced9f3644cc0d4ecde5c59df34ca286c689d9484a43a710a81c466789` and
  `f6394e3cb8a447e84a1dad75d4baaf2aa7f45dc104faf369f4720e1a774ef2dc`),
  with the repository's `LICENSE.md` as `data/agl/LICENSE.md`
  (`58147d341e7a34aa2196862395a34d2fd95716c41d5ed26efb59ab0e12f92089`):
  `tables::glyph_names` and the names of `tables::zapf_dingbats`. Each
  file's notice, word for word:

      Copyright 2002-2019 Adobe (http://www.adobe.com/).

      Redistribution and use in source and binary forms, with or
      without modification, are permitted provided that the
      following conditions are met:

      Redistributions of source code must retain the above
      copyright notice, this list of conditions and the following
      disclaimer.

      Redistributions in binary form must reproduce the above
      copyright notice, this list of conditions and the following
      disclaimer in the documentation and/or other materials
      provided with the distribution.

      Neither the name of Adobe nor the names of its contributors
      may be used to endorse or promote products derived from this
      software without specific prior written permission.

      THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND
      CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES,
      INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
      MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
      DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR
      CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
      SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
      NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
      LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
      HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
      CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR
      OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
      SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

- **pdf.js's glyph list**, `data/pdfjs/glyphlist.js`, from
  github.com/mozilla/pdf.js at commit
  `1086b4080466e160a1fe77fbc40b20575b061c3b` (SHA-256 as published
  `42eba453cf709a7f37391e3bfd67601a07a7ba162590097cf8aba5e24258c3d0`;
  as kept `7b9a49b233d83078e69dc99845e7d9c1ea58e8db903cae4a651b2a55affebd97`:
  the thirteen characters beyond ASCII that thirteen of its entries write
  as themselves -- eight relations before U+0338 and the long s of five
  ligatures -- are written as the `\uXXXX` escapes every other entry
  uses, the same JavaScript strings, so that the file is ASCII as
  CONTRIBUTING §1 holds every text of the tree),
  "Copyright 2012 Mozilla Foundation", under the Apache License, Version
  2.0, its header kept: the names `getGlyphsUnicode` gives beyond the
  Adobe Glyph List (TeX's, `controlNULL` and `.notdef`), into
  `tables::glyph_names`, and the names of the AMS fonts and of several
  characters (`addAMSGlyphsUnicode`, `addGlyphsUnicodeSequences`) as
  `tables::tex_glyph_names`. hayro's tables had come from an older form of
  these lists; the names they held that this commit no longer gives are
  not kept (the lane's report lists them).
- **Adobe's Core14 AFM files**, version 4.1, `data/core14/*.afm`, with the
  `MustRead.html` their terms require to accompany them, as PDFBox carries
  them at commit `4438b8fdc67a3a9ebfb194595d0e81f88b708a37`
  (`pdfbox/src/main/resources/org/apache/pdfbox/resources/afm/`; their
  character metrics agree line for line with the copies matplotlib ships):
  `tables::metrics`, and the built-in encodings `tables::standard` (the
  twelve text fonts', which agree), `tables::symbol` and the codes of
  `tables::zapf_dingbats`. Neither the AFM files nor `MustRead.html` are
  modified. The terms, word for word from `MustRead.html`:

      This file and the 14 PostScript(R) AFM files it accompanies may be used, copied, and distributed for any purpose and without charge, with or without modification, provided that all copyright notices are retained; that the AFM files are not distributed without this file; that all modifications to this file or any of the AFM files are prominently noted in the modified file(s); and that this paragraph is not modified. Adobe Systems has no responsibility or obligation to support the use of the AFM files.

- **PDFBox's encodings**, `data/pdfbox/WinAnsiEncoding.java`,
  `MacRomanEncoding.java`, `MacOSRomanEncoding.java` and
  `MacExpertEncoding.java`, at commit
  `4438b8fdc67a3a9ebfb194595d0e81f88b708a37`, under the Apache License,
  Version 2.0, their headers kept: `tables::win_ansi`, `tables::mac_roman`,
  `tables::mac_os_roman` and `tables::mac_expert`; the bullet that
  `WinAnsiEncoding` gives its unused codes from octal 41 is the reader's
  rule, as PDFBox's constructor adds it.

## What was taken, file by file

One line per upstream file and the module of this crate that follows it,
the module named by its path in the crate (`cmap::binary::predefined` is
the file `predefined.rs` in `src/cmap/binary/`). The upstream files are named as
the commit followed has them. What is atomos's own
throughout: the document's context in every read -- its budget asked before
a font program's bytes are held, its one store keeping the programs read
(decision 0254: caches bounded in one store), its diagnostics, catalogued
in `docs/pdf/diagnostics.md`, where hayro answers `None` silently --,
`#![forbid(unsafe_code)]`, fonts shared between the renderer helper's
threads (`Arc` where hayro has `Rc` and `RefCell`), checked arithmetic on
every size and code read from a file, the code base's names, and the
substitution of fonts a document does not embed (`substitute`).

hayro-font:

- `src/lib.rs` -> the crate root and `font`: the fonts of a document
  (`Fonts`), a font (`Font`), its glyphs (`FontGlyph`, `OutlineGlyph`),
  `GlyphId` and `CharacterCode` (hayro's `CharCode`).
- `src/query.rs` -> `descriptor`: the font query and the descriptor's
  flags; `src/simple.rs` -> `simple`: the simple encodings;
  `src/glyph_name.rs` -> `glyph_list`: the glyph-name rules.
- `src/outline.rs` -> `outline`.
- `src/program/mod.rs` -> `program`; `src/program/pen.rs` ->
  `program::pen`. atomos's own there: a broken program read as FreeType
  reads it where FreeType is right, each choice said (decision 0254 §1 and
  §8) -- a `loca` out of order rebuilt from each glyph's own length
  (`program::glyf`), an undefined `indexToLocFormat` read by `loca`'s
  length and an undefined `post` version as 3.0, a `unitsPerEm` outside 16
  to 16384 refused, and a glyph that breaks the format's rules drawn as
  nothing.
- `src/type1.rs` -> `type1`; `src/true_type.rs` -> `true_type`, its
  `cmap` subtables tried by the other reading of the Symbolic flag before
  `.notdef` is taken (files lie about the flag).
- `src/cid.rs` -> `composite` (a Type 0 font is a composite font, ISO
  32000-2 section 9.7), its codes read by the code space ranges of its
  `CMap` (section 9.7.6.2).
- `src/type3.rs` -> `type3`.
- `src/standard_font.rs` -> `standard`: the faces compiled in from
  `data/standard/`, no longer behind a feature and a resolver.
- `src/generated/mod.rs` -> `tables`: the readers of its tables, sorted
  slices searched by bisection in place of `phf` maps; the tables
  themselves are generated anew from their sources (above), so that each
  file below is followed by its reader alone: `src/generated/glyph_names.rs`
  -> `tables::glyph_names`; `src/generated/tex_glyph_names.rs` ->
  `tables::tex_glyph_names`; `src/generated/standard.rs` ->
  `tables::standard`; `src/generated/win_ansi.rs` -> `tables::win_ansi`;
  `src/generated/mac_roman.rs` -> `tables::mac_roman`;
  `src/generated/mac_os_roman.rs` -> `tables::mac_os_roman`;
  `src/generated/mac_expert.rs` -> `tables::mac_expert`;
  `src/generated/symbol.rs` -> `tables::symbol`;
  `src/generated/zapf_dings.rs` -> `tables::zapf_dingbats`;
  `src/generated/metrics.rs` -> `tables::metrics`.
- `assets/*.pfb` -> `data/standard/`, byte for byte, with
  `assets/LICENSE_FOXIT` as `data/standard/LICENSE`.

hayro-cmap:

- `src/lib.rs` -> `cmap`: a `CMap`, its names, its metadata and its
  lookups; a predefined base shared, not copied; the character code read
  by the code space ranges atomos's own.
- `src/parse.rs` -> `cmap::parse`, on `atomos-pdf-syntax`'s PostScript
  lexer (adopted from hayro-postscript) in place of hayro-postscript's.
- `src/bcmap/mod.rs` -> `cmap::binary`; `src/bcmap/huffman.rs` ->
  `cmap::binary::huffman`; `src/bcmap/reader.rs` ->
  `cmap::binary::reader`; `src/bcmap/embedded.rs` ->
  `cmap::binary::predefined`, each predefined `CMap` read once a process.
- `assets/cmaps.brotli` -> `data/cmaps/`, byte for byte, with
  `assets/LICENSE.txt` as `data/cmaps/LICENSE`.

Atomos's own, with no upstream file: `substitute` -- the faces of the
machine's font directory read by a reader of its own on `skrifa`, chosen by
script and style, with the weight and slant a face lacks synthesised --
and the diagnostics the layer records.

Not taken, each named by its upstream module or feature:

- `util`: its SipHash-128 cache keys (`siphasher`) and its `RefCell` memo
  over `rustc-hash`'s map, unbounded; the font programs a document reads
  are entries of its one store, bounded by its budget (decision 0254).
- hinting: `HintingCache`, `OutlineGlyph::hinted_outline` and skrifa's
  hinting options -- the engine draws every glyph unhinted, as outlines
  (decision 0254 section 5), so skrifa is built without its
  `autohint_shaping` feature.
- the `embed-fonts` feature of hayro-font and the `embed-cmaps` and `std`
  features of hayro-cmap: the faces and the CMaps are always compiled in,
  and the crate is `std` alone; hayro's `FontResolverFn` and
  `CMapResolverFn` callbacks with them -- the standard 14 come from the
  crate's own faces and every other face from `substitute`.
- `phf`, `rustc-hash` and `siphasher` as dependencies (decision 0254's
  paragraph for this crate says why).
- `Rc` and `RefCell` throughout: a font is shared between the renderer
  helper's threads (decision 0254 section 4).

## Upstream tests

Rule 47 of CONTRIBUTING §5d: every upstream test that applies to the
interface atomos keeps is ported, each named with the atomos test that
ports it or why it does not apply. hayro's crates carry their tests inside
their source files; neither crate has a `tests/` directory at the commit.

hayro-font, `src/lib.rs` (at the commit):

- `standard_font_without_resolved_program` -> `tests/fonts.rs`
  `a_font_named_for_a_standard_font_is_drawn_from_its_face_at_its_widths`
  (the standard 14 are compiled in, so no resolver can miss one)

hayro-font, the commit's `simple` module:

- `widths_are_indexed_by_code` ->
  `simple::tests::widths_are_indexed_from_the_first_code_and_stop_at_the_last_byte`
- `widths_with_huge_first_char` ->
  `simple::tests::a_first_code_beyond_a_byte_states_no_width`
- `differences_after_huge_code` ->
  `simple::tests::differences_after_a_code_beyond_a_byte_name_nothing`

hayro-font, the commit's `glyph_name` module:

- `agl_specification_examples` -> `glyph_list::tests::the_glyph_list_specification_s_examples_map_as_it_says`
- `components` -> `glyph_list::tests::each_component_of_a_name_maps_by_its_own_form`

hayro-font, `src/cid.rs`:

- `non_embedded_cjk_fonts` -> `tests/strand_c.rs`
  `a_cid_font_not_embedded_draws_chinese_from_a_face_of_the_machine_that_covers_it`

hayro-cmap, `src/lib.rs` (43 tests; the ports in `tests/cmap.rs` unless named
with their module):

- `metadata_parsing` -> `a_cmap_says_its_character_collection_name_and_writing_mode`
- `vertical_writing_mode` -> `a_cmap_of_writing_mode_one_is_vertical`
- `cid_range_lookup` -> `a_code_in_a_cid_range_selects_the_cid_counted_from_the_range_s_first`
- `cid_char_lookup` -> `a_code_of_a_cid_char_selects_its_cid`
- `empty_bfchar_destination_keeps_the_other_entries` -> `a_bfchar_without_text_is_passed_over_and_the_others_kept`
- `empty_bfrange_destination_keeps_the_other_entries` -> `a_bfrange_without_text_is_passed_over_and_the_others_kept`
- `lookup_miss` -> `a_code_outside_every_range_selects_no_cid`
- `multiple_sections` -> `the_sections_of_a_cmap_add_up`
- `single_byte_codes` -> `one_byte_codes_select_cids_of_their_own_length`
- `dict_style_cidsysteminfo` -> `a_cid_system_info_written_as_a_dictionary_is_read`
- `usecmap_chaining` -> `a_cmap_extends_its_base`
- `usecmap_partial_override` -> `a_cmap_s_own_mappings_precede_its_base_s`
- `notdef_char_lookup` -> `a_notdef_char_gives_its_cid_where_no_mapping_does`
- `normal_cid_precedes_child_notdef` -> `a_base_s_cid_mapping_precedes_the_cmap_s_own_notdef_mapping`
- `notdef_range_lookup` -> `a_notdef_range_gives_its_one_cid_to_each_of_its_codes`
- `bfchar_lookup` -> `a_bfchar_gives_a_code_its_text`
- `bfchar_ligature` -> `a_bfchar_gives_a_ligature_its_letters`
- `bfchar_surrogate_pair` -> `a_bfchar_s_surrogate_pair_is_one_character`
- `bfrange_incrementing` -> `a_bfrange_counts_its_text_up_code_by_code`
- `bfrange_array` -> `a_bfrange_array_gives_each_code_its_own_text`
- `unicode_lookup_miss` -> `a_code_without_a_bf_mapping_has_no_text`
- `identity_h` -> `identity_h_maps_every_two_byte_code_to_itself_horizontally`
- `identity_v` -> `identity_v_maps_every_two_byte_code_to_itself_vertically`
- `minimal_cmap_no_name_no_wmode` -> `a_cmap_without_name_collection_or_writing_mode_still_maps`
- `registry_as_name` -> `a_registry_written_as_a_name_is_read`
- `single_byte_bfrange_destination` -> `a_bfrange_of_one_byte_destinations_counts_up`
- `raw_ranges` -> `a_cmap_gives_its_own_ranges_and_its_base_s`
- `embedded_cmaps_follow_predefined_order` -> `every_predefined_cmap_is_read_under_its_own_name`
- `bcmap_usecmap_cycle` ->
  `cmap::binary::tests::a_binary_cmap_that_is_its_own_base_is_read_as_none`
- `embedded_h_cmap`, `embedded_90ms_rksj_h`, `embedded_v_cmap`,
  `embedded_unijis_utf16_h` ->
  `the_japanese_predefined_cmaps_map_as_adobe_s_sources`
- `embedded_gbk_euc_h`, `embedded_ksc_euc_h`, `embedded_b5pc_h`,
  `embedded_eten_b5_h` ->
  `the_chinese_and_korean_predefined_cmaps_map_as_adobe_s_sources`
- `embedded_identity_h`, `embedded_identity_v` ->
  `the_predefined_identity_cmaps_map_every_two_byte_code_to_itself`
- `embedded_adobe_gb1_ucs2`, `embedded_adobe_japan1_ucs2`,
  `embedded_adobe_korea1_ucs2`, `embedded_adobe_cns1_ucs2` ->
  `the_ucs2_cmaps_give_each_collection_s_cids_their_text`

## Not taken

What of its upstreams' `src/` the crate did not take, a unit each, and why
(CONTRIBUTING §5d rule 47; the units are `ci/adopted/hayro-font.units` and
`ci/adopted/hayro-cmap.units`).

- `hayro-font:src/util.rs` -- its SipHash-128 cache keys and its `RefCell` memo over `rustc-hash`'s map, unbounded: the font programs a document reads are entries of its one store, bounded by its budget (decision 0254)

## Files

- `hayro-font:src/lib.rs` -> `src/lib.rs` -- the crate root
- `hayro-font:src/lib.rs` -> `src/font.rs` -- the fonts of a document, a font and its glyphs; hayro's `CharCode` as `CharacterCode`
- `hayro-font:src/query.rs` -> `src/descriptor.rs` -- the font query and the descriptor's flags
- `hayro-font:src/simple.rs` -> `src/simple.rs` -- the simple encodings
- `hayro-font:src/glyph_name.rs` -> `src/glyph_list.rs` -- the glyph-name rules
- `hayro-font:src/outline.rs` -> `src/outline.rs`
- `hayro-font:src/program/mod.rs` -> `src/program/mod.rs`
- own -> `src/program/glyf.rs` -- a TrueType glyph's length and its breaks of the format's rules, read from its own data
- `hayro-font:src/program/pen.rs` -> `src/program/pen.rs`
- `hayro-font:src/type1.rs` -> `src/type1.rs`
- `hayro-font:src/true_type.rs` -> `src/true_type.rs` -- its `cmap` subtables tried by the other reading of the Symbolic flag before `.notdef`
- `hayro-font:src/cid.rs` -> `src/composite.rs` -- its codes read by the code space ranges of its `CMap` (ISO 32000-2 section 9.7.6.2)
- `hayro-font:src/type3.rs` -> `src/type3.rs`
- `hayro-font:src/standard_font.rs` -> `src/standard.rs` -- the faces compiled in from `data/standard/`, no longer behind a feature and a resolver
- `hayro-font:src/generated/mod.rs` -> `src/tables/mod.rs` -- the readers of its tables, sorted slices searched by bisection in place of `phf` maps
- `hayro-font:src/generated/glyph_names.rs` -> `src/tables/glyph_names.rs` -- its reader; the table generated anew from the glyph lists
- `hayro-font:src/generated/tex_glyph_names.rs` -> `src/tables/tex_glyph_names.rs`
- `hayro-font:src/generated/standard.rs` -> `src/tables/standard.rs`
- `hayro-font:src/generated/win_ansi.rs` -> `src/tables/win_ansi.rs`
- `hayro-font:src/generated/mac_roman.rs` -> `src/tables/mac_roman.rs`
- `hayro-font:src/generated/mac_os_roman.rs` -> `src/tables/mac_os_roman.rs`
- `hayro-font:src/generated/mac_expert.rs` -> `src/tables/mac_expert.rs`
- `hayro-font:src/generated/symbol.rs` -> `src/tables/symbol.rs`
- `hayro-font:src/generated/zapf_dings.rs` -> `src/tables/zapf_dingbats.rs`
- `hayro-font:src/generated/metrics.rs` -> `src/tables/metrics/mod.rs` -- its reader; the widths generated anew from Adobe's Core14 AFM files
- `hayro-cmap:src/lib.rs` -> `src/cmap/mod.rs` -- a predefined base shared, not copied; the character code read by the code space ranges atomos's own
- `hayro-cmap:src/parse.rs` -> `src/cmap/parse.rs` -- on `atomos-pdf-syntax`'s PostScript lexer in place of hayro-postscript's
- `hayro-cmap:src/bcmap/mod.rs` -> `src/cmap/binary/mod.rs`
- `hayro-cmap:src/bcmap/huffman.rs` -> `src/cmap/binary/huffman.rs`
- `hayro-cmap:src/bcmap/reader.rs` -> `src/cmap/binary/reader.rs`
- `hayro-cmap:src/bcmap/embedded.rs` -> `src/cmap/binary/predefined.rs` -- each predefined `CMap` read once a process
- own -> `src/substitute/drawn.rs` -- the face of each script and letterform on the desktop image
- own -> `src/substitute/mod.rs` -- a font a document does not embed drawn from the machine's faces
- own -> `src/substitute/script.rs`
- own -> `src/substitute/sfnt.rs`
- own -> `src/substitute/synthesis.rs` -- the weight and slant a face lacks, synthesised
- own -> `src/substitute/system.rs` -- the machine's font directory read by a reader of its own on `skrifa`
- own -> `src/tables/encodings.rs` -- the simple encodings generated from `data/pdfbox/` and `data/agl/`
- own -> `src/tables/glyphs/mod.rs` -- generated from `data/agl/` and `data/pdfjs/`
- own -> `src/tables/glyphs/glyph_names_1.rs` -- generated
- own -> `src/tables/glyphs/glyph_names_2.rs` -- generated
- own -> `src/tables/glyphs/reverse_glyph_names_1.rs` -- generated
- own -> `src/tables/glyphs/reverse_glyph_names_2.rs` -- generated
- own -> `src/tables/metrics/courier.rs` -- generated from `data/core14/`
- own -> `src/tables/metrics/helvetica.rs` -- generated from `data/core14/`
- own -> `src/tables/metrics/symbol.rs` -- generated from `data/core14/`
- own -> `src/tables/metrics/times.rs` -- generated from `data/core14/`
- own -> `src/tables/metrics/zapf_dingbats.rs` -- generated from `data/core14/`
