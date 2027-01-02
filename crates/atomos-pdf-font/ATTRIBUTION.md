# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| hayro-font | git+https://github.com/LaurenzV/hayro | abc33a272b68c018b12c9f56b918925fe97e54d4 | 4c4460b191665fe76c94e4721f2e0c8f3c7e86c8 | Apache-2.0 OR MIT |
| hayro-cmap | git+https://github.com/LaurenzV/hayro | abc33a272b68c018b12c9f56b918925fe97e54d4 | abc33a272b68c018b12c9f56b918925fe97e54d4 | Apache-2.0 OR MIT |

This crate, the font layer of atomos's PDF engine, is adopted code: the
fonts and the CMaps of **hayro** (repository
<https://github.com/LaurenzV/hayro>), its crates `hayro-font` and
`hayro-cmap`, taken in, restructured and held to atomos's whole standard,
as [decision
0254](../../docs/decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md)
and decision 0149 record. hayro is named here as the origin only; the code
is atomos's own, and compatible with nothing upstream.

It reads every font dictionary of a document onto `skrifa` -- Type 1,
CFF, TrueType, OpenType, Type 0 and Type 3 --, its encodings, `CMap`s and
`ToUnicode`, draws the standard 14 from the Foxit faces compiled in, and a
font a document does not embed from a face of the machine's fonts chosen
by script and style, fitted to the document's widths (roadmap M22.190).
The PDF engine's interpreter will call it (roadmap M22.192); until then
`atomos-testd` and the fuzz targets are its only callers (see "Adopted
ahead of its callers" below).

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
pdf.js's CalRGB and CalGray conversion goes with the interpreter, which
roadmap M22.192 adopts from hayro-interpret and which no crate holds yet;
pdf.js's flate decoder and its AES, MD5, SHA and RC4, and the png crate's
predictors, are not taken by any crate of atomos (`atomos-pdf-syntax`'s
ATTRIBUTION.md says why).

### The data and their licences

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

#### The standard 14: PDFium's Foxit faces

`data/standard/` holds the fourteen faces (`Foxit*.pfb`) the standard 14
fonts are drawn from (decision 0254 section 5), each a bare CFF program
(Adobe's Technical Note 5176) whatever its name says, no Type 1 program:
metric-compatible faces that Foxit Software made and gave to PDFium. hayro
took them from PDFium; this crate takes them from hayro
(`hayro-font/assets/`, the same bytes in the release 0.6.0 and at the
commits `abc33a272` and `4c4460b19`), byte for byte. hayro's `assets/README.md` says, word for
word:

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

#### The predefined CMaps: Adobe's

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

#### The fixed tables' sources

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
  not kept: of the glyph names `bracketleftmath`, `bracketrightmath`,
  `equalmath`, `parenleftmath`, `parenrightmath` and `plusmath`, and of
  TeX's names `Dj`, `Dzh`, `Fita`, `Hard`, `Iroman`, `Ishort`, `Izhitsa`,
  `Soft`, `Tsoft`, `Ya`, `Yalt`, `Yatz`, `Ye`, `Yo`, `Yu`, `Zalt`, `Ze`,
  `Zelo`, `Zhe`, `breve1`, `dalt`, `dj`, `dnos`, `dzh`, `falt`, `fita`,
  `fnos`, `galt`, `hard`, `iroman`, `ishort`, `izhitsa`, `kalt`, `number`,
  `onealt`, `soft`, `suppress`, `talt`, `tie`, `tsoft`, `ualt`,
  `visiblespace`, `ya`, `yatz`, `ye`, `yo`, `yu`, `ze`, `zelo` and `zhe`.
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

### The test files of pdf.js

`tests/fixtures/pdfjs-fonts/` holds nine files of pdf.js's test suite
(`test/pdfs/` of github.com/mozilla/pdf.js at commit
`fee7cd0a70f98f3b3daed070ea6a3e16596b842d`), under the Apache License,
Version 2.0, as pdf.js's `LICENSE` at that commit says; they are
redistributed under it, its text in `LICENSES/Apache-2.0.txt`. Five are byte for byte pdf.js's; four are
changed only in bytes no font reads, so that the tree holds them as UTF-8
text: the fixtures' `README.md` names each change and the SHA-256 of
pdf.js's files and of the files as kept.

## What atomos changed

### The point taken

The code stands on hayro's commit
`abc33a272b68c018b12c9f56b918925fe97e54d4` of `main` (hayro's pull
request 2178, which removes the type parameter of hayro-syntax's
`MaybeRef`), the commit `atomos-pdf-syntax` follows, so that the engine's
crates follow one state of upstream; `hayro-font` follows a later commit,
`4c4460b191665fe76c94e4721f2e0c8f3c7e86c8` (hayro's pull request 2237,
which replaces its last `phf` maps with sorted slices), read for the
watch's item that twelve commits of `hayro-font:` had passed the one
followed. None of the twelve asks a change of this
crate's code now (`## Changes taken` names each: three already so here,
five left to the queued blocks that move or speed the code they touch,
two declined, one of upstream's tests and one of hayro-syntax's keys), so
the code stands as it stood and the point followed moves; `hayro-cmap`
has no commit since and stays. The manifest declares both upstreams
in rule 47's Git form, as every crate that declares hayro does: the
repository as the source, the commit the code comes from as the version,
the commit followed as the point followed, and the release nearest below
it on crates.io by which
advisories are judged -- **`hayro-font` 0.6.0** (crates.io's
`hayro-font-0.6.0.crate`, SHA-256
`7280853684e279fa21a972f6d7da39df7a4833a055c27fa5af95412b721a6c08`) and
**`hayro-cmap` 0.1.2** (`hayro-cmap-0.1.2.crate`, SHA-256
`06be914cba56425c59b792fcfbb8af6ffa1e9c75c8bdb0fbca56037459c182e3`). The
files followed are hashed at the commit each follows, by their paths from
the repository's root, in `ci/adopted/hayro-font.sha256` and
`ci/adopted/hayro-cmap.sha256`, and their units listed in the `.units`
beside them. Both commits are newer than both releases: upstream split
three modules out of `hayro-font`'s crate root after 0.6.0 (the commit's
`glyph_name`, `query` and `simple`, each followed in `## Files`), and
changed every other file of `hayro-font` this crate follows and every
file of `hayro-cmap` but its data; `## Changes taken` names each pull
request between the releases and the commit that this crate carries.

The watch reads the commits after the one followed that touch a file
followed (hayro writes `<crate>: <summary>`, and those of `hayro-font:`
and `hayro-cmap:` are this crate's to read), and the `deps` stage fails
where an advisory names the release by which the commit is judged.
`cargo xtask component verify` holds the kept files to any later release or
commit, a line each file it changed.

### What is atomos's own throughout

The document's context in every read: its budget asked before a font
program's bytes are held, its one store keeping the programs read
(decision 0254: caches bounded in one store), its diagnostics, catalogued
in `docs/pdf/diagnostics.md`, where hayro answers `None` silently.
`#![forbid(unsafe_code)]`; fonts shared between the renderer helper's
threads (`Arc` where hayro has `Rc` and `RefCell`); checked arithmetic on
every size and code read from a file; the code base's names (`## Names`);
and the substitution of fonts a document does not embed (`substitute`):
the faces of the machine's font directory read by a reader of its own on
`skrifa`, chosen by script and style, with the weight and slant a face
lacks synthesised, and the diagnostics the layer records. Upstream
substitutes only the standard 14 and leaves every other face to its
embedder's resolver.

### How the files map

The commit's `src/lib.rs` is followed by the crate root and `font`: the
fonts of a document (`Fonts`), a font (`Font`), its glyphs (`FontGlyph`,
`OutlineGlyph`), `GlyphId` and `CharacterCode` (hayro's `CharCode`). The
font query and the descriptor's flags, the simple encodings and widths
and the glyph-name rules stand in the commit's `src/query.rs`,
`src/simple.rs` and `src/glyph_name.rs`; here they are `descriptor`,
`simple` and `glyph_list`. A Type 0 font is a
composite font here (`composite`; ISO 32000-2 section 9.7), its codes read
by the code space ranges of its `CMap` (section 9.7.6.2). The standard
14's faces are compiled in from `data/standard/` (`standard`), no longer
behind a feature and a resolver. hayro's generated tables are generated
anew from their published sources (`## Licence`), so that each file of
`src/generated/` is followed by its reader alone, the tables sorted slices
in parts searched by bisection. hayro-font's `assets/*.pfb`
are `data/standard/`, byte for byte, with `assets/LICENSE_FOXIT` as
`data/standard/LICENSE`; hayro-cmap's `assets/cmaps.brotli` is
`data/cmaps/cmaps.brotli`, byte for byte, with `assets/LICENSE.txt` as
`data/cmaps/LICENSE`. `cmap::parse` reads on `atomos-pdf-syntax`'s
PostScript lexer (adopted from hayro-postscript) in place of
hayro-postscript's; each predefined `CMap` is read once a process and
shared, not copied.

### Where it answers otherwise than upstream

Read against the commit and against upstream's `main` as it stands, the
crate gives another answer than hayro in these cases, each a defect of
upstream's logic that hayro still has; none is offered upstream yet,
and the section `## Files` names each where it stands.

A `CMap` whose mappings overlap lets a later mapping replace an earlier
one over the codes they share, the earlier keeping the codes on either
side, where upstream sorts by start code and its search can miss a code a
mapping covers (`tests/cmap.rs` holds the case). A CID of 65,536 or more
never selects another glyph, where upstream narrows it to 16 bits. `/W`
and `/W2` keep their entries up to a broken one, where upstream drops the
whole array. A composite font's codes are read by its `CMap`'s code space
ranges, where upstream takes the first length a mapping covers and so
splits a code the space covers but no mapping does. A `/LastChar` before
`/FirstChar` gives no widths and the program's own advances stand, where
upstream refuses the whole font. A `loca` repair refuses table records
that share bytes, which upstream copies once each, so that a small file
cannot ask for gigabytes; a program whose `head` gives zero units to the
em, and a glyph past its count, have no advance, where upstream divides
by zero. A ligature name in a standard font is drawn by its letters'
glyphs, where upstream's `cmap` lookup in a Type 1 face finds none. A
subset tag is stripped only as six capitals (ISO 32000-2 section 9.9.2),
where upstream strips any six bytes before a `+`. A `uniXXXX`, `uXXXX` or
`g` name with a sign among its digits names nothing, where upstream's
`from_str_radix` reads the sign. A width too large for an `f32` gives no
infinite stretch: the stretch factor is held finite.

A broken font program is read as FreeType reads it where FreeType is
right, each choice said (decision 0254 sections 1 and 8): a `loca` out of
order is rebuilt from each glyph's own length (`program::glyf`), where
upstream runs each glyph to the next greater offset and so cuts an intact
glyph at one stray entry; an undefined `indexToLocFormat` is read by
`loca`'s length and an undefined `post` version as 3.0; a `unitsPerEm`
outside 16 to 16384 is refused; and a glyph that breaks the format's
rules is drawn as nothing.

A font program never reaches a panic of the libraries that read it
(attack-r30's findings F1 and F12 to F15). A Type 1 program's clear text
is read first by `atomos-pdf-syntax`'s PostScript lexer
(`program::cleartext`): a value of `/FontMatrix`, `/FontBBox`,
`/WeightVector`, `/BlendDesignPositions` or `/BlendDesignMap` that 16.16
fixed point cannot hold at its read scale, whose sum read-fonts 0.47.0
does not check (`src/ps/type1.rs:2416`), a value holding a token by which
the lexer and read-fonts' reader part (a string, the `RD` or `-|` of a
binary blob), or a `/CIDCount` past atomos's own bound of 65,536 CIDs (ISO
32000-2 section 9.7.2; Annex C, Table C.1 records it as a recommendation),
for which read-fonts reserves before it reads (`src/ps/type1/cid.rs:201`),
is refused as a broken program and its font substituted. A glyph is drawn
unhinted always, a program FreeType's list names hint-reliant too, which
skrifa's `ScalerFont::unhinted` would hint. That has a known cost, the
price of decision 0254 section 5's unhinted drawing, which no block
carries: such a program (`MingLiU`, `PMingLiU`, `DFKai-SB`, the `DLC`
faces among FreeType's names) puts its glyphs together by its
instructions, so that a glyph of it drawn unhinted may stand with parts
out of place; a report of such a drawing is that cost, not a new defect. A
component's glyph of three bytes (flag `0x2000`) is the glyph judged, as
skrifa draws it, and a composite whose drawing would read more than 2,048
component records through every level, empty ones too, is drawn as nothing
and said (`FontGlyphInvalid`), where skrifa counts the components it draws
alone.

### What is not taken within the files taken

Hinting: `HintingCache`, `OutlineGlyph::hinted_outline` and skrifa's
hinting options -- the engine draws every glyph unhinted, as outlines
(decision 0254 section 5), so skrifa is built without its
`autohint_shaping` feature. The `embed-fonts` feature of hayro-font and
the `embed-cmaps` and `std` features of hayro-cmap: the faces and the
CMaps are always compiled in, and the crate is `std` alone; hayro's
`FontResolverFn` and `CMapResolverFn` callbacks with them -- the standard
14 come from the crate's own faces and every other face from
`substitute`. `phf`, `rustc-hash` and `siphasher` as dependencies:
decision 0254's paragraph for this crate says why (a perfect hash saves
nothing measurable for a table searched when a font is read; the
per-document cache keyed by SipHash-128 over an FxHash map is the
document's one store). `Rc` and `RefCell` throughout: a font is shared
between the renderer helper's threads (decision 0254 section 4). The
font data upstream hands its SVG and PDF writers (`OutlineFontData`):
hayro-svg and hayro-write are not adopted.

### Adopted ahead of its callers

No product crate depends on this crate yet. `ci/dependency-direction.tsv`
admits it by its own row, "The PDF engine's fonts, adopted from hayro
(decision 0254): every font dictionary onto skrifa, encodings, CMaps and
ToUnicode, the standard 14 from faces compiled in, and a font a document
does not embed drawn from the machine's fonts", and `atomos-testd` links
it by its row's sentence "And the machine's fonts, read by the one reader
the PDF engine draws a font a document does not embed from (decision
0254): that a desktop's fonts give every script a face"; the fuzz targets
`read_pdf_font`, `read_cmap` and `read_type1` read it too. The code that
will call it is the PDF interpreter of roadmap M22.192, which adopts
hayro-interpret onto `atomos-paint`.

## Changes taken

The crate follows hayro's commits `abc33a272` (`hayro-cmap`) and
`4c4460b19` (`hayro-font`), and its sources cite the
pull requests upstream merged into a followed file between the releases
by which advisories are judged and those commits, so each is named here
with the files that carry it. Five of those before `abc33a272` are
not carried: pull requests 2013 and 2014 order hayro-cmap's and
hayro-font's items by visibility, an order this crate does not keep;
pull request 2083's memo cache for fonts, programs and hinted scalers is
the document's one store here (decision 0254); pull request 2087's
SipHash-128 of a font program is a serial number of the process here;
and pull request 2093's renamed getters and fields have this crate's own
names (`## Names`).

Of the twelve commits of `hayro-font:` after `abc33a272`, three are
already so here and stand as lines below (2232,
2236, 2237). Pull request 2189 rewrites upstream's tests, ported in
`## Upstream tests`; pull request 2199 renames hayro-syntax's keys, and
the one key it reaches in this crate's files, `/FontStretch`, is not read
here. Five are left to the queued blocks that own the code they touch:
pull requests 1987 (a substitute's glyph for a character found by its
program's own charmap, in place of the glyph list's reverse names), 2229
(glyph names looked up in read-fonts' Adobe Glyph List, which skrifa's
`type1` feature already compiles in, in place of this crate's own table)
and 1810 (a suffixed name's standard width its base's) to 05-pdffontone,
which moves this crate's character maps and glyph lists onto
`atomos-font` and whose item 2 is 1810's width rule; pull requests 2226
and 2235 (each code's glyph and standard width cached on first use) to
04-pdffontspeed, whose R89-13 (a) builds the code table once and names
2226 as its model. Two are declined: pull request 2227's one table of
widths for the Latin faces saves read-only data alone, where each face's
widths here are generated from its own AFM file and held to it
(CONTRIBUTING section 5d rule 7); pull request 2234's encodings as arrays
of 256 save a search of at most eight comparisons, made when a font's
codes are read, unmeasured -- its merge of Mac OS Roman's codes into Mac
Roman's table is followed by `src/tables/mac_os_roman.rs`, which keeps
them apart as PDFBox's `MacOSRomanEncoding.java` does.

- `hayro-cmap` pull request 1729, commit `3de8bb0401f0410b71f37a52524b7607433ace13` -> `src/cmap/parse.rs`, `tests/cmap.rs` -- a `bfchar` or `bfrange` entry with an empty destination is passed over and the section's other entries kept; in 0.1.2 already, cited by `src/cmap/parse.rs`
- `hayro-font` issue 1933 -> `src/type3.rs` -- upstream interprets a Type 3 glyph's procedure again at every occurrence; here `Type3Glyph::identity` is the key under which the interpreter (roadmap M22.192) keeps each procedure's display list, drawn once, in the document's store
- `hayro-font` pull request 1975, commit `80666f413da0a94e6f1af4fc54cb5b310b18011d` -> `src/program/mod.rs` -- a TrueType program whose `loca` offsets are out of order or of an undefined format is rebuilt with its glyphs in order
- `hayro-font` pull request 1977, commit `2a2381edb05f757a3e49fb4c91baee32f3e244fb` -> `src/descriptor.rs`, `src/standard.rs` -- the FixedPitch flag chooses Courier for a substitute
- `hayro-font` pull request 1991, commit `f5f2635f9b281ea3e5a40356a379f71085d0c39f` -> `src/composite.rs`, `src/program/mod.rs` -- a substitute face draws vertical writing by its vertical forms (`vert`)
- `hayro-font` pull request 1769, commit `c4318e807eaaa9b450c6988bacc28a8650550ee9` -> `src/font.rs`, `src/outline.rs`, `src/standard.rs`, `tests/fonts.rs` -- a standard font is read without a resolved program (`OutlineSource::Absent`)
- `hayro-font` pull request 2028, commit `2c2e3637c51eae59d053fc400290183e74f8e9fb` -> `src/simple.rs` -- a simple font's widths are limited to the 256 codes of a byte
- `hayro-cmap` pull request 2029, commit `52c4993c4f7ec96ad85b6db5ba96aa103d010dd5` -> `src/cmap/binary/mod.rs` -- the binary form's arithmetic is checked and its `usecmap` nesting depth counted
- `hayro-font` pull request 2035, commit `815de18d958a87275450fdc44d277f26a20f6654` -> `src/composite.rs` -- the `cidrange` fallback of a glyph lookup tries codes of one to four bytes
- `hayro-font` pull request 2036, commit `9f5c48db4605b07fa78bdd42aad39e2b9e863306` -> `src/descriptor.rs` -- reserved bits of a descriptor's `/Flags` are ignored rather than dropping the flags
- `hayro-font` pull request 2053, commit `340e549f11a7efa5e9982024b256ba848acd4db1` -> `src/standard.rs`, `src/true_type.rs`, `src/outline.rs` -- standard-font metadata nothing reads is removed
- `hayro-cmap` pull request 2071, commit `00c4d422196cc5d97a56ff694f3ddaecc1a03c14` -> `src/cmap/mod.rs`, `src/cmap/parse.rs`, `src/cmap/binary/mod.rs`, `src/composite.rs` -- one `BfString` constructor (`BfString::from_string`) is shared and the resolver taken by reference
- `hayro-cmap` pull request 2072, commit `ede68d9ec058134f8b7f3ed4b7ca8ed6a8efea4e` -> `src/cmap/mod.rs`, `src/cmap/binary/predefined.rs` -- the predefined `CMap` names are defined in one list, which orders the compiled-in set; atomos keeps it as the crate's own table of spellings (`SPELLINGS` in `src/cmap/mod.rs`) without the commit's public list (`CMapName::PREDEFINED`), which only tests read (decision 0254; the coordinator's ruling that code comes with what calls it)
- `hayro-cmap` pull request 2073, commit `2e27031fc805426ea394275eb9333b900107546f` -> `src/cmap/binary/huffman.rs` -- the compiled-in set's Huffman codes are decoded canonically instead of through a tree
- `hayro-cmap` pull request 2074, commit `66e9dd705e8052bb8e1d9895be2edc74f353e8ab` -> `src/cmap/mod.rs`, `src/cmap/parse.rs`, `src/cmap/binary/mod.rs`, `src/cmap/binary/predefined.rs` -- text and binary `CMap`s are built through one accumulator (`CMap::empty`, `CMap::finish`)
- `hayro-font` pull request 2078, commit `3671b25f1917aff21a37726bd9c647df9a4e9d50` -> `src/simple.rs`, `src/outline.rs`, `src/type1.rs`, `src/true_type.rs`, `src/type3.rs`, `src/standard.rs`, `src/font.rs` -- one simple-font encoding is shared and outline fonts are dispatched once
- `hayro-font` pull request 2079, commit `c2b6356b91989b956f579133da5b35ce225875a6` -> `src/standard.rs`, `src/type1.rs`, `src/true_type.rs` -- Type 1 and TrueType fonts share the standard-font substitution
- `hayro-font` pull request 2080, commit `fb62480e368e21710e99afe149391aff5c74619a` -> `src/composite.rs` -- a Type 0 font's Unicode map is one enum (`UnicodeMap`)
- `hayro-font` pull request 2081, commit `d3e3f9e8d9fc007318143608dbe4c7658d950f8e` -> `src/simple.rs`, `src/type1.rs`, `src/type3.rs`, `src/true_type.rs` -- Type 1 and Type 3 fonts share the `ToUnicode` lookup
- `hayro-font` pull request 2082, commit `59372dd71ec65f4b2f20e184c2dc1bfabd20ddb3` -> `src/standard.rs` -- the standard fonts' tables are defined once (`StandardFont::ALL`)
- `hayro-font` pull request 2084, commit `f65f8cde3ff59289e01254878f8d625db387285b` -> `src/type3.rs` -- a Type 3 font's glyph procedures are stored once
- `hayro-font` pull request 2085, commit `e3df0b34b0d1c1f5abbd53d03ba7cf44c5d2015f` -> `src/simple.rs`, `src/standard.rs`, `src/type1.rs`, `src/true_type.rs`, `src/type3.rs` -- a simple font's widths are stored in one table
- `hayro-font` pull request 2086, commit `d53d4e6414b7f6273a7eec08f124b865230b0579` -> `src/font.rs` -- a predefined `ToUnicode` `CMap` is borrowed, not copied
- `hayro-font` pull request 2088, commit `d54f17decb6615d76de067ad13ce4c84b65408f4` -> `src/glyph_list.rs` -- the glyph-name rules move into a module of their own
- `hayro-font` pull request 2089, commit `7dbb0cdd6c0933c76151db105ba11e954db7b623` -> `src/descriptor.rs` -- the font queries and the descriptor's flags move into a module of their own
- `hayro-font` pull request 2090, commit `5b517bb856f8dcf28973d6c2847045811fac25fe` -> `src/descriptor.rs`, `src/composite.rs`, `src/true_type.rs` -- the descriptor's flags are read through one helper (`FontFlags::of`)
- `hayro-font` pull request 2091, commit `700748600e188edad38b5023ef0e77874e3aded8` -> `src/true_type.rs` -- a TrueType glyph is looked up by chains of `find_map`
- `hayro-font` pull request 2092, commit `b23e6b1f5300e4089f80f5544bef90566b24ba85` -> `src/font.rs`, `src/composite.rs`, `src/outline.rs` -- a character code is read from the bytes that remain instead of at an offset, so that a short string is no panic
- `hayro-font` pull request 2094, commit `ef470bb1305f061cc5a0956980af8a582d95a280` -> `src/descriptor.rs`, `src/composite.rs` -- the character collection goes with the substitute's query
- `hayro-font` pull request 2095, commit `e1edc5ba3d052be4a5aaa2fc6605b7f0873aae8c` -> `src/simple.rs` -- a huge code in `/Differences` no longer overflows the codes after it
- `hayro-font` pull request 2174, commit `01e79dbdeae7b22e7c3cd729c488acc62b4c70f3` -> `src/composite.rs` -- a CIDFont's `/W` is read element by element
- `hayro-cmap` pull request 2175, commit `a7153e9f185f2240545a31d50c58b733126f7436` -> `src/cmap/binary/predefined.rs` -- the compiled-in set is decoded by `brotli-decompressor`, the decoder of the `BrotliDecode` filter
- `hayro-font` pull request 2232, commit `61338362585bcd6025ec677f41ac592406e55f99` -> `src/composite.rs` -- a character a substitute face lacks draws `.notdef`, never the glyph of the CID's number; already so here (`CompositeFont::map_code`), which also says `FontCodeUnmapped`
- `hayro-font` pull request 2236, commit `a2e094a0f8b67e9eac951c46282eb0cfd455809b` -> `src/glyph_list.rs` -- a glyph name is looked up in the Adobe Glyph List before pdf.js's and TeX's names; already so here
- `hayro-font` pull request 2237, commit `4c4460b191665fe76c94e4721f2e0c8f3c7e86c8` -> `src/tables/mod.rs`, `src/tables/metrics/mod.rs`, `src/tables/tex_glyph_names.rs` -- the tables are sorted slices searched by halves, no `phf` maps; already so here, in parts (`Table`)

## Upstream tests

Rule 47 of CONTRIBUTING §5d: every upstream test that applies to the
interface atomos keeps is ported, each named with the atomos test that
ports it or why it does not apply. hayro's crates carry their tests inside
their source files; neither crate has a `tests/` directory, in the
releases or at the commits. At the commit it follows hayro-font has
fifteen tests (four in `src/glyph_name.rs`, three in `src/cid.rs`, three
in `src/simple.rs`, one each in `src/lib.rs`, `src/standard_font.rs`,
`src/program/pen.rs`, `src/generated/mod.rs` and
`src/generated/mac_roman.rs`) and hayro-cmap forty-three (all in
`src/lib.rs`), the two glyph-name tests moved out of `src/lib.rs` after
0.6.0 and fourteen added. Every one of the 58 is named below, by its
place at the commit, with its port or why it is not ported. The tests
ported into `tests/cmap.rs` keep upstream's inputs and expectations and
their names' sense in atomos's naming; where upstream resolved a base
through a caller's function, the port hands it to `CMap::read_with_base`;
`src/cmap/mod.rs` and
`src/cmap/binary/mod.rs` hold the ports that read the crate's private
items.

hayro's workspace keeps further tests outside the crates, in its `tests/`
(at the commit: `tests/tests/render.rs`, `load.rs`, `text.rs` and
`write.rs`, over the manifests of its own, pdf.js's, PDFBox's, PDFium's
and a corpus's files and `tests/pdfs/`). They read a page through
hayro-interpret and draw or extract it through hayro's renderer, which
atomos has not adopted (the interpreter is roadmap M22.192), so none is
ported here; the text cases among them that reach this crate's glyph
names, `ToUnicode` and symbolic TrueType reading (`text::glyph_names`,
`type3_glyph_names`, `zapf_dingbats`, `tex_glyph_names`,
`to_unicode_cid_ranges`, `embedded_cid_font_ucs2`, `symbolic_truetype`)
go with the interpreter that runs them. This crate's own regression files
of the class are nine files of pdf.js's test suite, in
`tests/fixtures/pdfjs-fonts/` (`## Licence`), read by
`tests/pdfjs_fonts.rs`.

- `hayro-font:hayro-font/src/glyph_name.rs` `agl_specification_examples` -> `src/glyph_list.rs` `the_glyph_list_specification_s_examples_map_as_it_says` -- in `src/lib.rs` in 0.6.0
- `hayro-font:hayro-font/src/glyph_name.rs` `components` -> `src/glyph_list.rs` `each_component_of_a_name_maps_by_its_own_form` -- in `src/lib.rs` in 0.6.0
- `hayro-font:hayro-font/src/cid.rs` `non_embedded_cjk_fonts` -> `tests/pdfjs_fonts.rs` `a_cid_font_not_embedded_draws_chinese_from_a_face_of_the_machine_that_covers_it` -- on pdf.js's `issue8372.pdf`, its face the test's own
- `hayro-font:hayro-font/src/cid.rs` `width_ranges` -> `src/composite.rs` `a_range_of_every_cid_split_by_later_entries_keeps_what_they_leave` -- the commit's (pull request 2189)
- `hayro-font:hayro-font/src/cid.rs` `non_embedded_glyphs` -- not ported: it tests pull request 1987's charmap lookup, left with it to 05-pdffontone; its last case, `.notdef` for a character the face lacks (pull request 2232), is `tests/fonts.rs`'s `FontCodeUnmapped` cases
- `hayro-font:hayro-font/src/glyph_name.rs` `dingbat_names` -> `src/glyph_list.rs` `tex_names_and_zapf_dingbats_names_map_where_they_apply` -- the commit's (pull request 2229)
- `hayro-font:hayro-font/src/glyph_name.rs` `single_characters` -- not ported: it tests pull request 2229's `glyph_name_to_char`, left with it to 05-pdffontone
- `hayro-font:hayro-font/src/standard_font.rs` `suffixed_glyph_name_width` -- not ported: it tests pull request 1810's width rule, 05-pdffontone's item 2
- `hayro-font:hayro-font/src/program/pen.rs` `segments_before_the_first_move_to` -> `src/program/pen.rs` `segments_before_the_first_move_are_dropped_and_the_rest_kept` -- the commit's (pull request 2189); upstream's asserts no panic alone, the port the path kept too
- `hayro-font:hayro-font/src/generated/mod.rs` `names_are_sorted` -> `src/tables/mod.rs` `every_glyph_list_entry_is_found_under_its_own_key` -- the commit's (pull request 2237), with `every_encoding_entry_is_found_under_its_own_key` and `every_width_is_found_under_its_glyph_name`, which find each entry by the search that needs the order
- `hayro-font:hayro-font/src/generated/mac_roman.rs` `inverse` -> `src/tables/mod.rs` `mac_os_roman_names_its_additions_and_finds_their_codes` -- the commit's (pull request 2234), over the Mac OS Roman codes this crate keeps apart
- `hayro-font:hayro-font/src/lib.rs` `standard_font_without_resolved_program` -> `tests/fonts.rs` `a_font_named_for_a_standard_font_is_drawn_from_its_face_at_its_widths` -- the commit's (pull request 1769); the standard 14 are compiled in, so no resolver can miss one
- `hayro-font:hayro-font/src/simple.rs` `widths_are_indexed_by_code` -> `src/simple.rs` `widths_are_indexed_from_the_first_code_and_stop_at_the_last_byte` -- the commit's (pull request 2028)
- `hayro-font:hayro-font/src/simple.rs` `widths_with_huge_first_char` -> `src/simple.rs` `a_first_code_beyond_a_byte_states_no_width` -- the commit's (pull request 2028)
- `hayro-font:hayro-font/src/simple.rs` `differences_after_huge_code` -> `src/simple.rs` `differences_after_a_code_beyond_a_byte_name_nothing` -- the commit's (pull request 2095)
- `hayro-cmap:hayro-cmap/src/lib.rs` `metadata_parsing` -> `tests/cmap.rs` `a_cmap_says_its_character_collection_name_and_writing_mode`
- `hayro-cmap:hayro-cmap/src/lib.rs` `vertical_writing_mode` -> `tests/cmap.rs` `a_cmap_of_writing_mode_one_is_vertical`
- `hayro-cmap:hayro-cmap/src/lib.rs` `cid_range_lookup` -> `tests/cmap.rs` `a_code_in_a_cid_range_selects_the_cid_counted_from_the_range_s_first`
- `hayro-cmap:hayro-cmap/src/lib.rs` `cid_char_lookup` -> `tests/cmap.rs` `a_code_of_a_cid_char_selects_its_cid`
- `hayro-cmap:hayro-cmap/src/lib.rs` `empty_bfchar_destination_keeps_the_other_entries` -> `tests/cmap.rs` `a_bfchar_without_text_is_passed_over_and_the_others_kept`
- `hayro-cmap:hayro-cmap/src/lib.rs` `empty_bfrange_destination_keeps_the_other_entries` -> `tests/cmap.rs` `a_bfrange_without_text_is_passed_over_and_the_others_kept`
- `hayro-cmap:hayro-cmap/src/lib.rs` `lookup_miss` -> `tests/cmap.rs` `a_code_outside_every_range_selects_no_cid`
- `hayro-cmap:hayro-cmap/src/lib.rs` `multiple_sections` -> `tests/cmap.rs` `the_sections_of_a_cmap_add_up`
- `hayro-cmap:hayro-cmap/src/lib.rs` `single_byte_codes` -> `tests/cmap.rs` `one_byte_codes_select_cids_of_their_own_length`
- `hayro-cmap:hayro-cmap/src/lib.rs` `dict_style_cidsysteminfo` -> `tests/cmap.rs` `a_cid_system_info_written_as_a_dictionary_is_read`
- `hayro-cmap:hayro-cmap/src/lib.rs` `usecmap_chaining` -> `tests/cmap.rs` `a_cmap_extends_its_base`
- `hayro-cmap:hayro-cmap/src/lib.rs` `usecmap_partial_override` -> `tests/cmap.rs` `a_cmap_s_own_mappings_precede_its_base_s`
- `hayro-cmap:hayro-cmap/src/lib.rs` `notdef_char_lookup` -> `tests/cmap.rs` `a_notdef_char_gives_its_cid_where_no_mapping_does`
- `hayro-cmap:hayro-cmap/src/lib.rs` `normal_cid_precedes_child_notdef` -> `tests/cmap.rs` `a_base_s_cid_mapping_precedes_the_cmap_s_own_notdef_mapping`
- `hayro-cmap:hayro-cmap/src/lib.rs` `notdef_range_lookup` -> `tests/cmap.rs` `a_notdef_range_gives_its_one_cid_to_each_of_its_codes`
- `hayro-cmap:hayro-cmap/src/lib.rs` `bfchar_lookup` -> `tests/cmap.rs` `a_bfchar_gives_a_code_its_text`
- `hayro-cmap:hayro-cmap/src/lib.rs` `bfchar_ligature` -> `tests/cmap.rs` `a_bfchar_gives_a_ligature_its_letters`
- `hayro-cmap:hayro-cmap/src/lib.rs` `bfchar_surrogate_pair` -> `tests/cmap.rs` `a_bfchar_s_surrogate_pair_is_one_character`
- `hayro-cmap:hayro-cmap/src/lib.rs` `bfrange_incrementing` -> `tests/cmap.rs` `a_bfrange_counts_its_text_up_code_by_code`
- `hayro-cmap:hayro-cmap/src/lib.rs` `bfrange_array` -> `tests/cmap.rs` `a_bfrange_array_gives_each_code_its_own_text`
- `hayro-cmap:hayro-cmap/src/lib.rs` `unicode_lookup_miss` -> `tests/cmap.rs` `a_code_without_a_bf_mapping_has_no_text`
- `hayro-cmap:hayro-cmap/src/lib.rs` `identity_h` -- not ported: it tests upstream's identity constructor, which atomos does not keep (no caller; the coordinator's ruling that code comes with what calls it); `Identity-H` is the compiled-in predefined `CMap`, tested by `tests/cmap.rs` `the_predefined_identity_cmaps_map_every_two_byte_code_to_itself`
- `hayro-cmap:hayro-cmap/src/lib.rs` `identity_v` -- not ported: it tests upstream's identity constructor, which atomos does not keep (no caller; the coordinator's ruling that code comes with what calls it); `Identity-V` is the compiled-in predefined `CMap`, tested by `tests/cmap.rs` `the_predefined_identity_cmaps_map_every_two_byte_code_to_itself`
- `hayro-cmap:hayro-cmap/src/lib.rs` `minimal_cmap_no_name_no_wmode` -> `tests/cmap.rs` `a_cmap_without_name_collection_or_writing_mode_still_maps` -- its input from upstream's corpus' PDF 0500013
- `hayro-cmap:hayro-cmap/src/lib.rs` `registry_as_name` -> `tests/cmap.rs` `a_registry_written_as_a_name_is_read` -- its input from upstream's corpus' PDF 0875241
- `hayro-cmap:hayro-cmap/src/lib.rs` `single_byte_bfrange_destination` -> `tests/cmap.rs` `a_bfrange_of_one_byte_destinations_counts_up` -- its input from upstream's corpus' PDF 0625248
- `hayro-cmap:hayro-cmap/src/lib.rs` `raw_ranges` -> `tests/cmap.rs` `a_cmap_gives_its_own_ranges_and_its_base_s`
- `hayro-cmap:hayro-cmap/src/lib.rs` `embedded_h_cmap` -> `tests/cmap.rs` `the_japanese_predefined_cmaps_map_as_adobe_s_sources`
- `hayro-cmap:hayro-cmap/src/lib.rs` `embedded_90ms_rksj_h` -> `tests/cmap.rs` `the_japanese_predefined_cmaps_map_as_adobe_s_sources`
- `hayro-cmap:hayro-cmap/src/lib.rs` `embedded_v_cmap` -> `tests/cmap.rs` `the_japanese_predefined_cmaps_map_as_adobe_s_sources`
- `hayro-cmap:hayro-cmap/src/lib.rs` `embedded_unijis_utf16_h` -> `tests/cmap.rs` `the_japanese_predefined_cmaps_map_as_adobe_s_sources`
- `hayro-cmap:hayro-cmap/src/lib.rs` `embedded_gbk_euc_h` -> `tests/cmap.rs` `the_chinese_and_korean_predefined_cmaps_map_as_adobe_s_sources`
- `hayro-cmap:hayro-cmap/src/lib.rs` `embedded_ksc_euc_h` -> `tests/cmap.rs` `the_chinese_and_korean_predefined_cmaps_map_as_adobe_s_sources`
- `hayro-cmap:hayro-cmap/src/lib.rs` `embedded_b5pc_h` -> `tests/cmap.rs` `the_chinese_and_korean_predefined_cmaps_map_as_adobe_s_sources`
- `hayro-cmap:hayro-cmap/src/lib.rs` `embedded_eten_b5_h` -> `tests/cmap.rs` `the_chinese_and_korean_predefined_cmaps_map_as_adobe_s_sources`
- `hayro-cmap:hayro-cmap/src/lib.rs` `embedded_identity_h` -> `tests/cmap.rs` `the_predefined_identity_cmaps_map_every_two_byte_code_to_itself`
- `hayro-cmap:hayro-cmap/src/lib.rs` `embedded_identity_v` -> `tests/cmap.rs` `the_predefined_identity_cmaps_map_every_two_byte_code_to_itself`
- `hayro-cmap:hayro-cmap/src/lib.rs` `embedded_adobe_gb1_ucs2` -> `tests/cmap.rs` `the_ucs2_cmaps_give_each_collection_s_cids_their_text`
- `hayro-cmap:hayro-cmap/src/lib.rs` `embedded_adobe_japan1_ucs2` -> `tests/cmap.rs` `the_ucs2_cmaps_give_each_collection_s_cids_their_text`
- `hayro-cmap:hayro-cmap/src/lib.rs` `embedded_adobe_korea1_ucs2` -> `tests/cmap.rs` `the_ucs2_cmaps_give_each_collection_s_cids_their_text`
- `hayro-cmap:hayro-cmap/src/lib.rs` `embedded_adobe_cns1_ucs2` -> `tests/cmap.rs` `the_ucs2_cmaps_give_each_collection_s_cids_their_text`
- `hayro-cmap:hayro-cmap/src/lib.rs` `embedded_cmaps_follow_predefined_order` -> `src/cmap/mod.rs` `every_predefined_cmap_is_read_under_its_own_name` -- the commit's (pull request 2072)
- `hayro-cmap:hayro-cmap/src/lib.rs` `bcmap_usecmap_cycle` -> `src/cmap/binary/mod.rs` `a_binary_cmap_that_is_its_own_base_is_read_as_none` -- the commit's (pull request 2029)
- `hayro-font` documentation examples: 0 -- hayro-font's documentation carries no example, in 0.6.0 or at the commit
- `hayro-cmap` documentation examples: 0 -- hayro-cmap's documentation carries no example, in 0.1.2 or at the commit

## Names

Each item of an upstream file whose name differs here, the left side
declared in the file at the commit the manifest follows. Kept names are not
listed; nothing keeps a name only because an interface fixes it.

- `hayro-font:hayro-font/src/lib.rs` `cid` -> `src/lib.rs` `composite`
- `hayro-font:hayro-font/src/lib.rs` `generated` -> `src/lib.rs` `tables`
- `hayro-font:hayro-font/src/lib.rs` `standard_font` -> `src/lib.rs` `standard`
- `hayro-font:hayro-font/src/lib.rs` `CharCode` -> `src/font.rs` `CharacterCode`
- `hayro-font:hayro-font/src/lib.rs` `CharCode::as_u8` -> `src/font.rs` `CharacterCode::low_byte` -- private upstream
- `hayro-font:hayro-font/src/lib.rs` `FontCache` -> `src/font.rs` `Fonts`
- `hayro-font:hayro-font/src/lib.rs` `FontCache::font` -> `src/font.rs` `Fonts::read` -- the fonts of a document read by `Fonts`, a refusal said
- `hayro-font:hayro-font/src/lib.rs` `FontCache::standard_font` -> `src/font.rs` `Fonts::standard` -- a `Font`, never none: the faces are compiled in
- `hayro-font:hayro-font/src/lib.rs` `ProgramLoader::load` -> `src/font.rs` `Fonts::load` -- the document's `Fonts` loads its programs
- `hayro-font:hayro-font/src/lib.rs` `read_to_unicode` -> `src/font.rs` `Fonts::to_unicode` -- a method of the document's `Fonts`, which keeps the map in its store
- `hayro-font:hayro-font/src/lib.rs` `OutlineGlyph::as_unicode` -> `src/font.rs` `OutlineGlyph::unicode`
- `hayro-font:hayro-font/src/lib.rs` `OutlineGlyph::char_code` -> `src/font.rs` `OutlineGlyph::code` -- a `CharacterCode` in place of a `u32`
- `hayro-font:hayro-font/src/lib.rs` `OutlineGlyph::identifier` -> `src/font.rs` `OutlineGlyph::identity` -- a `u64` of the program's identity and the glyph in place of a `GlyphIdentifier`
- `hayro-font:hayro-font/src/lib.rs` `FontType` -> `src/font.rs` `Kind` -- private
- `hayro-font:hayro-font/src/query.rs` `FallbackFontQuery` -> `src/descriptor.rs` `Described`
- `hayro-font:hayro-font/src/query.rs` `FallbackFontQuery::post_script_name` -> `src/descriptor.rs` `Described::postscript_name`
- `hayro-font:hayro-font/src/query.rs` `FallbackFontQuery::font_family` -> `src/descriptor.rs` `Described::family`
- `hayro-font:hayro-font/src/query.rs` `FallbackFontQuery::font_weight` -> `src/descriptor.rs` `Described::weight` -- a `u16` bounded to 100 to 900
- `hayro-font:hayro-font/src/query.rs` `FallbackFontQuery::is_fixed_pitch` -> `src/descriptor.rs` `Described::fixed_pitch`
- `hayro-font:hayro-font/src/query.rs` `FallbackFontQuery::is_serif` -> `src/descriptor.rs` `Described::serif`
- `hayro-font:hayro-font/src/query.rs` `FallbackFontQuery::is_italic` -> `src/descriptor.rs` `Described::italic`
- `hayro-font:hayro-font/src/query.rs` `FallbackFontQuery::is_bold` -> `src/descriptor.rs` `Described::bold` -- a method, true from weight 600 or the ForceBold flag
- `hayro-font:hayro-font/src/query.rs` `FallbackFontQuery::pick_standard_font` -> `src/standard.rs` `pick_standard_font` -- a free function over `Described`
- `hayro-font:hayro-font/src/outline.rs` `OutlineFont::Type0` -> `src/outline.rs` `OutlineFont::Composite`
- `hayro-font:hayro-font/src/program/mod.rs` `Inner` -> `src/program/mod.rs` `Program` -- private upstream
- `hayro-font:hayro-font/src/program/mod.rs` `FontProgram::content_hash` -> `src/program/mod.rs` `FontProgram::identity` -- a serial number of the process in place of a SipHash-128 of the bytes
- `hayro-font:hayro-font/src/program/pen.rs` `OutlinePath::take` -> `src/program/pen.rs` `OutlinePath::into_path`
- `hayro-font:hayro-font/src/type1.rs` `Type1Font::new_standard` -> `src/type1.rs` `Type1Font::standard`
- `hayro-font:hayro-font/src/type1.rs` `Type1Font::is_standard` -> `src/type1.rs` `Type1Font::is_substituted`
- `hayro-font:hayro-font/src/true_type.rs` `TrueTypeFont::is_standard` -> `src/true_type.rs` `TrueTypeFont::is_substituted`
- `hayro-font:hayro-font/src/true_type.rs` `glyph_num_string` -> `src/true_type.rs` `glyph_number_name` -- private
- `hayro-font:hayro-font/src/cid.rs` `Type0Font` -> `src/composite.rs` `CompositeFont`
- `hayro-font:hayro-font/src/cid.rs` `Type0Font::map_via_unicode` -> `src/composite.rs` `CompositeFont::map_by_unicode` -- private
- `hayro-font:hayro-font/src/cid.rs` `read_widths2` -> `src/composite.rs` `read_vertical_widths` -- private
- `hayro-font:hayro-font/src/type3.rs` `Type3Glyph::program` -> `src/type3.rs` `Type3Glyph::procedure`
- `hayro-font:hayro-font/src/type3.rs` `Type3Glyph::as_unicode` -> `src/type3.rs` `Type3Glyph::unicode`
- `hayro-font:hayro-font/src/type3.rs` `Type3Glyph::char_code` -> `src/type3.rs` `Type3Glyph::code`
- `hayro-font:hayro-font/src/type3.rs` `Type3Glyph::cache_key` -> `src/type3.rs` `Type3Glyph::identity` -- the font's object and the glyph number in place of a SipHash-128
- `hayro-font:hayro-font/src/type3.rs` `Type3Font::glyph_program` -> `src/type3.rs` `Type3Font::glyph_procedure`
- `hayro-font:hayro-font/src/standard_font.rs` `StandardFont::ZapfDingBats` -> `src/standard.rs` `StandardFont::ZapfDingbats`
- `hayro-font:hayro-font/src/standard_font.rs` `StandardFont::font_data` -> `src/standard.rs` `StandardFont::face` -- always compiled in, not behind `embed-fonts`
- `hayro-font:hayro-font/src/standard_font.rs` `StandardFontFamily` -> `src/standard.rs` `Family` -- private
- `hayro-font:hayro-font/src/standard_font.rs` `StandardKind` -> `src/standard.rs` `Substituted` -- a face of the machine's chosen by script, or a standard face
- `hayro-font:hayro-font/src/standard_font.rs` `StandardKind::new_with_standard` -> `src/standard.rs` `Substituted::with_face` -- private
- `hayro-font:hayro-font/src/standard_font.rs` `StandardKind::substitute` -> `src/standard.rs` `Substituted::fitted`
- `hayro-cmap:hayro-cmap/src/lib.rs` `CMap::parse` -> `src/cmap/mod.rs` `CMap::read`
- `hayro-cmap:hayro-cmap/src/lib.rs` `CMap::parse_with_base` -> `src/cmap/mod.rs` `CMap::read_with_base`
- `hayro-cmap:hayro-cmap/src/lib.rs` `MAX_NESTING_DEPTH` -> `src/cmap/mod.rs` `MOST_NESTING` -- private
- `hayro-cmap:hayro-cmap/src/lib.rs` `PartitionedRanges::sort` -> `src/cmap/mod.rs` `PartitionedRanges::make_disjoint` -- a later mapping replaces an earlier one it overlaps
- `hayro-cmap:hayro-cmap/src/lib.rs` `BfRange::dst_base` -> `src/cmap/mod.rs` `BfRange::destination`
- `hayro-cmap:hayro-cmap/src/parse.rs` `parse_text` -> `src/cmap/parse.rs` `read` -- visible to `cmap` alone
- `hayro-cmap:hayro-cmap/src/bcmap/mod.rs` `parse` -> `src/cmap/binary/mod.rs` `read` -- private; the entry is `read_predefined`
- `hayro-cmap:hayro-cmap/src/bcmap/mod.rs` `embedded` -> `src/cmap/binary/mod.rs` `predefined` -- the module of the compiled-in set
- `hayro-cmap:hayro-cmap/src/bcmap/reader.rs` `Reader::eat_until` -> `src/cmap/binary/reader.rs` `Reader::read_until`
- `hayro-cmap:hayro-cmap/src/bcmap/embedded.rs` `Bundle` -> `src/cmap/binary/predefined.rs` `Set`
- `hayro-cmap:hayro-cmap/src/bcmap/embedded.rs` `BUNDLE` -> `src/cmap/binary/predefined.rs` `SET`
- `hayro-cmap:hayro-cmap/src/bcmap/embedded.rs` `Bundle::delta_table` -> `src/cmap/binary/predefined.rs` `Set::gaps`
- `hayro-cmap:hayro-cmap/src/bcmap/embedded.rs` `Bundle::count_table` -> `src/cmap/binary/predefined.rs` `Set::lengths`

## Not taken

What of its upstreams' units the crate did not take, a unit each, and why
(CONTRIBUTING §5d rule 47; the units are `ci/adopted/hayro-font.units` and
`ci/adopted/hayro-cmap.units`). Every unit of hayro-cmap is followed. What
the crate leaves out within the files it follows (hinting, the features
and resolvers, three dependencies, `Rc` and `RefCell`) is said in the
section `## What atomos changed`.

- `hayro-font:hayro-font/src/util.rs` -- its SipHash-128 cache keys (`siphasher`), and at the commit its `RefCell` memo over `rustc-hash`'s map, unbounded: the font programs, `CMap`s and faces a document reads are entries of its one store (`atomos-pdf-syntax`'s `Context::store`), bounded by its budget and keyed by object number under the standard library's keyed SipHash (decision 0254: caches bounded in one store)

## Files

Each pair is read against the file at the commit that `ci/adopted/`
keeps; `## Changes taken` names the pull requests between the releases
and the commit that a file carries.

- `hayro-font:hayro-font/src/lib.rs` -> `src/lib.rs` -- the root declares the modules and re-exports the fonts' interface alone, with `cmap` and `substitute` public modules, where upstream's root holds the fonts, re-exports hayro-cmap, hayro-syntax and kurbo and takes resolver callbacks for faces and `CMap`s: the standard 14 and the predefined `CMap`s are compiled in, every other face comes from `substitute` (decision 0254 section 5), and the fonts stand in `src/font.rs`
- `hayro-font:hayro-font/src/lib.rs` -> `src/font.rs` -- the fonts of a document (`Fonts`) read with its context (programs and `CMap`s kept in its store and their bytes drawn from its budget, every substitution and broken program a diagnostic, fonts shared by `Arc`), no hinting, a stretch factor held finite where a width is not, a TrueType font of code page 936 read as composite, and a code read from the bytes that remain, in place of an `Rc` and `RefCell` cache fed by resolver callbacks: one bounded store, fonts shared between the renderer helper's threads and glyphs drawn unhinted (decision 0254 sections 1, 4 and 5)
- `hayro-font:hayro-font/src/query.rs` -> `src/descriptor.rs` -- upstream's `FallbackFontQuery` and the descriptor's flags read into `Described`, which becomes a `substitute::Request` with the document's names and the text's script; the weight bounded to 100 to 900, bold from 600 or the ForceBold flag, a subset tag stripped only as six capitals (ISO 32000-2 section 9.9.2), stretch and small caps not read: the substitute is chosen among the machine's faces by script and style, where upstream asks its embedder's resolver (decision 0254 section 5)
- `hayro-font:hayro-font/src/standard_font.rs` -> `src/descriptor.rs` -- only `style_from_name_and_descriptor` taken, its logic upstream's, beside the descriptor's other reads: the style a font's name and descriptor say is part of what the descriptor describes
- `hayro-font:hayro-font/src/simple.rs` -> `src/simple.rs` -- its `Encoding`, `SimpleEncoding` and `Widths`, shared by every simple font, the differences in an ordered map of at most 256 codes in place of an FxHash map, and a `/LastChar` before `/FirstChar` read as no widths where upstream refuses the font: keys a document chooses are not hashed by FxHash, which a hostile file can flood (decision 0254), and a font whose widths are wrong keeps its program's own advances
- `hayro-font:hayro-font/src/glyph_name.rs` -> `src/glyph_list.rs` -- the glyph-name rules, with a `uniXXXX` or `uXXXX` name refused where a digit is not hexadecimal, and atomos's own documentation: upstream's `from_str_radix` reads a leading `+`, which is no part of the Adobe Glyph List Specification's forms
- `hayro-font:hayro-font/src/outline.rs` -> `src/outline.rs` -- `Arc` in place of `Rc`, a Type 0 font named `Composite`, `.notdef` hidden for every substituted font, composite ones too, the synthesis of a substitute's weight and slant, the program's identity in place of a hash of its bytes, the commit's one dispatch of every outline font, and no `OutlineFontData`: fonts are shared between the renderer helper's threads (decision 0254 section 4), a substitute is drawn as its document asks, and upstream's SVG and PDF writers, which read that data, are not adopted
- `hayro-font:hayro-font/src/program/mod.rs` -> `src/program/mod.rs` -- a program's identity a serial number of the process in place of a SipHash-128 of its bytes, programs held on the document's budget, the `loca` repair drawn from the budget with checked offsets and refusing table records that share bytes, an advance for every kind of program and none for a glyph past the count or a head of zero units, a broken program read as FreeType reads it where FreeType is right -- a `loca` out of order rebuilt from each glyph's own length (`src/program/glyf.rs`), an undefined `indexToLocFormat` read by `loca`'s length and an undefined `post` version as 3.0, a `unitsPerEm` outside 16 to 16384 refused, a glyph that breaks the format's rules drawn as nothing, each choice said --, a Type 1 program whose clear text holds a value its reader cannot hold refused, a composite that reads more than 2,048 records drawn as nothing, every glyph drawn unhinted, a hint-reliant program's too, no hinting and none of the metadata upstream's writers read: one bounded store and glyphs drawn unhinted (decision 0254 section 5), a repair that cannot multiply a small file's bytes, and a broken program's every choice said (decision 0254 sections 1 and 8); not-forwarded: waits for the owner
- own -> `src/program/cleartext.rs` -- a Type 1 program's clear text read for values its reader cannot hold
- own -> `src/program/glyf.rs` -- a TrueType glyph's length and its breaks of the format's rules, read from its own data, a component's glyph of two or three bytes
- `hayro-font:hayro-font/src/program/pen.rs` -> `src/program/pen.rs` -- unchanged but for names and format
- `hayro-font:hayro-font/src/type1.rs` -> `src/type1.rs` -- an unreadable embedded program said (`FontProgramBroken`) and its font substituted by `Substituted` (a face of the machine's chosen by script, its weight and slant synthesised) where upstream picks a standard font, `Type1Font::new` total, and the commit's shared encoding, widths and `ToUnicode` lookup: every broken font is said, and a font not embedded is drawn by script and style (decision 0254 section 5)
- `hayro-font:hayro-font/src/true_type.rs` -> `src/true_type.rs` -- both rules of the `cmap` tried, the one the Symbolic flag selects first, before `.notdef`; OpenType in `FontFile3` read where a simple font names TrueType; a `ToUnicode` of U+0000 dropped; a `g` name read as a glyph number only of digits; the metadata upstream's writers read dropped; a broken program said and substituted: files lie about the Symbolic flag, viewers accept OpenType there (PDFBOX-5463), some files map codes to U+0000 wrongly, and PDFBox and pdf.js read `g` names of digits alone
- `hayro-font:hayro-font/src/cid.rs` -> `src/composite.rs` -- codes read by the code space ranges of the `CMap` where upstream takes the first length a mapping covers; a CID kept whole where upstream narrows it to 16 bits; `/W` and `/W2` kept up to a broken entry; the glyph list between `ToUnicode` and the collection's UCS-2 `CMap`; S22PDF's Chinese simple fonts read as composite; the substitute chosen by the collection's script; the `/CIDToGIDMap` kept in the store; ordered maps in place of FxHash maps; diagnostics: ISO 32000-2 section 9.7.6.2 cuts a code by the code space so that one bad byte loses one glyph, a CID past 65,535 must select no other glyph, a font not embedded is drawn by script (decision 0254 section 5), and keys a document chooses are not hashed by FxHash (decision 0254); not-forwarded: waits for the owner
- `hayro-font:hayro-font/src/type3.rs` -> `src/type3.rs` -- a glyph's identity, its font's object and its glyph number, in place of a SipHash-128 cache key; the procedures an ordered list in place of an FxHash map; `Arc` in place of `Rc`; a `/FontMatrix` that is not finite refused; `Type3Font::new` total: the interpreter keeps each procedure's display list in the document's one store under that identity (decision 0254), keys a document chooses are not hashed by FxHash, and fonts are shared between threads
- `hayro-font:hayro-font/src/standard_font.rs` -> `src/standard.rs` -- the Foxit faces always compiled in and read once a process, not behind the `embed-fonts` feature and a resolver; a font that is none of the standard 14 drawn by `Substituted` from a face of the machine's chosen by its text's script, with synthesis and a diagnostic; a broken program's font always fitted to its widths; a ligature name drawn by its letters' glyphs where upstream's `cmap` lookup in a Type 1 face finds none: the standard 14 are the same faces on every machine, and every other font is drawn by script and style (decision 0254 section 5)
- `hayro-font:hayro-font/src/query.rs` -> `src/standard.rs` -- only `FallbackFontQuery::pick_standard_font` taken, as the free `pick_standard_font` over `Described`, the family chosen first and the style by `StandardFont::from_style`, bold from 600 or the ForceBold flag: the descriptor is read by `Described` (`src/descriptor.rs`)
- `hayro-font:hayro-font/src/generated/mod.rs` -> `src/tables/mod.rs` -- the readers' module with `Table`, a slice sorted by its key in parts and searched by halves, where upstream keeps one slice a table and arrays of 256 for its encodings (pull request 2234), its tables generated anew from their published sources in `data/` by `tests/tables.rs`: an array saves nothing measurable for a table searched when a font is read (decision 0254), and each table is held to its source (CONTRIBUTING section 5d rule 7)
- `hayro-font:hayro-font/src/generated/additional_glyph_names.rs` -> `src/tables/glyph_names.rs` -- its two readers alone, the tables generated anew into `src/tables/glyphs/` from the Adobe Glyph List and pdf.js's glyph list in `data/`, the Adobe Glyph List among them where upstream reads it from read-fonts and keeps pdf.js's names beyond it alone (pull request 2229): each table is generated from the source that defines it (CONTRIBUTING section 5d rule 7), and the move onto read-fonts' list is 05-pdffontone's
- `hayro-font:hayro-font/src/generated/tex_glyph_names.rs` -> `src/tables/tex_glyph_names.rs` -- its reader alone, the table generated anew into `src/tables/glyphs/` from pdf.js's glyph list in `data/pdfjs/`: each table is generated from the source that defines it (CONTRIBUTING section 5d rule 7)
- `hayro-font:hayro-font/src/generated/standard.rs` -> `src/tables/standard.rs` -- its reader alone, the table generated anew into `src/tables/encodings.rs` from the text fonts' AFM files in `data/core14/`: each table is generated from the source that defines it (CONTRIBUTING section 5d rule 7)
- `hayro-font:hayro-font/src/generated/win_ansi.rs` -> `src/tables/win_ansi.rs` -- its reader alone, the table generated anew into `src/tables/encodings.rs` from PDFBox's `WinAnsiEncoding.java` in `data/pdfbox/`, the bullet of every unused code written from octal 41 as Annex D.2 says where upstream writes decimal 40, the same codes since 33 to 40 are all named: each table is generated from the source that defines it (CONTRIBUTING section 5d rule 7)
- `hayro-font:hayro-font/src/generated/mac_roman.rs` -> `src/tables/mac_roman.rs` -- its two readers alone, the tables generated anew into `src/tables/encodings.rs` from PDFBox's `MacRomanEncoding.java` in `data/pdfbox/`: each table is generated from the source that defines it (CONTRIBUTING section 5d rule 7)
- `hayro-font:hayro-font/src/generated/mac_roman.rs` -> `src/tables/mac_os_roman.rs` -- the codes Mac OS Roman adds, which upstream merged into Mac Roman's table (pull request 2234), kept apart with their two readers, the tables generated anew into `src/tables/encodings.rs` from PDFBox's `MacOSRomanEncoding.java` in `data/pdfbox/`: each table is generated from the source that defines it (CONTRIBUTING section 5d rule 7), and the additions, read after Mac Roman's own codes and before them when a name is turned back into the code of a TrueType font's Macintosh `cmap` (ISO 32000-2 section 9.6.5.4), are a table of their own in PDFBox's source as here
- `hayro-font:hayro-font/src/generated/mac_expert.rs` -> `src/tables/mac_expert.rs` -- its reader alone, the table generated anew into `src/tables/encodings.rs` from PDFBox's `MacExpertEncoding.java` in `data/pdfbox/`: each table is generated from the source that defines it (CONTRIBUTING section 5d rule 7)
- `hayro-font:hayro-font/src/generated/symbol.rs` -> `src/tables/symbol.rs` -- its reader alone, the table generated anew into `src/tables/encodings.rs` from Symbol's AFM file in `data/core14/`: each table is generated from the source that defines it (CONTRIBUTING section 5d rule 7)
- `hayro-font:hayro-font/src/generated/zapf_dings.rs` -> `src/tables/zapf_dingbats.rs` -- its two readers alone, the names' reader one upstream dropped for read-fonts' list (pull request 2229), the encoding generated anew into `src/tables/encodings.rs` from ZapfDingbats' AFM file and the names into `src/tables/glyphs/` from the ITC Zapf Dingbats Glyph List: each table is generated from the source that defines it (CONTRIBUTING section 5d rule 7)
- `hayro-font:hayro-font/src/generated/metrics.rs` -> `src/tables/metrics/mod.rs` -- the module that names the widths' tables, each generated anew from Adobe's Core14 AFM files in `data/core14/` into a file of its family, a sorted slice a face where upstream shares one table among the Latin faces (pull request 2227): each table is generated from the source that defines it (CONTRIBUTING section 5d rule 7)
- `hayro-cmap:hayro-cmap/src/lib.rs` -> `src/cmap/mod.rs` -- a program read on the document's budget into a `Result` that says its refusal; the predefined `CMap`s parsed once a process and shared, a base shared with the reservation of its bytes; a code cut by the codespace ranges; a later mapping replacing an earlier one it overlaps; the names in one table, as the commit has them, which also orders the compiled-in set; the binary form read only from that set: a document's `CMap` is text paid by its budget, the predefined ones are the crate's own data, section 9.7.6.3 asks that one bad byte lose one glyph, and upstream's search by start code misses a code an overlapping mapping covers; not-forwarded: waits for the owner
- `hayro-cmap:hayro-cmap/src/parse.rs` -> `src/cmap/parse.rs` -- lexed by `atomos-pdf-syntax`'s PostScript lexer, adopted from hayro-postscript, on the document's budget with typed refusals; text alone, no binary form and no nesting depth; `usecmap` resolved among the predefined `CMap`s alone, an unknown name leaving the map without a base where upstream refuses it; a `bfrange` array shorter or longer than its range keeping what it maps, as pdf.js does: the workspace has one PostScript lexer, a document's `CMap` is read as the text it must be, and a map keeps the mappings it does state
- `hayro-cmap:hayro-cmap/src/bcmap/mod.rs` -> `src/cmap/binary/mod.rs` -- entries of the compiled-in set alone, never a document's bytes; a base resolved among the predefined `CMap`s through the shared parsed set, its depth counted and its arithmetic checked as the commit has them; the gap and length blocks read by one function; lengths converted checked: the binary form is the crate's own data, so no document reaches this reader
- `hayro-cmap:hayro-cmap/src/bcmap/huffman.rs` -> `src/cmap/binary/huffman.rs` -- the commit's canonical decoder in place of the release's tree, with a checked index: upstream replaced the tree after 0.1.2, and an index never passes a table's end
- `hayro-cmap:hayro-cmap/src/bcmap/reader.rs` -> `src/cmap/binary/reader.rs` -- every integer read through one checked read of a fixed number of bytes, positions that never pass the data's end and never wrap, the bit-boundary debug assertions dropped: a position grown by a length read in the data must not overflow on any target
- `hayro-cmap:hayro-cmap/src/bcmap/embedded.rs` -> `src/cmap/binary/predefined.rs` -- the decoded set an `Option` behind accessors in place of a `Bundle` built with `unwrap`, an entry found by the index of its name and its end checked, decoded by the Brotli decoder the `BrotliDecode` filter takes, its entries held to the predefined names by a test: data that does not decode is no panic, and the crate has one Brotli decoder (decision 0254 section 5)
- own -> `src/substitute/drawn.rs` -- the face of each script and letterform on the desktop image
- own -> `src/substitute/mod.rs` -- a font a document does not embed drawn from the machine's faces
- own -> `src/substitute/script.rs`
- own -> `src/substitute/sfnt.rs`
- own -> `src/substitute/synthesis.rs` -- the weight and slant a face lacks, synthesised
- own -> `src/substitute/system.rs` -- the machine's font directory read by a reader of its own on `skrifa`
- own -> `src/tables/encodings.rs` -- the simple encodings generated from `data/pdfbox/` and `data/core14/`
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
