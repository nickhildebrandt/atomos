# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| hayro-syntax | crates.io | 0.10.0 | 0.10.0 | Apache-2.0 OR MIT |
| hayro-postscript | crates.io | 0.2.0 | 0.2.0 | Apache-2.0 OR MIT |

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
the crate's manifest declares, in `[package.metadata.atomos.origin]`,
**`hayro-syntax` 0.10.0** (crates.io's
`hayro-syntax-0.10.0.crate`, SHA-256
`c55fe29b7de834c2dd0f248c06ac6f2d67e6943ddfecfc409bdba7d58fdc4f9e`) and
**`hayro-postscript` 0.2.0**, the release hayro-interpret 0.10.0 depends on
(`hayro-postscript-0.2.0.crate`, SHA-256
`bc2d80da85f31c3fdc0366431f44cfd645a9da1e242ed1f4a61f213d9765660f`), as
both the version taken from and the version followed. The commit is newer
than both releases, so the next release's watch flags every file named
below that upstream changed since 0.10.0 and 0.2.0 -- the commits this
crate already took among them -- and each is read against what is here:
the CI driver (`cargo xtask adopted`) fails the `deps` stage where an
advisory names the version followed, a newer release that changes a file
listed below is a dated work item, and the files followed are hashed in
`ci/adopted/hayro-syntax.sha256` and `ci/adopted/hayro-postscript.sha256`,
which stage 1's conformance rule C-ORIGIN-1 holds equal to the list. The
watch reads an upstream's commit subjects where a crate follows a commit
(Q13): hayro writes `<crate>: <summary>`, and those of `hayro-syntax:` and
`hayro-postscript:` are this crate's to read once its manifest declares the
commit it was taken at; while it declares the releases, the releases are
what the watch reads.

What that watch does not see, said as it is: it hashes the files of the
releases followed, so the two files this crate follows that are new
since hayro-syntax 0.10.0 -- `object::origin` and `filter::brotli`, below
as `own` -- are in no `ci/adopted/*.sha256`, and no release watch flags a
change to them until a release that holds them is followed. Nor are the
188 commits between 0.10.0 and the commit taken read by any check: the watch reads the commit subjects
only of a crate whose manifest declares the commit it was taken at
(above), and this one declares the releases. Until it declares the
commit, the commits after the commit taken are read by hand when this
crate is worked on; the two taken so (below, "Taken since the commit")
were found so.

### Taken since the commit

- `0fa38a9` (2026-12-23, "hayro-syntax: Expand abbreviated keys of inline
  images while parsing (#2180)"): the abbreviations of section 8.9.7,
  Table 91 -- `/F` for `/Filter`, `/DP` for `/DecodeParms` and the
  others -- are read in an inline image's dictionary alone, the
  abbreviation chosen where both stand, as upstream reads it; a stream's
  `/F` is its file specification again (`object::dictionary`, its
  `ABBREVIATIONS`). The abbreviated filter names (`/AHx`, `/Fl`) stay
  known in every stream, as upstream keeps them.
- `b2a41ae` (2026-12-23, "hayro-syntax: Split the dictionary keys into
  `keys` and `names` and complete them (#2199)"): its fixes of four
  misspelt values (`/BEAD`, `/CRLS`, `default`, `/Tx`) are not needed
  here, because `object::keys` keeps only the names something of atomos
  reads, and none of the four is read; its split into keys and names is
  not taken, one list serving both.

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

- **PDFBox's** list of common dictionary keys is `object::keys`, of
  which this crate keeps the names something of atomos reads.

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

## What was taken

The file list below pairs each upstream file with the file of this crate
that follows it. The upstream files are named as the release followed has
them; where upstream moved a file between that release and the commit
taken, the line says so. What is atomos's own throughout: the
document's budget (`atomos-budget`) asked before every allocation larger
than a small fixed amount, the context that carries it, typed errors
(`error`) and identified diagnostics with byte offsets (`diagnostic`, its
catalogue `docs/pdf/diagnostics.md`) in place of hayro's silent `None`,
`#![forbid(unsafe_code)]`, the standard library's SipHash in place of
FxHash on keys a document chooses, checked arithmetic on every size read
from a file, and the code base's names.

Not taken within the files followed: `content::gen_ops.py`, the script
that generated upstream's structure per operator, which the one
enumeration `content::Operator` replaces (no script tools, CONTRIBUTING
section 3); `filter::dct`, `filter::jpx`,
`filter::jbig2` and `filter::ccitt`, the image codecs, which are
`atomos-pdf-image`'s (M22.188) behind the codec interface `filter`
defines, so that a reader of a PDF's objects holds no image decoder --
that crate lists three of the files as the ones it follows, `filter::dct`
is followed by `atomos-jpeg`, the one JPEG decoder the filter calls
(C-FORMATS-1), and `atomos-ccitt`
says that its packed rows were cut from `filter::ccitt`'s
`BitPackDecoder`; `object::tuple`, removed upstream
after 0.10.0 with the type parameter of `MaybeRef`; and the `unsafe`
feature and every path it switched on (`zlib-rs`, the codecs' SIMD,
`memchr`'s search under that feature alone), and `rustc-hash` and
`smallvec` (decision 0254, its dependencies).

## Not taken

What of its upstreams' `src/` the crate did not take, a unit each, and why
(CONTRIBUTING §5d rule 47; the units are `ci/adopted/hayro-syntax.units`
and `ci/adopted/hayro-postscript.units`).

- `hayro-syntax:src/crypto/` -- AES, MD5, RC4, SHA-256, SHA-384 and SHA-512, ported from pdf.js: deleted; PDF's security handlers are M22.189's, on the purpose-bound PDF module of `atomos-cryptography` (decision 0254 section 4)
- `hayro-syntax:src/metadata.rs` -- the document's Info dictionary is read by the crates that show it, from the trailer this crate gives
- `hayro-syntax:src/sync.rs` -- its lock types served the `XRef` that upstream itself made lock-free (#2177); where this crate shares state between threads, it uses the standard library's types
- `hayro-syntax:src/transform.rs` -- a page's transform is the interpreter's (M22.192)

## The data and its licence

One table is compiled into the crate that a published source defines:
`PDFDocEncoding` (ISO 32000-2 Annex D), the one-byte encoding of text
strings, `object::string::pdf_doc_encoding`. `tests/tables.rs` generates it
from its source and holds every row to it (CONTRIBUTING section 5d rule
7); the source lies unchanged in `data/pdfbox/`:

- **PDFBox's `PDFDocEncoding`**, `data/pdfbox/PDFDocEncoding.java`, the
  class `org.apache.pdfbox.cos.PDFDocEncoding` of Apache PDFBox 3.0.8 (tag
  `3.0.8`, commit `9286e47d89d6877005c9d2d0f2fd38793a62519a` of
  <https://github.com/apache/pdfbox>, the file's SHA-256
  `0e76e1589165038dbb237f80e8e23854b49dfc65153c9f084964078a50c6b4ec`), under
  the Apache License, Version 2.0, its header kept. It is byte for byte the
  file at commit `4438b8fdc67a3a9ebfb194595d0e81f88b708a37`, from which
  `atomos-pdf-font` generates its encodings; this crate keeps its own copy,
  since a crate reads nothing of another's (CONTRIBUTING section 5d rule 7).
  The class builds its table in code, ISO 8859-1 with the codes Annex D
  changes set over it; the generator reads that code, and stops where the
  class says anything it does not know. Codes the class sets to U+FFFD or
  never sets -- 0x7F, 0x9F and 0xAD -- are those the encoding leaves
  undefined: the decoder reads each as U+FFFD and says so, where PDFBox
  gives 0xAD U+0000.
- **PDFBox's notices**, `data/pdfbox/NOTICE.txt`, the release's
  `NOTICE.txt`, unchanged: Apache-2.0 section 4(d) asks that the notices
  which pertain to a derived work travel with it. Those that pertain, word
  for word but a trailing space:

      Apache PDFBox
      Copyright 2014 The Apache Software Foundation

      This product includes software developed at
      The Apache Software Foundation (http://www.apache.org/).

      Based on source code originally developed in the PDFBox and
      FontBox projects.

      Copyright (c) 2002-2007, www.pdfbox.org

  The others name PaDaF, the Adobe Glyph Lists and OSXAdapter, none of
  which is here.

The Apache License, Version 2.0, is atomos's own licence, in
`LICENSES/Apache-2.0.txt`.

## Files

- `hayro-syntax:src/lib.rs` -> `src/lib.rs` -- the crate's description and its modules; the root re-exports none of another crate's items
- `hayro-syntax:src/pdf.rs` -> `src/document.rs` -- a document opened from its bytes and a context; encryption recognised and refused by name (M22.189) in place of hayro's decryption; the page index
- `hayro-syntax:src/xref.rs` -> `src/cross_reference/mod.rs` -- cross-reference tables, streams and hybrids, object streams, `/Prev` walked with a cycle check
- `hayro-syntax:src/xref.rs` -> `src/cross_reference/section.rs` -- the sections, entries of 19, 20 and 21 bytes, walked without recursion
- `hayro-syntax:src/xref.rs` -> `src/cross_reference/repair.rs` -- hayro's repair rebuilt as one deterministic pass with scored candidates, each choice a diagnostic
- `hayro-syntax:src/xref.rs` -> `src/cross_reference/revision.rs` -- the revisions of a file with their byte offsets, atomos's own
- `hayro-syntax:src/reader.rs` -> `src/reader.rs`
- `hayro-syntax:src/byte_reader.rs` -> `src/reader.rs` -- upstream merged the two into its `reader` after 0.10.0
- `hayro-syntax:src/trivia.rs` -> `src/trivia.rs`
- `hayro-syntax:src/bit_reader.rs` -> `src/bit_reader.rs`
- `hayro-syntax:src/data.rs` -> `src/data.rs` -- the file's bytes held once and shared
- `hayro-syntax:src/util.rs` -> `src/scan.rs` -- the needle searches, by `memchr`'s two-way search alone; its float and byte-buffer helpers went where they are used
- `hayro-syntax:src/page.rs` -> `src/page.rs` -- the page tree walked with a cycle check; the self-referential page cache (a `transmute` to `&'static XRef`) replaced by a page index resolved per call
- `hayro-syntax:src/content/mod.rs` -> `src/content/mod.rs` -- the operations of a content stream, each with its bytes, for the interpreter (M22.192); a token that is no operand read as an unknown operator, operands past the most any operator takes letting the earliest go, and the stop said with its place, in place of upstream's silent end
- `hayro-syntax:src/content/mod.rs` -> `src/content/inline.rs` -- an inline image's end in linear time (#1979), every index checked
- `hayro-syntax:src/content/ops.rs` -> `src/content/operator.rs` -- Annex A's operators as one enumeration matched by keyword, in place of a structure per operator
- `hayro-syntax:src/content/ops_generated.rs` -> `src/content/operator.rs` -- the table its script generated, written out once as the enumeration's keywords
- `hayro-syntax:src/object/mod.rs` -> `src/object/mod.rs`
- `hayro-syntax:src/object/bool.rs` -> `src/object/mod.rs` -- upstream folded it into its `object` after 0.10.0
- `hayro-syntax:src/object/indirect.rs` -> `src/object/mod.rs` -- upstream folded it into its `object` after 0.10.0
- `hayro-syntax:src/object/array.rs` -> `src/object/array.rs`
- `hayro-syntax:src/object/date.rs` -> `src/object/date.rs`
- `hayro-syntax:src/object/dict.rs` -> `src/object/dictionary.rs`
- `hayro-syntax:src/object/dict.rs` -> `src/object/keys.rs` -- the list of common dictionary keys, adapted by hayro from PDFBox (above)
- `hayro-syntax:src/object/name.rs` -> `src/object/name.rs`
- `hayro-syntax:src/object/null.rs` -> `src/object/null.rs`
- `hayro-syntax:src/object/number.rs` -> `src/object/number.rs`
- `hayro-syntax:src/object/rect.rs` -> `src/object/rectangle.rs`
- `hayro-syntax:src/object/ref.rs` -> `src/object/reference.rs` -- `ObjRef` and `ObjectIdentifier`, one type here, `ObjectIdentifier`
- `hayro-syntax:src/object/stream.rs` -> `src/object/stream.rs`
- `hayro-syntax:src/object/string.rs` -> `src/object/string/mod.rs` -- the string keeps its origin, for its text's decode
- `hayro-syntax:src/filter/mod.rs` -> `src/filter/mod.rs` -- the filter chain, each stage writing into the one budgeted output; the image filters handed to the codec interface M22.188 implements
- `hayro-syntax:src/filter/ascii_hex.rs` -> `src/filter/ascii_hex.rs`
- `hayro-syntax:src/filter/ascii_85.rs` -> `src/filter/ascii_85.rs`
- `hayro-syntax:src/filter/run_length.rs` -> `src/filter/run_length.rs`
- `hayro-syntax:src/filter/lzw_flate.rs` -> `src/filter/lzw.rs` -- LZW with `EarlyChange`
- `hayro-syntax:src/filter/lzw_flate.rs` -> `src/filter/flate.rs` -- on `flate2`, in place of `miniz_oxide` and `zlib-rs`
- `hayro-syntax:src/filter/predictor.rs` -> `src/filter/predictor.rs` -- its parameters; the predictors themselves written anew (above)
- own -> `src/object/origin.rs` -- follows the commit's `object::origin`, which is new since 0.10.0 and so in no release followed
- own -> `src/filter/brotli.rs` -- follows the commit's `filter::brotli` (BrotliDecode, #2175), new since 0.10.0, on `brotli-decompressor` without its `unsafe` feature
- own -> `src/context.rs` -- the context that carries the document's budget
- own -> `src/diagnostic.rs` -- identified diagnostics with byte offsets, catalogued in `docs/pdf/diagnostics.md`
- own -> `src/error.rs` -- typed errors in place of hayro's silent `None`
- own -> `src/filter/output.rs` -- the one budgeted output every filter writes into
- own -> `src/object/string/text.rs` -- the one decoder of text strings (ISO 32000-2 section 7.9.2.2); upstream has none
- own -> `src/object/string/pdf_doc_encoding.rs` -- `PDFDocEncoding`, generated by `tests/tables.rs` from `data/pdfbox/PDFDocEncoding.java`
- own -> `src/held.rs` -- lists and tallies whose memory is reserved from the document's budget before it grows
- `hayro-postscript:src/lib.rs` -> `src/postscript/mod.rs` -- the lexer of the PostScript that CMaps and Type 4 functions are written in, here so that the fonts and the interpreter reach it in the lowest crate both depend on
- `hayro-postscript:src/lib.rs` -> `src/postscript/lexer.rs` -- its `Scanner`, with one reading method
- `hayro-postscript:src/reader.rs` -> `src/postscript/reader.rs`
- `hayro-postscript:src/token.rs` -> `src/postscript/token.rs`
- `hayro-postscript:src/error.rs` -> `src/postscript/error.rs`
- `hayro-postscript:src/name.rs` -> `src/postscript/name.rs`
- `hayro-postscript:src/number.rs` -> `src/postscript/number.rs`
- `hayro-postscript:src/procedure.rs` -> `src/postscript/procedure.rs`
- `hayro-postscript:src/string.rs` -> `src/postscript/string/mod.rs`
- `hayro-postscript:src/string/literal.rs` -> `src/postscript/string/literal.rs`
- `hayro-postscript:src/string/ascii_hex.rs` -> `src/postscript/string/ascii_hex.rs`
- `hayro-postscript:src/string/ascii_85.rs` -> `src/postscript/string/ascii_85.rs`

## Upstream's tests

Upstream's own unit tests of the two units followed here, at commit
abc33a272b, each with the test of this crate that ports it, the test
that already held its class, or why it does not apply. A port keeps
upstream's input where the public interface reaches it, and states its
expectation from the specification (CONTRIBUTING §7a rule 7).

### `hayro-syntax:src/bit_reader.rs`

- `bit_reader_1` -> `src/bit_reader.rs` `fields_of_one_width_follow_each_other_to_the_last_whole_field` -- its width-1 row
- `bit_reader_2` -> `src/bit_reader.rs` `fields_of_one_width_follow_each_other_to_the_last_whole_field` -- its width-2 row
- `bit_reader_4` -> `src/bit_reader.rs` `fields_of_one_width_follow_each_other_to_the_last_whole_field` -- its width-4 row
- `bit_reader_8` -> `src/bit_reader.rs` `fields_of_one_width_follow_each_other_to_the_last_whole_field` -- its width-8 row
- `bit_reader_9` -> `src/bit_reader.rs` `fields_of_one_width_follow_each_other_to_the_last_whole_field` -- its width-9 row
- `bit_reader_12` -> `src/bit_reader.rs` `fields_of_one_width_follow_each_other_to_the_last_whole_field` -- its width-12 row
- `bit_reader_16` -> `src/bit_reader.rs` `fields_of_one_width_follow_each_other_to_the_last_whole_field` -- its width-16 row
- `bit_reader_byte_at_each_offset` -> `src/bit_reader.rs` `a_byte_wide_field_is_read_at_every_bit_offset` -- the offset reached by reading a field first, not by setting the position
- `bit_reader_incomplete_byte` -> `src/bit_reader.rs` `a_field_longer_than_the_bits_left_leaves_the_reader_where_it_was` -- the position proven by what is read after, not read from the field
- `bit_reader_varying_bit_sizes` -> `src/bit_reader.rs` `fields_of_varying_widths_each_begin_where_the_last_ended`
- `bit_reader_rejects_invalid_sizes` -> held already by `src/bit_reader.rs` `widths_outside_one_to_thirty_two_and_past_the_end_read_nothing` (widths 0 and 33)
- `bit_reader_align` -> does not apply: the reader has no `align`; it keeps what LZW reads (the file's header), and LZW's codes run on without alignment (ISO 32000-2 section 7.4.4.2)

### `hayro-syntax:src/xref.rs`

- `object_stream_header_ends_at_first` -> `tests/object_streams.rs` `a_pair_written_after_first_places_no_member`
- `object_stream_member_ends_at_next_start` -> `tests/object_streams.rs` `a_member_ends_where_the_next_member_starts`
- `object_stream_duplicate_and_empty_slots` -> held already by `tests/object_streams.rs` `a_header_that_misplaces_its_members_yields_only_the_readable_ones` (an offset not after the one before, a member of nothing but a comment)
- `object_stream_chain` -> `tests/object_streams.rs` `a_chain_of_object_streams_as_deep_as_its_bound_is_read_whole` -- the bound itself, 32, and the value beyond it, 33; `a_chain_of_object_streams_deeper_than_its_bound_is_cut` held only the far side
- `object_stream_depending_on_itself` -> `tests/object_streams.rs` `an_object_stream_whose_dictionary_names_its_own_member_is_stopped_and_said` -- its second case
- `object_stream_with_wrong_offset` -> `tests/object_streams.rs` `a_member_of_a_stream_whose_entry_is_wrong_reads_the_same_each_time`
- `repair_keeps_encrypted_object_streams` -> does not apply: it reads an encrypted file's objects through its security handler; this crate refuses an encrypted document by its handler as long as its security handlers are not built (REQ-PDF-8), which `tests/repair.rs` `a_trailer_naming_encrypt_refuses_the_repaired_document` and `tests/documents.rs` `an_encrypted_document_is_refused_by_its_handler` hold, a repaired one too
- `circular_prev_chain` -> held already by `tests/cross_reference.rs` `a_prev_chain_that_returns_to_itself_is_stopped_and_said` -- where upstream gives the chain up, this crate stops the walk at the revisit, keeps the sections read and says it (REQ-PDF-4)
- `hybrid_xref_ignores_prev_of_supplement` -> `tests/cross_reference.rs` `the_prev_of_a_hybrid_supplement_is_not_followed`
- `hybrid_xref_supplement_shared_by_two_sections` -> `tests/cross_reference.rs` `a_hybrid_supplement_two_sections_share_is_read_for_each`
- `fallback_does_not_probe_stream_data` -> `tests/repair.rs` `stream_data_that_looks_like_a_dictionary_hides_no_object_after_it` -- all five of upstream's cases; `a_stream_without_any_end_leaves_the_objects_after_it_found` held a sixth
- `fallback_ignores_objects_in_stream_data` -> `tests/repair.rs` `an_object_written_inside_stream_data_is_no_occurrence`
- `find_last_xref_uses_last_startxref` -> `tests/cross_reference.rs` `the_last_startxref_of_a_file_starts_the_chain`
- `xref_table_trailer_rejects_overflowing_entry_skip` -> `tests/cross_reference.rs` `a_table_subsection_past_the_last_object_number_is_no_section` -- upstream's function is its repair's skip over a table to the trailer after it; this crate's repair finds trailers by the dictionaries that hold `/Root` and skips no table, so the class -- a subsection header whose count no reading may trust -- is ported onto the section reader, which reads the same header
- `xref_offset_before_object_header` -> `tests/cross_reference.rs` `an_entry_at_the_white_space_before_its_object_reads_that_object` -- with upstream main's `tests/objects.rs` `offset_before_object_header`, the same case
- `xref_stream_subsection_rejects_overflowing_object_number` -> `tests/cross_reference.rs` `a_stream_subsection_past_the_last_object_number_is_no_section` -- upstream's subsection keeps the entries before the overflow; this crate's section is read whole or not at all, and the file is repaired

28 of upstream's tests at abc33a272b: 23 ported, into 17 tests; 3 held already by tests of this crate; 2 do not apply.

### Upstream main's integration tests (d59db69), as the archreview-r57 strand ported them

Not at the commit taken, so beside the list above rather than in it;
listed so that a later follow of upstream finds them placed.

- `tests/objects.rs` `reference_to_itself` -> `tests/objects.rs` `an_array_that_refers_to_itself_resolves_one_level_at_a_time`
- `tests/objects.rs` `offset_before_object_header` -> `tests/cross_reference.rs` `an_entry_at_the_white_space_before_its_object_reads_that_object`
- `tests/objects.rs` `object_stream_with_many_objects` -> `tests/object_streams.rs` `every_member_of_a_large_object_stream_is_read_in_linear_time`
- `tests/objects.rs` `object_stream_with_entry_in_itself` -> `tests/object_streams.rs` `an_object_stream_whose_dictionary_names_its_own_member_is_stopped_and_said` -- its first case
- `tests/objects.rs` `nested_object_streams` -> held by `tests/object_streams.rs` `a_chain_of_object_streams_as_deep_as_its_bound_is_read_whole` and `a_chain_of_object_streams_deeper_than_its_bound_is_cut` (the strand did not port it)
- `tests/page_tree.rs` `cycle` -> held already by `tests/documents.rs` `a_page_tree_that_revisits_a_node_is_walked_once`
- `tests/page_tree.rs` `cycle_through_direct_nodes` -> `tests/documents.rs` `inline_nodes_whose_kids_return_to_each_other_are_walked_once`
- `tests/page_tree.rs` `direct_nodes_with_shared_kids` -> `tests/documents.rs` `inline_nodes_that_share_their_kids_are_walked_once`
- `tests/page_tree.rs` `deeply_nested` -> held already by `tests/documents.rs` `a_page_tree_deeper_than_its_limit_is_cut_and_said` (64 and 65 levels; 100,000 is the same class beyond the bound)
- `tests/page_tree.rs` `content` -> held already by `tests/documents.rs` `a_page_inherits_what_it_does_not_say_itself` and `every_rotation_is_read_in_quarter_turns` (no content, one stream, an array of two); the concatenation upstream compares is the interpreter's, which reads `Page::contents` in order
- `tests/load.rs` `empty_file` -> held already by `tests/documents.rs` `bytes_that_hold_no_document_are_refused`
- `tests/load.rs` `version_in_header`, `version_in_catalog` -> held already by `tests/documents.rs` `the_version_is_the_later_of_header_and_catalogue`
- `tests/concurrency.rs` `object_streams`, `xref_repair` -> `tests/concurrency.rs` `eight_threads_read_a_repaired_document_as_one_thread_does` and `eight_threads_that_meet_wrong_entries_read_as_one_thread_does`

### Upstream's fixtures

- `tests/pdfs/load/issue83.pdf` at abc33a272b (hayro's tests, Apache-2.0
  OR MIT) -> `tests/fixtures/repair/issue83.pdf`, unchanged: a file of a
  real producer, read from eight threads at once against one thread
  alone (`tests/concurrency.rs`, REQ-PDF-207). Upstream loads and draws
  it; that is the interpreter's.
- `tests/fixtures/repair/mutant-000262.pdf` and `mutant-003606.pdf` are
  no upstream's: inputs AFL wrote from this crate's own seeds
  (`read_pdf_cross_reference`, archreview r68), which upstream opened and
  this crate refused.

