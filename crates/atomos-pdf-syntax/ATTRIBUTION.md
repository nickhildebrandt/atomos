# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| hayro-syntax | git+https://github.com/LaurenzV/hayro | abc33a272b68c018b12c9f56b918925fe97e54d4 | abc33a272b68c018b12c9f56b918925fe97e54d4 | Apache-2.0 OR MIT |
| hayro-postscript | git+https://github.com/LaurenzV/hayro | abc33a272b68c018b12c9f56b918925fe97e54d4 | abc33a272b68c018b12c9f56b918925fe97e54d4 | Apache-2.0 OR MIT |

This crate, the syntax of atomos's PDF engine, is adopted code: the syntax
and the PostScript lexer of **hayro** (repository
<https://github.com/LaurenzV/hayro>), its crates `hayro-syntax` and
`hayro-postscript`, taken in, restructured and held to atomos's whole
standard, as [decision
0254](../../docs/decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md)
and decision 0149 record. hayro is named here as the origin only; the code
is atomos's own, and compatible with nothing upstream.

The code comes from hayro's commit
`abc33a272b68c018b12c9f56b918925fe97e54d4` on its `main` ("hayro-syntax:
Remove the type parameter of `MaybeRef`", hayro-syntax pull request 2178),
188 commits after the release hayro 0.10.0, for what those commits carry:
`BrotliDecode` (hayro-syntax pull request 2175), the end of inline images
found in linear time (hayro-syntax pull request 1979), content streams
that invoke themselves skipped (hayro-interpret pull request 2171, the
interpreter's) and `XRef` without locks (hayro-syntax pull request 2177).
The manifest declares both upstreams in rule 47's Git form, as every
crate that declares them does: the repository as the source, that commit
as the version and as the point followed, and the release nearest below
it on crates.io by which advisories are judged -- **`hayro-syntax`
0.10.0** (`hayro-syntax-0.10.0.crate`, SHA-256
`c55fe29b7de834c2dd0f248c06ac6f2d67e6943ddfecfc409bdba7d58fdc4f9e`) and
**`hayro-postscript` 0.2.0** (`hayro-postscript-0.2.0.crate`, SHA-256
`bc2d80da85f31c3fdc0366431f44cfd645a9da1e242ed1f4a61f213d9765660f`). The
files followed are hashed at the commit, by their paths from the
repository's root, in `ci/adopted/hayro-syntax.sha256` and
`ci/adopted/hayro-postscript.sha256`, which stage 1's conformance rule
C-ORIGIN-1 holds equal to the list below; the watch reads the commits
after the one followed that touch a file followed (hayro writes
`<crate>: <summary>`, and those of `hayro-syntax:` and
`hayro-postscript:` are this crate's to read).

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

**PDFBox's** list of common dictionary keys is `object::keys`, of which
this crate keeps the names something of atomos reads.

The other entries pertain to nothing here, so they do not travel with it.
PDFBox's encoding maps of the standard fonts go with the fonts
(`atomos-pdf-font`, roadmap M22.190), which carry them. pdf.js's CalRGB
and CalGray conversion goes with the PDF interpreter
(`atomos-pdf-interpret`, roadmap M22.192), which carries it. pdf.js's AES, MD5, SHA and RC4 are not taken:
hayro's `crypto` module is deleted (cryptography is OpenSSL's alone,
CONTRIBUTING §4). The png crate's PNG predictors are not taken:
`filter::predictor` is written anew from the PNG specification (filter
types 0 to 4) and from TIFF 6.0 (predictor 2), so hayro's `filter/png/`
files are not kept. pdf.js's flate decoder is stale upstream: hayro
inflates by `miniz_oxide` and `zlib-rs` at that commit, and this crate by
`flate2` on the system's C zlib. hayro's `transform` module carries
"Copyright 2018 the Kurbo Authors"; it is not taken (`## Not taken`), so
that line is not needed here either.

### The data and its licence

`data/pdfbox/PDFDocEncoding.java` is the class
`org.apache.pdfbox.cos.PDFDocEncoding` of Apache PDFBox 3.0.8, under the
Apache License, Version 2.0, its header kept; `data/pdfbox/NOTICE.txt` is
that release's `NOTICE.txt`, unchanged, since Apache-2.0 section 4(d) asks
that the notices which pertain to a derived work travel with it. Those
that pertain, word for word but a trailing space:

    Apache PDFBox
    Copyright 2014 The Apache Software Foundation

    This product includes software developed at
    The Apache Software Foundation (http://www.apache.org/).

    Based on source code originally developed in the PDFBox and
    FontBox projects.

    Copyright (c) 2002-2007, www.pdfbox.org

The others name PaDaF, the Adobe Glyph Lists and OSXAdapter, none of which
is here. The Apache License, Version 2.0, is atomos's own licence, in
`LICENSES/Apache-2.0.txt`.

## What atomos changed

What is atomos's own throughout: the document's budget (`atomos-budget`)
asked before every allocation larger than a small fixed amount, the
context that carries it, typed errors (`error`) and identified
diagnostics with byte offsets (`diagnostic`, its catalogue
`docs/pdf/diagnostics.md`) in place of hayro's silent `None`,
`#![forbid(unsafe_code)]`, the standard library's SipHash in place of
FxHash on keys a document chooses, checked arithmetic on every size read
from a file, and the code base's names.

The files followed are the commit's. Before the commit upstream merged
its `byte_reader` into `reader`, folded `object::bool` and
`object::indirect` into `object`, removed `object::tuple` with the type
parameter of `MaybeRef` (hayro-syntax pull request 2178), and added
`object::origin` and `filter::brotli`; the files here follow those as the
commit has them, `src/object/origin.rs` and `src/filter/brotli.rs` among
them.

A content stream is read as one enumeration of Annex A's operators,
`content::Operator`, matched by its keyword, in place of upstream's
structure per operator: `hayro-syntax/src/content/gen_ops.py`, the
script that generated that structure (`content/ops_generated.rs`), is not
taken within the followed unit `hayro-syntax/src/content/`, since the
enumeration replaces what it generated and the code base keeps no script
tools (CONTRIBUTING section 3).

Not taken within the files followed: `filter::dct`, `filter::jpx`,
`filter::jbig2` and `filter::ccitt`, the image codecs, which are
`atomos-pdf-image`'s (roadmap M22.188) behind the codec interface `filter`
defines, so that a reader of a PDF's objects holds no image decoder --
that crate lists three of the files as the ones it follows, `filter::dct`
is followed by `atomos-jpeg`, the one JPEG decoder the filter calls
(C-FORMATS-1), and `atomos-ccitt`'s packed rows are cut from
`filter::ccitt`'s `BitPackDecoder`; and the `unsafe` feature and every
path it switched on (`zlib-rs`, the codecs' SIMD, `memchr`'s search under
that feature alone), and `rustc-hash` and `smallvec` (decision 0254, its
dependencies).

Two commits after the one followed are read, and what this crate does
with each is its own. hayro-syntax pull request 2180 (the abbreviated
keys of inline images expanded while parsing) is taken (`## Changes
taken`). hayro-syntax pull request 2199 (commit
`b2a41ae0ee82d0c7bc4e30e836bd71b717748058`, the dictionary keys split into
`keys` and `names` and completed) is not taken: its fixes of four misspelt
values (`/BEAD`, `/CRLS`, `default`, `/Tx`) are not needed here, because
`object::keys` keeps only the names something of atomos reads, and none
of the four is read; its split into keys and names is not taken, one list
serving both.

One table is compiled into the crate that a published source defines:
`PDFDocEncoding` (ISO 32000-2 Annex D), the one-byte encoding of text
strings, `object::string::pdf_doc_encoding`. `tests/tables.rs` generates
it from its source and holds every row to it (CONTRIBUTING section 5d rule
7); the source lies unchanged in `data/pdfbox/`: PDFBox's
`PDFDocEncoding`, `data/pdfbox/PDFDocEncoding.java`, of Apache PDFBox
3.0.8 (tag `3.0.8`, commit `9286e47d89d6877005c9d2d0f2fd38793a62519a` of
<https://github.com/apache/pdfbox>, the file's SHA-256
`0e76e1589165038dbb237f80e8e23854b49dfc65153c9f084964078a50c6b4ec`). It
is byte for byte the file at commit
`4438b8fdc67a3a9ebfb194595d0e81f88b708a37`, from which `atomos-pdf-font`
generates its encodings; this crate keeps its own copy, since a crate
reads nothing of another's (CONTRIBUTING section 5d rule 7). The class
builds its table in code, ISO 8859-1 with the codes Annex D changes set
over it; the generator reads that code, and stops where the class says
anything it does not know. Codes the class sets to U+FFFD or never sets --
0x7F, 0x9F and 0xAD -- are those the encoding leaves undefined: the
decoder reads each as U+FFFD and says so, where PDFBox gives 0xAD U+0000.

## Changes taken

- `hayro-syntax` pull request 2180, commit `0fa38a90e30d4ddff6d426f735b382da15d617c3` -> `src/object/dictionary.rs`, `tests/objects.rs` -- the abbreviations of ISO 32000-2 section 8.9.7, Table 91 (`/F` for `/Filter`, `/DP` for `/DecodeParms` and the others) are read in an inline image's dictionary alone, the abbreviation chosen where both stand, as upstream reads it; a stream's `/F` is its file specification again (`object::dictionary`, its `ABBREVIATIONS`); the abbreviated filter names (`/AHx`, `/Fl`) stay known in every stream, as upstream keeps them
- `hayro-syntax` pull request 1979, commit `0c37a89600615ea5e38b7563eed2bb8e319ce3c2` -> `src/content/mod.rs`, `src/content/inline.rs` -- an inline image's end found in time linear in the stream's length, once no later `EI` is followed by content taking the first `EI` without the look past it; in the commit followed, cited by `src/content/mod.rs` and `src/content/inline.rs`
- `hayro-syntax` issue 1746 -> `src/cross_reference/mod.rs`, `src/cross_reference/repair.rs`, `tests/repair.rs` -- upstream's repair replaces the file's whole table when one entry proves wrong, so that a page of hayro's `issue83.pdf` reads blank after the pages before it; here the file's table stays in force for every entry the repair does not prove wrong (REQ-PDF-2), and `tests/repair.rs` holds it on that file; the issue is open upstream

## Upstream tests

Upstream's tests at the commit followed, each with the test of this crate
that ports it, the test that already held its case (`held already`) or
holds it with this crate's different answer (`held otherwise`), or why
it is not ported. A port keeps upstream's input where the public
interface reaches it, and states its expectation from the specification
(CONTRIBUTING section 7a rule 7). Neither `hayro-syntax` nor
`hayro-postscript` has a `tests/` directory at the commit: their tests
are the `#[test]` functions of their source files, and hayro's
workspace keeps the regression inputs that reach them in its own
`tests/` (third part below).

### hayro-syntax

- `hayro-syntax:hayro-syntax/src/bit_reader.rs` `bit_reader_1` -> `src/bit_reader.rs` `fields_of_one_width_follow_each_other_to_the_last_whole_field` -- its width-1 row
- `hayro-syntax:hayro-syntax/src/bit_reader.rs` `bit_reader_2` -> `src/bit_reader.rs` `fields_of_one_width_follow_each_other_to_the_last_whole_field` -- its width-2 row
- `hayro-syntax:hayro-syntax/src/bit_reader.rs` `bit_reader_4` -> `src/bit_reader.rs` `fields_of_one_width_follow_each_other_to_the_last_whole_field` -- its width-4 row
- `hayro-syntax:hayro-syntax/src/bit_reader.rs` `bit_reader_8` -> `src/bit_reader.rs` `fields_of_one_width_follow_each_other_to_the_last_whole_field` -- its width-8 row
- `hayro-syntax:hayro-syntax/src/bit_reader.rs` `bit_reader_9` -> `src/bit_reader.rs` `fields_of_one_width_follow_each_other_to_the_last_whole_field` -- its width-9 row
- `hayro-syntax:hayro-syntax/src/bit_reader.rs` `bit_reader_12` -> `src/bit_reader.rs` `fields_of_one_width_follow_each_other_to_the_last_whole_field` -- its width-12 row
- `hayro-syntax:hayro-syntax/src/bit_reader.rs` `bit_reader_16` -> `src/bit_reader.rs` `fields_of_one_width_follow_each_other_to_the_last_whole_field` -- its width-16 row
- `hayro-syntax:hayro-syntax/src/bit_reader.rs` `bit_reader_byte_at_each_offset` -> `src/bit_reader.rs` `a_byte_wide_field_is_read_at_every_bit_offset` -- the offset reached by reading a field first, not by setting the position
- `hayro-syntax:hayro-syntax/src/bit_reader.rs` `bit_reader_incomplete_byte` -> `src/bit_reader.rs` `a_field_longer_than_the_bits_left_leaves_the_reader_where_it_was` -- the position proven by what is read after, not read from the field
- `hayro-syntax:hayro-syntax/src/bit_reader.rs` `bit_reader_varying_bit_sizes` -> `src/bit_reader.rs` `fields_of_varying_widths_each_begin_where_the_last_ended` -- upstream's case
- `hayro-syntax:hayro-syntax/src/bit_reader.rs` `bit_reader_rejects_invalid_sizes` -> `src/bit_reader.rs` `widths_outside_one_to_thirty_two_and_past_the_end_read_nothing` -- held already (widths 0 and 33)
- `hayro-syntax:hayro-syntax/src/bit_reader.rs` `bit_reader_align` -- not ported: the reader has no `align`; it keeps what LZW reads (the file's header), and LZW's codes run on without alignment (ISO 32000-2 section 7.4.4.2)
- `hayro-syntax:hayro-syntax/src/xref.rs` `object_stream_header_ends_at_first` -> `tests/object_streams.rs` `a_pair_written_after_first_places_no_member` -- upstream's case
- `hayro-syntax:hayro-syntax/src/xref.rs` `object_stream_member_ends_at_next_start` -> `tests/object_streams.rs` `a_member_ends_where_the_next_member_starts` -- upstream's case
- `hayro-syntax:hayro-syntax/src/xref.rs` `object_stream_duplicate_and_empty_slots` -> `tests/object_streams.rs` `a_header_that_misplaces_its_members_yields_only_the_readable_ones` -- held already (an offset not after the one before, a member of nothing but a comment)
- `hayro-syntax:hayro-syntax/src/xref.rs` `object_stream_chain` -> `tests/object_streams.rs` `a_chain_of_object_streams_as_deep_as_its_bound_is_read_whole` -- the bound itself, 32, and the value beyond it, 33; `a_chain_of_object_streams_deeper_than_its_bound_is_cut` held only the far side
- `hayro-syntax:hayro-syntax/src/xref.rs` `object_stream_depending_on_itself` -> `tests/object_streams.rs` `an_object_stream_whose_dictionary_names_its_own_member_is_stopped_and_said` -- its second case
- `hayro-syntax:hayro-syntax/src/xref.rs` `object_stream_with_wrong_offset` -> `tests/object_streams.rs` `a_member_of_a_stream_whose_entry_is_wrong_reads_the_same_each_time` -- upstream's case
- `hayro-syntax:hayro-syntax/src/xref.rs` `repair_keeps_encrypted_object_streams` -- not ported: it reads an encrypted file's objects through its security handler; this crate refuses an encrypted document by its handler as long as its security handlers are not built (REQ-PDF-8, roadmap M22.189), which `tests/repair.rs` `a_trailer_naming_encrypt_refuses_the_repaired_document` and `tests/documents.rs` `an_encrypted_document_is_refused_by_its_handler` hold, a repaired one too
- `hayro-syntax:hayro-syntax/src/xref.rs` `circular_prev_chain` -> `tests/cross_reference.rs` `a_prev_chain_that_returns_to_itself_is_stopped_and_said` -- held otherwise: where upstream gives the chain up, this crate stops the walk at the revisit, keeps the sections read and says it (REQ-PDF-4)
- `hayro-syntax:hayro-syntax/src/xref.rs` `hybrid_xref_ignores_prev_of_supplement` -> `tests/cross_reference.rs` `the_prev_of_a_hybrid_supplement_is_not_followed` -- upstream's case
- `hayro-syntax:hayro-syntax/src/xref.rs` `hybrid_xref_supplement_shared_by_two_sections` -> `tests/cross_reference.rs` `a_hybrid_supplement_two_sections_share_is_read_for_each` -- upstream's case
- `hayro-syntax:hayro-syntax/src/xref.rs` `fallback_does_not_probe_stream_data` -> `tests/repair.rs` `stream_data_that_looks_like_a_dictionary_hides_no_object_after_it` -- all five of upstream's cases; `a_stream_without_any_end_leaves_the_objects_after_it_found` held a sixth
- `hayro-syntax:hayro-syntax/src/xref.rs` `fallback_ignores_objects_in_stream_data` -> `tests/repair.rs` `an_object_written_inside_stream_data_is_no_occurrence` -- upstream's case
- `hayro-syntax:hayro-syntax/src/xref.rs` `find_last_xref_uses_last_startxref` -> `tests/cross_reference.rs` `the_last_startxref_of_a_file_starts_the_chain` -- upstream's case
- `hayro-syntax:hayro-syntax/src/xref.rs` `xref_table_trailer_rejects_overflowing_entry_skip` -> `tests/cross_reference.rs` `a_table_subsection_past_the_last_object_number_is_no_section` -- upstream's function is its repair's skip over a table to the trailer after it; this crate's repair finds trailers by the dictionaries that hold `/Root` and skips no table, so the class -- a subsection header whose count no reading may trust -- is ported onto the section reader, which reads the same header
- `hayro-syntax:hayro-syntax/src/xref.rs` `xref_offset_before_object_header` -> `tests/cross_reference.rs` `an_entry_at_the_white_space_before_its_object_reads_that_object` -- the same case as upstream's later `hayro-syntax/tests/objects.rs` `offset_before_object_header` (below)
- `hayro-syntax:hayro-syntax/src/xref.rs` `xref_stream_subsection_rejects_overflowing_object_number` -> `tests/cross_reference.rs` `a_stream_subsection_past_the_last_object_number_is_no_section` -- upstream's subsection keeps the entries before the overflow; this crate's section is read whole or not at all, and the file is repaired
- `hayro-syntax:hayro-syntax/src/pdf.rs` `issue_49` -> `tests/documents.rs` `bytes_that_hold_no_document_are_refused` -- held already: no bytes at all, refused as holding no catalogue
- `hayro-syntax:hayro-syntax/src/pdf.rs` `pdf_version_header` -> `tests/documents.rs` `the_version_is_the_later_of_header_and_catalogue` -- held already, on a file the crate's writer makes in place of upstream's `tests/pdfs/other/version_header.pdf`
- `hayro-syntax:hayro-syntax/src/pdf.rs` `pdf_version_catalog` -> `tests/documents.rs` `the_version_is_the_later_of_header_and_catalogue` -- held already, on a file the crate's writer makes in place of upstream's `tests/pdfs/other/version_catalog.pdf`
- `hayro-syntax:hayro-syntax/src/pdf.rs` `xref_stream_in_encrypted_pdf` -- not ported: it decrypts an AES-encrypted file's cross-reference stream; this crate refuses an encrypted document by its handler until roadmap M22.189 builds the security handlers (REQ-PDF-8; `tests/documents.rs` `an_encrypted_document_is_refused_by_its_handler`)
- `hayro-syntax:hayro-syntax/src/pdf.rs` `repair_encrypted_pdf_with_catalog_in_object_stream` -- not ported: it repairs and then decrypts an AES-encrypted file; this crate refuses a repaired encrypted document by its handler until roadmap M22.189 (`tests/repair.rs` `a_trailer_naming_encrypt_refuses_the_repaired_document`)
- `hayro-syntax:hayro-syntax/src/pdf.rs` `repair_with_unsupported_encryption_in_old_trailer` -> `tests/repair.rs` `a_trailer_naming_encrypt_refuses_the_repaired_document` -- held otherwise: where upstream reads past an unknown handler named by an older trailer and finds the objects, this crate refuses a document any trailer of which names `/Encrypt`, by its handler (REQ-PDF-8)
- `hayro-syntax:hayro-syntax/src/pdf.rs` `repair_with_unsupported_encryption_in_last_trailer` -> `tests/repair.rs` `a_trailer_naming_encrypt_refuses_the_repaired_document` -- held otherwise, as the line above: refused by its handler
- `hayro-syntax:hayro-syntax/src/pdf.rs` `rebuild_with_unsupported_encryption_in_old_trailer` -> `tests/repair.rs` `a_trailer_naming_encrypt_refuses_the_repaired_document` -- held otherwise, as the line above, for a file whose cross-reference data the repair rebuilds whole
- `hayro-syntax:hayro-syntax/src/pdf.rs` `rebuild_without_root` -> `tests/documents.rs` `bytes_that_hold_no_document_are_refused` -- held already: a file without a catalogue is refused (`Error::NoCatalogue`)
- `hayro-syntax:hayro-syntax/src/page.rs` `page_tree_cycle_through_inline_nodes` -> `tests/documents.rs` `inline_nodes_whose_kids_return_to_each_other_are_walked_once` -- upstream's input, the revisits said
- `hayro-syntax:hayro-syntax/src/page.rs` `page_tree_nodes_with_shared_kids` -> `tests/documents.rs` `inline_nodes_that_share_their_kids_are_walked_once` -- upstream's input, the 40 shared arrays each said once
- `hayro-syntax:hayro-syntax/src/reader.rs` `peek_bytes_rejects_overflowing_len` -- not ported: it calls the reader's `peek_bytes` with a length of `usize::MAX`; the crate's reader is crate-private (`src/reader.rs`), unreachable from its tests, and its reads are checked (`checked_add`), which the property test `any_bytes_are_read_without_a_panic` of `tests/objects.rs` drives with any bytes
- `hayro-syntax:hayro-syntax/src/util.rs` `test_findr_needle` -- not ported: it tests upstream's own backward search loop, which is not kept; `src/scan.rs`'s `last_occurrence` is `memchr`'s `rfind` itself, and `tests/cross_reference.rs` `the_last_startxref_of_a_file_starts_the_chain` holds what the crate searches backwards for
- `hayro-syntax:hayro-syntax/src/object/array.rs` `iterators_end_at_first_mismatch` -> `tests/objects.rs` `the_iterators_end_or_skip_at_another_kind` -- held already: `iter` and `pairs` end at the first item of another kind
- `hayro-syntax:hayro-syntax/src/object/array.rs` `empty_array_1` -> `tests/objects.rs` `an_array_is_closed_by_its_bracket_alone` -- held already (`[]`)
- `hayro-syntax:hayro-syntax/src/object/array.rs` `empty_array_2` -> `tests/objects.rs` `an_array_is_closed_by_its_bracket_alone` -- held already (white space and a comment before the bracket)
- `hayro-syntax:hayro-syntax/src/object/array.rs` `array_1` -> `tests/objects.rs` `an_array_holds_objects_of_every_kind` -- held already (a number)
- `hayro-syntax:hayro-syntax/src/object/array.rs` `array_2` -> `tests/objects.rs` `an_array_holds_objects_of_every_kind` -- held already (a boolean)
- `hayro-syntax:hayro-syntax/src/object/array.rs` `array_3` -> `tests/objects.rs` `an_array_holds_objects_of_every_kind` -- held already (booleans and a real)
- `hayro-syntax:hayro-syntax/src/object/array.rs` `array_4` -> `tests/objects.rs` `an_array_holds_objects_of_every_kind` -- held already (a string and a dictionary)
- `hayro-syntax:hayro-syntax/src/object/array.rs` `array_5` -> `tests/objects.rs` `an_array_holds_objects_of_every_kind` -- held already (a nested array)
- `hayro-syntax:hayro-syntax/src/object/array.rs` `array_with_ref` -> `tests/objects.rs` `a_reference_reads_as_its_two_numbers` -- held already: references among an array's items, unresolved
- `hayro-syntax:hayro-syntax/src/object/array.rs` `malformed_ref_is_not_valid_array` -> `tests/objects.rs` `a_token_that_is_no_object_reads_as_null` -- held otherwise: where upstream refuses `[8 0R]`, this crate reads `0R`, a token that is no object, as null, as it reads `12abc`
- `hayro-syntax:hayro-syntax/src/object/array.rs` `array_with_single_number_is_valid` -> `tests/objects.rs` `a_reference_without_its_object_resolves_to_nothing` -- held already: a number before `]` is no start of a reference (`[1 0 R 2]`)
- `hayro-syntax:hayro-syntax/src/object/array.rs` `array_with_comment` -> `tests/objects.rs` `every_end_of_line_form_ends_a_comment` -- held already
- `hayro-syntax:hayro-syntax/src/object/array.rs` `array_with_trailing` -> `tests/objects.rs` `a_literal_string_without_escapes_reads_as_its_bytes` -- held already in class: bytes after the object read are not read (`(Hi) there.`), shown for strings and, in `a_dictionary_is_a_stream_only_with_its_keyword_and_marker`, dictionaries; not for an array
- `hayro-syntax:hayro-syntax/src/object/array.rs` `array_repr` -> `tests/objects.rs` `an_array_shows_its_items_in_pdf_syntax` -- held already (its `Debug`)
- `hayro-syntax:hayro-syntax/src/object/array.rs` `display` -> `tests/objects.rs` `an_array_shows_its_items_in_pdf_syntax` -- upstream's input, a reference added
- `hayro-syntax:hayro-syntax/src/object/array.rs` `array_with_bare_number_sign_name` -> `tests/objects.rs` `a_hash_without_two_hex_digits_stays_itself` -- held already (`/#`)
- `hayro-syntax:hayro-syntax/src/object/array.rs` `array_with_lone_plus` -> `tests/objects.rs` `a_lone_sign_or_period_reads_as_zero` -- held already (a sign before a delimiter)
- `hayro-syntax:hayro-syntax/src/object/array.rs` `filter_iter_skips_other_entries` -> `tests/objects.rs` `the_iterators_end_or_skip_at_another_kind` -- held already (`filter_iter`)
- `hayro-syntax:hayro-syntax/src/object/array.rs` `array_with_stray_delimiters` -> `tests/objects.rs` `a_token_that_is_no_object_reads_as_null` -- upstream's input, with a stray word added
- `hayro-syntax:hayro-syntax/src/object/array.rs` `array_with_unclosed_dict_end` -> `tests/objects.rs` `an_array_is_closed_by_its_bracket_alone` -- upstream's input
- `hayro-syntax:hayro-syntax/src/object/array.rs` `array_with_unreadable_item` -> `tests/objects.rs` `a_dictionary_is_a_stream_only_with_its_keyword_and_marker` -- held already: a stray `stream` keyword after a direct dictionary is skipped; the property test `any_bytes_are_read_without_a_panic` holds that no bytes make the reading panic
- `hayro-syntax:hayro-syntax/src/object/date.rs` `year_only_defaults` -> `tests/objects.rs` `a_date_reads_each_field_of_section_7_9_4` -- upstream's input
- `hayro-syntax:hayro-syntax/src/object/date.rs` `year_month_defaults` -> `tests/objects.rs` `a_date_reads_each_field_of_section_7_9_4` -- upstream's input
- `hayro-syntax:hayro-syntax/src/object/date.rs` `year_month_day_defaults` -> `tests/objects.rs` `a_date_reads_each_field_of_section_7_9_4` -- upstream's input
- `hayro-syntax:hayro-syntax/src/object/date.rs` `ymdh` -> `tests/objects.rs` `a_date_reads_each_field_of_section_7_9_4` -- upstream's input
- `hayro-syntax:hayro-syntax/src/object/date.rs` `ymdhm` -> `tests/objects.rs` `a_date_reads_each_field_of_section_7_9_4` -- upstream's input
- `hayro-syntax:hayro-syntax/src/object/date.rs` `full_local_time` -> `tests/objects.rs` `a_date_reads_each_field_of_section_7_9_4` -- upstream's input
- `hayro-syntax:hayro-syntax/src/object/date.rs` `example_from_spec` -> `tests/objects.rs` `a_date_reads_each_field_of_section_7_9_4` -- upstream's input, the example of section 7.9.4
- `hayro-syntax:hayro-syntax/src/object/date.rs` `positive_offset_with_minutes` -> `tests/objects.rs` `a_date_reads_each_field_of_section_7_9_4` -- upstream's input
- `hayro-syntax:hayro-syntax/src/object/date.rs` `utc_z` -> `tests/objects.rs` `a_date_reads_each_field_of_section_7_9_4` -- upstream's input
- `hayro-syntax:hayro-syntax/src/object/date.rs` `utc_z_with_zero_offsets` -> `tests/objects.rs` `a_date_reads_each_field_of_section_7_9_4` -- upstream's input
- `hayro-syntax:hayro-syntax/src/object/date.rs` `negative_offset_with_minutes` -> `tests/objects.rs` `a_date_reads_each_field_of_section_7_9_4` -- upstream's input
- `hayro-syntax:hayro-syntax/src/object/date.rs` `leap_year` -> `tests/objects.rs` `a_date_reads_each_field_of_section_7_9_4` -- held already: the reading checks each field's range and no calendar, so 29 February is a day like any other; upstream's input not carried
- `hayro-syntax:hayro-syntax/src/object/date.rs` `max_values` -> `tests/objects.rs` `a_date_reads_each_field_of_section_7_9_4` -- held already, with the offset's largest hours and minutes, 23 and 59, where upstream's input has 14
- `hayro-syntax:hayro-syntax/src/object/date.rs` `min_values` -> `tests/objects.rs` `a_date_reads_each_field_of_section_7_9_4` -- upstream's input
- `hayro-syntax:hayro-syntax/src/object/date.rs` `offset_hour_only` -> `tests/objects.rs` `a_date_reads_each_field_of_section_7_9_4` -- upstream's input
- `hayro-syntax:hayro-syntax/src/object/date.rs` `offset_negative_zero_hour` -> `tests/objects.rs` `a_date_reads_each_field_of_section_7_9_4` -- upstream's input
- `hayro-syntax:hayro-syntax/src/object/dict.rs` `empty_dict_1` -> `tests/objects.rs` `a_dictionary_without_its_end_is_no_dictionary` -- held already (`<<>>`)
- `hayro-syntax:hayro-syntax/src/object/dict.rs` `empty_dict_2` -> `tests/objects.rs` `a_dictionary_without_its_end_is_no_dictionary` -- held already (white space and a comment inside)
- `hayro-syntax:hayro-syntax/src/object/dict.rs` `dict_1` -> `tests/objects.rs` `a_dictionary_maps_names_to_objects` -- held already
- `hayro-syntax:hayro-syntax/src/object/dict.rs` `dict_2` -> `tests/objects.rs` `a_dictionary_maps_names_to_objects` -- held already
- `hayro-syntax:hayro-syntax/src/object/dict.rs` `dict_complex` -> `tests/objects.rs` `a_dictionary_maps_names_to_objects` -- the example of ISO 32000-2 section 7.3.7, upstream's input
- `hayro-syntax:hayro-syntax/src/object/dict.rs` `dict_with_trailing` -> `tests/objects.rs` `a_dictionary_is_a_stream_only_with_its_keyword_and_marker` -- held already: a dictionary followed by bytes that make no stream is read as the dictionary
- `hayro-syntax:hayro-syntax/src/object/dict.rs` `dict_with_comment` -> `tests/objects.rs` `a_dictionary_shows_its_entries_sorted_by_key` -- held already (a comment between entries)
- `hayro-syntax:hayro-syntax/src/object/dict.rs` `inline_dict` -> `tests/objects.rs` `an_inline_image_dictionary_ends_at_its_id_operator` -- upstream's input, with `/D` added
- `hayro-syntax:hayro-syntax/src/object/dict.rs` `dict_with_escaped_name` -> `tests/budget.rs` `a_dictionary_s_escaped_key_is_held_with_its_index` -- held already: a key written with `#` escapes is found by its value
- `hayro-syntax:hayro-syntax/src/object/dict.rs` `garbage_in_between` -> `tests/objects.rs` `an_object_where_a_key_belongs_is_skipped` -- upstream's input
- `hayro-syntax:hayro-syntax/src/object/dict.rs` `stray_delimiters_in_between` -> `tests/objects.rs` `an_object_where_a_key_belongs_is_skipped` -- held already (`)` and `]` where a key belongs)
- `hayro-syntax:hayro-syntax/src/object/dict.rs` `dict_repr` -> `tests/objects.rs` `a_dictionary_shows_its_entries_sorted_by_key` -- held already (its `Debug`)
- `hayro-syntax:hayro-syntax/src/object/dict.rs` `display` -> `tests/objects.rs` `a_dictionary_shows_its_entries_sorted_by_key` -- upstream's input, a reference added
- `hayro-syntax:hayro-syntax/src/object/dict.rs` `dict_with_unreadable_value` -> `tests/objects.rs` `a_dictionary_is_a_stream_only_with_its_keyword_and_marker` -- held already: a stray `stream` keyword inside a dictionary is skipped and the entries after it read
- `hayro-syntax:hayro-syntax/src/object/mod.rs` `deeply_nested_arrays` -> `tests/objects.rs` `nesting_far_past_the_bound_reads_as_no_object` -- held already, 100,000 levels where upstream has 5,000; the bound itself in `arrays_and_dictionaries_nest_up_to_sixty_four_levels`
- `hayro-syntax:hayro-syntax/src/object/mod.rs` `deeply_nested_dictionaries` -> `tests/objects.rs` `nesting_far_past_the_bound_reads_as_no_object` -- held already, as the line above
- `hayro-syntax:hayro-syntax/src/object/mod.rs` `null` -> `tests/objects.rs` `the_keywords_null_true_and_false_read_as_their_objects` -- held already
- `hayro-syntax:hayro-syntax/src/object/mod.rs` `bool` -> `tests/objects.rs` `a_keyword_followed_by_a_regular_character_is_no_keyword` -- held otherwise: `true` and `false` read in `the_keywords_null_true_and_false_read_as_their_objects`; where upstream gives no object for `trueabdf`, this crate reads the stray token as null
- `hayro-syntax:hayro-syntax/src/object/mod.rs` `number` -> `tests/objects.rs` `each_kind_converts_only_into_its_own_type` -- held already
- `hayro-syntax:hayro-syntax/src/object/mod.rs` `string_1` -> `tests/objects.rs` `each_kind_converts_only_into_its_own_type` -- held already (a literal string)
- `hayro-syntax:hayro-syntax/src/object/mod.rs` `string_2` -> `tests/objects.rs` `an_array_holds_objects_of_every_kind` -- held already (a hexadecimal string, `<41>`)
- `hayro-syntax:hayro-syntax/src/object/mod.rs` `name` -> `tests/objects.rs` `each_kind_converts_only_into_its_own_type` -- held already
- `hayro-syntax:hayro-syntax/src/object/mod.rs` `dict` -> `tests/objects.rs` `each_kind_converts_only_into_its_own_type` -- held already
- `hayro-syntax:hayro-syntax/src/object/mod.rs` `array` -> `tests/objects.rs` `each_kind_converts_only_into_its_own_type` -- held already
- `hayro-syntax:hayro-syntax/src/object/mod.rs` `stream` -> `tests/objects.rs` `each_kind_converts_only_into_its_own_type` -- held already
- `hayro-syntax:hayro-syntax/src/object/mod.rs` `stream_in_dict` -> `tests/objects.rs` `a_dictionary_is_a_stream_only_with_its_keyword_and_marker` -- upstream's input, the entry after the stray stream read too
- `hayro-syntax:hayro-syntax/src/object/mod.rs` `display` -> `tests/objects.rs` `every_kind_of_object_shows_in_its_syntax` -- upstream's table, a negative integer added
- `hayro-syntax:hayro-syntax/src/object/mod.rs` `object_sizes` -- not ported: it bounds the sizes of upstream's types because of `smallvec`'s `union` feature; this crate holds no `smallvec` (decision 0254, its dependencies), and the sizes of its types are no part of its interface
- `hayro-syntax:hayro-syntax/src/object/name.rs` `display` -> `tests/objects.rs` `names_compare_by_value_whatever_their_escapes` -- held already (a name shows as `/` and its value)
- `hayro-syntax:hayro-syntax/src/object/name.rs` `name_1` -> `tests/objects.rs` `a_name_ends_at_the_first_byte_that_is_not_regular` -- upstream's input (`/`)
- `hayro-syntax:hayro-syntax/src/object/name.rs` `name_2` -> `tests/objects.rs` `a_name_ends_at_the_first_byte_that_is_not_regular` -- held already: no solidus, no name
- `hayro-syntax:hayro-syntax/src/object/name.rs` `name_3` -> `tests/objects.rs` `a_hash_without_two_hex_digits_stays_itself` -- held already (`/A#4g`)
- `hayro-syntax:hayro-syntax/src/object/name.rs` `name_4` -> `tests/objects.rs` `the_names_of_table_4_read_as_their_values` -- upstream's input, a row of Table 4
- `hayro-syntax:hayro-syntax/src/object/name.rs` `name_5` -> `tests/objects.rs` `the_names_of_table_4_read_as_their_values` -- upstream's input
- `hayro-syntax:hayro-syntax/src/object/name.rs` `name_6` -> `tests/objects.rs` `the_names_of_table_4_read_as_their_values` -- upstream's input
- `hayro-syntax:hayro-syntax/src/object/name.rs` `name_7` -> `tests/objects.rs` `the_names_of_table_4_read_as_their_values` -- upstream's input
- `hayro-syntax:hayro-syntax/src/object/name.rs` `name_8` -> `tests/objects.rs` `the_names_of_table_4_read_as_their_values` -- upstream's input
- `hayro-syntax:hayro-syntax/src/object/name.rs` `name_9` -> `tests/objects.rs` `the_names_of_table_4_read_as_their_values` -- upstream's input
- `hayro-syntax:hayro-syntax/src/object/name.rs` `name_10` -> `tests/objects.rs` `the_names_of_table_4_read_as_their_values` -- upstream's input
- `hayro-syntax:hayro-syntax/src/object/name.rs` `name_11` -> `tests/objects.rs` `the_names_of_table_4_read_as_their_values` -- Table 4's `/Lime#20Green`, where upstream writes `lime`
- `hayro-syntax:hayro-syntax/src/object/name.rs` `name_12` -> `tests/objects.rs` `the_names_of_table_4_read_as_their_values` -- upstream's input
- `hayro-syntax:hayro-syntax/src/object/name.rs` `name_13` -> `tests/objects.rs` `the_names_of_table_4_read_as_their_values` -- upstream's input
- `hayro-syntax:hayro-syntax/src/object/name.rs` `name_14` -> `tests/objects.rs` `the_names_of_table_4_read_as_their_values` -- upstream's input
- `hayro-syntax:hayro-syntax/src/object/name.rs` `name_15` -> `tests/objects.rs` `a_hash_without_two_hex_digits_stays_itself` -- upstream's input (`/A#3b`)
- `hayro-syntax:hayro-syntax/src/object/name.rs` `name_16` -> `tests/objects.rs` `names_compare_by_value_whatever_their_escapes` -- held already: escapes of either case (`/#FF`, `/A#42`)
- `hayro-syntax:hayro-syntax/src/object/name.rs` `name_17` -> `tests/objects.rs` `a_name_ends_at_the_first_byte_that_is_not_regular` -- upstream's input
- `hayro-syntax:hayro-syntax/src/object/name.rs` `name_18` -> `tests/objects.rs` `a_hash_without_two_hex_digits_stays_itself` -- upstream's input
- `hayro-syntax:hayro-syntax/src/object/name.rs` `name_19` -> `tests/objects.rs` `a_hash_without_two_hex_digits_stays_itself` -- upstream's input
- `hayro-syntax:hayro-syntax/src/object/name.rs` `name_20` -> `tests/objects.rs` `a_hash_without_two_hex_digits_stays_itself` -- upstream's input
- `hayro-syntax:hayro-syntax/src/object/null.rs` `display` -> `tests/objects.rs` `every_kind_of_object_shows_in_its_syntax` -- held already
- `hayro-syntax:hayro-syntax/src/object/null.rs` `null` -> `tests/objects.rs` `the_keywords_null_true_and_false_read_as_their_objects` -- held already
- `hayro-syntax:hayro-syntax/src/object/null.rs` `null_trailing` -> `tests/objects.rs` `a_keyword_followed_by_a_regular_character_is_no_keyword` -- held already for `true` and `false` (`trueabc`, `falsetto`), the same reading of a keyword's end; `nullabs` itself not carried
- `hayro-syntax:hayro-syntax/src/object/number.rs` `display` -> `tests/objects.rs` `numbers_convert_to_each_type_within_its_range` -- held already (`10.0`; integers shown in `the_integers_of_the_clause_read_as_integers`)
- `hayro-syntax:hayro-syntax/src/object/number.rs` `int_1` -> `tests/objects.rs` `the_integers_of_the_clause_read_as_integers` -- upstream's input (`0`)
- `hayro-syntax:hayro-syntax/src/object/number.rs` `int_3` -> `tests/objects.rs` `the_integers_of_the_clause_read_as_integers` -- held already (a plus sign)
- `hayro-syntax:hayro-syntax/src/object/number.rs` `int_4` -> `tests/objects.rs` `the_integers_of_the_clause_read_as_integers` -- held already (a minus sign)
- `hayro-syntax:hayro-syntax/src/object/number.rs` `int_6` -> `tests/objects.rs` `the_integers_of_the_clause_read_as_integers` -- held already
- `hayro-syntax:hayro-syntax/src/object/number.rs` `int_7` -> `tests/objects.rs` `the_integers_of_the_clause_read_as_integers` -- upstream's input (`003245`)
- `hayro-syntax:hayro-syntax/src/object/number.rs` `int_min_stays_integer` -> `tests/objects.rs` `integers_beyond_i64_read_as_the_nearest_real` -- upstream's input, with the largest integer and one past each end
- `hayro-syntax:hayro-syntax/src/object/number.rs` `real_1` -> `tests/objects.rs` `numbers_convert_to_each_type_within_its_range` -- upstream's input (`3` as `f32`)
- `hayro-syntax:hayro-syntax/src/object/number.rs` `real_3` -> `tests/objects.rs` `numbers_convert_to_each_type_within_its_range` -- held already: an integer read as a real
- `hayro-syntax:hayro-syntax/src/object/number.rs` `real_4` -> `tests/objects.rs` `numbers_convert_to_each_type_within_its_range` -- held already, as the line above
- `hayro-syntax:hayro-syntax/src/object/number.rs` `real_5` -> `tests/objects.rs` `the_reals_of_the_clause_read_as_reals` -- held already (`-3.62`)
- `hayro-syntax:hayro-syntax/src/object/number.rs` `real_6` -> `tests/objects.rs` `the_reals_of_the_clause_read_as_reals` -- held already (`-.002`)
- `hayro-syntax:hayro-syntax/src/object/number.rs` `real_7` -> `tests/objects.rs` `the_reals_of_the_clause_read_as_reals` -- held already (`-.002`)
- `hayro-syntax:hayro-syntax/src/object/number.rs` `real_8` -> `tests/objects.rs` `the_reals_of_the_clause_read_as_reals` -- held already
- `hayro-syntax:hayro-syntax/src/object/number.rs` `real_9` -> `tests/objects.rs` `a_long_real_is_rounded_correctly` -- held already: a real read correctly rounded, as `f64` (upstream compares its `f32`)
- `hayro-syntax:hayro-syntax/src/object/number.rs` `real_10` -> `tests/objects.rs` `a_long_real_is_rounded_correctly` -- held already, as the line above
- `hayro-syntax:hayro-syntax/src/object/number.rs` `lone_sign` -> `tests/objects.rs` `a_lone_sign_or_period_reads_as_zero` -- upstream's inputs before a delimiter and `+abc`; held otherwise for `+` and `-` at the end of the data, which this crate reads as zero where upstream reads no number
- `hayro-syntax:hayro-syntax/src/object/number.rs` `real_failing` -> `tests/objects.rs` `a_lone_sign_or_period_reads_as_zero` -- upstream's input (`+abc`)
- `hayro-syntax:hayro-syntax/src/object/number.rs` `number_1` -> `tests/objects.rs` `the_integers_of_the_clause_read_as_integers` -- held already (`+17`)
- `hayro-syntax:hayro-syntax/src/object/number.rs` `number_2` -> `tests/objects.rs` `the_reals_of_the_clause_read_as_reals` -- held already
- `hayro-syntax:hayro-syntax/src/object/number.rs` `number_3` -> `tests/objects.rs` `the_reals_of_the_clause_read_as_reals` -- held already
- `hayro-syntax:hayro-syntax/src/object/number.rs` `large_number` -> `tests/objects.rs` `integers_beyond_i64_read_as_the_nearest_real` -- held already: integers up to `i64`'s largest read as integers
- `hayro-syntax:hayro-syntax/src/object/number.rs` `large_number_2` -> `tests/objects.rs` `numbers_convert_to_each_type_within_its_range` -- held already (`u32`'s largest)
- `hayro-syntax:hayro-syntax/src/object/number.rs` `twenty_digit_real_does_not_wrap` -> `tests/objects.rs` `a_long_real_is_rounded_correctly` -- upstream's input
- `hayro-syntax:hayro-syntax/src/object/number.rs` `nineteen_digit_real_stays_exact` -> `tests/objects.rs` `a_long_real_is_rounded_correctly` -- held already: the twenty-digit form of the same value
- `hayro-syntax:hayro-syntax/src/object/number.rs` `oversized_integer_uses_float_fallback` -> `tests/objects.rs` `integers_beyond_i64_read_as_the_nearest_real` -- held already: one past `i64` read as the nearest real, `as_i64` saturated
- `hayro-syntax:hayro-syntax/src/object/number.rs` `oversized_negative_integer_uses_float_fallback` -> `tests/objects.rs` `integers_beyond_i64_read_as_the_nearest_real` -- held already, below `i64`
- `hayro-syntax:hayro-syntax/src/object/number.rs` `integer_overflow_then_fraction_uses_float_fallback` -> `tests/objects.rs` `a_long_real_is_rounded_correctly` -- upstream's input
- `hayro-syntax:hayro-syntax/src/object/number.rs` `f32_max_uses_float_fallback` -- not ported: the conversion of a number past `i64` into `f32` is held by no test of this crate; `integers_beyond_i64_read_as_the_nearest_real` holds it for `f64` alone
- `hayro-syntax:hayro-syntax/src/object/number.rs` `float_fallback_ignores_trailing_minus` -> `tests/objects.rs` `a_minus_after_the_digits_ends_the_number` -- upstream's input, with a second minus
- `hayro-syntax:hayro-syntax/src/object/number.rs` `reals_are_correctly_rounded` -> `tests/objects.rs` `a_long_real_is_rounded_correctly` -- upstream's inputs
- `hayro-syntax:hayro-syntax/src/object/ref.rs` `display` -> `tests/objects.rs` `a_reference_reads_as_its_two_numbers` -- upstream's input (`34 1 R`)
- `hayro-syntax:hayro-syntax/src/object/ref.rs` `ref_1` -> `tests/objects.rs` `a_reference_reads_as_its_two_numbers` -- held already
- `hayro-syntax:hayro-syntax/src/object/ref.rs` `ref_trailing` -> `tests/objects.rs` `a_reference_reads_as_its_two_numbers` -- held already: the items after a reference read on
- `hayro-syntax:hayro-syntax/src/object/ref.rs` `ref_invalid_1` -> `tests/objects.rs` `a_reference_reads_as_its_two_numbers` -- held already: one number before `R` is no reference (`0 R` after a number past `u32`)
- `hayro-syntax:hayro-syntax/src/object/ref.rs` `ref_invalid_2` -> `tests/objects.rs` `a_reference_reads_as_its_two_numbers` -- held already: two numbers without `R` are numbers (`1 0 Rx`)
- `hayro-syntax:hayro-syntax/src/object/ref.rs` `ref_above_i32_max` -> `tests/objects.rs` `a_reference_reads_as_its_two_numbers` -- upstream's inputs
- `hayro-syntax:hayro-syntax/src/object/ref.rs` `ref_invalid_object_number` -> `tests/objects.rs` `a_reference_reads_as_its_two_numbers` -- upstream's `4294967296 0 R`; its `-1 0 R` not carried
- `hayro-syntax:hayro-syntax/src/object/stream.rs` `display` -> `tests/objects.rs` `a_stream_shows_and_compares_by_dictionary_and_data` -- upstream's input
- `hayro-syntax:hayro-syntax/src/object/stream.rs` `stream` -> `tests/objects.rs` `a_stream_with_an_exact_length_reads_that_many_bytes` -- upstream's input
- `hayro-syntax:hayro-syntax/src/object/stream.rs` `stream_fallback` -> `tests/objects.rs` `a_stream_length_one_off_is_searched_or_believed` -- upstream's input, a CR LF before `endstream`
- `hayro-syntax:hayro-syntax/src/object/stream.rs` `stream_with_external_file` -> `tests/objects.rs` `a_stream_names_its_filters_and_their_parameters` -- held otherwise: where upstream's decoding fails, this crate leaves the data as held and says `ExternalStream`
- `hayro-syntax:hayro-syntax/src/object/stream.rs` `inline_filter_abbreviation_still_decodes` -> `tests/objects.rs` `f_is_a_filter_in_an_inline_image_alone` -- held otherwise: a stream's `/F /AHx` is its file specification and an inline image's alone its filter, as upstream reads them since `hayro-syntax` pull request 2180; the inline case of upstream's input in `a_stream_names_its_filters_and_their_parameters`
- `hayro-syntax:hayro-syntax/src/object/string.rs` `display` -> `tests/objects.rs` `strings_compare_and_show_by_their_bytes` -- upstream's binary input (`<00FF>`)
- `hayro-syntax:hayro-syntax/src/object/string.rs` `hex_string_empty` -> `tests/objects.rs` `a_hexadecimal_string_ignores_white_space_and_case` -- upstream's input
- `hayro-syntax:hayro-syntax/src/object/string.rs` `hex_string_1` -> `tests/objects.rs` `a_hexadecimal_string_ignores_white_space_and_case` -- held already
- `hayro-syntax:hayro-syntax/src/object/string.rs` `hex_string_2` -> `tests/objects.rs` `an_odd_final_hex_digit_reads_as_followed_by_zero` -- held already
- `hayro-syntax:hayro-syntax/src/object/string.rs` `hex_string_trailing_1` -> `tests/objects.rs` `an_odd_final_hex_digit_reads_as_followed_by_zero` -- held already; the bytes after the string, unread, held for literal strings in `a_literal_string_without_escapes_reads_as_its_bytes`
- `hayro-syntax:hayro-syntax/src/object/string.rs` `hex_string_trailing_2` -> `tests/objects.rs` `a_hexadecimal_string_ignores_white_space_and_case` -- held already: white space between the digits, as the line above for the bytes after
- `hayro-syntax:hayro-syntax/src/object/string.rs` `hex_string_trailing_3` -> `tests/objects.rs` `an_odd_final_hex_digit_reads_as_followed_by_zero` -- upstream's `<1>`, as the line above for the bytes after
- `hayro-syntax:hayro-syntax/src/object/string.rs` `hex_string_invalid_1` -> `tests/objects.rs` `a_hex_string_with_another_byte_is_no_string` -- upstream's input (`<`)
- `hayro-syntax:hayro-syntax/src/object/string.rs` `hex_string_invalid_2` -> `tests/objects.rs` `each_kind_converts_only_into_its_own_type` -- held already in class: bytes that begin no string give no string (a number is none); `34AD` itself not carried
- `hayro-syntax:hayro-syntax/src/object/string.rs` `literal_string_empty` -> `tests/objects.rs` `a_literal_string_without_escapes_reads_as_its_bytes` -- upstream's input
- `hayro-syntax:hayro-syntax/src/object/string.rs` `literal_string_1` -> `tests/objects.rs` `a_literal_string_without_escapes_reads_as_its_bytes` -- held already
- `hayro-syntax:hayro-syntax/src/object/string.rs` `literal_string_2` -> `tests/objects.rs` `octal_escapes_read_one_to_three_digits` -- held already (`\777`)
- `hayro-syntax:hayro-syntax/src/object/string.rs` `literal_string_3` -> `tests/objects.rs` `a_literal_string_without_escapes_reads_as_its_bytes` -- held already (`(Hi) there.`)
- `hayro-syntax:hayro-syntax/src/object/string.rs` `literal_string_4` -> `tests/objects.rs` `a_literal_string_without_escapes_reads_as_its_bytes` -- held already: balanced parentheses, the example of section 7.3.4.2
- `hayro-syntax:hayro-syntax/src/object/string.rs` `literal_string_5` -> `tests/objects.rs` `every_escape_of_table_3_reads_as_its_byte` -- held already (`\(`)
- `hayro-syntax:hayro-syntax/src/object/string.rs` `literal_string_6` -> `tests/objects.rs` `end_of_line_markers_in_a_literal_string` -- held already: a line continued after a reverse solidus
- `hayro-syntax:hayro-syntax/src/object/string.rs` `literal_string_7` -> `tests/objects.rs` `octal_escapes_read_one_to_three_digits` -- held already (`\0533`)
- `hayro-syntax:hayro-syntax/src/object/string.rs` `literal_string_8` -> `tests/objects.rs` `octal_escapes_read_one_to_three_digits` -- held already (`\3ab`)
- `hayro-syntax:hayro-syntax/src/object/string.rs` `literal_string_9` -> `tests/objects.rs` `octal_escapes_read_one_to_three_digits` -- held already (`\53`)
- `hayro-syntax:hayro-syntax/src/object/string.rs` `literal_string_10` -> `tests/objects.rs` `octal_escapes_read_one_to_three_digits` -- held already (`\3ab`)
- `hayro-syntax:hayro-syntax/src/object/string.rs` `literal_string_11` -> `tests/objects.rs` `octal_escapes_read_one_to_three_digits` -- held already (`\0`)
- `hayro-syntax:hayro-syntax/src/object/string.rs` `literal_string_12` -> `tests/objects.rs` `octal_escapes_read_one_to_three_digits` -- held already (`\0`)
- `hayro-syntax:hayro-syntax/src/object/string.rs` `literal_string_eol` -> `tests/objects.rs` `end_of_line_markers_in_a_literal_string` -- held already (CR CR LF, a continuation before a second end of line)
- `hayro-syntax:hayro-syntax/src/object/string.rs` `literal_string_octal_overflow` -> `tests/objects.rs` `octal_escapes_read_one_to_three_digits` -- upstream's inputs (`\777`, `\400`)
- `hayro-syntax:hayro-syntax/src/object/string.rs` `literal_string_trailing` -> `tests/objects.rs` `a_literal_string_without_escapes_reads_as_its_bytes` -- held already (`(Hi) there.`)
- `hayro-syntax:hayro-syntax/src/object/string.rs` `literal_string_invalid` -> `tests/objects.rs` `octal_escapes_read_one_to_three_digits` -- upstream's input (`\778`)
- `hayro-syntax:hayro-syntax/src/object/string.rs` `string_1` -> `tests/objects.rs` `a_literal_string_without_escapes_reads_as_its_bytes` -- held already
- `hayro-syntax:hayro-syntax/src/object/string.rs` `string_2` -> `tests/objects.rs` `a_hexadecimal_string_ignores_white_space_and_case` -- held already
- `hayro-syntax:hayro-syntax/src/filter/ascii_hex.rs` `decode_simple` -> `tests/filters.rs` `hexadecimal_digits_decode_to_their_bytes_up_to_the_end_marker` -- held already
- `hayro-syntax:hayro-syntax/src/filter/ascii_hex.rs` `decode_whitespaces` -> `tests/filters.rs` `hexadecimal_digits_decode_to_their_bytes_up_to_the_end_marker` -- held already
- `hayro-syntax:hayro-syntax/src/filter/ascii_hex.rs` `decode_without_gt` -> `tests/filters.rs` `hexadecimal_digits_decode_to_their_bytes_up_to_the_end_marker` -- held already (`901FA3`)
- `hayro-syntax:hayro-syntax/src/filter/ascii_hex.rs` `decode_with_padding` -> `tests/filters.rs` `hexadecimal_digits_decode_to_their_bytes_up_to_the_end_marker` -- held already (`901FA>`)
- `hayro-syntax:hayro-syntax/src/filter/run_length.rs` `run_length` -> `tests/filters.rs` `runs_decode_to_their_bytes_up_to_the_end_code` -- held already
- `hayro-syntax:hayro-syntax/src/filter/run_length.rs` `consecutive_maximum_runs` -> `tests/filters.rs` `runs_decode_to_their_bytes_up_to_the_end_code` -- held already: a repeat of the most bytes, 128, after a literal run of the most; two such repeats one after the other not carried
- `hayro-syntax:hayro-syntax/src/filter/lzw_flate.rs` `decode_lzw` -> `tests/filters.rs` `the_specification_example_decodes_under_both_early_change_values` -- upstream's input, the example of section 7.4.4.2
- `hayro-syntax:hayro-syntax/src/filter/lzw_flate.rs` `decode_flate_zlib` -> `tests/filters.rs` `deflate_data_inflates_with_or_without_its_zlib_header` -- held already
- `hayro-syntax:hayro-syntax/src/filter/lzw_flate.rs` `decode_flate` -> `tests/filters.rs` `deflate_data_inflates_with_or_without_its_zlib_header` -- held already
- `hayro-syntax:hayro-syntax/src/content/ops.rs` `basic_ops_1` -> `tests/content.rs` `an_operation_is_its_operands_and_its_operator_with_their_bytes` -- held already: `cm` with its six numbers, a name's operator and its operands
- `hayro-syntax:hayro-syntax/src/content/ops.rs` `basic_ops_2` -> `tests/content.rs` `an_operator_reads_the_operands_nearest_it` -- held already: `m` and `l` with their numbers; `h` and `f` by their keywords in `every_operator_of_annex_a_is_read_by_its_keyword`
- `hayro-syntax:hayro-syntax/src/content/ops.rs` `display_ops` -> `tests/content.rs` `every_operator_of_annex_a_is_read_by_its_keyword` -- held otherwise: an operator shows as its keyword and an operation keeps its operands as read, where upstream's structure per operator shows its own name and its typed operands
- `hayro-syntax:hayro-syntax/src/content/ops.rs` `scn` -- not ported: it splits `scn`'s and `SCN`'s operands into components and a pattern's name by type, which the interpreter does by the current colour space (`atomos-pdf-interpret`); here the operands are read as they stand, a name among them (`tests/content.rs` `an_operator_reads_the_operands_nearest_it`)
- `hayro-syntax:hayro-syntax/src/content/ops.rs` `scn_device_n_pattern` -> `tests/content.rs` `operands_past_the_most_any_operator_takes_let_the_earliest_go` -- held already: `scn` with the most operands any operator takes, 32 components and a name, kept whole
- `hayro-syntax:hayro-syntax/src/content/ops.rs` `dp` -> `tests/content.rs` `an_operation_is_its_operands_and_its_operator_with_their_bytes` -- held already: a tag and a properties dictionary before a marked-content operator (`BDC` there)
- `hayro-syntax:hayro-syntax/src/content/ops.rs` `bdc_with_dict` -> `tests/content.rs` `an_operation_is_its_operands_and_its_operator_with_their_bytes` -- held already (`/P <</MCID 3>> BDC`)
- `hayro-syntax:hayro-syntax/src/content/ops.rs` `bdc_with_name` -> `tests/content.rs` `an_operator_reads_the_operands_nearest_it` -- held already: a name among an operator's operands
- `hayro-syntax:hayro-syntax/src/content/ops.rs` `stray_delimiters_between_instructions` -> `tests/content.rs` `a_token_that_is_no_operand_is_an_unknown_operator` -- held otherwise: a stray `)`, `]`, `}` or `>` is an unknown operator of its own, which takes the operands before it, where upstream skips it
- `hayro-syntax:hayro-syntax/src/content/ops.rs` `inline_image_without_ei` -> `tests/content.rs` `a_token_that_cannot_be_read_stops_the_reading_where_it_is` -- held otherwise: an inline image without its end stops the reading, said with its offset (`Stop::ImageUnterminated`), where upstream ends without a word
- `hayro-syntax:hayro-syntax/src/crypto/aes.rs` -- not ported: tests upstream's AES, which the crate does not take (`## Not taken`: `hayro-syntax:hayro-syntax/src/crypto/`); PDF's security handlers are M22.189's, on `atomos-cryptography` (decision 0254 section 4)
- `hayro-syntax:hayro-syntax/src/crypto/md5.rs` -- not ported: as the line above, for MD5
- `hayro-syntax:hayro-syntax/src/crypto/rc4.rs` -- not ported: as the line above, for RC4
- `hayro-syntax:hayro-syntax/src/crypto/sha256.rs` -- not ported: as the line above, for SHA-256
- `hayro-syntax:hayro-syntax/src/crypto/sha384.rs` -- not ported: as the line above, for SHA-384
- `hayro-syntax:hayro-syntax/src/crypto/sha512.rs` -- not ported: as the line above, for SHA-512
- `hayro-syntax` documentation examples: 1 -- the crate documentation's example (`hayro-syntax/src/lib.rs`, a followed file) loads a file and prints each page's content stream operators; not ported, as no program of atomos prints operators and `tests/content.rs` reads operations from their bytes; the crate documents no example of its own
- `hayro-syntax:hayro-syntax/examples/iterate.rs` -- not ported: the example program prints each page's content stream operators; no program of atomos prints them, and `tests/content.rs` reads operations from their bytes

The other followed files of hayro-syntax -- `data.rs`, `lib.rs`, `trivia.rs`, `object/origin.rs`, `object/rect.rs`, `filter/mod.rs`, `filter/ascii_85.rs`, `filter/predictor.rs` and `filter/brotli.rs` -- hold no test at the commit.

### hayro-postscript

The tests of `tests/postscript.rs` keep upstream's inputs; their
expectations follow this crate's lexer where it differs: integers of 32
bits, strings checked when they are lexed, procedures lexed whole.

- `hayro-postscript:hayro-postscript/src/token.rs` `integer` -> `tests/postscript.rs` `signed_and_unsigned_integers_read_as_integers` -- held already
- `hayro-postscript:hayro-postscript/src/token.rs` `negative_integer` -> `tests/postscript.rs` `signed_and_unsigned_integers_read_as_integers` -- held already
- `hayro-postscript:hayro-postscript/src/token.rs` `number_like_names` -> `tests/postscript.rs` `runs_that_miss_the_grammar_of_numbers_are_names` -- upstream's inputs, with nine more
- `hayro-postscript:hayro-postscript/src/token.rs` `number_limitcheck` -> `tests/postscript.rs` `a_real_beyond_double_precision_is_refused_by_its_offset` -- upstream's `1e400`; its radix number of 65 bits in `a_radix_number_of_32_bits_is_their_pattern_and_33_are_refused`, refused past 32 bits here
- `hayro-postscript:hayro-postscript/src/token.rs` `literal_name` -> `tests/postscript.rs` `names_are_read_as_literal_immediate_or_executable` -- held already
- `hayro-postscript:hayro-postscript/src/token.rs` `immediate_name` -> `tests/postscript.rs` `a_delimiter_ends_a_name_and_begins_the_next_token` -- upstream's `//add/x`
- `hayro-postscript:hayro-postscript/src/token.rs` `executable_name` -> `tests/postscript.rs` `names_are_read_as_literal_immediate_or_executable` -- upstream's input (`beginbfchar`)
- `hayro-postscript:hayro-postscript/src/token.rs` `literal_string` -> `tests/postscript.rs` `literal_strings_balance_their_parentheses_and_decode_their_escapes` -- upstream's input (`(Hello)`)
- `hayro-postscript:hayro-postscript/src/token.rs` `hex_string` -> `tests/postscript.rs` `hexadecimal_strings_decode_their_pairs_of_digits` -- upstream's input
- `hayro-postscript:hayro-postscript/src/token.rs` `ascii85_string` -> `tests/postscript.rs` `ascii_base_85_strings_decode_their_groups` -- upstream's input
- `hayro-postscript:hayro-postscript/src/token.rs` `array_delimiters` -> `tests/postscript.rs` `the_marks_of_arrays_and_dictionaries_are_executable_names` -- held already (`[` and `]` as executable names, a stray `]` among them)
- `hayro-postscript:hayro-postscript/src/token.rs` `procedure` -> `tests/postscript.rs` `procedures_hold_their_tokens_and_nest` -- held already, the procedure lexed whole into its tokens
- `hayro-postscript:hayro-postscript/src/token.rs` `stray_close_brace` -> `tests/postscript.rs` `a_closing_delimiter_that_closes_nothing_is_unexpected` -- upstream's input, the error with its offset
- `hayro-postscript:hayro-postscript/src/token.rs` `dict_delimiters` -> `tests/postscript.rs` `the_marks_of_arrays_and_dictionaries_are_executable_names` -- held already
- `hayro-postscript:hayro-postscript/src/token.rs` `dict_delimiters_around_hex_string` -> `tests/postscript.rs` `the_marks_of_arrays_and_dictionaries_are_executable_names` -- upstream's input (`<<<41>>>`)
- `hayro-postscript:hayro-postscript/src/token.rs` `many_dict_delimiters` -> `tests/postscript.rs` `a_million_dictionary_marks_are_a_million_tokens` -- upstream's input, the tokens counted
- `hayro-postscript:hayro-postscript/src/token.rs` `stray_gt` -> `tests/postscript.rs` `a_closing_delimiter_that_closes_nothing_is_unexpected` -- upstream's input (`>x`)
- `hayro-postscript:hayro-postscript/src/token.rs` `skips_whitespace` -> `tests/postscript.rs` `each_white_space_character_separates_two_tokens` -- held already
- `hayro-postscript:hayro-postscript/src/token.rs` `skips_comments` -> `tests/postscript.rs` `a_comment_runs_to_the_end_of_its_line` -- held already
- `hayro-postscript:hayro-postscript/src/token.rs` `eof` -> `tests/postscript.rs` `input_of_only_trivia_ends_at_its_last_byte` -- upstream's inputs, read as the end rather than an error
- `hayro-postscript:hayro-postscript/src/name.rs` `literal_simple` -> `tests/postscript.rs` `names_are_read_as_literal_immediate_or_executable` -- upstream's input (`/Name1`)
- `hayro-postscript:hayro-postscript/src/name.rs` `literal_empty_name` -> `tests/postscript.rs` `names_are_read_as_literal_immediate_or_executable` -- upstream's input (`/`)
- `hayro-postscript:hayro-postscript/src/name.rs` `literal_with_number_sign` -> `tests/postscript.rs` `names_are_read_as_literal_immediate_or_executable` -- upstream's input (`/lime#20Green`, no escape)
- `hayro-postscript:hayro-postscript/src/name.rs` `literal_special_chars` -> `tests/postscript.rs` `names_are_read_as_literal_immediate_or_executable` -- upstream's input
- `hayro-postscript:hayro-postscript/src/name.rs` `literal_stops_at_delimiter` -> `tests/postscript.rs` `a_delimiter_ends_a_name_and_begins_the_next_token` -- upstream's input (`/Name(rest`), the string after it closed
- `hayro-postscript:hayro-postscript/src/name.rs` `literal_stops_at_whitespace` -> `tests/postscript.rs` `each_white_space_character_separates_two_tokens` -- held already
- `hayro-postscript:hayro-postscript/src/name.rs` `literal_not_a_name` -> `tests/postscript.rs` `a_name_says_how_it_was_written` -- held already: a name without a solidus is executable, not literal
- `hayro-postscript:hayro-postscript/src/name.rs` `immediate_simple` -> `tests/postscript.rs` `a_name_says_how_it_was_written` -- held already (`//dup`)
- `hayro-postscript:hayro-postscript/src/name.rs` `immediate_empty` -> `tests/postscript.rs` `names_are_read_as_literal_immediate_or_executable` -- upstream's input (`//(x)`)
- `hayro-postscript:hayro-postscript/src/name.rs` `executable_simple` -> `tests/postscript.rs` `names_are_read_as_literal_immediate_or_executable` -- upstream's input (`beginbfchar`)
- `hayro-postscript:hayro-postscript/src/name.rs` `executable_stops_at_delimiter` -> `tests/postscript.rs` `a_delimiter_ends_a_name_and_begins_the_next_token` -- upstream's input (`def/name`)
- `hayro-postscript:hayro-postscript/src/name.rs` `executable_at_eof` -> `tests/postscript.rs` `a_delimiter_ends_a_name_and_begins_the_next_token` -- upstream's input (`endcmap` at the end)
- `hayro-postscript:hayro-postscript/src/name.rs` `executable_empty` -> `tests/postscript.rs` `input_of_only_trivia_ends_at_its_last_byte` -- held already: no bytes, no token
- `hayro-postscript:hayro-postscript/src/name.rs` `executable_starts_at_delimiter` -- not ported: it calls upstream's private reader of an executable name at a `(`; this crate's lexer has one reading method, which reads `(foo)` as a string (`literal_strings_balance_their_parentheses_and_decode_their_escapes`)
- `hayro-postscript:hayro-postscript/src/number.rs` `signed_integers` -> `tests/postscript.rs` `signed_and_unsigned_integers_read_as_integers` -- upstream's inputs
- `hayro-postscript:hayro-postscript/src/number.rs` `real_numbers` -> `tests/postscript.rs` `reals_read_in_every_form_of_the_grammar` -- upstream's inputs, with two more
- `hayro-postscript:hayro-postscript/src/number.rs` `radix_numbers` -> `tests/postscript.rs` `radix_numbers_read_in_their_base` -- upstream's inputs, with two more
- `hayro-postscript:hayro-postscript/src/number.rs` `large_integers` -> `tests/postscript.rs` `an_integer_one_past_32_bits_reads_as_a_real` -- held otherwise: an integer is 32 bits here (PostScript Language Reference Appendix B), so `4000000001` and `i64`'s ends, upstream's integers, read as reals
- `hayro-postscript:hayro-postscript/src/number.rs` `integer_overflow_becomes_real` -> `tests/postscript.rs` `an_integer_one_past_32_bits_reads_as_a_real` -- held otherwise, at 32 bits where upstream overflows at 64
- `hayro-postscript:hayro-postscript/src/number.rs` `real_overflow` -> `tests/postscript.rs` `a_real_beyond_double_precision_is_refused_by_its_offset` -- upstream's inputs, the refusal with its offset
- `hayro-postscript:hayro-postscript/src/number.rs` `radix_twos_complement` -> `tests/postscript.rs` `a_radix_number_of_32_bits_is_their_pattern_and_33_are_refused` -- held otherwise: a radix number is 32 bits read as their pattern (`16#FFFFFFFF` is -1); upstream's 64-bit inputs are refused here
- `hayro-postscript:hayro-postscript/src/number.rs` `radix_overflow` -> `tests/postscript.rs` `a_radix_number_of_32_bits_is_their_pattern_and_33_are_refused` -- held already for the overflow; `8#9` in `runs_that_miss_the_grammar_of_numbers_are_names`
- `hayro-postscript:hayro-postscript/src/number.rs` `invalid` -> `tests/postscript.rs` `runs_that_miss_the_grammar_of_numbers_are_names` -- upstream's inputs, read as executable names
- `hayro-postscript:hayro-postscript/src/procedure.rs` `empty` -> `tests/postscript.rs` `procedures_hold_their_tokens_and_nest` -- upstream's input (`{}`)
- `hayro-postscript:hayro-postscript/src/procedure.rs` `simple` -> `tests/postscript.rs` `procedures_hold_their_tokens_and_nest` -- held already
- `hayro-postscript:hayro-postscript/src/procedure.rs` `nested` -> `tests/postscript.rs` `procedures_hold_their_tokens_and_nest` -- upstream's input
- `hayro-postscript:hayro-postscript/src/procedure.rs` `unbalanced_brackets` -> `tests/postscript.rs` `braces_in_strings_and_comments_do_not_close_a_procedure` -- upstream's inputs
- `hayro-postscript:hayro-postscript/src/procedure.rs` `with_strings` -> `tests/postscript.rs` `braces_in_strings_and_comments_do_not_close_a_procedure` -- upstream's input
- `hayro-postscript:hayro-postscript/src/procedure.rs` `with_comment` -> `tests/postscript.rs` `braces_in_strings_and_comments_do_not_close_a_procedure` -- upstream's input
- `hayro-postscript:hayro-postscript/src/procedure.rs` `unterminated` -> `tests/postscript.rs` `a_procedure_the_input_ends_inside_is_unterminated_at_its_brace` -- upstream's input, the error with its offset
- `hayro-postscript:hayro-postscript/src/procedure.rs` `deeply_nested_unterminated` -> `tests/postscript.rs` `a_million_open_braces_are_refused_at_the_bound` -- upstream's input, refused at the nesting bound
- `hayro-postscript:hayro-postscript/src/lib.rs` `cmap_snippet` -> `tests/postscript.rs` `the_standard_s_to_unicode_cmap_lexes_to_its_tokens` -- held already: a whole `CMap` from `/CIDInit` to `endcmap`; the code space and character mappings in `a_cmap_fragment_lexes_to_its_ranges_and_mappings`
- `hayro-postscript:hayro-postscript/src/lib.rs` `array_tokens` -> `tests/postscript.rs` `the_marks_of_arrays_and_dictionaries_are_executable_names` -- upstream's input, a stray `]` added
- `hayro-postscript:hayro-postscript/src/lib.rs` `procedure_round_trip` -> `tests/postscript.rs` `procedures_hold_their_tokens_and_nest` -- upstream's input, its tokens read again
- `hayro-postscript:hayro-postscript/src/lib.rs` `immediate_name_in_procedure` -> `tests/postscript.rs` `a_name_says_how_it_was_written` -- held already: an immediate name is neither literal nor executable; in a procedure by `a_procedure_s_tokens_give_offsets_in_the_whole_input`
- `hayro-postscript:hayro-postscript/src/lib.rs` `dict_tokens` -> `tests/postscript.rs` `the_marks_of_arrays_and_dictionaries_are_executable_names` -- upstream's input
- `hayro-postscript:hayro-postscript/src/lib.rs` `offset_after_token` -> `tests/postscript.rs` `the_offset_after_each_token_is_its_end` -- upstream's input
- `hayro-postscript:hayro-postscript/src/lib.rs` `set_offset_skips_binary_data` -- not ported: the lexer has no `set_offset`; its callers, the `CMap` reader of `atomos-pdf-font` and the Type 4 functions of the interpreter (roadmap M22.192), read a program from its start to its end and skip no binary data
- `hayro-postscript:hayro-postscript/src/lib.rs` `set_offset_past_end` -- not ported: as the line above
- `hayro-postscript:hayro-postscript/src/lib.rs` `comments_skipped` -> `tests/postscript.rs` `a_comment_runs_to_the_end_of_its_line` -- upstream's input, with delimiters inside the comment
- `hayro-postscript:hayro-postscript/src/lib.rs` `wrong_type_is_error` -- not ported: it asks upstream's `Scanner::parse_name` for a number; this crate's lexer has one reading method, which ends in a token of any kind, the end or an error, and keeps no reading by type
- `hayro-postscript:hayro-postscript/src/string.rs` -> `tests/postscript.rs` -- its 32 tests, upstream's inputs: the literal strings (`literal_empty` to `literal_consecutive_eols`, 21) in `literal_strings_balance_their_parentheses_and_decode_their_escapes`, `an_octal_escape_takes_three_digits_and_ignores_its_overflow` and `ends_of_lines_in_literal_strings_become_line_feeds_or_continue`; the hexadecimal strings (`hex_simple` to `hex_mixed_case`, 6) in `hexadecimal_strings_decode_their_pairs_of_digits`; the base-85 strings (`ascii85_simple` to `ascii85_with_whitespace`, 5) in `ascii_base_85_strings_decode_their_groups`
- `hayro-postscript` documentation examples: 0 -- none in the files followed; the crate documentation (`hayro-postscript/src/lib.rs`) has prose alone
- `hayro-postscript:hayro-postscript/examples/tokenize.rs` -- not ported: the example program prints a file's tokens through `Scanner::parse_token`; the crate's tests lex whole programs (`tests/postscript.rs`), and no program of atomos prints tokens

`hayro-postscript/src/error.rs`, `reader.rs` and the three files of
`src/string/` hold no test at the commit.

### hayro's workspace tests

hayro keeps its integration tests and the regression inputs of its
crates in its workspace's `tests/`, outside the crates. Every PDF file
there is read by the syntax before anything else; the lines below give
each file and test that reaches this crate's code, and its fate. The
`.jb2` and `.jp2` files of `tests/pdfs/load/` are handed to hayro-jbig2
and hayro-jpeg2000 alone and reach no file this crate follows; the
records of `atomos-jbig2` and `atomos-jpeg2000` account for them.
`tests/tests/load.rs`'s file-driven tests, `load::<stem>`, one a file of
`tests/pdfs/load/`, open the file and draw each page; they are the
lines of the files below.

- `hayro-syntax:tests/tests/load.rs` `metadata_in_object_stream` -- not ported: it decrypts an encrypted file (roadmap M22.189) and reads its Info dictionary, which the crate does not take (`## Not taken`: `hayro-syntax:hayro-syntax/src/metadata.rs`)
- `hayro-syntax:tests/tests/load.rs` `concurrent_object_stream_resolution` -> `tests/concurrency.rs` `eight_threads_that_meet_wrong_entries_read_as_one_thread_does` -- held already: eight threads that decode the same object streams at once, each object held to one thread's reading rather than to its `/V`
- `hayro-syntax:tests/tests/load.rs` `concurrent_xref_repair_does_not_panic` -> `tests/concurrency.rs` `eight_threads_read_a_repaired_document_as_one_thread_does` -- held already: eight threads on a document the repair rebuilt
- `hayro-syntax:tests/tests/load.rs` `concurrent_xref_repair_retries_original_entries` -> `tests/concurrency.rs` `eight_threads_that_meet_wrong_entries_read_as_one_thread_does` -- held already: threads that meet wrong entries at once, the entries their headers prove answering after the repair (`tests/repair.rs` `an_entry_its_header_proves_answers_before_and_after_a_repair`)
- `hayro-syntax:tests/tests/load.rs` `jbig2_globals_chain` -- not ported: a chain of 100,000 streams each naming the next as its `/JBIG2Globals` is decoded by the JBIG2 filter, `hayro-syntax/src/filter/jbig2.rs`, which `atomos-pdf-image` follows and accounts for
- `hayro-syntax:tests/tests/load.rs` `encrypted_unknown_cfm` -> `tests/documents.rs` `an_encrypted_document_is_refused_by_its_handler` -- held otherwise: every encrypted document is refused by its handler, before its crypt filters are read, until roadmap M22.189
- `hayro-syntax:tests/tests/load.rs` `encrypted_no_metadata_encryption` -- not ported: it decrypts a file's streams, roadmap M22.189's
- `hayro-syntax:tests/tests/render.rs` -- not ported: it draws the files its manifests name and compares each with its reference picture, the interpreter's (roadmap M22.192) and the consensus gate's (M22.194); this crate reads the same files whole through the parse-level gate (lines of the manifests below)
- `hayro-syntax:tests/tests/text.rs` -- not ported: it extracts the text of `tests/pdfs/text/`'s files, roadmap M22.195's (`atomos-pdf-text`)
- `hayro-syntax:tests/tests/fonts.rs` -- not ported: the fonts the drawing tests substitute, roadmap M22.190's
- `hayro-syntax:tests/tests/write.rs` -- not ported: it writes pages and objects with hayro-write, the one PDF writer's (roadmap M22.200)
- `hayro-syntax:tests/tests/main.rs` -- not ported: the harness's entry, which gathers the tests above; libtest runs this crate's
- `hayro-syntax:tests/tests/harness/` -- not ported: the harness's runner, references, snapshots and report, for the drawing tests above
- `hayro-syntax:tests/manifest_custom.json` -> `tests/corpus.rs` -- hayro's own files (`tests/pdfs/custom/`), pinned by `atomos-pdf-lab` as its source `hayro-custom` at the commit (387 files in `crates/atomos-pdf-lab/data/corpus.tsv`) and read whole by the parse-level gate (roadmap M22.193); their drawings are M22.194's
- `hayro-syntax:tests/manifest_pdfjs.json` -> `tests/corpus.rs` -- the pdf.js files hayro's tests name, pinned as the lab's source `hayro-pdfjs` (9 files in `corpus.tsv`, the others of pdf.js's suite under the lab's own pdf.js sources) and read whole by the parse-level gate
- `hayro-syntax:tests/manifest_pdfbox.json` -> `tests/corpus.rs` -- the PDFBox files hayro's tests name, pinned as the lab's source `hayro-pdfbox` (438 files) and read whole by the parse-level gate
- `hayro-syntax:tests/manifest_pdfium.json` -> `tests/corpus.rs` -- the PDFium files hayro's tests name, pinned as the lab's source `hayro-pdfium` (120 files) and read whole by the parse-level gate
- `hayro-syntax:tests/manifest_corpus.json` -> `tests/corpus.rs` -- the crawled files hayro's tests name, pinned as the lab's source `hayro-corpus` (41 files) and read whole by the parse-level gate
- `hayro-syntax:tests/pdfs/other/` -> `tests/documents.rs` -- `version_header.pdf` and `version_catalog.pdf`, the inputs of `pdf.rs`'s version tests (lines above), whose case `the_version_is_the_later_of_header_and_catalogue` holds on files of its own; `issue188.pdf` is the writer's test's (`write.rs`, M22.200)
- `hayro-syntax:tests/pdfs/text/` -- not ported: the inputs of `text.rs`, roadmap M22.195's
- `hayro-syntax:tests/pdfs/load/issue83.pdf` -> `tests/fixtures/repair/issue83.pdf` -- carried unchanged: a file of a real producer that upstream loads and draws; here read from eight threads at once against one thread alone (`tests/concurrency.rs`, REQ-PDF-207) and the page whose content upstream lost to its repair read after the others (`tests/repair.rs` `upstreams_issue_83_reads_its_second_page_after_the_first_and_third`, `hayro-syntax` issue 1746)
- `hayro-syntax:tests/pdfs/load/concurrent_object_streams.pdf` -> `tests/concurrency.rs` -- held already: the input of `concurrent_object_stream_resolution` (line above); the crate's writer makes its own object streams
- `hayro-syntax:tests/pdfs/load/concurrent_xref_repair.pdf` -> `tests/concurrency.rs` -- held already: the input of the two repair tests of `load.rs` (lines above)
- `hayro-syntax:tests/pdfs/load/deeply_nested_page_tree.pdf` -> `tests/documents.rs` -- held already by `a_page_tree_deeper_than_its_limit_is_cut_and_said`
- `hayro-syntax:tests/pdfs/load/page_tree_cycle.pdf` -> `tests/documents.rs` -- held already by `a_page_tree_that_revisits_a_node_is_walked_once`
- `hayro-syntax:tests/pdfs/load/page_tree_cycle_with_siblings.pdf` -> `tests/documents.rs` -- held already by `a_page_tree_that_revisits_a_node_is_walked_once`; its tree lies in a compressed object stream
- `hayro-syntax:tests/pdfs/load/nested_object_streams.pdf` -> `tests/object_streams.rs` -- held already by `a_chain_of_object_streams_deeper_than_its_bound_is_cut`
- `hayro-syntax:tests/pdfs/load/object_stream_lookups.pdf` -> `tests/object_streams.rs` -- held already by `every_member_of_a_large_object_stream_is_read_in_linear_time` (an object stream of 50,000 members)
- `hayro-syntax:tests/pdfs/load/xref_stream_zero_width_entries.pdf` -> `tests/object_streams.rs` -- held already by `a_stream_whose_offset_field_cannot_hold_an_offset_is_no_section` (a cross-reference stream whose offset field has width 0)
- `hayro-syntax:tests/pdfs/load/issue55.pdf` -> `tests/documents.rs` -- held already by `bytes_that_hold_no_document_are_refused`: the file is empty
- `hayro-syntax:tests/pdfs/load/dict_keys_with_colliding_hashes.pdf` -- not ported: its keys collide under upstream's FxHash; this crate searches a large dictionary's keys sorted (`tests/objects.rs` `the_first_of_duplicate_keys_is_read_at_any_size`) and keys its cross-reference tables by the standard library's SipHash, so no file can choose collisions
- `hayro-syntax:tests/pdfs/load/encrypted_oob_length.pdf` -- not ported: an encryption dictionary whose key length is out of range; this crate refuses the document by its handler before the length is read (`tests/documents.rs` `an_encrypted_document_is_refused_by_its_handler`), until roadmap M22.189
- `hayro-syntax:tests/pdfs/load/object_stream_cycle.pdf` -- not ported: a colour space in an object stream that refers to itself, the interpreter's (roadmap M22.192); the syntax's part, a reference cycle resolved one level at a time, is held by `tests/objects.rs` `an_array_that_refers_to_itself_resolves_one_level_at_a_time`
- `hayro-syntax:tests/pdfs/load/issue50.pdf` -- not ported: the file, a stack overflow upstream met, is not carried and no test of this crate reads it; the class -- depth a file decides -- is bounded here by the nesting bound (`tests/objects.rs` `arrays_and_dictionaries_nest_up_to_sixty_four_levels`), the page tree's limit and the walk of sections without recursion
- `hayro-syntax:tests/pdfs/load/issue152.pdf` -- not ported: the file, LZW codes that read past upstream's table, is not carried; the class is held by `tests/filters.rs` `a_code_past_the_table_breaks_the_data_after_the_codes_before`
- `hayro-syntax:tests/pdfs/load/issue178.pdf` -- not ported: as the line above
- `hayro-syntax:tests/pdfs/load/issue388.pdf` -- not ported: as the line above
- `hayro-syntax:tests/pdfs/load/issue182.pdf` -- not ported: the file, a string whose escape overflowed upstream's integer, is not carried; the overflow of an octal escape is held by `tests/objects.rs` `octal_escapes_read_one_to_three_digits`
- `hayro-syntax:tests/pdfs/load/issue273_180b.pdf` -- not ported: the file, an object stream that holds the trailer's root and ran upstream out of memory, is not carried and no test of this crate reads it; every allocation here is the document's budget's (`tests/budget.rs`)
- `hayro-syntax:tests/pdfs/load/issue391.pdf` -- not ported: the file, whose cross-reference data overflowed a multiplication of upstream's, is not carried and no test of this crate reads it; every size read from a file is checked arithmetic here; its JBIG2 and JPX images are `atomos-pdf-image`'s
- `hayro-syntax:tests/pdfs/load/issue675.pdf` -- not ported: the file, `ASCIIHexDecode` data that read past upstream's buffer, is not carried; the filter's every form of data is held by `tests/filters.rs` `hexadecimal_digits_decode_to_their_bytes_up_to_the_end_marker`
- `hayro-syntax:tests/pdfs/load/inline_images_ascii85_without_end_marker.pdf` -- not ported: the file is not carried; the end of an inline image whose data holds no marker of its own is found by `content`'s rule for `EI`, which `tests/content.rs` `an_ei_inside_the_data_is_not_its_end` holds class by class, and the image's dictionary by `tests/objects.rs` `an_inline_image_dictionary_ends_at_its_id_operator`
- `hayro-syntax:tests/pdfs/load/inline_images_followed_by_comments.pdf` -- not ported: as the line above
- `hayro-syntax:tests/pdfs/load/inline_images_without_valid_end.pdf` -- not ported: as the line above
- `hayro-syntax:tests/pdfs/load/issue52.pdf` -- not ported: upstream's panic was in its `CCITTFaxDecode` filter; the image is `atomos-pdf-image`'s and `atomos-ccitt`'s, whose records account for it (roadmap M22.402)
- `hayro-syntax:tests/pdfs/load/issue156.pdf` -- not ported: as the line above, a `CCITTFaxDecode` image
- `hayro-syntax:tests/pdfs/load/issue676.pdf` -- not ported: as the line above, a `CCITTFaxDecode` image
- `hayro-syntax:tests/pdfs/load/issue677.pdf` -- not ported: as the line above, an inline `CCITTFaxDecode` image
- `hayro-syntax:tests/pdfs/load/issue678.pdf` -- not ported: as the line above, a `CCITTFaxDecode` image
- `hayro-syntax:tests/pdfs/load/issue679.pdf` -- not ported: as the line above, a `CCITTFaxDecode` image
- `hayro-syntax:tests/pdfs/load/issue681.pdf` -- not ported: as the line above, a `CCITTFaxDecode` image
- `hayro-syntax:tests/pdfs/load/issue683.pdf` -- not ported: as the line above, a `CCITTFaxDecode` image
- `hayro-syntax:tests/pdfs/load/issue202.pdf` -- not ported: upstream's panic was in its `JBIG2Decode` filter; the image is `atomos-pdf-image`'s and `atomos-jbig2`'s, whose records account for it (roadmap M22.402)
- `hayro-syntax:tests/pdfs/load/issue1321.pdf` -- not ported: as the line above, a `JBIG2Decode` image
- `hayro-syntax:tests/pdfs/load/issue472.pdf` -- not ported: upstream's panic was in its JPEG 2000 decoding; the image is `atomos-pdf-image`'s and `atomos-jpeg2000`'s, whose records account for it (roadmap M22.402)
- `hayro-syntax:tests/pdfs/load/issue506.pdf` -- not ported: as the line above, a `JPXDecode` image
- `hayro-syntax:tests/pdfs/load/issue507.pdf` -- not ported: as the line above, a `JPXDecode` image
- `hayro-syntax:tests/pdfs/load/issue513.pdf` -- not ported: as the line above, a `JPXDecode` image
- `hayro-syntax:tests/pdfs/load/issue514.pdf` -- not ported: as the line above, a `JPXDecode` image
- `hayro-syntax:tests/pdfs/load/issue515.pdf` -- not ported: as the line above, a `JPXDecode` image, upstream's panic in its `filter/jpx.rs`
- `hayro-syntax:tests/pdfs/load/issue520.pdf` -- not ported: as the line above, a `JPXDecode` image, upstream's panic in its `filter/jpx.rs`
- `hayro-syntax:tests/pdfs/load/issue563.pdf` -- not ported: as the line above, a `JPXDecode` image
- `hayro-syntax:tests/pdfs/load/issue564.pdf` -- not ported: as the line above, a `JPXDecode` image
- `hayro-syntax:tests/pdfs/load/issue577.pdf` -- not ported: as the line above, a `JPXDecode` image
- `hayro-syntax:tests/pdfs/load/issue578.pdf` -- not ported: as the line above, a `JPXDecode` image
- `hayro-syntax:tests/pdfs/load/issue579.pdf` -- not ported: as the line above, a `JPXDecode` image
- `hayro-syntax:tests/pdfs/load/issue585.pdf` -- not ported: as the line above, a `JPXDecode` image
- `hayro-syntax:tests/pdfs/load/issue645.pdf` -- not ported: as the line above, a `JPXDecode` image
- `hayro-syntax:tests/pdfs/load/issue684.pdf` -- not ported: as the line above, a `JPXDecode` image
- `hayro-syntax:tests/pdfs/load/issue705.pdf` -- not ported: as the line above, a `JPXDecode` image
- `hayro-syntax:tests/pdfs/load/issue154.pdf` -- not ported: no test of this crate reads it; at the commit the file holds no JPEG stream (its page draws forms, a shading of a Type 4 function and two images the file does not hold, in a damaged object stream), so drawing it is the interpreter's (roadmap M22.192)
- `hayro-syntax:tests/pdfs/load/issue256.pdf` -- not ported: an inline `DCTDecode` image; the image is `atomos-jpeg`'s, whose record accounts for it
- `hayro-syntax:tests/pdfs/load/issue389.pdf` -- not ported: as the line above, a `DCTDecode` image
- `hayro-syntax:tests/pdfs/load/issue357.pdf` -- not ported: a `DCTDecode` image whose decoded size did not match the size upstream drew; the image is `atomos-pdf-image`'s and `atomos-jpeg`'s, whose records account for it
- `hayro-syntax:tests/pdfs/load/cid_width_range_of_all_cids.pdf` -- not ported: a font's widths, roadmap M22.190's (`atomos-pdf-font`)
- `hayro-syntax:tests/pdfs/load/issue61.pdf` -- not ported: upstream's panic was in its fonts; roadmap M22.190's
- `hayro-syntax:tests/pdfs/load/issue157.pdf` -- not ported: as the line above
- `hayro-syntax:tests/pdfs/load/issue207.pdf` -- not ported: as the line above
- `hayro-syntax:tests/pdfs/load/issue236.pdf` -- not ported: as the line above
- `hayro-syntax:tests/pdfs/load/issue538.pdf` -- not ported: as the line above
- `hayro-syntax:tests/pdfs/load/issue680.pdf` -- not ported: as the line above
- `hayro-syntax:tests/pdfs/load/issue682.pdf` -- not ported: as the line above
- `hayro-syntax:tests/pdfs/load/issue1051.pdf` -- not ported: as the line above
- `hayro-syntax:tests/pdfs/load/issue204.pdf` -- not ported: upstream's panic was in a Type 0 function, which the interpreter evaluates (roadmap M22.192)
- `hayro-syntax:tests/pdfs/load/issue222.pdf` -- not ported: as the line above, a Type 0 function
- `hayro-syntax:tests/pdfs/load/issue234.pdf` -- not ported: as the line above, a Type 4 function, whose body this crate's lexer reads and the interpreter evaluates
- `hayro-syntax:tests/pdfs/load/issue54.pdf` -- not ported: upstream's panic was in its drawing, the interpreter's and the display list's (roadmap M22.192, M22.191)
- `hayro-syntax:tests/pdfs/load/issue56.pdf` -- not ported: as the line above
- `hayro-syntax:tests/pdfs/load/issue62.pdf` -- not ported: as the line above
- `hayro-syntax:tests/pdfs/load/issue63.pdf` -- not ported: as the line above
- `hayro-syntax:tests/pdfs/load/issue67.pdf` -- not ported: as the line above
- `hayro-syntax:tests/pdfs/load/issue68.pdf` -- not ported: as the line above
- `hayro-syntax:tests/pdfs/load/issue153.pdf` -- not ported: as the line above
- `hayro-syntax:tests/pdfs/load/issue180.pdf` -- not ported: as the line above
- `hayro-syntax:tests/pdfs/load/issue203.pdf` -- not ported: as the line above
- `hayro-syntax:tests/pdfs/load/issue205.pdf` -- not ported: as the line above (colour management)
- `hayro-syntax:tests/pdfs/load/issue206.pdf` -- not ported: as the line above
- `hayro-syntax:tests/pdfs/load/issue208.pdf` -- not ported: as the line above
- `hayro-syntax:tests/pdfs/load/issue223.pdf` -- not ported: as the line above
- `hayro-syntax:tests/pdfs/load/issue224.pdf` -- not ported: as the line above
- `hayro-syntax:tests/pdfs/load/issue235.pdf` -- not ported: as the line above (colour management)
- `hayro-syntax:tests/pdfs/load/issue323.pdf` -- not ported: as the line above
- `hayro-syntax:tests/pdfs/load/issue324.pdf` -- not ported: as the line above
- `hayro-syntax:tests/pdfs/load/issue325.pdf` -- not ported: as the line above
- `hayro-syntax:tests/pdfs/load/issue351.pdf` -- not ported: as the line above
- `hayro-syntax:tests/pdfs/load/issue352.pdf` -- not ported: as the line above
- `hayro-syntax:tests/pdfs/load/issue355.pdf` -- not ported: as the line above (colour management)
- `hayro-syntax:tests/pdfs/load/issue356.pdf` -- not ported: as the line above
- `hayro-syntax:tests/pdfs/load/issue372.pdf` -- not ported: as the line above
- `hayro-syntax:tests/pdfs/load/issue390.pdf` -- not ported: as the line above (colour management)
- `hayro-syntax:tests/pdfs/load/issue409.pdf` -- not ported: as the line above
- `hayro-syntax:tests/pdfs/load/issue716.pdf` -- not ported: as the line above
- `hayro-syntax:tests/pdfs/load/issue1392.pdf` -- not ported: as the line above (the graphics state stack)
- `hayro-syntax:tests/pdfs/load/deep_tiling_pattern_chain.pdf` -- not ported: the depth of tiling patterns, the interpreter's (roadmap M22.192)
- `hayro-syntax:tests/pdfs/load/deep_type3_font_chain.pdf` -- not ported: the depth of Type 3 glyphs, the interpreter's (roadmap M22.192)
- `hayro-syntax:tests/pdfs/load/device_n_tint_one_output.pdf` -- not ported: a `DeviceN` tint transform, the interpreter's (roadmap M22.192)
- `hayro-syntax:tests/pdfs/load/separation_tint_one_output.pdf` -- not ported: a `Separation` tint transform, the interpreter's (roadmap M22.192)
- `hayro-syntax:tests/pdfs/load/separation_tint_varying_outputs.pdf` -- not ported: as the line above
- `hayro-syntax:tests/pdfs/load/shading_pattern_color_space.pdf` -- not ported: a shading pattern's colour space, the interpreter's (roadmap M22.192)
- `hayro-syntax:tests/pdfs/load/xobject_cycle_two_forms.pdf` -- not ported: two form XObjects that draw each other, the interpreter's (roadmap M22.192)
- `hayro-syntax:tests/pdfs/load/self_invoking_streams.pdf` -- not ported: content streams that invoke themselves, the interpreter's (roadmap M22.192)

### Upstream's later tests

Upstream's integration tests of hayro-syntax on its main branch at
`d59db69` (its `hayro-syntax/tests/`), written after the commit
followed from the inputs of `tests/pdfs/load/` and `pdf.rs` above; not
at the commit, so beside the lines rather than among them, listed so
that a later follow of upstream finds them placed.

| Upstream test (`hayro-syntax/tests/`) | Test of this crate | Remark |
| --- | --- | --- |
| `objects.rs` `reference_to_itself` | `tests/objects.rs` `an_array_that_refers_to_itself_resolves_one_level_at_a_time` | ported |
| `objects.rs` `offset_before_object_header` | `tests/cross_reference.rs` `an_entry_at_the_white_space_before_its_object_reads_that_object` | ported |
| `objects.rs` `object_stream_with_many_objects` | `tests/object_streams.rs` `every_member_of_a_large_object_stream_is_read_in_linear_time` | ported |
| `objects.rs` `object_stream_with_entry_in_itself` | `tests/object_streams.rs` `an_object_stream_whose_dictionary_names_its_own_member_is_stopped_and_said` | ported, its first case |
| `objects.rs` `nested_object_streams` | `tests/object_streams.rs` `a_chain_of_object_streams_as_deep_as_its_bound_is_read_whole` and `a_chain_of_object_streams_deeper_than_its_bound_is_cut` | held already, not ported |
| `page_tree.rs` `cycle` | `tests/documents.rs` `a_page_tree_that_revisits_a_node_is_walked_once` | held already |
| `page_tree.rs` `cycle_through_direct_nodes` | `tests/documents.rs` `inline_nodes_whose_kids_return_to_each_other_are_walked_once` | ported |
| `page_tree.rs` `direct_nodes_with_shared_kids` | `tests/documents.rs` `inline_nodes_that_share_their_kids_are_walked_once` | ported |
| `page_tree.rs` `deeply_nested` | `tests/documents.rs` `a_page_tree_deeper_than_its_limit_is_cut_and_said` | held already (64 and 65 levels; 100,000 is the same class beyond the bound) |
| `page_tree.rs` `content` | `tests/documents.rs` `a_page_inherits_what_it_does_not_say_itself` and `every_rotation_is_read_in_quarter_turns` | held already (no content, one stream, an array of two); the concatenation upstream compares is the interpreter's, which reads `Page::contents` in order |
| `load.rs` `empty_file` | `tests/documents.rs` `bytes_that_hold_no_document_are_refused` | held already |
| `load.rs` `version_in_header`, `version_in_catalog` | `tests/documents.rs` `the_version_is_the_later_of_header_and_catalogue` | held already |
| `concurrency.rs` `object_streams`, `xref_repair` | `tests/concurrency.rs` `eight_threads_read_a_repaired_document_as_one_thread_does` and `eight_threads_that_meet_wrong_entries_read_as_one_thread_does` | ported, each object held to one thread's reading |

### Fixtures that are no upstream's

`tests/fixtures/repair/mutant-000262.pdf` and `mutant-003606.pdf` are
no upstream's: inputs AFL wrote from this crate's own seeds of the fuzz
target `read_pdf_cross_reference`, which upstream opened and this crate
refused (`tests/repair.rs`
`the_mutants_that_lost_their_catalogue_open_with_it`).

### Counts

hayro-syntax's followed files hold 220 tests at the commit (bit_reader.rs
12, xref.rs 16, pdf.rs 9, page.rs 2, reader.rs 1, util.rs 1; in
`object/` array.rs 21, date.rs 16, dict.rs 14, mod.rs 14, name.rs 21,
null.rs 3, number.rs 31, ref.rs 7, stream.rs 5, string.rs 28; in
`filter/` ascii_hex.rs 4, run_length.rs 2, lzw_flate.rs 3; in `content/`
ops.rs 10): 89 ported with upstream's input or case, 111 held already by
a test of this crate's own, 11 held otherwise (this crate answers
differently) and 9 not ported. The files of the unit not taken,
`crypto/`, hold 13, none ported. hayro-postscript's hold 93 (token.rs 20,
string.rs 32, procedure.rs 8, number.rs 9, name.rs 14, lib.rs 10): 70
ported with upstream's input, 16 held already, 3 held otherwise and 4
not ported. The documentation examples: hayro-syntax 1, not ported;
hayro-postscript none. The workspace's `load.rs` holds 7 tests beside
its tests of one file each: 3 held already, 1 held otherwise, 3 not
ported; its other test files and harness are not ported (the drawing,
text, fonts and writer are other rows'); its five manifests' files are
read whole by the parse-level gate. Of `tests/pdfs/load/`'s 101 PDF
files, 1 is carried, 9 are held already and 91 not ported: 29 the image
codecs' (CCITT 8, JBIG2 2, JPEG 2000 16, JPEG 3), 9 the fonts', 38 the
interpreter's (functions, drawing and colour), and 15 whose class is
this crate's and held by its own tests or answered otherwise, the file
itself not carried.

## Names

The items of hayro-syntax and hayro-postscript whose names this crate
changed, by the code base's naming rules (whole words, no abbreviations),
each beside the item that follows it. Items upstream has and this crate
does not keep, and items of this crate with no counterpart upstream, have
no line.

### hayro-syntax

- `hayro-syntax:hayro-syntax/src/pdf.rs` `Pdf` -> `src/document.rs` `Document`
- `hayro-syntax:hayro-syntax/src/pdf.rs` `Pdf::new` -> `src/document.rs` `Document::read` -- given the document's context
- `hayro-syntax:hayro-syntax/src/pdf.rs` `Pdf::xref` -> `src/document.rs` `Document::cross_reference`
- `hayro-syntax:hayro-syntax/src/pdf.rs` `PdfVersion` -> `src/document.rs` `Version`
- `hayro-syntax:hayro-syntax/src/pdf.rs` `PdfVersion::from_bytes` -> `src/document.rs` `Version::read` -- public, refusing with `UnknownVersion`
- `hayro-syntax:hayro-syntax/src/xref.rs` `XRef` -> `src/cross_reference/mod.rs` `CrossReference`
- `hayro-syntax:hayro-syntax/src/xref.rs` `XRef::root_id` -> `src/cross_reference/mod.rs` `CrossReference::catalogue`
- `hayro-syntax:hayro-syntax/src/xref.rs` `XRef::root` -> `src/cross_reference/mod.rs` `CrossReference::catalogue_dictionary`
- `hayro-syntax:hayro-syntax/src/xref.rs` `EntryType` -> `src/cross_reference/mod.rs` `Entry` -- public here
- `hayro-syntax:hayro-syntax/src/xref.rs` `EntryType::Normal` -> `src/cross_reference/mod.rs` `Entry::Uncompressed`
- `hayro-syntax:hayro-syntax/src/xref.rs` `EntryType::ObjStream` -> `src/cross_reference/mod.rs` `Entry::Compressed` -- its two numbers named fields, `stream` and `member`
- `hayro-syntax:hayro-syntax/src/xref.rs` `XREF_ENTRY_LEN` -> `src/cross_reference/section.rs` `ENTRY_LENGTH`
- `hayro-syntax:hayro-syntax/src/reader.rs` `Reader` -> `src/reader.rs` `SyntaxReader`
- `hayro-syntax:hayro-syntax/src/reader.rs` `Reader::read_eol` -> `src/reader.rs` `SyntaxReader::read_end_of_line`
- `hayro-syntax:hayro-syntax/src/trivia.rs` `is_eol_character` -> `src/trivia.rs` `is_end_of_line_character`
- `hayro-syntax:hayro-syntax/src/data.rs` `PdfData` -> `src/data.rs` `Bytes`
- `hayro-syntax:hayro-syntax/src/util.rs` `find_needle` -> `src/scan.rs` `first_occurrence` -- `memchr`'s search alone, never the hand-written one
- `hayro-syntax:hayro-syntax/src/util.rs` `findr_needle` -> `src/scan.rs` `last_occurrence` -- `memchr`'s search alone, never the hand-written one
- `hayro-syntax:hayro-syntax/src/page.rs` `CachedPages` -> `src/page.rs` `PageIndex` -- a page index resolved per call in place of the self-referential cache
- `hayro-syntax:hayro-syntax/src/page.rs` `Page::raw` -> `src/page.rs` `Page::dictionary`
- `hayro-syntax:hayro-syntax/src/page.rs` `Rotation::Horizontal` -> `src/page.rs` `Rotation::Quarter`
- `hayro-syntax:hayro-syntax/src/page.rs` `Rotation::Flipped` -> `src/page.rs` `Rotation::Half`
- `hayro-syntax:hayro-syntax/src/page.rs` `Rotation::FlippedHorizontal` -> `src/page.rs` `Rotation::ThreeQuarters`
- `hayro-syntax:hayro-syntax/src/object/mod.rs` `dict` -> `src/object/mod.rs` `dictionary` -- the module
- `hayro-syntax:hayro-syntax/src/object/mod.rs` `Object::Dict` -> `src/object/mod.rs` `Object::Dictionary`
- `hayro-syntax:hayro-syntax/src/object/mod.rs` `ObjectIdentifier::obj_number` -> `src/object/mod.rs` `ObjectIdentifier::number`
- `hayro-syntax:hayro-syntax/src/object/mod.rs` `ObjectIdentifier::gen_number` -> `src/object/mod.rs` `ObjectIdentifier::generation`
- `hayro-syntax:hayro-syntax/src/object/mod.rs` `dict_or_stream` -> `src/object/mod.rs` `dictionary_or_stream`
- `hayro-syntax:hayro-syntax/src/object/array.rs` `Array::raw_iter` -> `src/object/array.rs` `Array::items`
- `hayro-syntax:hayro-syntax/src/object/array.rs` `ArrayIter` -> `src/object/array.rs` `Items`
- `hayro-syntax:hayro-syntax/src/object/date.rs` `DateTime::from_bytes` -> `src/object/date.rs` `DateTime::read` -- public, refusing a field out of its range
- `hayro-syntax:hayro-syntax/src/object/dict.rs` `Dict` -> `src/object/dictionary.rs` `Dictionary`
- `hayro-syntax:hayro-syntax/src/object/dict.rs` `Dict::get_ref` -> `src/object/dictionary.rs` `Dictionary::reference`
- `hayro-syntax:hayro-syntax/src/object/dict.rs` `Dict::get_raw` -> `src/object/dictionary.rs` `Dictionary::value`
- `hayro-syntax:hayro-syntax/src/object/dict.rs` `Dict::obj_id` -> `src/object/dictionary.rs` `Dictionary::object_identifier`
- `hayro-syntax:hayro-syntax/src/object/number.rs` `InternalNumber` -> `src/object/number.rs` `Value` -- private here
- `hayro-syntax:hayro-syntax/src/object/rect.rs` `Rect` -> `src/object/rectangle.rs` `Rectangle`
- `hayro-syntax:hayro-syntax/src/object/ref.rs` `ObjRef::read` -> `src/object/reference.rs` `ObjectIdentifier::read_reference` -- `ObjRef` and `ObjectIdentifier` are one type here, `ObjectIdentifier`
- `hayro-syntax:hayro-syntax/src/object/ref.rs` `MaybeRef` -> `src/object/reference.rs` `MaybeReference`
- `hayro-syntax:hayro-syntax/src/object/ref.rs` `MaybeRef::Ref` -> `src/object/reference.rs` `MaybeReference::Indirect`
- `hayro-syntax:hayro-syntax/src/object/ref.rs` `MaybeRef::NotRef` -> `src/object/reference.rs` `MaybeReference::Direct`
- `hayro-syntax:hayro-syntax/src/object/ref.rs` `MaybeRef::as_obj_ref` -> `src/object/reference.rs` `MaybeReference::reference`
- `hayro-syntax:hayro-syntax/src/object/stream.rs` `Stream::dict` -> `src/object/stream.rs` `Stream::dictionary`
- `hayro-syntax:hayro-syntax/src/object/stream.rs` `Stream::obj_id` -> `src/object/stream.rs` `Stream::object_identifier` -- none for a direct stream, where upstream gives object 0
- `hayro-syntax:hayro-syntax/src/object/stream.rs` `Stream::decoded` -> `src/object/stream.rs` `Stream::decode` -- given the context and the codec of images, its result the budgeted `Decoded`
- `hayro-syntax:hayro-syntax/src/object/origin.rs` `Origin::id` -> `src/object/origin.rs` `Origin::identifier`
- `hayro-syntax:hayro-syntax/src/object/origin.rs` `Origin::has_refs` -> `src/object/origin.rs` `Origin::has_references`
- `hayro-syntax:hayro-syntax/src/filter/mod.rs` `Filter::AsciiHexDecode` -> `src/filter/mod.rs` `Filter::AsciiHex`
- `hayro-syntax:hayro-syntax/src/filter/mod.rs` `Filter::Ascii85Decode` -> `src/filter/mod.rs` `Filter::Ascii85`
- `hayro-syntax:hayro-syntax/src/filter/mod.rs` `Filter::LzwDecode` -> `src/filter/mod.rs` `Filter::Lzw`
- `hayro-syntax:hayro-syntax/src/filter/mod.rs` `Filter::FlateDecode` -> `src/filter/mod.rs` `Filter::Flate`
- `hayro-syntax:hayro-syntax/src/filter/mod.rs` `Filter::BrotliDecode` -> `src/filter/mod.rs` `Filter::Brotli`
- `hayro-syntax:hayro-syntax/src/filter/mod.rs` `Filter::RunLengthDecode` -> `src/filter/mod.rs` `Filter::RunLength`
- `hayro-syntax:hayro-syntax/src/filter/mod.rs` `Filter::CcittFaxDecode` -> `src/filter/mod.rs` `ImageFilter::CcittFax` -- the image filters one variant, `Filter::Image`, handed to the codec
- `hayro-syntax:hayro-syntax/src/filter/mod.rs` `Filter::Jbig2Decode` -> `src/filter/mod.rs` `ImageFilter::Jbig2`
- `hayro-syntax:hayro-syntax/src/filter/mod.rs` `Filter::DctDecode` -> `src/filter/mod.rs` `ImageFilter::Dct`
- `hayro-syntax:hayro-syntax/src/filter/mod.rs` `Filter::JpxDecode` -> `src/filter/mod.rs` `ImageFilter::Jpx`
- `hayro-syntax:hayro-syntax/src/content/mod.rs` `UntypedIter` -> `src/content/mod.rs` `Operations` -- given the document's context, its stop said
- `hayro-syntax:hayro-syntax/src/content/mod.rs` `Instruction` -> `src/content/mod.rs` `Operation` -- with the bytes it was read from
- `hayro-syntax:hayro-syntax/src/content/ops_generated.rs` `TypedInstruction` -> `src/content/operator.rs` `Operator` -- the operator alone, its operands kept on the operation

### hayro-postscript

- `hayro-postscript:hayro-postscript/src/lib.rs` `Scanner` -> `src/postscript/lexer.rs` `Lexer`
- `hayro-postscript:hayro-postscript/src/lib.rs` `Scanner::parse_token` -> `src/postscript/lexer.rs` `Lexer::read` -- the one reading method, `None` at the end
- `hayro-postscript:hayro-postscript/src/reader.rs` `Reader` -> `src/postscript/reader.rs` `ProgramReader`
- `hayro-postscript:hayro-postscript/src/reader.rs` `Reader::new` -> `src/postscript/reader.rs` `ProgramReader::at` -- at an offset
- `hayro-postscript:hayro-postscript/src/reader.rs` `Reader::peek_byte` -> `src/postscript/reader.rs` `ProgramReader::peek`
- `hayro-postscript:hayro-postscript/src/reader.rs` `Reader::read_byte` -> `src/postscript/reader.rs` `ProgramReader::next_byte`
- `hayro-postscript:hayro-postscript/src/reader.rs` `Reader::forward_while` -> `src/postscript/reader.rs` `ProgramReader::skip_while`
- `hayro-postscript:hayro-postscript/src/reader.rs` `Reader::range` -> `src/postscript/reader.rs` `ProgramReader::between` -- empty rather than none outside the bytes
- `hayro-postscript:hayro-postscript/src/reader.rs` `is_whitespace` -> `src/postscript/reader.rs` `is_white_space`
- `hayro-postscript:hayro-postscript/src/reader.rs` `is_eol` -> `src/postscript/reader.rs` `is_end_of_line`
- `hayro-postscript:hayro-postscript/src/token.rs` `read` -> `src/postscript/token.rs` `read_lexeme` -- a lexeme, the braces of a procedure among them
- `hayro-postscript:hayro-postscript/src/name.rs` `parse_slashed` -> `src/postscript/name.rs` `read_slashed`
- `hayro-postscript:hayro-postscript/src/name.rs` `parse_executable` -> `src/postscript/name.rs` `read_regular` -- the run may be empty
- `hayro-postscript:hayro-postscript/src/number.rs` `parse` -> `src/postscript/number.rs` `read`
- `hayro-postscript:hayro-postscript/src/procedure.rs` `parse` -> `src/postscript/procedure.rs` `read`
- `hayro-postscript:hayro-postscript/src/string.rs` `parse` -> `src/postscript/string/mod.rs` `read_literal` -- for a literal string
- `hayro-postscript:hayro-postscript/src/string.rs` `parse` -> `src/postscript/string/mod.rs` `read_angled` -- for a hexadecimal or ASCII base-85 string
- `hayro-postscript:hayro-postscript/src/string/literal.rs` `decode_into` -> `src/postscript/string/literal.rs` `decode`
- `hayro-postscript:hayro-postscript/src/string/ascii_hex.rs` `decode_into` -> `src/postscript/string/ascii_hex.rs` `decode`
- `hayro-postscript:hayro-postscript/src/string/ascii_hex.rs` `decode_hex_digit` -> `src/postscript/string/ascii_hex.rs` `value`
- `hayro-postscript:hayro-postscript/src/string/ascii_85.rs` `decode_into` -> `src/postscript/string/ascii_85.rs` `decode`

## Not taken

What of its upstreams' `src/` the crate did not take, a unit each, and why
(CONTRIBUTING §5d rule 47; the units are in `ci/adopted/hayro-syntax.units`
and `ci/adopted/hayro-postscript.units`). Every unit of
`ci/adopted/hayro-postscript.units` holds a file followed.

- `hayro-syntax:hayro-syntax/src/crypto/` -- AES, MD5, RC4, SHA-256, SHA-384 and SHA-512, ported from pdf.js: deleted, since cryptography is OpenSSL's alone; PDF's security handlers are roadmap M22.189's, on the purpose-bound PDF module of `atomos-cryptography` (decision 0254 section 4), and until then this crate refuses an encrypted document by its handler
- `hayro-syntax:hayro-syntax/src/metadata.rs` -- the document's Info dictionary is read from the trailer this crate gives (`CrossReference::trailer`), its text strings decoded by `object::string::text`, by the code that shows them; this crate keeps no second reading of it
- `hayro-syntax:hayro-syntax/src/sync.rs` -- its lock types served the `XRef` that upstream itself made lock-free (hayro-syntax pull request 2177); where this crate shares state between threads, it uses the standard library's types
- `hayro-syntax:hayro-syntax/src/transform.rs` -- a page's transform is the interpreter's (roadmap M22.192), on the display list's geometry (`atomos-paint`)

## Files

- `hayro-syntax:hayro-syntax/src/lib.rs` -> `src/lib.rs` -- the crate's description and its modules, the root re-exporting none of another crate's items and keeping no `std`, `images` or `unsafe` feature: a reader of a PDF's objects holds the syntax alone (decision 0254), and atomos always has `std` and forbids `unsafe` here
- `hayro-syntax:hayro-syntax/src/pdf.rs` -> `src/document.rs` -- a document opened from its bytes and a context, encryption recognised and refused by its handler in place of hayro's decryption, a page index: the security handlers are roadmap M22.189's on `atomos-cryptography` (decision 0254 section 4), and every read draws on the document's budget
- `hayro-syntax:hayro-syntax/src/xref.rs` -> `src/cross_reference/mod.rs` -- cross-reference tables, streams and hybrids and object streams read with the revisions, the diagnostics and the budget, `/Prev` walked with a cycle check, and the file's table kept in force for every entry the repair does not prove wrong: the same object reads the same whatever was read before it (REQ-PDF-2, REQ-PDF-4, REQ-PDF-5); forwarded: https://github.com/LaurenzV/hayro/issues/1746
- `hayro-syntax:hayro-syntax/src/xref.rs` -> `src/cross_reference/section.rs` -- the sections, entries of 19, 20 and 21 bytes, walked along `/Prev` and `/XRefStm` without recursion: a chain of sections a file states cannot exhaust the stack, and the entries real writers produce are read
- `hayro-syntax:hayro-syntax/src/xref.rs` -> `src/cross_reference/repair.rs` -- hayro's repair rebuilt as one deterministic pass with scored candidates, each choice said as a diagnostic: a damaged file reads the same whatever was read before, and a person is told what was repaired (REQ-PDF-2, REQ-PDF-9); forwarded: https://github.com/LaurenzV/hayro/issues/1746
- `hayro-syntax:hayro-syntax/src/xref.rs` -> `src/cross_reference/revision.rs` -- every revision of the file and the byte offset at which it ends, read from each `startxref` and `%%EOF`, where upstream's `find_last_xref_pos` reads the last `startxref` alone: a signature covers the bytes of the revision it was made in, so its end is read from the file's own markers
- `hayro-syntax:hayro-syntax/src/reader.rs` -> `src/reader.rs` -- upstream's reader, into which upstream merged its byte reader before the commit, with a checked advance, a private position and the methods nothing reads removed: no read past the end panics, and the cursor moves by its methods alone
- `hayro-syntax:hayro-syntax/src/trivia.rs` -> `src/trivia.rs` -- the classes written as ISO 32000-2's Tables 1 and 2 list them, with `matches!`, in place of lookup tables built by `const fn`s, and the delimiter class named: no byte the data decides indexes a table, and the code reads as the standard prints the classes
- `hayro-syntax:hayro-syntax/src/bit_reader.rs` -> `src/bit_reader.rs` -- reduced to the fields LZW reads, read without indexing: LZW's codes are all that reads bits here (ISO 32000-2 section 7.4.4.2), and no read past the end panics
- `hayro-syntax:hayro-syntax/src/data.rs` -> `src/data.rs` -- `PdfData` named `Bytes`, its `no_std` variant removed and its debug form its length: atomos always has `std`, and a debug print of a file's bytes says their size rather than nothing
- `hayro-syntax:hayro-syntax/src/util.rs` -> `src/scan.rs` -- the needle searches alone, by `memchr`'s two-way search, its float and byte-buffer helpers moved where they are used: a search is linear in the bytes searched whatever a document holds
- `hayro-syntax:hayro-syntax/src/page.rs` -> `src/page.rs` -- the page tree walked with a cycle check, the self-referential page cache (a `transmute` to `&'static XRef`) replaced by a page index resolved per call, and the content streams read as listed: no `unsafe`, and a tree that returns to itself is walked once (REQ-PDF-4)
- `hayro-syntax:hayro-syntax/src/content/mod.rs` -> `src/content/mod.rs` -- the operations of a content stream each with the bytes it was read from, a token that is no operand read as an unknown operator, the operands past the most any operator takes letting the earliest go, the operands' bytes held of the document's budget, and the stop said with its place, in place of upstream's silent end: every item the interpreter draws names its bytes (decision 0254 section 3), no stream's operands grow without bound, and a reading cut short says where
- `hayro-syntax:hayro-syntax/src/content/mod.rs` -> `src/content/inline.rs` -- an inline image's end found by the syntax's own token rules, every index checked: the images of a stream are found in time linear in its length, as upstream finds them (hayro-syntax pull request 1979), and no data can make the search panic
- `hayro-syntax:hayro-syntax/src/content/ops.rs` -> `src/content/operator.rs` -- Annex A's operators as one enumeration matched by its keyword, in place of a structure per operator: the interpreter reads each operator's operands by its own table, and one enumeration names every operator once
- `hayro-syntax:hayro-syntax/src/content/ops_generated.rs` -> `src/content/operator.rs` -- the table its script generated written out once as the enumeration's keywords: the code base keeps no generator script (CONTRIBUTING section 3), and the keywords are held to Annex A by `tests/content.rs`
- `hayro-syntax:hayro-syntax/src/object/mod.rs` -> `src/object/mod.rs` -- one reading entry, the nesting bound of the document's limits with its diagnostic, one grammar for reading and skipping, and the conversions written out in place of macros: a nesting a file states cannot exhaust the stack, and skipping an object accepts exactly what reading it accepts
- `hayro-syntax:hayro-syntax/src/object/array.rs` -> `src/object/array.rs` -- the nesting bound of the document's limits, the work its walk spends and the unchecked slicing replaced: an array a file states is read within the document's budget and without a panic
- `hayro-syntax:hayro-syntax/src/object/date.rs` -> `src/object/date.rs` -- the reading made public, a field out of its range refused rather than skipped, and the fields read without casts: a date shown to a person is the date the file states, or none (ISO 32000-2 section 7.9.4)
- `hayro-syntax:hayro-syntax/src/object/dict.rs` -> `src/object/dictionary.rs` -- one walk that reading and skipping share, the first of duplicate keys chosen whatever the dictionary's size, a key without a value left out, the nesting bound of the document's limits, a budgeted index, the entries listed without allocating, and inline images' dictionaries read in public with their abbreviations expanded: each key has one answer at any size, within the document's budget
- `hayro-syntax:hayro-syntax/src/object/dict.rs` -> `src/object/keys.rs` -- its `keys` module, the list of common dictionary keys hayro adapted from PDFBox, cut to the names something of atomos reads, and its constants written out in place of a macro: the crate keeps what its callers read, and a reader finds each constant by its name
- `hayro-syntax:hayro-syntax/src/object/name.rs` -> `src/object/name.rs` -- one constructor for a name's value, the escapes decoded only by reading with their bytes held of the document's budget, and the unchecked indexing replaced: no name's bytes can make it panic, and its decoded bytes are within the budget
- `hayro-syntax:hayro-syntax/src/object/null.rs` -> `src/object/null.rs` -- unchanged but for format
- `hayro-syntax:hayro-syntax/src/object/number.rs` -> `src/object/number.rs` -- one grammar for reading and skipping, checked accumulation, and every real converted by the standard library's correctly rounded conversion in place of a table of powers: a real reads as the `f64` nearest its decimal value, and no digits overflow
- `hayro-syntax:hayro-syntax/src/object/rect.rs` -> `src/object/rectangle.rs` -- `Rect` named `Rectangle`, its four numbers read as `f64` in place of `f32` widened: a rectangle keeps the precision the file states
- `hayro-syntax:hayro-syntax/src/object/ref.rs` -> `src/object/reference.rs` -- `ObjRef` and `ObjectIdentifier` one type, `ObjectIdentifier`, a reference read with comments between its numbers and its `R`, and `MaybeRef` named `MaybeReference`: one type for one thing, and a comment, which ISO 32000-2 section 7.2.3 reads as white space, does not break a reference
- `hayro-syntax:hayro-syntax/src/object/stream.rs` -> `src/object/stream.rs` -- the decoding through the budgeted filter chain with its diagnostics, the filters read as listed, the external file never read, the search for the data's end bounded by the next object, and the one end-of-line marker trimmed: all searches together stay linear, a stream decodes within its budget, and a file names no other file atomos reads
- `hayro-syntax:hayro-syntax/src/object/string.rs` -> `src/object/string/mod.rs` -- hexadecimal strings decoded here rather than by the filter, the decoding total once the extent is known, the decoded bytes held of the document's budget, the unchecked slicing replaced, and the string's origin kept: a string's text is decoded by `text`, which needs where it was read, and no string can make the reading panic
- `hayro-syntax:hayro-syntax/src/object/origin.rs` -> `src/object/origin.rs` -- the nesting bound taken from the document's limits, the diagnostics recorded with the file's offsets, the document's budget for a container's walk and a token's bytes, and the decryption state gone: the cryptography is not taken (`## Not taken`), and every read says where it was
- `hayro-syntax:hayro-syntax/src/filter/mod.rs` -> `src/filter/mod.rs` -- the filter chain, each stage writing into the one budgeted output, the image filters handed to the codec interface `atomos-pdf-image` implements, and the diagnostics: a reader of a PDF's objects holds no image decoder, and no filter allocates what the budget has not granted (REQ-PDF-5)
- `hayro-syntax:hayro-syntax/src/filter/ascii_hex.rs` -> `src/filter/ascii_hex.rs` -- the decode into the budgeted output, one byte at a time: no filter allocates what the budget has not granted (REQ-PDF-5)
- `hayro-syntax:hayro-syntax/src/filter/ascii_85.rs` -> `src/filter/ascii_85.rs` -- the decode into the budgeted output, group by group, and `z` refused inside a group: no filter allocates what the budget has not granted (REQ-PDF-5), and ISO 32000-2 section 7.4.3 lets `z` stand only for a whole group
- `hayro-syntax:hayro-syntax/src/filter/run_length.rs` -> `src/filter/run_length.rs` -- the decode into the budgeted output, run by run, and data cut inside a run read as far as it goes, the bytes of a cut literal run copied and a repeat run without its byte adding nothing, where upstream drops the one and fails the decode on the other: no filter allocates what the budget has not granted (REQ-PDF-5), and every byte sequence decodes up to its end, as PDFBox reads it; not-forwarded: waits for the owner
- `hayro-syntax:hayro-syntax/src/filter/lzw_flate.rs` -> `src/filter/lzw.rs` -- LZW with `EarlyChange`, its table of places in the output drawn from the budget, decoding into the budgeted output: no filter allocates what the budget has not granted (REQ-PDF-5)
- `hayro-syntax:hayro-syntax/src/filter/lzw_flate.rs` -> `src/filter/flate.rs` -- inflated by `flate2` over the system's C zlib, in steps into the budgeted output, in place of `miniz_oxide` and `zlib-rs`; the zlib header read here and the second pass with a window of zeros as upstream has them: the workspace's inflater is the system's zlib until roadmap M22.198 chooses its one inflater (decisions 0039 and 0254), and a stream that would inflate past its budget stops at it
- `hayro-syntax:hayro-syntax/src/filter/predictor.rs` -> `src/filter/predictor.rs` -- its parameters read here; the PNG row filters written anew from the PNG specification (filter types 0 to 4) and TIFF 6.0 (predictor 2) in place of the png crate's, and undone in place: the png crate's code is not taken (`## Licence`), and the predictors need no copy of the decoded bytes
- `hayro-syntax:hayro-syntax/src/filter/brotli.rs` -> `src/filter/brotli.rs` -- the streaming decode into the budgeted output, a budgeted allocator and large windows refused, on `brotli-decompressor` without its `unsafe` feature: no filter allocates what the budget has not granted (REQ-PDF-5), and the window a stream states cannot buy memory
- own -> `src/context.rs` -- the context that carries the document's budget
- own -> `src/diagnostic.rs` -- identified diagnostics with byte offsets, catalogued in `docs/pdf/diagnostics.md`
- own -> `src/error.rs` -- typed errors in place of hayro's silent `None`
- own -> `src/filter/output.rs` -- the one budgeted output every filter writes into
- own -> `src/object/string/text.rs` -- the one decoder of text strings (ISO 32000-2 section 7.9.2.2); upstream has none
- own -> `src/object/string/pdf_doc_encoding.rs` -- `PDFDocEncoding`, generated by `tests/tables.rs` from `data/pdfbox/PDFDocEncoding.java`
- own -> `src/held.rs` -- lists and tallies whose memory is reserved from the document's budget before it grows
- `hayro-postscript:hayro-postscript/src/lib.rs` -> `src/postscript/mod.rs` -- the surface of one lexer with one reading method, typed errors with byte offsets, 32-bit integers, strings checked when lexed, procedures lexed whole under a bound on their nesting, and the work and the strings' bytes of a budget; here in the syntax crate: the fonts and the interpreter reach it in the lowest crate both depend on, and a hostile CMap or Type 4 function is lexed within its budget
- `hayro-postscript:hayro-postscript/src/lib.rs` -> `src/postscript/lexer.rs` -- its `Scanner` as `Lexer`, with one reading method that ends in a token, the end or an error after which the lexer stays at its end, and the work it spends of its budget: one way to read, and a program cannot make the lexer spin
- `hayro-postscript:hayro-postscript/src/reader.rs` -> `src/postscript/reader.rs` -- a cursor that cannot step past its end and slices that cannot panic: no program's bytes can make the lexer panic
- `hayro-postscript:hayro-postscript/src/token.rs` -> `src/postscript/token.rs` -- the braces given as lexemes of their own: a procedure is lexed token by token and its nesting counted against its bound
- `hayro-postscript:hayro-postscript/src/error.rs` -> `src/postscript/error.rs` -- the variants by cause, each with the byte offset of the token it refuses, and the budget's stop: a refusal says where and why
- `hayro-postscript:hayro-postscript/src/name.rs` -> `src/postscript/name.rs` -- readers that cannot fail: a name is checked when it is lexed
- `hayro-postscript:hayro-postscript/src/number.rs` -> `src/postscript/number.rs` -- 32-bit integers, as the PostScript Language Reference's limits have them, and a grammar that admits only what a real's reading accepts: an integer means what other readers of the language read, and a run that is no number is a name
- `hayro-postscript:hayro-postscript/src/procedure.rs` -> `src/postscript/procedure.rs` -- the procedure lexed token by token, its nesting bounded, its tokens' offsets those of the whole input, and its tokens' lexer on the budget it is given: a procedure nested without end cannot exhaust the stack, and a refusal inside one says its place in the program
- `hayro-postscript:hayro-postscript/src/string.rs` -> `src/postscript/string/mod.rs` -- every string checked when it is lexed, so that decoding one cannot fail, and the decoded bytes held of a budget: a string's bytes are within the budget, and its decode has no error to say
- `hayro-postscript:hayro-postscript/src/string/literal.rs` -> `src/postscript/string/literal.rs` -- a decoding that cannot fail, its body checked when lexed: a literal string's escapes are read once, by the lexer's check
- `hayro-postscript:hayro-postscript/src/string/ascii_hex.rs` -> `src/postscript/string/ascii_hex.rs` -- a decoding that cannot fail, its input checked when it was lexed: a hexadecimal string's digits are judged once, by the lexer
- `hayro-postscript:hayro-postscript/src/string/ascii_85.rs` -> `src/postscript/string/ascii_85.rs` -- one walk that both checks a body when it is lexed and decodes it, in 64-bit arithmetic that cannot overflow: a body is judged once, when it is lexed, and a group past the range of four bytes is refused there, as upstream refuses it
