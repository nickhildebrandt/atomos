# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| hayro-interpret | git+https://github.com/LaurenzV/hayro | abc33a272b68c018b12c9f56b918925fe97e54d4 | abc33a272b68c018b12c9f56b918925fe97e54d4 | Apache-2.0 OR MIT |

This crate, the interpreter of atomos's PDF engine, is adopted code: the
interpreter of **hayro** (repository <https://github.com/LaurenzV/hayro>),
its crate `hayro-interpret`, taken in, restructured and held to atomos's
whole standard, as [decision
0254](../../docs/decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md)
records. hayro is named here as the origin only; the code is atomos's own,
and compatible with nothing upstream.

The code comes from hayro's commit
`abc33a272b68c018b12c9f56b918925fe97e54d4` on its `main` ("hayro-syntax:
Remove the type parameter of `MaybeRef`", hayro-syntax pull request 2178),
the commit `atomos-pdf-syntax` and `atomos-pdf-font` follow, so that the
engine's crates follow one state of upstream. The manifest declares the
upstream in rule 47's Git form, as every crate that declares one of
hayro's crates does: the repository as the source, that commit as the
version and as the point followed, and the release nearest below it on
crates.io by which advisories are judged -- **`hayro-interpret` 0.10.0**
(`hayro-interpret-0.10.0.crate`, SHA-256
`dfbe7770c59913e595be4ac3b3b05b1330d3dd9a36506f79aa38f6d42bf87d5b`). The
files followed are hashed at the commit, by their paths from the
repository's root, in `ci/adopted/hayro-interpret.sha256`, which stage 1's
conformance rule C-ORIGIN-1 holds equal to the list below; the watch reads
the commits after the one followed that touch a file followed (hayro
writes `<crate>: <summary>`, and those of `hayro-interpret:` are this
crate's to read).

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
Authors. Every source file of this crate says in its first paragraph which
files of hayro it follows and what atomos changed in them (Apache-2.0
section 4(b)).

### The notices that apply

hayro's `NOTICE.md` names code it adapted from other projects, each under
the Apache License, Version 2.0. The one entry that pertains to this
crate travels with it, word for word from `NOTICE.md`:

    The following parts of code have been adapted/translated from [pdf.js](https://github.com/mozilla/pdf.js), available
    under the Apache 2.0 license:
    - The CalRGB and CalGray conversion code.

**pdf.js's** CalRGB and CalGray conversion is `colour::cie`'s: hayro's
`color/cal_rgb.rs` and `color/cal_gray.rs` follow pdf.js's
`src/core/colorspace.js`, and this crate follows hayro's, the Bradford
adaptation to D65 and the sRGB matrix written anew from their published
coefficients.

The other entries pertain to nothing here: PDFBox's encodings and keys
travel with `atomos-pdf-font` and `atomos-pdf-syntax`, and pdf.js's flate
decoder and cryptography and the png crate's predictors are taken by no
crate of atomos.

## What atomos changed

The interpreter is upstream's turned inside out (decision 0254 section
3): hayro's `Device` trait, which every drawing went through, is gone, and
with it every second drawing path. A page is interpreted once into
`atomos-paint`'s display list, kept in the document's store per page and
purpose; each item carries the provenance of the operation that made it --
its content stream, its bytes, its marked content -- and every construct
not drawn as written is a finding of the engine's one catalogue
(`docs/pdf/diagnostics.md`). Content streams are read by
`atomos-pdf-syntax`'s `content` module, which follows hayro-syntax's;
colours stay in their source spaces for the list; ICC profiles go through
`atomos-colour` by `atomos-paint`'s `IccSpace`, never `moxcms` directly;
fonts are `atomos-pdf-font`'s, never a resolver's; and every cache -- the
list, a Type 3 glyph's list, a profile's transform -- is an entry of the
document's store, bounded by its budget.

What is atomos's own throughout: the document's budget (`atomos-budget`)
asked before every allocation a file decides, and every operation's work
spent of it, so that a page ends within its budget and says so; bounds as
constants on what a file nests or repeats -- forms past forty, colour
spaces past eight, functions and procedures, a tiling pattern's cells, a
mesh's triangles; typed refusals by the rule of ISO 32000-2 a construct
breaks, in place of hayro's silent `None`; `#![forbid(unsafe_code)]`;
checked arithmetic and no indexing on what a file states; and the code
base's names (`## Names`).

The files followed are the commit's. Before the commit upstream moved its
shading code into one `shading` module -- `shading.rs` became
`shading/mod.rs` and `shading/mesh_data.rs`, and `encode.rs`,
`gradient.rs`, `function_shading.rs`, `mesh.rs` and `canvas.rs` moved
beneath it, the last three into `shading/raster/` -- folded
`color/pattern.rs` into the colour spaces, and moved the interpreter's
settings into `settings.rs`; the lines below name the files as the commit
has them.

Not taken within the files followed: `shading/raster/canvas.rs`, the
shading rasteriser's canvas, and `shading/raster/mod.rs`, its module:
`atomos-paint` rasterises, and the interpreter evaluates a shading into
the list's paint; the `embed-fonts` and `embed-cmaps` features, since the
fonts and the CMaps are `atomos-pdf-font`'s; and `kurbo`, `moxcms`,
`rustc-hash`, `smallvec` and `bitflags` as dependencies (decision 0254,
its dependencies: the geometry is `atomos-geometry`'s (decision 0423), the
colour management `atomos-colour`'s).

## Changes taken

None.

## Upstream tests

Upstream's tests at the commit followed, each with the test of this crate
that ports it, the test that already held its case (`held already`) or
holds it with this crate's different answer (`held otherwise`), or why it
is not ported. A port keeps upstream's input where the public interface
reaches it, and states its expectation from the specification
(CONTRIBUTING section 7a rule 7). `hayro-interpret` has no `tests/`
directory at the commit: its tests are the `#[test]` functions of its
source files, and hayro's workspace keeps the regression inputs that reach
them in its own `tests/` (second part below).

### hayro-interpret

- `hayro-interpret:hayro-interpret/src/color/mod.rs` `color_space_nesting_bound` -> `tests/colours.rs` `a_space_nested_past_eight_is_no_space` -- held already: a space nested as deep as the bound is read, one deeper is none
- `hayro-interpret:hayro-interpret/src/color/mod.rs` `deep_color_space_chain_fails` -> `tests/colours.rs` `a_space_nested_past_eight_is_no_space` -- held already: 20,000 levels are the same class beyond the bound
- `hayro-interpret:hayro-interpret/src/color/mod.rs` `indexed_with_lookup_string_reference` -> `tests/colours.rs` `an_indexed_colour_is_its_entry_of_the_lookup_table` -- held already: a lookup table given by reference
- `hayro-interpret:hayro-interpret/src/function/mod.rs` `nested_functions_up_to_bound` -> `tests/functions.rs` `stitching_functions_nest_at_most_nesting_levels_deep` -- held already: functions nested as deep as the bound evaluate, one deeper is refused
- `hayro-interpret:hayro-interpret/src/function/mod.rs` `deep_function_chain_fails` -> `tests/functions.rs` `stitching_functions_nest_at_most_nesting_levels_deep` -- held already: 20,000 levels are the same class beyond the bound
- `hayro-interpret:hayro-interpret/src/function/type0.rs` `sample_index_stays_below_size_when_size_rounds` -- not ported: it holds upstream's `f32` sample position below a size past `f32`'s exact integers; here the position is computed in double precision from a size bounded by the table's bytes, which `tests/functions.rs` `sampled_inputs_are_bounded` and `a_stream_that_does_not_decode_whole_is_refused` hold
- `hayro-interpret:hayro-interpret/src/function/type2.rs` `simple` -> `tests/functions.rs` `exponential_functions_interpolate_by_their_exponent` -- upstream's input (`/C0 [0 20] /C1 [30 -50] /N 1`)
- `hayro-interpret:hayro-interpret/src/function/type2.rs` `with_exponent` -> `tests/functions.rs` `exponential_functions_interpolate_by_their_exponent` -- upstream's input (`/N 2`)
- `hayro-interpret:hayro-interpret/src/function/type2.rs` `clamp_domain` -> `tests/functions.rs` `inputs_outside_the_domain_are_clipped` -- upstream's domain (`[0.2 0.8]`)
- `hayro-interpret:hayro-interpret/src/function/type2.rs` `clamp_range` -> `tests/functions.rs` `outputs_are_clipped_to_the_range` -- held already
- `hayro-interpret:hayro-interpret/src/function/type3.rs` `simple` -> `tests/functions.rs` `stitching_functions_choose_their_subfunction_by_the_bounds` -- upstream's input (`/Domain [-7 7]`, the constants 0.5 and 0.7)
- `hayro-interpret:hayro-interpret/src/lib.rs` `interpret_standard_font_without_font_resolver_data` -> `tests/interpret.rs` `text_is_a_run_of_glyphs_with_their_text_and_places` -- held otherwise: a standard font a document does not embed is drawn from `atomos-pdf-font`'s own faces, never a resolver's, so Helvetica without data draws its glyphs
- `hayro-interpret:hayro-interpret/src/shading/mesh_data.rs` `lattice_rejects_rows_of_fewer_than_two_vertices` -> `tests/shadings.rs` `a_shading_that_breaks_its_rules_is_said_and_not_drawn` -- held already: `/VerticesPerRow 1` refused and said
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `nested_procedures_up_to_bound` -> `tests/functions.rs` `procedures_nest_as_deep_as_the_lexer_allows` -- held already: as deep as the lexer's bound, and one deeper refused
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `deep_procedure_nesting_fails` -> `tests/functions.rs` `procedures_nest_as_deep_as_the_lexer_allows` -- held already: 300,000 levels are the same class beyond the bound
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `lex_1` -> `tests/functions.rs` `only_numbers_operators_and_procedures_are_read` -- held already
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `lex_3` -> `tests/functions.rs` `procedures_are_the_operands_of_conditionals` -- held already
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `radix_numbers` -- not ported: a program is lexed by `atomos-pdf-syntax`'s PostScript lexer, whose `tests/postscript.rs` `radix_numbers_read_in_their_base` holds radix numbers
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `op_abs` -> `tests/functions.rs` `arithmetic_operators_compute_as_the_reference_defines` -- upstream's inputs but `0 abs`
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `op_atan` -> `tests/functions.rs` `arithmetic_operators_compute_as_the_reference_defines` -- upstream's inputs
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `op_ceiling` -> `tests/functions.rs` `arithmetic_operators_compute_as_the_reference_defines` -- upstream's inputs
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `op_cos` -> `tests/functions.rs` `arithmetic_operators_compute_as_the_reference_defines` -- upstream's inputs, `90 cos` held to the real nearest the double-precision cosine
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `op_cvi` -> `tests/functions.rs` `arithmetic_operators_compute_as_the_reference_defines` -- upstream's inputs
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `op_cvr` -> `tests/functions.rs` `arithmetic_operators_compute_as_the_reference_defines` -- held already (`520 cvr`)
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `op_div` -> `tests/functions.rs` `arithmetic_operators_compute_as_the_reference_defines` -- upstream's input `3 2 div`
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `op_exp` -> `tests/functions.rs` `arithmetic_operators_compute_as_the_reference_defines` -- upstream's input `9 0.5 exp`
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `op_floor` -> `tests/functions.rs` `arithmetic_operators_compute_as_the_reference_defines` -- upstream's inputs but `99 floor`
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `op_idiv` -> `tests/functions.rs` `arithmetic_operators_compute_as_the_reference_defines` -- held already, integer division truncating toward zero
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `op_ln` -> `tests/functions.rs` `arithmetic_operators_compute_as_the_reference_defines` -- held already (`1 ln`)
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `op_log` -> `tests/functions.rs` `arithmetic_operators_compute_as_the_reference_defines` -- held already (`1000 log`)
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `op_mod` -> `tests/functions.rs` `arithmetic_operators_compute_as_the_reference_defines` -- upstream's inputs `5 3 mod` and `-5 3 mod`
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `op_mul` -> `tests/functions.rs` `arithmetic_operators_compute_as_the_reference_defines` -- held already
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `op_neg` -> `tests/functions.rs` `arithmetic_operators_compute_as_the_reference_defines` -- upstream's inputs
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `op_round` -> `tests/functions.rs` `arithmetic_operators_compute_as_the_reference_defines` -- upstream's inputs
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `op_sin` -> `tests/functions.rs` `arithmetic_operators_compute_as_the_reference_defines` -- held already (`90 sin`, `30 sin`)
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `op_sqrt` -> `tests/functions.rs` `arithmetic_operators_compute_as_the_reference_defines` -- upstream's input
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `op_sub` -> `tests/functions.rs` `arithmetic_operators_compute_as_the_reference_defines` -- held already
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `op_truncate` -> `tests/functions.rs` `arithmetic_operators_compute_as_the_reference_defines` -- upstream's inputs but `99 truncate`
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `op_and` -> `tests/functions.rs` `relational_boolean_and_bitwise_operators_compute_as_the_reference_defines` -- upstream's input `true true and`
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `op_bitshift` -> `tests/functions.rs` `relational_boolean_and_bitwise_operators_compute_as_the_reference_defines` -- upstream's inputs
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `op_eq` -> `tests/functions.rs` `relational_boolean_and_bitwise_operators_compute_as_the_reference_defines` -- upstream's inputs
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `op_false` -> `tests/functions.rs` `relational_boolean_and_bitwise_operators_compute_as_the_reference_defines` -- upstream's input
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `op_ge` -> `tests/functions.rs` `relational_boolean_and_bitwise_operators_compute_as_the_reference_defines` -- upstream's inputs
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `op_gt` -> `tests/functions.rs` `relational_boolean_and_bitwise_operators_compute_as_the_reference_defines` -- upstream's inputs
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `op_le` -> `tests/functions.rs` `relational_boolean_and_bitwise_operators_compute_as_the_reference_defines` -- upstream's inputs
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `op_lt` -> `tests/functions.rs` `relational_boolean_and_bitwise_operators_compute_as_the_reference_defines` -- upstream's inputs
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `op_ne` -> `tests/functions.rs` `relational_boolean_and_bitwise_operators_compute_as_the_reference_defines` -- upstream's input `3.0 3 ne`
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `op_not` -> `tests/functions.rs` `relational_boolean_and_bitwise_operators_compute_as_the_reference_defines` -- upstream's inputs
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `comparisons_are_booleans` -> `tests/functions.rs` `relational_boolean_and_bitwise_operators_compute_as_the_reference_defines` -- held already: a comparison is a boolean, which `not` negates logically
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `op_bitshift_out_of_range` -> `tests/functions.rs` `relational_boolean_and_bitwise_operators_compute_as_the_reference_defines` -- held already: a shift past 31 bits gives nought (`1 32 bitshift`)
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `op_or` -> `tests/functions.rs` `relational_boolean_and_bitwise_operators_compute_as_the_reference_defines` -- held already
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `op_xor` -> `tests/functions.rs` `relational_boolean_and_bitwise_operators_compute_as_the_reference_defines` -- upstream's inputs `true true xor` and `true false xor`
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `op_idiv_by_zero` -> `tests/functions.rs` `arithmetic_operators_fail_with_the_reference_s_errors` -- held otherwise: `1 0 idiv` fails with the Reference's `undefinedresult` at the operator's offset, where upstream gives no result
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `op_if` -> `tests/functions.rs` `conditionals_run_the_procedure_their_boolean_chooses` -- upstream's inputs
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `op_ifelse` -> `tests/functions.rs` `conditionals_run_the_procedure_their_boolean_chooses` -- upstream's inputs
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `op_copy` -> `tests/functions.rs` `stack_operators_move_values_as_the_reference_defines` -- upstream's inputs
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `op_dup` -> `tests/functions.rs` `stack_operators_move_values_as_the_reference_defines` -- held already
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `op_exch` -> `tests/functions.rs` `stack_operators_move_values_as_the_reference_defines` -- upstream's input
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `op_index` -> `tests/functions.rs` `stack_operators_move_values_as_the_reference_defines` -- upstream's inputs
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `op_pop` -> `tests/functions.rs` `stack_operators_move_values_as_the_reference_defines` -- held already
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `op_roll` -> `tests/functions.rs` `stack_operators_move_values_as_the_reference_defines` -- upstream's inputs
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `domain` -> `tests/functions.rs` `inputs_outside_the_domain_are_clipped` -- held already: an input outside a function's domain is clipped to it, whatever its type
- `hayro-interpret` documentation examples: 0 -- none in the files followed; the crate documentation (`hayro-interpret/src/lib.rs`) has prose alone
- `hayro-interpret:hayro-interpret/examples/extract_html.rs` -- not ported: the example program writes a page's text as HTML through upstream's `Device`; text is read from this crate's list by `atomos-pdf-text` (roadmap M22.195)
- `hayro-interpret:hayro-interpret/examples/extract_images.rs` -- not ported: the example program writes a page's images through upstream's `Device`; no program of atomos writes them, and `tests/images.rs` reads the images of a list

`hayro-interpret/src/color/`'s other files, `context.rs`, `ocg.rs`,
`pattern.rs`, `font/`, `interpret/`, `x_object/` and the rest of
`shading/` hold no test at the commit.

### hayro's workspace tests

hayro keeps its integration tests and the regression inputs of its crates
in its workspace's `tests/`, outside the crates. `tests/tests/load.rs`'s
file-driven tests, `load::<stem>`, one a file of `tests/pdfs/load/`, open
the file and draw each page through this crate's upstream; the lines
below give each file whose class is the interpreter's, and its fate. The
files of `tests/pdfs/load/` whose class is the syntax's, the fonts' or the
image codecs' are accounted for by the records of `atomos-pdf-syntax`,
`atomos-pdf-font`, `atomos-pdf-image` and the codecs.

- `hayro-interpret:tests/tests/render.rs` -- not ported: it draws the files its manifests name and compares each with its reference picture, the consensus gate's (roadmap M22.194); this crate interprets the same files' pages through the interpretation gate (the lines of the manifests below)
- `hayro-interpret:tests/tests/load.rs` -- not ported: its tests of one file each are the lines of the files below; its other tests are the syntax's, which `atomos-pdf-syntax`'s record accounts for
- `hayro-interpret:tests/tests/text.rs` -- not ported: it extracts the text of `tests/pdfs/text/`'s files, roadmap M22.195's (`atomos-pdf-text`), which reads this crate's glyph runs
- `hayro-interpret:tests/tests/fonts.rs` -- not ported: the fonts the drawing tests substitute, `atomos-pdf-font`'s (roadmap M22.190)
- `hayro-interpret:tests/tests/write.rs` -- not ported: it writes pages and objects with hayro-write, the one PDF writer's (roadmap M22.200)
- `hayro-interpret:tests/tests/main.rs` -- not ported: the harness's entry, which gathers the tests above; libtest runs this crate's
- `hayro-interpret:tests/tests/harness/` -- not ported: the harness's runner, references, snapshots and report, for the drawing tests above
- `hayro-interpret:tests/manifest_custom.json` -> `tests/corpus.rs` -- the files it names, pinned by `atomos-pdf-lab` as its source `hayro-custom`, each page interpreted for the screen and for paper by the interpretation gate, a sample in stage 2 and every file in stage 3
- `hayro-interpret:tests/manifest_pdfjs.json` -> `tests/corpus.rs` -- the files it names, pinned by `atomos-pdf-lab` as its source `hayro-pdfjs`, each page interpreted for the screen and for paper by the interpretation gate, a sample in stage 2 and every file in stage 3
- `hayro-interpret:tests/manifest_pdfbox.json` -> `tests/corpus.rs` -- the files it names, pinned by `atomos-pdf-lab` as its source `hayro-pdfbox`, each page interpreted for the screen and for paper by the interpretation gate, a sample in stage 2 and every file in stage 3
- `hayro-interpret:tests/manifest_pdfium.json` -> `tests/corpus.rs` -- the files it names, pinned by `atomos-pdf-lab` as its source `hayro-pdfium`, each page interpreted for the screen and for paper by the interpretation gate, a sample in stage 2 and every file in stage 3
- `hayro-interpret:tests/manifest_corpus.json` -> `tests/corpus.rs` -- the files it names, pinned by `atomos-pdf-lab` as its source `hayro-corpus`, each page interpreted for the screen and for paper by the interpretation gate, a sample in stage 2 and every file in stage 3
- `hayro-interpret:tests/tests/pdfs/load/object_stream_cycle.pdf` -> `tests/colours.rs` `a_space_defined_through_itself_ends_where_it_is_met_again` -- held already: a colour space that refers to itself
- `hayro-interpret:tests/tests/pdfs/load/issue154.pdf` -- not ported: the file, forms, a shading of a Type 4 function and two images the file does not hold, in a damaged object stream, is not carried; its classes are held by `tests/interpret.rs` `a_stream_broken_off_is_said_where_it_breaks` and `tests/images.rs` `a_refused_image_is_white_and_so_is_the_rest_of_a_short_one`
- `hayro-interpret:tests/tests/pdfs/load/issue204.pdf` -- not ported: the file, upstream's panic in a Type 0 function, is not carried; a sampled function's entries are checked before its table is read (`tests/functions.rs` `sampled_entries_are_checked`), and the fuzz target `interpret_pdf_content` evaluates any functions a stream names
- `hayro-interpret:tests/tests/pdfs/load/issue222.pdf` -- not ported: as the line above, a Type 0 function
- `hayro-interpret:tests/tests/pdfs/load/issue234.pdf` -- not ported: the file, upstream's panic in a Type 4 function, is not carried; random programs are evaluated against a reference evaluator (`tests/functions.rs` `random_programs_agree_with_the_reference_evaluator`) and fuzzed by `evaluate_type4_function`
- `hayro-interpret:tests/tests/pdfs/load/issue54.pdf` -- not ported: the file, a panic of upstream's drawing, is not carried; the interpretation gate reads hayro's own files whole (`tests/corpus.rs`), and the fuzz targets `interpret_pdf_content` and `interpret_pdf_document` interpret any bytes without a panic
- `hayro-interpret:tests/tests/pdfs/load/issue56.pdf` -- not ported: the file, a panic of upstream's drawing, is not carried; the interpretation gate reads hayro's own files whole (`tests/corpus.rs`), and the fuzz targets `interpret_pdf_content` and `interpret_pdf_document` interpret any bytes without a panic
- `hayro-interpret:tests/tests/pdfs/load/issue62.pdf` -- not ported: the file, a panic of upstream's drawing, is not carried; the interpretation gate reads hayro's own files whole (`tests/corpus.rs`), and the fuzz targets `interpret_pdf_content` and `interpret_pdf_document` interpret any bytes without a panic
- `hayro-interpret:tests/tests/pdfs/load/issue63.pdf` -- not ported: the file, a panic of upstream's drawing, is not carried; the interpretation gate reads hayro's own files whole (`tests/corpus.rs`), and the fuzz targets `interpret_pdf_content` and `interpret_pdf_document` interpret any bytes without a panic
- `hayro-interpret:tests/tests/pdfs/load/issue67.pdf` -- not ported: the file, a panic of upstream's drawing, is not carried; the interpretation gate reads hayro's own files whole (`tests/corpus.rs`), and the fuzz targets `interpret_pdf_content` and `interpret_pdf_document` interpret any bytes without a panic
- `hayro-interpret:tests/tests/pdfs/load/issue68.pdf` -- not ported: the file, a panic of upstream's drawing, is not carried; the interpretation gate reads hayro's own files whole (`tests/corpus.rs`), and the fuzz targets `interpret_pdf_content` and `interpret_pdf_document` interpret any bytes without a panic
- `hayro-interpret:tests/tests/pdfs/load/issue153.pdf` -- not ported: the file, a panic of upstream's drawing, is not carried; the interpretation gate reads hayro's own files whole (`tests/corpus.rs`), and the fuzz targets `interpret_pdf_content` and `interpret_pdf_document` interpret any bytes without a panic
- `hayro-interpret:tests/tests/pdfs/load/issue180.pdf` -- not ported: the file, a panic of upstream's drawing, is not carried; the interpretation gate reads hayro's own files whole (`tests/corpus.rs`), and the fuzz targets `interpret_pdf_content` and `interpret_pdf_document` interpret any bytes without a panic
- `hayro-interpret:tests/tests/pdfs/load/issue203.pdf` -- not ported: the file, a panic of upstream's drawing, is not carried; the interpretation gate reads hayro's own files whole (`tests/corpus.rs`), and the fuzz targets `interpret_pdf_content` and `interpret_pdf_document` interpret any bytes without a panic
- `hayro-interpret:tests/tests/pdfs/load/issue206.pdf` -- not ported: the file, a panic of upstream's drawing, is not carried; the interpretation gate reads hayro's own files whole (`tests/corpus.rs`), and the fuzz targets `interpret_pdf_content` and `interpret_pdf_document` interpret any bytes without a panic
- `hayro-interpret:tests/tests/pdfs/load/issue208.pdf` -- not ported: the file, a panic of upstream's drawing, is not carried; the interpretation gate reads hayro's own files whole (`tests/corpus.rs`), and the fuzz targets `interpret_pdf_content` and `interpret_pdf_document` interpret any bytes without a panic
- `hayro-interpret:tests/tests/pdfs/load/issue223.pdf` -- not ported: the file, a panic of upstream's drawing, is not carried; the interpretation gate reads hayro's own files whole (`tests/corpus.rs`), and the fuzz targets `interpret_pdf_content` and `interpret_pdf_document` interpret any bytes without a panic
- `hayro-interpret:tests/tests/pdfs/load/issue224.pdf` -- not ported: the file, a panic of upstream's drawing, is not carried; the interpretation gate reads hayro's own files whole (`tests/corpus.rs`), and the fuzz targets `interpret_pdf_content` and `interpret_pdf_document` interpret any bytes without a panic
- `hayro-interpret:tests/tests/pdfs/load/issue323.pdf` -- not ported: the file, a panic of upstream's drawing, is not carried; the interpretation gate reads hayro's own files whole (`tests/corpus.rs`), and the fuzz targets `interpret_pdf_content` and `interpret_pdf_document` interpret any bytes without a panic
- `hayro-interpret:tests/tests/pdfs/load/issue324.pdf` -- not ported: the file, a panic of upstream's drawing, is not carried; the interpretation gate reads hayro's own files whole (`tests/corpus.rs`), and the fuzz targets `interpret_pdf_content` and `interpret_pdf_document` interpret any bytes without a panic
- `hayro-interpret:tests/tests/pdfs/load/issue325.pdf` -- not ported: the file, a panic of upstream's drawing, is not carried; the interpretation gate reads hayro's own files whole (`tests/corpus.rs`), and the fuzz targets `interpret_pdf_content` and `interpret_pdf_document` interpret any bytes without a panic
- `hayro-interpret:tests/tests/pdfs/load/issue351.pdf` -- not ported: the file, a panic of upstream's drawing, is not carried; the interpretation gate reads hayro's own files whole (`tests/corpus.rs`), and the fuzz targets `interpret_pdf_content` and `interpret_pdf_document` interpret any bytes without a panic
- `hayro-interpret:tests/tests/pdfs/load/issue352.pdf` -- not ported: the file, a panic of upstream's drawing, is not carried; the interpretation gate reads hayro's own files whole (`tests/corpus.rs`), and the fuzz targets `interpret_pdf_content` and `interpret_pdf_document` interpret any bytes without a panic
- `hayro-interpret:tests/tests/pdfs/load/issue356.pdf` -- not ported: the file, a panic of upstream's drawing, is not carried; the interpretation gate reads hayro's own files whole (`tests/corpus.rs`), and the fuzz targets `interpret_pdf_content` and `interpret_pdf_document` interpret any bytes without a panic
- `hayro-interpret:tests/tests/pdfs/load/issue372.pdf` -- not ported: the file, a panic of upstream's drawing, is not carried; the interpretation gate reads hayro's own files whole (`tests/corpus.rs`), and the fuzz targets `interpret_pdf_content` and `interpret_pdf_document` interpret any bytes without a panic
- `hayro-interpret:tests/tests/pdfs/load/issue409.pdf` -- not ported: the file, a panic of upstream's drawing, is not carried; the interpretation gate reads hayro's own files whole (`tests/corpus.rs`), and the fuzz targets `interpret_pdf_content` and `interpret_pdf_document` interpret any bytes without a panic
- `hayro-interpret:tests/tests/pdfs/load/issue716.pdf` -- not ported: the file, a panic of upstream's drawing, is not carried; the interpretation gate reads hayro's own files whole (`tests/corpus.rs`), and the fuzz targets `interpret_pdf_content` and `interpret_pdf_document` interpret any bytes without a panic
- `hayro-interpret:tests/tests/pdfs/load/issue205.pdf` -- not ported: the file, a panic of upstream's colour management, is not carried; an ICC space is `atomos-colour`'s through `atomos-paint`, and a profile that cannot be read falls back to its alternate (`tests/colours.rs` `an_icc_space_is_its_profile_or_its_alternate_or_its_device_space`)
- `hayro-interpret:tests/tests/pdfs/load/issue235.pdf` -- not ported: the file, a panic of upstream's colour management, is not carried; an ICC space is `atomos-colour`'s through `atomos-paint`, and a profile that cannot be read falls back to its alternate (`tests/colours.rs` `an_icc_space_is_its_profile_or_its_alternate_or_its_device_space`)
- `hayro-interpret:tests/tests/pdfs/load/issue355.pdf` -- not ported: the file, a panic of upstream's colour management, is not carried; an ICC space is `atomos-colour`'s through `atomos-paint`, and a profile that cannot be read falls back to its alternate (`tests/colours.rs` `an_icc_space_is_its_profile_or_its_alternate_or_its_device_space`)
- `hayro-interpret:tests/tests/pdfs/load/issue390.pdf` -- not ported: the file, a panic of upstream's colour management, is not carried; an ICC space is `atomos-colour`'s through `atomos-paint`, and a profile that cannot be read falls back to its alternate (`tests/colours.rs` `an_icc_space_is_its_profile_or_its_alternate_or_its_device_space`)
- `hayro-interpret:tests/tests/pdfs/load/issue1392.pdf` -> `tests/painting.rs` `every_refusal_of_the_budget_stops_the_page_and_is_said_once` -- held otherwise: the saved states are held of the budget, and a stack past it stops the page and is said; the hostile class of a million `q` in `tests/hostile.rs` `every_hostile_class_ends_within_its_budget_with_its_finding`
- `hayro-interpret:tests/tests/pdfs/load/deep_tiling_pattern_chain.pdf` -> `tests/painting.rs` `lists_nested_past_the_pattern_depth_are_left_out_and_said_once` -- held already: patterns nested past their depth left out and said
- `hayro-interpret:tests/tests/pdfs/load/deep_type3_font_chain.pdf` -> `tests/painting.rs` `lists_nested_past_the_pattern_depth_are_left_out_and_said_once` -- held already: a Type 3 glyph's list is a list within its shower's, nested under the same depth as a pattern's
- `hayro-interpret:tests/tests/pdfs/load/device_n_tint_one_output.pdf` -> `tests/colours.rs` `a_device_n_colour_is_its_tints_carried_into_its_alternate` -- held already
- `hayro-interpret:tests/tests/pdfs/load/separation_tint_one_output.pdf` -> `tests/colours.rs` `a_separation_is_its_tint_carried_into_its_alternate` -- held already
- `hayro-interpret:tests/tests/pdfs/load/separation_tint_varying_outputs.pdf` -> `tests/colours.rs` `a_tint_without_a_result_is_nought_in_its_alternate` -- held already: a tint transform whose outputs are not the alternate's components
- `hayro-interpret:tests/tests/pdfs/load/shading_pattern_color_space.pdf` -> `tests/painting.rs` `a_pattern_paints_its_shading_or_says_why_it_cannot` -- held already: a shading pattern painted in its shading's colour space
- `hayro-interpret:tests/tests/pdfs/load/xobject_cycle_two_forms.pdf` -> `tests/interpret.rs` `a_form_drawing_itself_is_left_out_where_it_would_again` -- held already: two forms that draw each other; the hostile class `Cycle` in `tests/hostile.rs` `every_hostile_class_ends_within_its_budget_with_its_finding`
- `hayro-interpret:tests/tests/pdfs/load/self_invoking_streams.pdf` -> `tests/interpret.rs` `a_form_drawing_itself_is_left_out_where_it_would_again` -- held already: content that invokes itself left out where it would again, and said
- `hayro-interpret:tests/pdfs/custom/` -> `tests/corpus.rs` -- hayro's own files, the inputs of `manifest_custom.json` (line above)
- `hayro-interpret:tests/pdfs/text/` -- not ported: the inputs of `text.rs`, roadmap M22.195's
- `hayro-interpret:tests/pdfs/other/` -- not ported: the inputs of the syntax's version tests and of the writer's test, which `atomos-pdf-syntax`'s record accounts for

### Counts

hayro-interpret's followed files hold 62 tests at the commit
(`color/mod.rs` 3, `function/mod.rs` 2, `function/type0.rs` 1,
`function/type2.rs` 4, `function/type3.rs` 1, `function/type4.rs` 49,
`lib.rs` 1, `shading/mesh_data.rs` 1). The documentation examples: none.
Of `tests/pdfs/load/`'s files, the 40 whose class is the interpreter's
have their lines above: 10 held already or otherwise by a test of this
crate's, 30 not carried, their classes held by its tests, the
interpretation gate and the fuzz targets.

## Names

The items of hayro-interpret whose names this crate changed, by the code
base's naming rules (whole words, no abbreviations, British spelling),
each beside the item that follows it. Items upstream has and this crate
does not keep -- the `Device` and its types above all -- and items of this
crate with no counterpart upstream have no line.

- `hayro-interpret:hayro-interpret/src/context.rs` `Context` -> `src/interpreter.rs` `Interpreter` -- the state of one interpretation, building the list
- `hayro-interpret:hayro-interpret/src/interpret/state.rs` `State` -> `src/state.rs` `GraphicsState`
- `hayro-interpret:hayro-interpret/src/interpret/text.rs` `TextRenderingMode` -> `src/text.rs` `RenderMode`
- `hayro-interpret:hayro-interpret/src/interpret/path.rs` `CurrentPath::rect` -> `src/path.rs` `CurrentPath::rectangle`
- `hayro-interpret:hayro-interpret/src/interpret/path.rs` `CurrentPath::curve_v` -> `src/path.rs` `CurrentPath::curve_from_current`
- `hayro-interpret:hayro-interpret/src/interpret/path.rs` `CurrentPath::curve_y` -> `src/path.rs` `CurrentPath::curve_to_end`
- `hayro-interpret:hayro-interpret/src/color/mod.rs` `ColorSpace` -> `src/colour/mod.rs` `Space` -- kept as `atomos-paint`'s source space
- `hayro-interpret:hayro-interpret/src/color/cal_gray.rs` `CalGray` -> `src/colour/cie.rs` `CalGrey`
- `hayro-interpret:hayro-interpret/src/ocg.rs` `OcgConfig` -> `src/optional.rs` `Configuration`
- `hayro-interpret:hayro-interpret/src/function/mod.rs` `Function::eval` -> `src/function/mod.rs` `Function::evaluate` -- given the budget its work is spent of
- `hayro-interpret:hayro-interpret/src/function/mod.rs` `Function::num_inputs` -> `src/function/mod.rs` `Function::inputs`
- `hayro-interpret:hayro-interpret/src/function/mod.rs` `Function::num_outputs` -> `src/function/mod.rs` `Function::outputs`
- `hayro-interpret:hayro-interpret/src/function/type0.rs` `Type0` -> `src/function/sampled.rs` `Sampled`
- `hayro-interpret:hayro-interpret/src/function/type2.rs` `Type2` -> `src/function/exponential.rs` `Exponential`
- `hayro-interpret:hayro-interpret/src/function/type3.rs` `Type3` -> `src/function/stitching.rs` `Stitching`
- `hayro-interpret:hayro-interpret/src/function/type4.rs` `Type4` -> `src/function/calculator/mod.rs` `Calculator`
- `hayro-interpret:hayro-interpret/src/shading/mesh_data.rs` `MeshReader` -> `src/shading/packed.rs` `Reader`
- `hayro-interpret:hayro-interpret/src/shading/mesh_data.rs` `read_free_form_triangles` -> `src/shading/packed.rs` `free_form`
- `hayro-interpret:hayro-interpret/src/shading/mesh_data.rs` `read_lattice_triangles` -> `src/shading/packed.rs` `lattice`
- `hayro-interpret:hayro-interpret/src/shading/mesh_data.rs` `read_patch_mesh` -> `src/shading/patch.rs` `read`
- `hayro-interpret:hayro-interpret/src/font/type3.rs` `render_glyph` -> `src/type3.rs` `show` -- a glyph's list placed where it is shown

## Not taken

What of its upstream's `src/` the crate did not take, a unit each, and why
(CONTRIBUTING §5d rule 47; the units are `ci/adopted/hayro-interpret.units`).

- `hayro-interpret:hayro-interpret/src/device.rs` -- the `Device` trait every drawing went through: a page is interpreted into the one display list, and no second device exists (decision 0254 section 3)
- `hayro-interpret:hayro-interpret/src/types.rs` -- the `Device`'s types (its clip paths, stencil and raster images, glyphs): the display list's items stand for them
- `hayro-interpret:hayro-interpret/src/cache.rs` -- an unbounded cache behind a mutex: every cache is an entry of the document's one store, bounded by its budget (decision 0254)
- `hayro-interpret:hayro-interpret/src/convert.rs` -- conversions of hayro-syntax's types to kurbo's: the syntax and the list share no such types
- `hayro-interpret:hayro-interpret/src/util.rs` -- float helpers and an unbounded memo; the comparisons are written where they are made
- `hayro-interpret:hayro-interpret/src/settings.rs` -- the interpreter's settings, resolvers of fonts and CMaps, a sink of warnings and the parts of a page drawn: the fonts and CMaps are `atomos-pdf-font`'s to find, every construct not drawn as written is a finding of the engine's catalogue (`src/finding.rs`), and what of a page is drawn follows from the purpose it is interpreted for (`src/page.rs`)

## Files

- `hayro-interpret:hayro-interpret/src/lib.rs` -> `src/lib.rs` -- the crate's description and its modules, the root re-exporting none of another crate's items and keeping no device, no settings and no feature: a page is interpreted into the one display list, and what of it is drawn follows from its purpose (decision 0254 section 3)
- `hayro-interpret:hayro-interpret/src/lib.rs` -> `src/page.rs` -- a page interpreted for a purpose and kept in the document's store under the page and the purpose, its content streams joined with their places, its annotations drawn by their flags for the purpose and fitted by Algorithm 8.1: a page is interpreted once for the screen and once for paper, and its list is made again when the store evicted it
- `hayro-interpret:hayro-interpret/src/context.rs` -> `src/interpreter.rs` -- the interpreter's state, every operation's work spent of the document's budget and each construct not drawn as written said as a finding: a page's interpretation ends within its budget and says what it did not draw as written
- `hayro-interpret:hayro-interpret/src/context.rs` -> `src/builder.rs` -- its clip and group stacks built as the tree of `atomos-paint`'s items in place of a device's push and pop calls, their nesting bounded and their bytes reserved of the budget as the list grows: a clip and a group are items holding the items within, and the list cannot outgrow its budget
- `hayro-interpret:hayro-interpret/src/interpret/mod.rs` -> `src/interpreter.rs` -- every operator of Annex A carried out onto the display list, each item with the provenance of its operation, in place of a device's calls: search, selection and accessibility read where each item comes from (decision 0254 section 3)
- `hayro-interpret:hayro-interpret/src/interpret/stack.rs` -> `src/interpreter.rs` -- the saved graphics states, their bytes reserved of the budget: a stream of saved states cannot grow the stack past the budget
- `hayro-interpret:hayro-interpret/src/interpret/state.rs` -> `src/state.rs` -- the graphics state with its colours kept in their source spaces and its parameters read by their rules: the display list keeps colours in their source spaces (decision 0254 section 3)
- `hayro-interpret:hayro-interpret/src/interpret/path.rs` -> `src/path.rs` -- the current path with its current point kept for `v`, and its bytes counted as it grows: a path a stream states is built within the budget
- `hayro-interpret:hayro-interpret/src/interpret/text.rs` -> `src/text.rs` -- glyph runs with their Unicode text and their boxes, the rendering modes drawn as fill, stroke and clip parts: text is extracted, searched and selected from the list it is drawn from
- `hayro-interpret:hayro-interpret/src/font/mod.rs` -> `src/text.rs` -- the glyphs of a font shown through `atomos-pdf-font` in place of a font resolver: the fonts are that crate's to find (decision 0254 section 5)
- `hayro-interpret:hayro-interpret/src/font/type3.rs` -> `src/type3.rs` -- a Type 3 glyph interpreted once into a display list kept in the document's store and placed where it is shown, in the shower's colours: a glyph shown many times is interpreted once
- `hayro-interpret:hayro-interpret/src/x_object/mod.rs` -> `src/interpreter.rs` -- the external objects drawn from the interpreter's context, an image's and a form's optional content read alike: one path draws every external object
- `hayro-interpret:hayro-interpret/src/x_object/form.rs` -> `src/interpreter.rs` -- forms past forty and forms drawing themselves left out and said: a document's forms cannot exhaust the stack or draw without end, and a person is told what was left out
- `hayro-interpret:hayro-interpret/src/x_object/image.rs` -> `src/image.rs` -- an image as a source of the list, decoded by `atomos-pdf-image` at the size it is drawn, its decode reserved of the budget before it allocates: an image costs the memory of its drawn size (REQ-PDF-23)
- `hayro-interpret:hayro-interpret/src/x_object/decode/mod.rs` -> `src/image.rs` -- its samples converted row by row within the budget: no image buys memory its budget has not granted
- `hayro-interpret:hayro-interpret/src/x_object/decode/image.rs` -> `src/image.rs` -- the one rule for what a refused or a part-decoded image draws, each said: an image that cannot be decoded whole draws the same each time, and a person is told
- `hayro-interpret:hayro-interpret/src/x_object/decode/mask.rs` -> `src/image.rs` -- stencil masks, colour key masks and soft masks applied to the source's samples within the budget: a mask costs no more memory than its image
- `hayro-interpret:hayro-interpret/src/x_object/soft_mask.rs` -> `src/paint.rs` -- a soft mask's group made a list of the page's space: the list holds the mask as an item a drawing evaluates once
- `hayro-interpret:hayro-interpret/src/pattern.rs` -> `src/paint.rs` -- a tiling pattern's cell made a list of its own each time the pattern is set, its cells counted against a bound: a pattern of a point's step on a giant page cannot repeat without bound
- `hayro-interpret:hayro-interpret/src/color/mod.rs` -> `src/colour/mod.rs` -- the spaces kept as `atomos-paint`'s source spaces instead of converted to RGB, the components held from nought to one, and a space that cannot be read said as a finding: the display list keeps colours in their source spaces, and a person is told of a space that could not be read
- `hayro-interpret:hayro-interpret/src/color/device_gray.rs` -> `src/colour/mod.rs` -- the device space as `atomos-paint`'s own: the list converts its colours once, where it is drawn
- `hayro-interpret:hayro-interpret/src/color/device_rgb.rs` -> `src/colour/mod.rs` -- the device space as `atomos-paint`'s own: the list converts its colours once, where it is drawn
- `hayro-interpret:hayro-interpret/src/color/device_cmyk.rs` -> `src/colour/mod.rs` -- the device space as `atomos-paint`'s own: the list converts its colours once, where it is drawn
- `hayro-interpret:hayro-interpret/src/color/icc.rs` -> `src/colour/mod.rs` -- an ICC space through `atomos-paint`'s `IccSpace` and `atomos-colour`, never `moxcms` directly, its profile's transform an entry of the store: the workspace has one colour management, and a transform is made once a document
- `hayro-interpret:hayro-interpret/src/color/cal_gray.rs` -> `src/colour/cie.rs` -- the space mapped into sRGB by the standard's formulas, its white carried to D65 by the Bradford transform and its components held over their ranges: a CIE colour is drawn as ISO 32000-2 section 8.6.5.2 defines it
- `hayro-interpret:hayro-interpret/src/color/cal_rgb.rs` -> `src/colour/cie.rs` -- the space mapped into sRGB by the standard's formulas, its white carried to D65 by the Bradford transform and its components held over their ranges: a CIE colour is drawn as ISO 32000-2 section 8.6.5.3 defines it
- `hayro-interpret:hayro-interpret/src/color/lab.rs` -> `src/colour/cie.rs` -- the space mapped into sRGB through CIE XYZ relative to its white, its components held over its ranges: a colour of `Lab` is drawn as ISO 32000-2 section 8.6.5.4 defines it
- `hayro-interpret:hayro-interpret/src/color/indexed.rs` -> `src/colour/tint.rs` -- an entry mapped into its base's source space instead of RGB: the list keeps the base space's colour
- `hayro-interpret:hayro-interpret/src/color/separation.rs` -> `src/colour/tint.rs` -- the tint carried into its alternate's source space instead of RGB, its components held from nought to one: the list keeps the alternate space's colour, and a tint without a result is nought there
- `hayro-interpret:hayro-interpret/src/color/device_n.rs` -> `src/colour/tint.rs` -- the tints carried into their alternate's source space instead of RGB, the colourants bounded by the operands an operator takes: the list keeps the alternate space's colour, and no space states more colourants than a colour can carry
- `hayro-interpret:hayro-interpret/src/ocg.rs` -> `src/optional.rs` -- the usage application dictionaries applied by the purpose's event, and the visibility expressions bounded in depth: content shows on the screen and on paper as the document asks for each, and no expression exhausts the stack
- `hayro-interpret:hayro-interpret/src/function/mod.rs` -> `src/function/mod.rs` -- typed refusals by the rule a function breaks, bounds on its inputs, outputs and nesting, the bytes it holds of the document's budget and the work each evaluation spends of it: a function a file states is refused with its reason or evaluates within the budget
- `hayro-interpret:hayro-interpret/src/function/type0.rs` -> `src/function/sampled.rs` -- the table's length checked in bits before it is read, the samples kept as their decoded bytes and read by bit offset, the inputs bounded and the interpolation in double precision, Order 3 read as linear: a sampled function cannot read past its table, and no position rounds past its size
- `hayro-interpret:hayro-interpret/src/function/type2.rs` -> `src/function/exponential.rs` -- the entries refused by their rules, the power in double precision and the failure of a power with no finite real value: an exponential function evaluates to a finite value or says it has none
- `hayro-interpret:hayro-interpret/src/function/type3.rs` -> `src/function/stitching.rs` -- the bounds held in order within the domain, the nesting bounded, the subfunctions' bytes held of the budget and their refusals by their place: a stitching function a file nests cannot exhaust the stack, and a refusal says which subfunction
- `hayro-interpret:hayro-interpret/src/function/type4.rs` -> `src/function/calculator/mod.rs` -- the program read once with `atomos-pdf-syntax`'s lexer, each instruction with its byte offset, never compiled, and its instructions' bytes held of the budget: one lexer of PostScript serves the CMaps and the functions, and a refusal says where it is
- `hayro-interpret:hayro-interpret/src/function/type4.rs` -> `src/function/calculator/machine.rs` -- the values typed as PostScript types them, a stack of at most 100 values and the fuel of an evaluation: a program cannot run without end or grow its stack past the Reference's limit
- `hayro-interpret:hayro-interpret/src/function/type4.rs` -> `src/function/calculator/operator.rs` -- the operators on PostScript's typed values, an integer's overflow into a real, each operator's errors as the Reference lists them and a real result rounded from double precision: a program computes what the PostScript Language Reference defines
- `hayro-interpret:hayro-interpret/src/shading/mod.rs` -> `src/shading/mod.rs` -- the shading as a paint the display list's producer evaluates instead of a raster, its functions sampled into tables once within the document's budget, the bounds on its tables, triangles and their index, and the refusals said as findings: a shading is drawn at any scale from one evaluation of its functions
- `hayro-interpret:hayro-interpret/src/shading/mesh_data.rs` -> `src/shading/packed.rs` -- the packed data read without indexing, a free-form mesh read up to its first fault instead of refused whole, and the rows of a lattice bounded: a broken mesh paints what was read before its fault
- `hayro-interpret:hayro-interpret/src/shading/mesh_data.rs` -> `src/shading/patch.rs` -- a patch cut into triangles at a depth its mesh's size sets, a Coons patch read as a tensor-product patch, and the data read up to its first fault: a patch mesh is drawn by the list's triangles, within their bound
- `hayro-interpret:hayro-interpret/src/shading/encode.rs` -> `src/shading/surface.rs` -- a function-based shading's function sampled once over its domain: a shading costs one sampling, never one evaluation a pixel
- `hayro-interpret:hayro-interpret/src/shading/encode.rs` -> `src/shading/ramp.rs` -- an axial or radial shading's function sampled once into a table: the ramp is read from one table
- `hayro-interpret:hayro-interpret/src/shading/raster/function.rs` -> `src/shading/surface.rs` -- the surface interpolated between its samples where the list is drawn instead of evaluated at each pixel: a function-based shading is drawn at the cost of a table's lookup
- `hayro-interpret:hayro-interpret/src/shading/gradient.rs` -> `src/shading/ramp.rs` -- the gradient's stops thinned from the table within a tolerance, a gradient only where it paints what the shading does, and a point's parameter found by the standard's rule for its circles: the list's gradient stands for a shading only where it draws the same
- `hayro-interpret:hayro-interpret/src/shading/raster/mesh.rs` -> `src/shading/mesh.rs` -- the triangles kept in the list's space with an index of cells that finds those under a point, a parametric value looked up in a table sampled once, and the triangles and the index bounded: a later triangle paints over an earlier one, and no mesh grows the index past its bound
- own -> `src/provenance.rs` -- where an item of a page's list comes from: its source, its bytes and its marked content
- own -> `src/finding.rs` -- what of a page was not drawn as its file writes it, in the engine's one catalogue
- own -> `src/function/error.rs` -- why a function cannot be read, and why an evaluation has no result
