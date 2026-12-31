# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| minijinja | git+https://github.com/mitsuhiko/minijinja | f42734b6e4458aa3bfc8c7b8a05ea4eb84f474db | f42734b6e4458aa3bfc8c7b8a05ea4eb84f474db | Apache-2.0 |

This crate, the Jinja2 template engine atomos renders with, is adopted code:
**MiniJinja** (repository <https://github.com/mitsuhiko/minijinja>), taken
in whole at its release 2.24.0 (crates.io's `minijinja-2.24.0.crate`,
SHA-256 `86886cf6dbf4e614b19c9a1eec9775f021869d7eadde0fc73921a81b90c9b4c9`),
then cut down, restructured and mended, as decision 0030 records (it amends
decision 0014, which had taken MiniJinja as a dependency). MiniJinja is
named here as the origin only; the code is atomos's own, held to atomos's
whole standard, and compatible with nothing upstream. The engine is held to
Jinja2 itself, not to MiniJinja: the recorded cases of `tests/jinja2.rs`
and the oracle that asks Jinja2 again (decision 0030).

The crate follows MiniJinja's main branch at commit `f42734b` (the
repository's `minijinja/` directory), which carries every MiniJinja fix the
crate carries; the release nearest below it, 3.1.0 (crates.io's
`minijinja-3.1.0.crate`, SHA-256
`509eeb2603a84eccabb4d75f6ec8ba23b46bbf441aaeb863d6b83a5887fd51e4`,
packaged from commit `92956d0`), is the one an advisory names. Upstream is
watched, as CONTRIBUTING §5d rule 47 watches all adopted code (decision
0030, as amended for roadmap M3.88): the Jinja2 oracle compares answers,
not robustness, so an upstream change to a file named below is read, and
what matters taken over. The crate's origin is declared in its manifest's
`[package.metadata.atomos.origin]`, the upstream files it follows are
hashed at that commit in `ci/adopted/minijinja.sha256`, and stage 1's
conformance rule C-ORIGIN-1 holds the three equal.

## Licence

MiniJinja is licensed Apache-2.0, as atomos is; the licence's text is the
repository's `LICENSE` (and `LICENSES/Apache-2.0.txt`), the same text as
MiniJinja's `LICENSE` at 2.24.0 and at the commit followed. MiniJinja ships
no `NOTICE` file and its source files carry no copyright notice, so
section 4(c) of the licence asks nothing to be retained beyond the
attribution here. Its author, as its manifest names the author: Armin
Ronacher. Section 4(b) asks every changed file to say that it was changed:
every source file taken from MiniJinja names, in the first line of its
documentation, the MiniJinja file it follows and how it is changed, the
crate root naming decision 0030, and `## Files` below says each file's
change and why.

### WHATWG's list of character references

`data/entities-2026-12-31.json` is WHATWG's list of the names HTML gives
characters, <https://html.spec.whatwg.org/entities.json>, as fetched on
2026-12-31 and held byte for byte, to its SHA-256
`d741d877ac77c4194c4ad526b5b4a19aef8dfe411ab840a466891cdbb9f362e6`, which
`tests/entities.rs` checks before it reads it: the list Python's
`html.entities.html5` is made from. `src/entities.rs`'s table of names is
generated from it by `tests/entities.rs` (`cargo xtask build golden --package
atomos-jinja --test entities`). It is part
of the HTML Living Standard, Copyright © WHATWG (Apple, Google, Mozilla,
Microsoft), licensed under the Creative Commons Attribution 4.0
International License (SPDX `CC-BY-4.0`, `LICENSES/CC-BY-4.0.txt`); the
table of names is the list in another form, its names and characters
unchanged.

### Unicode's data

The Unicode Character Database is licensed under the Unicode License v3
(SPDX `Unicode-3.0`). Its notice, as the Unicode Consortium publishes it,
the copyright's years those of `DerivedGeneralCategory-18.0.0.txt`,
`DerivedBidiClass-18.0.0.txt` and `SpecialCasing-18.0.0.txt`:

    UNICODE LICENSE V3

    COPYRIGHT AND PERMISSION NOTICE

    Copyright © 1991-2026 Unicode, Inc.

    NOTICE TO USER: Carefully read the following legal agreement. BY
    DOWNLOADING, INSTALLING, COPYING OR OTHERWISE USING DATA FILES, AND/OR
    SOFTWARE, YOU UNEQUIVOCALLY ACCEPT, AND AGREE TO BE BOUND BY, ALL OF THE
    TERMS AND CONDITIONS OF THIS AGREEMENT. IF YOU DO NOT AGREE, DO NOT
    DOWNLOAD, INSTALL, COPY, DISTRIBUTE OR USE THE DATA FILES OR SOFTWARE.

    Permission is hereby granted, free of charge, to any person obtaining a
    copy of data files and any associated documentation (the "Data Files") or
    software and any associated documentation (the "Software") to deal in the
    Data Files or Software without restriction, including without limitation
    the rights to use, copy, modify, merge, publish, distribute, and/or sell
    copies of the Data Files or Software, and to permit persons to whom the
    Data Files or Software are furnished to do so, provided that either (a)
    this copyright and permission notice appear with all copies of the Data
    Files or Software, or (b) this copyright and permission notice appear in
    associated Documentation.

    THE DATA FILES AND SOFTWARE ARE PROVIDED "AS IS", WITHOUT WARRANTY OF ANY
    KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
    MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT OF
    THIRD PARTY RIGHTS.

    IN NO EVENT SHALL THE COPYRIGHT HOLDER OR HOLDERS INCLUDED IN THIS NOTICE
    BE LIABLE FOR ANY CLAIM, OR ANY SPECIAL INDIRECT OR CONSEQUENTIAL DAMAGES,
    OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS,
    WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION,
    ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THE DATA
    FILES OR SOFTWARE.

    Except as contained in this notice, the name of a copyright holder shall
    not be used in advertising or otherwise to promote the sale, use or other
    dealings in these Data Files or Software without prior written
    authorization of the copyright holder.

## What atomos changed

**atomos's own, from nothing of MiniJinja's:** `case` (titlecase as Python
has it), `entities` and `html` (HTML's character references as Python's
`html.unescape` reads them), `json` (`tojson` as Python's `json.dumps`
writes it), `numeric` (every conversion between an integer and a float),
`printf` (`|format` as Python's `%` formats, after CPython's
`PyUnicode_Format`, in place of MiniJinja's `format_utils`, now its
`formatting`), `repr` (text as Python's `repr()` writes it), `textwrap`
(`wordwrap` as Python's `textwrap` wraps) and `unicode` (what Python's
`str` and `re` say of a character, by Python's definitions over the tree's
one Unicode Character Database), and the tests under `tests/`. Their
headers say they are atomos's own. `unicode`'s tables, `src/unicode/table.rs`,
and `case`'s, `src/case/table.rs`, are generated from the Unicode Character
Database's files `atomos-terminal-text` holds (`DerivedGeneralCategory.txt`
and `DerivedBidiClass.txt`, `SpecialCasing.txt` and `UnicodeData.txt` of
Unicode 18.0.0), by the lint stage's generator
(`atomos_conformance::character_database`): data of Unicode's, licensed
under the Unicode License v3 (SPDX `Unicode-3.0`), whose notice this
file carries, under "Unicode's data" above.

**Left out of the files followed,** as nothing of atomos reaches them
(decision 0030): blocks and `super()`, macros and `caller`, byte values,
the undefined behaviours other than strict, `serde` both ways, the
closure, macro and module objects of the machine, and the macros
`context!`, `args!` and `render!`, each file's in `## Files`. The units
not taken at all -- the loader and with it `include`, `import` and
`extends`, a second syntax, the debug drawing of a template, the
expression compiler, `str.format` and the vendored `self_cell` -- are
`## Not taken`'s.

**Upstream's changes since 2.24.0:** every change of MiniJinja 3.0.0 to
3.1.0 and of its main branch to `f42734b` is read against this crate, one
by one, in a table that is the record the watch of roadmap M3.88 starts
from. Of the 30 fixes read, 5 do not apply (loop controls, blocks and
includes, the expression compiler and debug information are not in the
language kept), and the other 25 are here: 21 in the crate's own way, most
of them earlier and broader than upstream's, and four taken over, each held
by Jinja2's answer rather than MiniJinja's -- the scope of a `set`,
`filter` and `autoescape` block's body (MiniJinja's pull request 1041,
after 3.1.0), the precedence of a unary sign (3.0.0), folding held to a
kibibyte a value (3.1.0), and safe text kept safe by `+`, `*` and `~`
(3.1.0). Each that is a Jinja2 behaviour is held by recorded cases judged
by the python3-jinja2 oracle (roadmap M0.377): those four, and the comparison and
sorting of booleans as 0 and 1 and the first of equal items kept by `max`
and `groupby` (3.1.0), are the cases of
`tests/fixtures/jinja2/upstream.jsonl` that port MiniJinja's own inputs of
them (`block_assignment_scope.html`, `unary_neg_precedence.txt`,
`concat_safe.html`, `mul_safe.html`, `bool_arithmetic.txt`,
`filter-ties.txt`), beside the matrix corpus. An unbounded `elif` chain and
`if`-expression chain, which upstream's main still has, are bounded here.
MiniJinja 3.0.0's interface changes -- `serde` made optional, a `Value`
parameter refusing keyword arguments (`ValueOrKwargs`), mutable `State` --
are changes of a Rust interface the crate does not share, and none is
taken.

## Changes taken

None.

## Upstream tests

MiniJinja's tests at the commit followed are 335 `#[test]` functions -- 36
in the files this crate follows, 6 in two files it does not take
(`minijinja/src/json.rs`, `minijinja/src/loader.rs`) and 293 in 23 files of
`minijinja/tests/` -- and the inputs those tests read from four directories
there, checked against snapshots of MiniJinja's answers. The engine is held
to Jinja2's answers, not to MiniJinja's (decision 0030), so an upstream
test is ported where its input is a template: each input of
`minijinja/tests/inputs/` is listed in
`tests/fixtures/minijinja/inputs.tsv`, by file, as ported to a case of
`tests/fixtures/jinja2/upstream.jsonl` judged by Jinja2 3.1.6 or not ported
with its reason (the reasons are `tests/jinja2.rs`'s `NOT_PORTED`), and
`tests/jinja2.rs` `every_upstream_input_is_ported_once_or_says_why_not`
holds the list and the cases to each other. A test of MiniJinja's Rust
interface is ported where the crate keeps the item it tests, and otherwise
named with what holds the crate instead.

### The inputs

- `minijinja:minijinja/tests/inputs/` -> `tests/fixtures/minijinja/inputs.tsv` -- its 218 templates, one a line: 142 `ported`, and 76 not, 65 of them `one-template`, 5 `no-loop-controls`, 5 `minijinja-api` and 1 `one-syntax`; a context is ported as `{% set %}` before the template, an `.html` input renders as HTML, and three are ported changed, two without the lines of a part of the language decision 0030 leaves out (the file's head says how)
- `minijinja:minijinja/tests/inputs/refs/` -- not ported: its 18 templates are what the inputs include, import or extend; a template stands alone (decision 0030), and each input that loads one is `one-template` in `tests/fixtures/minijinja/inputs.tsv`
- `minijinja:minijinja/tests/fragment-inputs/` -- not ported: its 10 templates render one block of a template that extends another; a template stands alone, with no blocks (decision 0030)
- `minijinja:minijinja/tests/lexer-inputs/` -- not ported: its 24 inputs are checked against snapshots of MiniJinja's token stream, of which other delimiters, line statements, `trim_blocks` and `lstrip_blocks` are a syntax the crate does not read (decision 0030); the lexer is held to Jinja2 by the `syntax` corpus, `tests/jinja2.rs` `the_syntax_cases_render_as_jinja2_does`
- `minijinja:minijinja/tests/parser-inputs/` -- not ported: its 40 inputs are checked against snapshots of MiniJinja's syntax tree, which the crate's differs from (no blocks, macros or imports, an `elif` chain a list); the parser is held to Jinja2 by the `syntax` corpus and its bounds by `src/compiler/parser.rs`'s tests
- `minijinja:minijinja/tests/snapshots/` -- not ported: MiniJinja's own answers to its tests; the crate's recorded answers are Jinja2's, in `tests/fixtures/jinja2/` (decision 0030)

### The test files

- `minijinja:minijinja/tests/test_templates.rs` -- not ported: of its 41 tests, `test_vm` renders `minijinja/tests/inputs/`, each input of which has its fate above; `test_vm_block_fragments` renders `fragment-inputs/`; the other 39 drive MiniJinja's Rust interface -- custom filters and syntax, undeclared variables, the loader, serialisation of Rust structures -- and hold MiniJinja's answers, where the crate's interface is its own, held by `tests/api.rs`, and its answers Jinja2's (decision 0030)
- `minijinja:minijinja/tests/test_compiler.rs` -- not ported: its 6 tests snapshot MiniJinja's instructions and its analysis of a template's names (`compiler::meta`), which the crate's instructions differ from and which it does not keep; folding is held by `src/compiler/parser.rs` `a_constant_inside_a_chain_is_folded_once`
- `minijinja:minijinja/tests/test_deserialization.rs` -- not ported: its 8 tests deserialise values by `serde`, which the crate does not have (decision 0030)
- `minijinja:minijinja/tests/test_environment.rs` -- not ported: its 15 tests drive MiniJinja's `Environment` -- expressions compiled alone, templates added and removed by name, path joins, the unknown-method callback -- which the crate keeps in its own form, held by `tests/api.rs` (`a_default_environment_is_a_new_one`, `a_filter_added_is_one_a_template_can_use`, `the_final_line_break_is_kept`)
- `minijinja:minijinja/tests/test_failing_iteration.rs` -- not ported: its 4 tests drive MiniJinja's `ValueIter::checked` and iterators that fail; the crate's value that holds a failed iteration is held by `tests/api.rs` `a_value_holding_an_error_fails_where_it_is_used` and `an_error_held_in_a_value_reaches_every_filter_that_reads_it`
- `minijinja:minijinja/tests/test_filters.rs` -- not ported: its 38 tests hold MiniJinja's filters to MiniJinja's answers through its Rust interface; each filter here is held to Jinja2's answers by the `builtins` and `matrix` corpora of `tests/jinja2.rs` (decision 0030)
- `minijinja:minijinja/tests/test_format_filter.rs` -- not ported: its 17 tests hold `|format` to MiniJinja's answers; the crate's `|format` is Python's `%`, held to Python by the `printf` and `printf-floats` corpora of `tests/jinja2.rs`
- `minijinja:minijinja/tests/test_fuel.rs` -- not ported: its 7 tests count MiniJinja's fuel, whose costs differ from the crate's (decision 0030's table, measurement 0032), and one of them macros, which the crate does not have; the crate's fuel is held by `tests/api.rs` `the_fuel_bounds_a_render_and_says_so` and its kin
- `minijinja:minijinja/tests/test_fuel_limits.rs` -- not ported: its one test renders 56 templates that must run out of MiniJinja's fuel within a time; the crate's bounds and fuel are held by `tests/api.rs` and the grammar-drawn templates of `tests/properties.rs`
- `minijinja:minijinja/tests/test_lexer.rs` -- not ported: `test_lexer` snapshots `lexer-inputs/` (above), `test_trim_blocks` is `trim_blocks`, which the crate does not have, and `test_overflowing_column` is held by `tests/api.rs` `a_syntax_error_far_along_a_line_says_where`
- `minijinja:minijinja/tests/test_loader.rs` -- not ported: its 10 tests drive the loader, which the crate does not have: a template stands alone (decision 0030)
- `minijinja:minijinja/tests/test_macros.rs` -- not ported: its 20 tests drive macros, `caller` and the macros `context!` and `args!`, which the crate does not have (decision 0030)
- `minijinja:minijinja/tests/test_output_spans.rs` -- not ported: its 9 tests drive `Template::render_with_spans`, a map of the output to the source the crate does not have; an error says where by line and column (`tests/api.rs` `an_error_while_rendering_says_where`)
- `minijinja:minijinja/tests/test_parser.rs` -- not ported: its one test snapshots `parser-inputs/` (above)
- `minijinja:minijinja/tests/test_regressions.rs` -- not ported: its 13 tests hold MiniJinja's answers to regressions through its Rust interface, one of them `super()` in an included template, which the crate does not have; each template behaviour among them is held to Jinja2 by the recorded cases (`corners`, `edges` and `matrix`)
- `minijinja:minijinja/tests/test_set_unpacking.rs` -- not ported: its 3 tests hold `{% set a, b = ... %}` to MiniJinja's answers; the crate's is held to Jinja2 by the `syntax` corpus
- `minijinja:minijinja/tests/test_state.rs` -- not ported: its 10 tests drive MiniJinja's `State` -- temporaries, extensions, blocks rendered alone, includes -- most of which the crate does not have; the state a filter sees is held by `tests/api.rs` `a_render_shows_itself_to_an_object_it_calls`
- `minijinja:minijinja/tests/test_tests.rs` -- not ported: its 3 tests hold MiniJinja's tests (`is ...`) to MiniJinja's answers; each here is held to Jinja2 by the `builtins` and `matrix` corpora
- `minijinja:minijinja/tests/test_tuples.rs` -- not ported: its 6 tests drive MiniJinja's tuples (since 3.0.0), which the crate does not have: a tuple is a list (`tuple-is-list`, decision 0030)
- `minijinja:minijinja/tests/test_undefined.rs` -- not ported: its 6 tests drive the lenient, semi-strict, chainable and strict undefined behaviours; the crate has Jinja2's `StrictUndefined` alone, held to Jinja2 by the `undefined` corpus
- `minijinja:minijinja/tests/test_untrusted_size_hints.rs` -- not ported: its 2 tests hand MiniJinja iterators that lie about their length; the crate's bound on what it gathers is held by `tests/api.rs` `batches_and_slices_make_no_list_past_the_bound` and `an_iterable_is_a_sequence_only_where_it_knows_its_length`
- `minijinja:minijinja/tests/test_value.rs` -- not ported: its 54 tests drive MiniJinja's `Value` interface -- conversions to and from Rust and `serde`, objects, downcasts, keyword arguments, mutable state -- which the crate keeps in its own form, held by `tests/api.rs` (`rust_values_become_the_kinds_a_template_knows`, `values_are_asked_as_a_template_asks_them`, `values_order_and_hash_as_equals_should` and the objects' tests)
- `minijinja:minijinja/tests/test_vm.rs` -- not ported: its 16 tests run hand-built instructions on MiniJinja's machine, whose instructions the crate's differ from; the machine is held by every corpus of `tests/jinja2.rs` through templates, and its depth by `tests/api.rs` `a_loop_nested_past_five_hundred_is_refused`

### The tests in the files followed, and in two not taken

- `minijinja:minijinja/src/compiler/instructions.rs` `test_sizes` -> `src/compiler/instructions.rs` `an_instruction_stays_32_bytes`
- `minijinja:minijinja/src/compiler/lexer.rs` `test_is_basic_tag` -> `src/compiler/lexer.rs` `a_basic_tag_is_skipped_only_by_its_own_name_with_its_whitespace_marker`
- `minijinja:minijinja/src/compiler/lexer.rs` `test_basic_identifiers` -> `src/compiler/lexer.rs` `an_identifier_may_begin_with_an_underscore_but_not_with_a_digit`
- `minijinja:minijinja/src/defaults.rs` `test_default_uto_escape` -- not ported: escaping chosen by a template's file name, which the crate does not do; an environment escapes every template or none (`Environment::set_html_escaped`, decision 0030)
- `minijinja:minijinja/src/utils.rs` `test_memstr` -- not ported: `memstr`, a search helper the crate does not keep
- `minijinja:minijinja/src/utils.rs` `test_memchr_any` -- not ported: `memchr_any`, a search helper the crate does not keep
- `minijinja:minijinja/src/utils.rs` `test_small_u64_format_cache_bounds` -- not ported: a cache of small integers' text the crate does not keep
- `minijinja:minijinja/src/utils.rs` `test_small_u64_format_large_values_are_not_cached` -- not ported: a cache of small integers' text the crate does not keep
- `minijinja:minijinja/src/utils.rs` `test_html_escape` -> `src/escaping.rs` `html_escaping_writes_markupsafes_entities_and_keeps_a_slash` -- markupsafe's five entities, where MiniJinja's six escape the slash too
- `minijinja:minijinja/src/utils.rs` `test_unescape` -> `src/compiler/lexer.rs` `unescaping_reads_pythons_escapes_keeps_unknown_ones_and_refuses_broken_ones` -- Python's escapes
- `minijinja:minijinja/src/utils.rs` `test_splitn_whitespace` -> `src/splitting.rs` `splitting_on_whitespace_gives_at_most_n_parts_and_keeps_the_last_whole` -- Python's white space
- `minijinja:minijinja/src/value/argtypes.rs` `test_as_f64` -> `src/value/argtypes.rs` `an_integer_or_a_float_converts_to_an_f64`
- `minijinja:minijinja/src/value/argtypes.rs` `test_split_kwargs` -> `src/value/argtypes.rs` `keyword_arguments_are_split_from_the_positional_rest`
- `minijinja:minijinja/src/value/argtypes.rs` `test_value_rejects_kwargs` -- not ported: a parameter of type `Value` refusing keyword arguments (MiniJinja 3.0.0's `ValueOrKwargs`), a change of MiniJinja's Rust interface the crate's `ArgType` does not carry
- `minijinja:minijinja/src/value/argtypes.rs` `test_kwargs_fails_string_conversion` -> `src/value/argtypes.rs` `keyword_arguments_are_refused_as_a_string`
- `minijinja:minijinja/src/value/argtypes.rs` `test_optional_none` -> `src/value/argtypes.rs` `an_optional_argument_is_none_for_none_and_silent_undefined_but_not_for_undefined`
- `minijinja:minijinja/src/value/merge_object.rs` `test_merge_object` -- not ported: `merge_maps`, which merges values that are no tables, not kept; the crate's merged tables are held by `tests/api.rs` `a_chain_of_table_merges_stays_flat`
- `minijinja:minijinja/src/value/mod.rs` `test_dynamic_object_roundtrip` -- not ported: `Value::from_dyn_object`, an object handed in by a pointer its caller keeps, which the crate does not have; an object is handed in by `Value::from_object`
- `minijinja:minijinja/src/value/mod.rs` `test_string_char` -- not ported: a value converted to a Rust `char`, a conversion the crate does not keep
- `minijinja:minijinja/src/value/mod.rs` `test_sizes` -> `src/value/mod.rs` `a_value_takes_twenty_four_bytes`
- `minijinja:minijinja/src/value/mod.rs` `test_cmp_number_no_exact_coercion` -> `src/value/mod.rs` `integers_and_floats_compare_exactly_without_coercion`
- `minijinja:minijinja/src/value/ops.rs` `test_neg` -> `src/value/ops.rs` `negating_the_smallest_integer_is_refused_as_out_of_range`
- `minijinja:minijinja/src/value/ops.rs` `test_wide_int_math` -- not ported: MiniJinja's integers past `i128`, which the crate does not have: an integer ends at 128 bits (`integers-128-bits`, decision 0030)
- `minijinja:minijinja/src/value/ops.rs` `test_string_repeat_size_limit` -> `src/value/ops.rs` `repeating_text_is_refused_past_sixteen_mib_and_made_up_to_it`
- `minijinja:minijinja/src/value/ops.rs` `test_pow_negative_int_exponent` -> `tests/jinja2.rs` `the_matrix_cases_render_as_jinja2_does` -- replaced: a power of every kind of value, held to Jinja2's answers
- `minijinja:minijinja/src/value/ops.rs` `test_adding` -> `src/value/ops.rs` `adding_numbers_or_strings_works_and_mixed_kinds_or_overflow_are_refused`
- `minijinja:minijinja/src/value/ops.rs` `test_repeated_seq_add_does_not_overflow_stack` -> `src/value/ops.rs` `adding_sequences_again_and_again_does_not_overflow_the_stack`
- `minijinja:minijinja/src/value/ops.rs` `test_sized_iterable_add_stays_lazy` -> `src/value/ops.rs` `adding_to_a_sized_iterable_stays_lazy`
- `minijinja:minijinja/src/value/ops.rs` `test_unsized_iterable_add_stays_lazy` -> `src/value/ops.rs` `adding_to_an_unsized_iterable_stays_lazy`
- `minijinja:minijinja/src/value/ops.rs` `test_subtracting` -> `src/value/ops.rs` `subtracting_numbers_works_and_strings_are_refused`
- `minijinja:minijinja/src/value/ops.rs` `test_dividing` -> `src/value/ops.rs` `dividing_numbers_gives_a_float_and_strings_or_overflow_are_refused`
- `minijinja:minijinja/src/value/ops.rs` `test_floor_division_and_modulo` -> `tests/jinja2.rs` `the_matrix_cases_render_as_jinja2_does` -- replaced: `//` and `%` toward negative infinity, held to Jinja2's answers
- `minijinja:minijinja/src/value/ops.rs` `test_concat` -> `tests/jinja2.rs` `the_matrix_cases_render_as_jinja2_does` -- replaced: `~` of every kind of value, held to Jinja2's answers
- `minijinja:minijinja/src/value/ops.rs` `test_slicing` -> `src/value/ops.rs` `slicing_a_sequence_follows_pythons_start_stop_and_step`
- `minijinja:minijinja/src/value/ops.rs` `test_string_slicing` -> `src/value/ops.rs` `slicing_text_follows_pythons_start_stop_and_step`
- `minijinja:minijinja/src/value/ops.rs` `test_bytes_slicing` -- not ported: byte values, which the crate does not have (decision 0030)
- `minijinja:minijinja/src/json.rs` -- not ported: its 5 tests hold MiniJinja's JSON writer, a unit not taken (`## Not taken`); the crate's `tojson` is held to Python's `json.dumps` by `src/json.rs` `values_are_written_as_python_writes_them` and the `builtins` corpus
- `minijinja:minijinja/src/loader.rs` -- not ported: its one test joins template paths for the loader, a unit not taken: a template stands alone (decision 0030)
- `minijinja` documentation examples: 93 -- not ported: the Rust examples of the files followed show MiniJinja's Rust interface -- `Environment::add_template`, `context!`, the loader, `serde` values, objects -- which the crate does not keep or keeps in its own form, held by `tests/api.rs`; the crate's documentation shows templates as `jinja` blocks, which are no doc tests

## Names

The renames of the files below that a reader of upstream's code meets
first; the rest of the crate's names follow its own rules.

- `minijinja:minijinja/src/compiler/ast.rs` `IfExpr` -> `src/compiler/ast.rs` `IfElse`
- `minijinja:minijinja/src/compiler/ast.rs` `Expr::IfExpr` -> `src/compiler/ast.rs` `Expr::IfElse`
- `minijinja:minijinja/src/compiler/ast.rs` `MAX_FOLDED_SIZE` -> `src/compiler/ast.rs` `FOLDED_TEXT_MAX` -- upstream's bounds an operator's estimated allocation, the crate's the text of one value folded
- `minijinja:minijinja/src/compiler/lexer.rs` `Tokenizer` -> `src/compiler/lexer.rs` `Lexer`
- `minijinja:minijinja/src/compiler/lexer.rs` `tokenize` -> `src/compiler/lexer.rs` `lex`
- `minijinja:minijinja/src/compiler/parser.rs` `parse` -> `src/compiler/parser.rs` `read`
- `minijinja:minijinja/src/output.rs` `WriteWrapper::take_err` -> `src/output.rs` `WriteWrapper::take_error`
- `minijinja:minijinja/src/output.rs` `Output::take_uncharged_bytes` -> `src/output.rs` `Output::take_unpaid`
- `minijinja:minijinja/src/utils.rs` `UndefinedBehavior::assert_value_not_undefined` -> `src/undefined.rs` `assert_defined` -- a function, as strict is the one behaviour
- `minijinja:minijinja/src/utils.rs` `UndefinedBehavior::handle_undefined` -> `src/undefined.rs` `undefined_lookup` -- a function, as strict is the one behaviour

## Not taken

What of its upstream's `minijinja/src/` the crate does not take, a unit
each, and why (CONTRIBUTING §5d rule 47); the units are those of
`ci/adopted/minijinja.units`.

- `minijinja:minijinja/src/debug.rs` -- the debug drawing of a template, which carries the template's text into an error; an error here carries no template's text and says where by line and column (decision 0018, `src/error.rs`)
- `minijinja:minijinja/src/expression.rs` -- an expression compiled and evaluated outside a template; the crate compiles whole templates alone, and decision 0030 leaves the expression compiler out
- `minijinja:minijinja/src/formatting.rs` -- `|format`'s formatting, printf's and `str.format`'s (MiniJinja's `format_utils` before 3.0.0); printf's is atomos's own, `src/printf.rs`, after CPython's `PyUnicode_Format`, and `str.format` is Python's method, which decision 0030 leaves out
- `minijinja:minijinja/src/json.rs` -- MiniJinja's own JSON writer for `tojson` (since 3.0.0), written as `serde_json` writes; `tojson` is atomos's own `src/json.rs`, written as Python's `json.dumps` writes, keys sorted and every character past ASCII escaped (decision 0030)
- `minijinja:minijinja/src/loader.rs` -- the loader and with it `include`, `import` and `extends`; a template stands alone, compiled from its own source (decision 0030)
- `minijinja:minijinja/src/macros.rs` -- `ok!` and `some!`, the try operator without its conversion, a language of their own inside the logic (CONTRIBUTING §5d rule 46); `?` is written in their place, but where it carried a large value through `Try` on the hottest paths -- the lexer's token, 1.6 to 2.4 % of the instructions; the machine's value looked up, 0.2 to 0.3 % -- the result is matched whole (measurement 0517, roadmap M0.166)
- `minijinja:minijinja/src/syntax.rs` -- a second syntax: other delimiters, line statements and comments; the crate reads Jinja2's delimiters alone, one syntax for every template (decision 0030)
- `minijinja:minijinja/src/vendor/` -- the vendored `self_cell`, which keeps a template's source and what borrows it together by `unsafe`; the crate's `Template` borrows its source by a lifetime, and the crate forbids `unsafe` (`src/lib.rs`)

## Files

- `minijinja:minijinja/src/compiler/ast.rs` -> `src/compiler/ast.rs` -- no nodes for blocks, macros or other templates; constants folded as the parser builds each node, once, to a kibibyte of text a value and a mebibyte a template; an `if` statement's `elif`s a list, not `if`s nested in `else`s; each node holds its depth and the place of its deepest leaf, and one past `MAX_DEPTH`, 1,000 levels, is not made but refused at that place: a template stands alone, folding is work before a render and bounded as a render is, and a long `elif` chain must not nest the tree past the stack, nor any tree be deeper than what walks it can descend (decision 0030, measurement 0546)
- `minijinja:minijinja/src/compiler/codegen.rs` -> `src/compiler/codegen.rs` -- no blocks, macros or other templates to lower; the body of a `set`, `filter` or `autoescape` block a scope of its own: a template stands alone, and the scope is Jinja2's (decision 0030)
- `minijinja:minijinja/src/compiler/instructions.rs` -> `src/compiler/instructions.rs` -- no instructions for blocks, macros or other templates, and no record of a template's names: a template stands alone, and the analysis of its names is not kept (decision 0030)
- `minijinja:minijinja/src/compiler/lexer.rs` -> `src/compiler/lexer.rs` -- Jinja2's delimiters alone, no configurable syntax; a string literal's escapes read as Python reads them; a bracket's balance moved by the table of single characters' operators, not by a macro: one syntax, Python's answers where they could differ (decision 0030), and no macro a language of its own inside the logic (CONTRIBUTING §5d rule 46)
- `minijinja:minijinja/src/compiler/mod.rs` -> `src/compiler/mod.rs` -- without `meta`, the analysis of a template's names: the crate's interface has no `undeclared_variables` for it to serve
- `minijinja:minijinja/src/compiler/parser.rs` -> `src/compiler/parser.rs` -- every way the parser recurses bounded at MiniJinja's 150 levels, a nested `else` of an `if` expression read in a loop; every node made through `ast::Spanned::new`, which refuses a tree deeper than 1,000 levels before anything walks it; a sign bound as Jinja2's `parse_unary` binds it; its macros written as methods -- a level's chain of operators, a token expected, skipped or looked at, one level nested -- the token expected or skipped named by a pattern, not compared, and the token stream's answer matched whole where the token is kept or looked at: a chain the parser reads flat nested the tree past the stack of what walks it, and the precedence is Jinja2's (decision 0030, measurement 0546), and no macro is a language of its own inside the logic (CONTRIBUTING §5d rule 46); not-forwarded: waits for the owner
- `minijinja:minijinja/src/compiler/tokens.rs` -> `src/compiler/tokens.rs` -- its items visible to the crate alone; lines and columns counted in 32 bits: the tokens are no interface of the crate's, and a template's line past 65,535 must still say where (decision 0030)
- `minijinja:minijinja/src/defaults.rs` -> `src/defaults.rs` -- Jinja2's built-ins by their names, those Q-127 added among them, and no escaping chosen by a file's name: the engine is Jinja2's language, and an environment escapes every template or none (decision 0030)
- `minijinja:minijinja/src/environment.rs` -> `src/environment.rs` -- no loader, no debug mode and no second syntax: a template stands alone, an error carries no template's text, and there is one syntax (decisions 0018 and 0030)
- `minijinja:minijinja/src/error.rs` -> `src/error.rs` -- only the kinds the engine raises, and no template's text carried in an error: what a template error says is decision 0018's, and a kind nothing raises is a claim nothing holds (decision 0030)
- `minijinja:minijinja/src/filters.rs` -> `src/filters.rs` -- Jinja2's filters but `pprint`, `urlize` and `random`; Python's answers where MiniJinja's differ; those Q-127 added among them: the engine is held to Jinja2, and a configuration rendered twice is the same file (decision 0030)
- `minijinja:minijinja/src/functions.rs` -> `src/functions.rs` -- `range`, `dict` and `namespace`, and Jinja2's `cycler` and `joiner` added; `debug()` gone: Jinja2's functions are the engine's, and `debug()` is MiniJinja's alone (decision 0030)
- `minijinja:minijinja/src/lib.rs` -> `src/lib.rs` -- the crate's description and its public items; no cargo features, no loader, no `serde`: the crate is atomos's engine of one configuration, depending on nothing (decision 0030)
- `minijinja:minijinja/src/output.rs` -> `src/output.rs` -- every write bounded at 16 MiB and paid for in fuel, always, with no spans of the output: what a render makes is bounded whatever the build (decision 0030)
- `minijinja:minijinja/src/template.rs` -> `src/template.rs` -- a template stands alone, with no blocks, macros or loader, and its source past 16 MiB refused: decision 0030's engine, and every offset into a source held in 32 bits
- `minijinja:minijinja/src/tests.rs` -> `src/predicates.rs` -- Jinja2's tests, `callable` added: named apart from the crate's own tests, and Jinja2's tests are the engine's (Q-127, decision 0030)
- `minijinja:minijinja/src/utils.rs` -> `src/bounds.rs` -- the size hint taken; the bounds on text and lists and the errors past them atomos's own: what a render makes is bounded (decision 0030)
- `minijinja:minijinja/src/utils.rs` -> `src/escaping.rs` -- markupsafe's five entities, as Jinja2 writes them, not MiniJinja's six; text joined as markupsafe's `Markup` joins it: the engine escapes as Jinja2 does (decision 0030)
- `minijinja:minijinja/src/utils.rs` -> `src/splitting.rs` -- lines and words split where Python's `str` splits them: Python's answers where they could differ (decision 0030)
- `minijinja:minijinja/src/utils.rs` -> `src/undefined.rs` -- Jinja2's `StrictUndefined` the one behaviour: a name nobody set is a refusal (decision 0030)
- `minijinja:minijinja/src/value/argtypes.rs` -> `src/value/argtypes.rs` -- the names of keyword arguments copied out paid for in fuel; no `serde` and no `ValueOrKwargs`: work inside an instruction pays as an instruction does, and the crate's interface is its own (decision 0030, measurement 0032)
- `minijinja:minijinja/src/value/merge_object.rs` -> `src/value/merge_object.rs` -- each part looked through paid for in fuel: work inside an instruction pays as an instruction does (decision 0030, measurement 0032)
- `minijinja:minijinja/src/value/mod.rs` -> `src/value/mod.rs` -- no byte values and no tuples; a value nested at most 100 levels deep, checked once per object when made; equality that refuses an undefined item where Python compares one: values without end overflowed the stack, a tuple is a list, and an undefined item is a refusal (decision 0030); not-forwarded: waits for the owner
- `minijinja:minijinja/src/value/namespace_object.rs` -> `src/value/namespace_object.rs` -- a namespace that cannot hold itself, equal only to itself: a namespace printed while it held itself deadlocked, and Python's namespace is equal only to itself (decision 0030); not-forwarded: waits for the owner
- `minijinja:minijinja/src/value/object.rs` -> `src/value/object.rs` -- the erased object a trait object, with no `unsafe`: the crate forbids `unsafe` (`src/lib.rs`)
- `minijinja:minijinja/src/value/ops.rs` -> `src/value/ops.rs` -- integers checked at 128 bits throughout and refused past them, `//` and `%` toward negative infinity, a division by nought refused; a slice and a repetition a list, where MiniJinja's are lazy streams: the engine answers as Python does, and a list is compared and ordered as one (decision 0030)
- `minijinja:minijinja/src/value/type_erase.rs` -> `src/value/object.rs` -- a trait object, where MiniJinja builds a table of functions by hand with `unsafe`: the crate forbids `unsafe` (`src/lib.rs`)
- `minijinja:minijinja/src/vm/context.rs` -> `src/vm/context.rs` -- no closure a macro would capture: the crate has no macros (decision 0030)
- `minijinja:minijinja/src/vm/fuel.rs` -> `src/vm/fuel.rs` -- the counter the thread's while a render runs, so that work inside a value pays as an instruction does: MiniJinja's tracker is reached only where its state is, and fuel is always counted (decision 0030, measurement 0032)
- `minijinja:minijinja/src/vm/loop_object.rs` -> `src/vm/loop_object.rs` -- its length always known, and the items beside the current one kept only when asked for: Jinja2's `loop.length` is always there, and nothing is kept that no body asks for (decision 0030)
- `minijinja:minijinja/src/vm/mod.rs` -> `src/vm/mod.rs` -- the fuel always counted, never optional; no blocks, macros or other templates; an instruction one step that moves the counter and returns its error, placed by the loop, not a macro's early return; each family of operators one arm: the work is bounded always, a template stands alone (decision 0030), and no macro is a language of its own inside the logic (CONTRIBUTING §5d rule 46)
- `minijinja:minijinja/src/vm/state.rs` -> `src/vm/state.rs` -- no blocks, macros, temporaries, extensions or loaded templates: a template stands alone (decision 0030)
- own -> `src/case/mod.rs` -- titlecase as Python's `str.capitalize` has it
- own -> `src/case/table.rs` -- its table, generated from the tree's Unicode Character Database
- own -> `src/entities.rs` -- HTML's character references as Python's `html` module holds them, generated by `tests/entities.rs` from WHATWG's list
- own -> `src/html.rs` -- HTML's character references read as Python's `html.unescape` reads them
- own -> `src/json.rs` -- `tojson` as Python's `json.dumps` writes it
- own -> `src/numeric.rs` -- every conversion between an integer and a float
- own -> `src/printf.rs` -- `|format` as Python's `%` formats
- own -> `src/repr.rs` -- text as Python's `repr()` writes it
- own -> `src/textwrap.rs` -- `wordwrap` as Python's `textwrap` wraps
- own -> `src/unicode/mod.rs` -- what Python's `str` and `re` say of a character
- own -> `src/unicode/table.rs` -- its tables, generated from the tree's Unicode Character Database
