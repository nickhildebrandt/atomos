# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| jaq | crates.io | 3.2.0 | 3.2.0 | MIT |
| jaq-all | crates.io | 0.4.0 | 0.4.0 | MIT |
| jaq-core | crates.io | 3.1.2 | 3.1.2 | MIT |
| jaq-json | crates.io | 2.0.3 | 2.0.3 | MIT |
| jaq-std | crates.io | 3.0.4 | 3.0.4 | MIT |

This crate, atomos's `jq`, is adopted code: **jaq** 3.2.0 (repository
<https://github.com/01mf02/jaq>), a clone of jq written in Rust, with the
four crates of its release it is built from -- jaq-all 0.4.0, jaq-core
3.1.2, jaq-json 2.0.3 and jaq-std 3.0.4 -- taken in on 2026-12-29 (block
jaqadopt, roadmap M24.46; the owner, D-20261223-0305: jaq adopted as jq, a
program of its own) and held to atomos's rules. crates.io's archives and
their SHA-256:

- `jaq-3.2.0.crate`: `6524de4a0df440def57d2dc0719d36922b3852c5455b6040daa90e2b2e67189a`
- `jaq-all-0.4.0.crate`: `6603050d25bb91f796fdcf47fbc2f1e171aee9cacb2a9087114f165e60183b11`
- `jaq-core-3.1.2.crate`: `723ad9253808e95daa2d10ad5b258ac4e65c07003e223e08d1d8734c2942d606`
- `jaq-json-2.0.3.crate`: `4be2f53207ffb1313a2d2ad819cfa8bfaa7936cb85a110eda10fd5da822cec94`
- `jaq-std-3.0.4.crate`: `56b378d4f7587d332111a92608348db6d6b9b8f7cb5ee1d2bd162ec715d7c5bf`

jaq is named here as the origin only; the code is atomos's own, held to
atomos's whole standard, and compatible with nothing upstream. Upstream is
watched: the CI driver (`cargo xtask adopted`) fails the `deps` stage where
an advisory names a version followed, and a newer release that changes a
file named below is a dated work item. The crate's origin is declared in
its manifest's `[package.metadata.atomos.origin]`, the upstream files it
follows are hashed in `ci/adopted/<upstream>.sha256` and its units listed
in `ci/adopted/<upstream>.units`, and stage 1's conformance rule
C-ORIGIN-1 holds the three equal.

## Licence

jaq and its four crates are licensed MIT, as each manifest says
(`license = "MIT"`), and name one author: Michael Faerber. The release's
crate archives carry no licence file of their own, so the notice below is
MIT's text as the SPDX licence list gives it, with the copyright line its
author's name makes; the year and wording of the copyright line in the
repository's own licence file are to be checked against it (open item of
the block jaqadopt: this lane reads no web page). The notice must travel
with every copy and substantial portion:

    Copyright (c) Michael Faerber

    Permission is hereby granted, free of charge, to any person obtaining a copy
    of this software and associated documentation files (the "Software"), to deal
    in the Software without restriction, including without limitation the rights
    to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
    copies of the Software, and to permit persons to whom the Software is
    furnished to do so, subject to the following conditions:

    The above copyright notice and this permission notice shall be included in
    all copies or substantial portions of the Software.

    THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
    IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
    FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
    AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
    LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
    OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
    THE SOFTWARE.

atomos's changes are licensed Apache-2.0, atomos's own licence (the text is
in `LICENSES/Apache-2.0.txt`); MIT permits that, and the notice above
travels with the crate in this file. Every source file says in its header
which part of jaq it follows and what is atomos's own.

## What atomos changed

The crate is one program and one library: the language (`src/language/`,
from jaq-core, its definitions `data/language.jq`), the standard library
(`src/library/` and `data/library.jq`, from jaq-std), the values
(`src/value/` and `data/value.jq`, from jaq-json), and the command (`src/command/`, from jaq
and jaq-all). jaq's split into crates served other programs built on its
language; atomos has one, so the crates' boundaries became modules, every
item `pub(crate)`, and the command's [`run`](src/command/mod.rs) the
public way in, over an explicit context of standard streams and
environment, beside `compiles` for the fuzz target and `on_a_thread`, the
program's run on its own stack.

- **JSON by atomos-json alone** (D-20261223-0309). jaq-json's reader and
  writer over hifijson are not taken in: every input is read by
  atomos-json's `StreamDeserializer`, every output written by its styled
  writer (`atomos_json::to_writer_styled`, new for jq: jq's indentation,
  ASCII escapes and colours). A value is read through serde's visitor, an
  object's members kept in the order read.
- **Numbers.** jaq-json's numbers are a machine integer, a big integer, a
  double or a decimal kept as its text; atomos's are a machine integer of
  64 bits, a double, and a number as written (roadmap M24.46): one read
  that no integer of 64 bits and no double holds -- an integer beyond 64 bits, more digits than a
  double keeps, `1e400` -- handed over as its text by atomos-json's one
  reader (`Deserializer::numbers_as_written`) up to 4,096 bytes, and kept
  so, no big integer of its own. Every number is given back as it was
  read unless a filter computes with it: such a number is written in jq's
  form of a number it read (decNumber's to-scientific-string, `1e400` as
  `1E+400`), compared and sorted by the value it is, exactly, as jq 1.7.1
  compares the numbers it reads; computing with it -- arithmetic, `length`,
  `floor` and every function of doubles -- takes the double nearest it, as
  jq does, an infinity past the largest double (written as the largest),
  and a minus before it keeps it as written with its sign turned. A number
  a double holds -- the shortest text of the double is the same number --
  is read as that double. NaN is written `null` and an infinity the
  largest finite double of its sign, as jq writes them, not as jaq does.
- **Objects.** jaq-json's objects are `indexmap`'s maps under foldhash;
  no decision names either, so an object is the crate's own ordered map
  (`src/value/map.rs`): members in their order, found by a hash of their
  names, equal regardless of order.
- **The command line** is read by atomos-arguments, as every program of
  atomos reads its own (D-20261223-0659-4), not by jaq's own reader; jq's
  two-word options (`--arg NAME VALUE` and its kin) are its one named
  extension, `Scanner::take_word`.
- **The standard library.** `bstr`, `aho-corasick`, `urlencoding`,
  `base64`, `libm`, `log` and `jiff` 0.2 are replaced by the standard
  library, atomos-uri's percent-encoding, atomos-cryptography's base64,
  exact arithmetic on doubles and the workspace's `jiff` 1; `debug` and
  `stderr` say their text through the command, which writes it to standard
  error between outputs.
- **The language.** Module files (`import`, `include`, `-L`) are refused:
  jaq's loader reads them through an arena that outlives the program,
  which the first cut does not take in; `load/arbitrary.rs`, the fuzzing
  harness's generator of programs, is not taken. `dyn-clone` and
  `once_cell` are replaced by the standard library.
- **Errors.** Every error is a type of the crate's own; no `String` is an
  error, and no panic stands outside the tests.

### Where `jq` differs from jq

The reference is jq 1.7.1 (Debian's 1.7.1-6+deb13u4), against which
every case and measurement of this crate was run; jq 1.8 becomes the
reference once its test suite is taken in (below, `## Upstream tests`). Where `jq` does
otherwise than jq 1.7.1, or does not yet what it does:

- no regular-expression filters (`test`, `match`, `capture`, `scan`,
  `split/2`, `splits`, `sub`, `gsub`): they wait for atomos-patterns
  (the adopted regular-expression stack, roadmap M24.36);
- no module files: `import`, `include`, `modulemeta`, `-L`;
- no `--stream`, `--stream-errors`, `--seq`, `--raw-input0`,
  `--in-place`, `--from` and `--to`, `--library-path`, `--run-tests`;
- the math functions `erf`, `erfc`, `exp10`, `j0`, `j1`, `jn`, `y0`, `y1`,
  `yn`, `lgamma`, `tgamma`, `gamma` and `lgamma_r` are missing;
- missing too: `$__loc__`, `input_line_number`, `@base32`, `@base32d`,
  `builtins`, `get_search_list`, `have_literal_numbers`, `have_decnum`,
  `isvalid` (and jq 1.8's `toarray` and `trimstr`, which jq 1.7.1 lacks
  as well);
- a filter nested more than 128 deep is refused as one that does not
  compile (C-DEPTH-1), where jq's parser reads deeper: each bracket,
  `try`, `reduce`, `if`, `elif` and part of a path counts a level, a `|`
  or a binding one for the rest of its chain, and any other operator one
  until the next `,` or `|`, so a chain of more than 128 `|`, or of 128
  `+` in one item, is refused; a list, an object and a string of any
  length are read;
- two NaNs are equal in the order `sort`, `unique`, `group_by`, `min`,
  `max` and `<` use, where in jq 1.7.1 `nan < nan` is `true` and
  `[nan, nan] | unique` keeps both (an order that is not total lets
  Rust's sort panic);
- a fractional slice start below zero is cut toward zero before the
  array's length is added (`.[-1.5:]` of four items is `.[-1:]`), where
  jq adds the length first (`.[2:]`);
- a number an integer of 64 bits or a double holds is written from its
  value, not its literal text, where jq 1.7.1 keeps every number's text:
  a double that is a whole number is written `3.0` where jq writes `3`,
  `-0` is written `-0.0`, and `1e3` `1000.0` where jq 1.7.1 writes its
  literal `1E+3`; a double computed is written in its shortest digits,
  `1.8446744073709552e+19` where jq writes `18446744073709552000`;
- a number as written compares with a double by the values both are,
  exactly, where jq compares the two as doubles: `. == (. + 0)` of
  `18446744073709551615` is `false` here and `true` in jq 1.7.1, as an
  order of numbers that is not transitive lets Rust's sort panic;
- a minus before a number as written keeps it as written, its sign
  turned, where jq 1.7.1 computes a double (`-.` of `18446744073709551615`
  is `-18446744073709551615` here, `-18446744073709552000` there), so that
  `-9223372036854775809` in a filter is the number written;
- the sum, difference and product of two integers are an integer while
  64 bits hold it, as in jaq, where jq 1.7.1 computes them as doubles: `9007199254740992 + 1` is `9007199254740993`, where jq gives
  `9007199254740992`; two numbers compare by the values they are, an
  integer and a double exactly, as jq 1.7.1 compares the numbers it reads
  (`[9007199254740993, 9007199254740992.0] | unique` keeps both in each),
  so that only a number jq computed differs;
- an input that is no JSON ends the run with the status 2, where jq 1.7.1
  exits 5 ("unknown error") after the outputs before it: 2 is the status
  jq's manual gives a system error and REQ-JQ-2 every input that cannot be
  read, which keeps an unreadable input apart from an error the filter
  raised;
- `--help` and `--version` whose output cannot be written end with the
  status 2, as every other output that cannot be written does, where jq
  1.7.1 ends them with 0;
- a refused `JQ_COLORS` is said in atomos's words, where jq says "Failed
  to set $JQ_COLORS"; the colours are jq's and so is the text a terminal
  shows, but the control sequences stand otherwise: each token is closed
  by `ESC [ 0 m` after it, where jq leaves the container's colour open into
  the white space after it;
- an input nested more than 127 deep is refused (atomos-json's depth),
  where jq reads 10,000;
- an error at run time says the file it was read from, not its line;
  messages are jaq's and atomos's wording, not jq's;
- `@base64d` decodes as OpenSSL does, white space within accepted;
- `fromdateiso8601` and `fromdate` read a date-time by atomos's one
  reader of a date-time another writes, `atomos-timestamp` (roadmap
  M3.422), where jq 1.7.1 reads its one form, `%Y-%m-%dT%H:%M:%SZ`, alone:
  each date-time of that form is answered as jq answers it, a leap
  second's `:60` the next second, as in jq (`data/tests/dates.test`, the
  24 inputs run on both). Where they differ, each for its reason:
  - RFC 3339's other forms are read where jq refuses them -- `t` and `z`
    for `T` and `Z`, an offset (`+01:00`, `-00:00`), a fraction, read to
    the microsecond (`fromdate` reads one, below) -- and RFC 9557's
    elective suffix after them is passed over: atomos reads an instant
    another writes by RFC 3339's grammar wherever it reads one
    (REQ-FORMAT-308), and the offset written decides the instant, as RFC
    9557 section 3.3 has it;
  - a day its month does not have, the 29th of February of a common
    year, is refused, where jq reads the day after it, the first of March:
    RFC 3339 section 5.7 has no such date, and a date read as another is a
    value misread;
  - a leap second outside the last minute of a month's last day in UTC, a
    `:60` on the second day of a month, is refused, where jq reads the next
    second: RFC 3339 section 5.7 places a leap second there alone;
  - a critical suffix atomos does not act on, or one the text contradicts
    (`[!foo=bar]`, `[!u-ca=hebrew]`, `+02:00[!Europe/Berlin]` in January),
    is refused, as jq refuses every suffix: RFC 9557 sections 3.3 and 3.4
    ask a reader to refuse it;
  - a refusal says the reader's words and the character it stands at
    (``expected `T`, at character 11``), where jq says the date does not
    match its format: one refusal of a date-time throughout atomos, which
    names its place (CONTRIBUTING §6);
- found against jq 1.7.1 (Debian's, the cases of `data/tests/language.test`
  and `library-and-values.test`), jaq's answers kept: `implode` refuses a
  number that is not an integer and takes a negative one as a byte;
  `ldexp` and `scalbln` refuse an exponent that is not an integer;
  `@htmld` exists; `bsearch` of no array is an error, where jq gives
  `-1`; `.[{"start": 1}]` reads a missing `end` as no bound, where jq
  refuses it; an update of a string's slice succeeds, where jq refuses
  it; `"ab" * 0` is `null` and `"ab" * 1.5` an error, where jq 1.7.1
  gives `""` and `"ab"`; `mktime` and `todate` keep a fraction of a
  second, `fromdate` reads one, and `mktime` before 1970 gives a negative
  number, where jq truncates or refuses; a path through `reduce` and
  `foreach` follows the running value, where jq 1.7.1 loses it; `skip/2`
  exists (jq 1.8 has it), and `nth` of a negative count gives the first
  output where jq raises an error;
- found against jq 1.7.1 and made as jq does, a departure from jaq:
  an error the filter raises ends its input's run alone, is said, and
  the run goes on with the next input, the status 5 only where the last
  input's run raised one; a fractional index is cut toward zero and a
  slice's end rounded up (`.[1.5]` is `.[1]`, `.[:1.5]` is `.[:2]`), and
  an index that is no finite number reads `null`, where jaq refuses
  each; of `-C` and `-M`, `-M` holds, and of `-r`, `-j` and
  `--raw-output0` the last named here, whatever their order;
  `input` with no input left raises an error (jaq gives nothing); an
  update of `null` at a name or a place makes an object or an array, and
  past an array's end fills it with `null` up to jq's bound of
  536,870,911 (jaq refuses both); a slice's path names `"end": null`;
  `ltrimstr` and `rtrimstr` of no string leave their input;
- a filter that recurses without end (`def f: 1 + f; f`) or deeper than
  the stack holds (`def f: if . == 0 then 0 else (. - 1 | f) + 1 end;
  1000000 | f`), a value built at run time nested so deep that writing or
  dropping it overflows the stack (`reduce range(1000000) as $_ (null;
  [.])`), and a pattern of very many variables (one closure each) end the
  process by the stack's overflow, and one that builds values beyond the
  memory (`.[536870911] = 1`, some 13 GB, which jq too asks for) by the
  memory's exhaustion, as jaq's and jq's do: jaq takes no measure against
  resource exhaustion (its README, Security), and neither does this first
  cut; `debug`, `stderr` and `halt_error` write at once, keeping nothing.

## Changes taken

None.

## Upstream tests

jq's own test suite (jq 1.8's `tests/*.test`) is the oracle the roadmap
names; it is not in the tree yet, and its cases run, once taken in, by the
same runner as upstream's below. Until then the reference is jq 1.7.1,
Debian's, run as a black box on a build VM: the cases of
`data/tests/language.test` (the language's paths a filter can reach, and
filters that must not compile) and `data/tests/library-and-values.test`
(the library's and the values' paths, the filters written from jq's
manual -- `@csv`, `@tsv`, `IN`, `INDEX`, the streams -- and jq's answers
where jaq's differ), each answer jq's, run by `src/command/mod.rs`'s
`the_language_s_paths_answer_as_jq_answers` and
`the_library_s_and_the_values_paths_answer_as_jq_answers`; and the
measurements the command's tests name with their date.

jaq's releases carry their tests; each is ported, a case at a time, into
jq's own test format under `data/tests/`, which `src/command/mod.rs`'s
tests run through the whole command (`jq -c FILTER` on the input, each
output compared as a JSON value). A case that checks an error's value is
`try (...) catch .`.

### The test files

- `jaq-core:tests/tests.rs` -> `data/tests/core.test`, `src/command/mod.rs` `the_language_s_cases_of_jaq_core_hold` -- 176 cases; `concat_uncloned_right` compares its array of 100,000 numbers in the filter rather than as an output line
- `jaq-core:tests/tests.rs` `comments` -- not ported: comments continued by a backslash across lines, where a case of jq's test format is one line
- `jaq-core:tests/defs.rs` -> `data/tests/core.test`, `src/command/mod.rs` `the_language_s_cases_of_jaq_core_hold` -- 25 cases
- `jaq-core:tests/funs.rs` -> `data/tests/core.test`, `src/command/mod.rs` `the_language_s_cases_of_jaq_core_hold` -- 29 cases
- `jaq-core:tests/path.rs` -> `data/tests/core.test`, `src/command/mod.rs` `the_language_s_cases_of_jaq_core_hold` -- 80 cases, all of `index_access` but its case of an object indexed by a number: an object's keys are strings
- `jaq-std:tests/defs.rs` -> `data/tests/library.test`, `src/command/mod.rs` `the_library_s_cases_of_jaq_std_hold` -- 66 cases
- `jaq-std:tests/defs.rs` `match_many` -- not ported: a regular expression; the regular-expression filters wait for the adopted regular-expression stack (roadmap M24.36)
- `jaq-std:tests/defs.rs` `scan` -- not ported: a regular expression; the regular-expression filters wait for the adopted regular-expression stack (roadmap M24.36)
- `jaq-std:tests/defs.rs` `sub` -- not ported: a regular expression; the regular-expression filters wait for the adopted regular-expression stack (roadmap M24.36)
- `jaq-std:tests/defs.rs` `gsub` -- not ported: a regular expression; the regular-expression filters wait for the adopted regular-expression stack (roadmap M24.36)
- `jaq-std:tests/defs.rs` `isub` -- not ported: a regular expression; the regular-expression filters wait for the adopted regular-expression stack (roadmap M24.36)
- `jaq-std:tests/defs.rs` `gisub` -- not ported: a regular expression; the regular-expression filters wait for the adopted regular-expression stack (roadmap M24.36)
- `jaq-std:tests/defs.rs` `gsub_swap` -- not ported: a regular expression; the regular-expression filters wait for the adopted regular-expression stack (roadmap M24.36)
- `jaq-std:tests/defs.rs` `gsub_many` -- not ported: a regular expression; the regular-expression filters wait for the adopted regular-expression stack (roadmap M24.36)
- `jaq-std:tests/defs.rs` `recurse_fib_100` -- not ported: integers beyond 64 bits are read as doubles
- `jaq-std:tests/funs.rs` -> `data/tests/library.test`, `src/command/mod.rs` `the_library_s_cases_of_jaq_std_hold` -- 92 cases
- `jaq-std:tests/funs.rs` `regex` -- not ported: its eight cases are regular expressions; the regular-expression filters wait for the adopted regular-expression stack (roadmap M24.36)
- `jaq-std:tests/funs.rs` `round_large` -- not ported: integers beyond 64 bits are read as doubles
- `jaq-json:tests/defs.rs` -> `data/tests/value.test`, `src/command/mod.rs` `the_values_cases_of_jaq_json_hold` -- 30 cases
- `jaq-json:tests/funs.rs` -> `data/tests/value.test`, `src/command/mod.rs` `the_values_cases_of_jaq_json_hold` -- 85 cases; of this file's and `tests/defs.rs`'s tests, `fromjson_inf` and `fromjson_pint` are not ported (`Infinity` and `+1` are no JSON, which atomos-json reads strictly), nor `tojson_nan`, `tojson_inf` and `tojson_ninf` (jq writes NaN as `null` and an infinity as the largest double, not as jaq's words), nor `format_urid_invalid` (byte strings)
- `jaq:tests/golden.rs` -> `src/command/mod.rs` `jaq_s_golden_cases_write_what_jaq_writes` -- its cases of the options this command takes
- `jaq:tests/golden.rs` `non_str_key` -- not ported: an object's keys are strings
- `jaq:tests/golden.rs` `yaml_compact` -- not ported: `jq` reads and writes no YAML
- `jaq:tests/golden.rs` `mods` -- not ported: module files are refused
- `jaq:tests/golden.rs` `rawfile` -- not ported: it reads a file as bytes (`tobytes`), and the values hold no byte strings
- `jaq:tests/repl.exp` -- not ported: jaq's interactive loop, which `jq` does not have
- `jaq-core:examples/` -- not ported: they show the library's interface to other Rust programs, which this crate does not offer
- `jaq-all:examples/` -- not ported: they show the libraries' interfaces to other Rust programs, which this crate does not offer

### The documentation examples

- `jaq` documentation examples: 0 -- a program's crate, whose documentation holds none
- `jaq-all` documentation examples: 0 -- none
- `jaq-core` documentation examples: 1 -- not ported: the crate root's example drives the library from another Rust program, an interface this crate does not offer; the crate's own root example runs the command (`src/lib.rs`)
- `jaq-json` documentation examples: 0 -- none
- `jaq-std` documentation examples: 0 -- none

## Names

- `jaq-core:src/compile.rs` `Pattern::Idx` -> `src/language/compile.rs` `Pattern::Index`
- `jaq-core:src/exn.rs` `Exn::get_err` -> `src/language/exn.rs` `Exn::get_error`
- `jaq-core:src/ops.rs` `Math::as_str` -> `src/language/ops.rs` `Math::word`

## Not taken

What of its upstream's `src/` the crate did not take, a unit each, and why
(CONTRIBUTING §5d rule 47; the units are `ci/adopted/<upstream>.units`).

- `jaq:src/funs.rs` -- the natives of jaq's interactive loop; jq has none
- `jaq:src/help.txt` -- jaq's help; the command's own is written in GNU's layout
- `jaq:src/tests.rs` -- jaq's runner of test files; jq's `--run-tests` is not taken in
- `jaq:src/windows.rs` -- Windows' console; atomos runs on Linux alone
- `jaq-json:src/read.rs` -- jaq's JSON reader over hifijson; atomos-json reads every input (D-20261223-0309)
- `jaq-json:src/write.rs` -- jaq's JSON writer; atomos-json's styled writer writes every output
- `jaq-std:src/regex.rs` -- the regular-expression filters; they wait for the adopted regular-expression stack (roadmap M24.36)

## Files

- `jaq:src/cli.rs` -> `src/command/options.rs` -- the options jq takes, read by atomos-arguments; no `--from`, `--to`, `-L`, `--seq`, `--stream`, `--in-place` or interactive loop: every program of atomos reads its command line by atomos-arguments (D-20261223-0659-4), and the options left out are jaq's own or wait, as `## What atomos changed` says
- `jaq:src/filter.rs` -> `src/command/mod.rs` -- the variables bound from the command line, `$ARGS` and `$ENV`, part of the command's module: atomos has one program on the language, so jaq's crates are modules of one crate
- `jaq:src/main.rs` -> `src/command/mod.rs` -- the run over an explicit context, jq's statuses, the input read as a stream of texts or lines, the output styles: the run is a library function the tests and the fuzz targets call, and its statuses and output are jq's
- `jaq-all:src/data.rs` -> `src/command/data.rs` -- the data a filter runs with; `input_filename`, `env`, `debug` and `stderr` the command's own: they read and write the command's context, not the process's
- `jaq-all:src/lib.rs` -> `src/command/mod.rs` -- the definitions and natives compiled with, of the language, the library and the values: atomos has one program on the language, so jaq's crates are modules of one crate
- `jaq-all:src/load.rs` -> `src/command/reports.rs` -- the reports of a filter that does not load or compile, each place a line and a column by atomos-text-location: atomos says a place in a text by its one reader of places
- `jaq-core:src/box_iter.rs` -> `src/language/box_iter.rs` -- boxed iterators and their helpers, visible to the crate alone: the language is no interface of the crate's, whose one way in is the command
- `jaq-core:src/compile.rs` -> `src/language/compile.rs` -- the compiler; module files refused; patterns' names written out (`Pattern::Index`); an object's entries and a string's parts summed as a balanced tree: module files wait for a loader that reads them, names are atomos's, and a long object or string must not nest past the stack
- `jaq-core:src/data.rs` -> `src/language/data.rs` -- the kinds of data a filter runs with, visible to the crate alone: the language is no interface of the crate's, whose one way in is the command
- `jaq-core:src/defs.jq` -> `src/language/mod.rs` -- the language's definitions, compiled in from `data/language.jq`, which holds them unchanged: a definition in jq is data the crate compiles, kept beside the sources
- `jaq-core:src/exn.rs` -> `src/language/exn.rs` -- errors and exceptions; an internal error where upstream panicked or unwrapped; `get_error` for `get_err`: no panic stands outside the tests, and names are atomos's
- `jaq-core:src/filter.rs` -> `src/language/filter.rs` -- the interpreter; `pop_var` and `pop_fun` give `None` rather than panic, a native answering an internal error: no panic stands outside the tests
- `jaq-core:src/fold.rs` -> `src/language/fold.rs` -- `reduce` and `foreach`, visible to the crate alone: the language is no interface of the crate's, whose one way in is the command
- `jaq-core:src/funs.rs` -> `src/language/funs.rs` -- the language's natives; upstream's macros written as functions: a function is read, typed and tested as itself
- `jaq-core:src/into_iter.rs` -> `src/language/into_iter.rs` -- iterators that clone their source, visible to the crate alone: the language is no interface of the crate's, whose one way in is the command
- `jaq-core:src/lib.rs` -> `src/language/mod.rs` -- the language's root and its `Bind`, `Arity` and kin, a module of the crate: atomos has one program on the language, so jaq's crates are modules of one crate
- `jaq-core:src/load/lex.rs` -> `src/language/load/lex.rs` -- the lexer; a block names its closing character, so no case panics: no panic stands outside the tests
- `jaq-core:src/load/mod.rs` -> `src/language/load/mod.rs` -- the loader of one program; no arena, no module files: every `import` and `include` refused
- `jaq-core:src/load/parse.rs` -> `src/language/load/parse.rs` -- the parser; its errors named for what they are; its nesting counted against a bound of 128 (C-DEPTH-1): each atom, operator but `,`, `elif` and part of a path one level
- `jaq-core:src/load/prec_climb.rs` -> `src/language/load/prec_climb.rs` -- precedence climbing of the binary operators; a chain of `,` grouped as a balanced tree: a long chain must not nest past the stack
- `jaq-core:src/native.rs` -> `src/language/native.rs` -- how a native filter is made; an argument not bound an internal error: no panic stands outside the tests
- `jaq-core:src/ops.rs` -> `src/language/ops.rs` -- arithmetic and comparison operators; `word` for `as_str`: names are atomos's
- `jaq-core:src/path.rs` -> `src/language/path.rs` -- paths and their updates, visible to the crate alone, answering as `## What atomos changed` says where jq's answers and jaq's differ: jq 1.7.1 is the reference
- `jaq-core:src/rc_lazy_list.rs` -> `src/language/rc_lazy_list.rs` -- a lazy list shared by reference, visible to the crate alone: the language is no interface of the crate's, whose one way in is the command
- `jaq-core:src/rc_list.rs` -> `src/language/rc_list.rs` -- a list shared by reference, visible to the crate alone: the language is no interface of the crate's, whose one way in is the command
- `jaq-core:src/stack.rs` -> `src/language/stack.rs` -- the stack of bindings, visible to the crate alone: the language is no interface of the crate's, whose one way in is the command
- `jaq-core:src/val.rs` -> `src/language/val.rs` -- the trait of values, visible to the crate alone: the language is no interface of the crate's, whose one way in is the command
- `jaq-json:src/defs.jq` -> `src/value/mod.rs` -- the values' definitions in the language, compiled in from `data/value.jq`: a definition in jq is data the crate compiles, kept beside the sources
- `jaq-json:src/funs.rs` -> `src/value/natives.rs` -- the values' natives; no `tobytes`: the values hold no byte strings
- `jaq-json:src/lib.rs` -> `src/value/mod.rs` -- the value and its operations; no byte strings, no non-string keys: a value is JSON's, read and written by atomos-json (D-20261223-0309)
- `jaq-json:src/num.rs` -> `src/value/number.rs` -- a 64-bit integer, a double, or a number as written (jaq's decimal kept as its text, written in jq's form and compared by its value exactly); no big integers: atomos-json hands a number no integer of 64 bits and no double holds as its text, and every other operation is a double's in jq
- `jaq-json:src/serde.rs` -> `src/value/serde.rs` -- the value read and written through serde, NaN and infinities as jq writes them: atomos-json is atomos's one reader and writer of JSON, and jq's output is the reference
- `jaq-std:src/defs.jq` -> `src/library/mod.rs` -- the library's definitions, compiled in from `data/library.jq`; no regular expressions; `@csv`, `@tsv`, `IN`, `INDEX`, `tostream`, `fromstream` and `truncate_stream` written for atomos from jq's manual: the regular expressions wait for the adopted regular-expression stack (roadmap M24.36), and jq has what jaq lacks
- `jaq-std:src/input.rs` -> `src/library/input.rs` -- `input` and `inputs`; `input` with no input left raises an error: jq raises one, where jaq's gives nothing
- `jaq-std:src/lib.rs` -> `src/library/mod.rs` -- the library's natives; `@uri` and `@base64` by atomos's own encoders: atomos-uri and atomos-cryptography are atomos's one way to each
- `jaq-std:src/math.rs` -> `src/library/math.rs` -- the math functions by the standard library and exact arithmetic, no `libm`: no decision names `libm`, and the standard library computes them
- `jaq-std:src/time.rs` -> `src/library/time.rs` -- dates and times by `jiff` 1, and the date-time `fromdateiso8601` reads by `atomos-timestamp`, where jaq-std read it by jiff's parser: the workspace's one `jiff`, where jaq-std builds on 0.2, and its one reader of a date-time another writes (roadmap M3.422), which holds a date-time to RFC 3339's grammar where jiff's parser took forms it lacks
- own -> `src/lib.rs` -- the crate's root
- own -> `src/main.rs` -- the program: the process's streams and environment handed to the run
- own -> `src/value/map.rs` -- an object's members in their order, found by their names' hash
