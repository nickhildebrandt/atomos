# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| serde_json | crates.io | 1.0.158 | 1.0.158 | MIT OR Apache-2.0 |

This crate, atomos's one reader and writer of JSON, is adopted code:
**serde_json** 1.0.158 (repository <https://github.com/serde-rs/json>,
crates.io's `serde_json-1.0.158.crate`, SHA-256
`32677bed4724cf5acfc0a6e253be59bdf934239bd35e0e5f7c67966db69bf39a`), taken
in as roadmap M3.104 records -- the owner's decision that serde_json is
adopted as atomos-json, as atomos-yaml is atomos's own, serde staying the
shared interface -- trimmed to what the workspace calls and held to
atomos's rules, as decision 0007's amendment records. serde_json is named
here as the origin only; the code is atomos's own, held to atomos's whole
standard, and compatible with nothing upstream. Upstream is watched: the CI
driver (`cargo xtask __adopted`) fails the `deps` stage where an advisory
names the version followed, and a newer serde_json release that changes a
file named below is a work item. The crate's origin is declared in its
manifest's `[package.metadata.atomos.origin]`, the upstream files it
follows are hashed in `ci/adopted/serde_json.sha256` and its units listed
in `ci/adopted/serde_json.units`, and stage 1's conformance rule
C-ORIGIN-1 holds the three equal.

1.0.157 is the release that fixed the three advisories RUSTSEC-2026-0649,
RUSTSEC-2026-0650 and RUSTSEC-2026-0659 (patched in 1.0.156 and 1.0.157),
the workspace's floor before this adoption; the crate was adopted from it
and follows 1.0.158 (2026-12-30), whose two changes, pull requests 1408
and 1409, it takes (`## Changes taken`). The float parser of
`src/lexical` is Alexander Huszagh's, condensed by him from his
rust-lexical for serde_json.

## Licence

**This crate is offered under the MIT licence or the Apache License,
Version 2.0, at the recipient's option** (`MIT OR Apache-2.0`; the texts
are `LICENSES/MIT.txt` and `LICENSES/Apache-2.0.txt`): it is a shared part
the atomos Shell links -- its test kit, conveyed under GPL-2.0-only, reads
cargo's messages by it (the coordinator's ruling 4 of 2026-12-30) -- and
the GPL, version 2, takes in MIT, not Apache-2.0 (the owner's decision
D-20261230-0011-4; CONTRIBUTING §11, "A shared part offered under MIT as
well"). Before the offer, every file's origin was read, file by file
(D-20261230-0011-3): the code is serde_json's, as below, and atomos's own;
the test data is atomos's own -- the examples of RFC 8785's rules in
`tests/canonical.rs` included, written for atomos with its own names and
strings -- and JSONTestSuite's and
canonicaljson-rs's, each under MIT with its `LICENSE` beside it in
`tests/fixtures/` -- "Copyright (c) 2016 Nicolas Seriot" and "Copyright (c)
2020 Mozilla Services", each with the MIT permission notice, which travel
with the data; canonicaljson-rs's example is its test suite's
`search-config-v2.json`. The reference outputs of RFC 8785's reference
implementations (Apache-2.0), the RFC's own examples, and the cases of
Firefox's test of `CanonicalJSON` (MPL-2.0), which its tests held before,
are not in it (the coordinator, 2026-12-31 and 2027-01-01): atomos's own
examples of the same rules took the place of the first two, and the third
are held where the content signatures are checked, in `atomos-feeds`.

serde_json is licensed MIT OR Apache-2.0, as its manifest says, and atomos
takes it under both. Its `LICENSE-APACHE` in that release is the text of
the repository's `LICENSE` (and `LICENSES/Apache-2.0.txt`); serde_json
ships no `NOTICE` file. Its `LICENSE-MIT` names no holder; its permission
notice is, word for word:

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

One of its source files carries a copyright notice, `src/lexical/mod.rs`,
whose words are, word for word:

    Dual licensed as MIT and Apache 2.0 just like the rest of serde_json, but
    copyright Alexander Huszagh.

Both licences ask that notice to be kept, as it is here; no other file
carries one. Its authors, as its manifest names them: Erick Tryzelaar and
David Tolnay; `src/lexical`'s, as that notice names him: Alexander
Huszagh. Section 4(b) of the Apache License asks every changed file to say
that it was changed: every source file taken from serde_json says so in
the first paragraph of its documentation, naming the files it follows.

    Copyright (c) The atomos authors

## What atomos changed

- **Its features are gone.** The crate is what serde_json is with `std` and
  `float_roundtrip` on -- the workspace turned `float_roundtrip` on through
  `atomos-forecasts` and `atomos-varlink`, so every float is read to the
  double nearest it -- and `arbitrary_precision`, `raw_value`,
  `preserve_order`, `unbounded_depth` and `alloc` off, their code removed:
  no member asked for them. No `cfg(feature)` is left in the crate. The
  limb width of the exact float parser is 64 bits, the only width of the
  machines atomos builds for; the 32-bit tables are not taken.
- **No `unsafe` code.** serde_json 1.0.158 has nine `unsafe` sites beyond
  its raw values; each is replaced by safe code of the same work, and the
  crate forbids `unsafe` at its root: the string scan's word-at-a-time
  search indexes its chunk by its count, not by pointer arithmetic; a
  string read from a `&str` with no escape is sliced from the input's own
  text, which is text already, and one with escapes is decoded into a
  `String`, its runs the input's text and each escape a character, so it
  is text without a check; a decoded code point is encoded into an array;
  the serializer writes text into a `String` directly through `Output`,
  never bytes made text unchecked, and its escape table gives each
  escape's text (upstream's `CharEscape` is gone), so no branch is
  declared unreachable.
- **Trimmed to what the workspace calls** (CONTRIBUTING §5d rule 47): the
  items no member uses are gone, the modules private, each kept item
  reachable by one path from the root, `Category` among them at the root,
  as members name it.
- **An empty tuple variant reads back from a `Value`.** serde_json writes
  `V()` to a `Value` as `{"V":[]}` but reads that `Value` back by
  `visit_unit`, which derive's tuple-variant visitor refuses ("invalid
  type: null, expected tuple variant") while reading the same text works;
  atomos-json hands the empty array to the visitor as every other array,
  for a `Value` and a `&Value` alike. Upstream has the defect as serde_json
  issue 1084, and a mend offered in serde_json pull request 1342, open.
- **At least as fast** (decision D-20261226-1648, measurement 0444): the
  writer finds the next byte to escape eight bytes at a time, as the
  reader's `skip_to_escape` does and serde_json's writer does not;
  `Display` gathers the serializer's fragments in 512 bytes before it hands
  them to the formatter; the string reader's place is inlined into each
  reader, and the deserializer's per-byte steps are marked `#[inline]`; a
  `&str`'s string with escapes is decoded into a `String` of the reader's
  own, which needs no second check as text where upstream skips the check
  by `unsafe`; the scratch is emptied at a string's first escape, not
  before every string, and the empty run between two escapes is not
  copied; the stream's counter counts bytes as upstream's does, and the
  bytes that continue a character, which stand in strings alone, are
  counted in the scratch space in one pass over each run a string copies
  as it stands, the runs ended by an escape or by the line end a byte
  string holds, and handed over when the string read ends, those before
  its last line end not at all; the stream's next byte is inlined into
  each loop that reads a string; an ASCII code point of a `\u` escape is
  pushed as its byte, inlined; the writer takes a run of escaped bytes
  without scanning again, and writes each escape as a slice of a length
  the compiler knows, a control character's from a table at six times its
  value, any other's from one at twice it, chosen by one branch (the
  profile of measurement 0444, roadmap M3.333).
- **Every count an input drives holds in the shipped profile**, whose
  overflow checks stop a program where upstream's build wraps (R96-9,
  roadmap M3.333): a fraction's count of digits is an `i64`, a written
  exponent added to it there, the sum saturated at the bounds of an `i32`
  once, in the function that makes the float (a count saturating at each
  digit read the floats at 0.956 of `serde_json`'s speed from a `&str`
  against 0.984 with the wide count, 0.960 against 1.008 from a `&[u8]`:
  measurement 0444, ten rounds of each in turn), so `0.`, 2^31 + 1 zeros
  and a one read as 0.0, and with `e2147483647` after them as 0.001, where
  upstream wrapped the count and refused both as out of range; a written
  exponent is read whole into an `i64`, saturated at its bounds, and added
  to the digits' own count before the sum is bounded, so `1`, 2^31 + 1
  zeros and `e-2147483649` read as 1.0, where upstream decided by the
  exponent's sign alone and read 0.0, and a number beyond every float is
  refused at the exponent's digit that puts the sum past the greatest
  `i32`, where upstream refuses it; an integer's trailing zeros before
  a significand longer than 64 bits are kept as a shift of the exponent,
  as a fraction's leading zeros are, never written out as digits; and the
  stream's place in a byte string (`deserialize_bytes`), which may hold a
  raw line end after bytes of no character, starts its count of the
  line's continuing bytes again at that line end, so that the column is
  counted in characters and never below nought, where the counter
  subtracted the whole string's count from the new line's bytes and
  stopped the program (R150-9): with this, every count an input drives
  holds (roadmap M3.104, block jsonstreamplace).
- **A value passed over is read as every value is** (R173-3): a member no
  field names and an `IgnoredAny` are read by the one path that reads a
  value and dropped, so a typed read refuses exactly what a `Value` read
  of the same bytes refuses -- nesting 128 deep, bytes of no UTF-8, a
  lone surrogate, a number out of range -- at the same place, where
  upstream's skip paths (`ignore_value`, the readers' `ignore_str`)
  passed over each of them unread; a caller that keeps the bytes it read
  a type from keeps no document another reader reads otherwise. It costs
  a typed read what reading the members passed over costs: the S3 model
  from a `&[u8]` at 0.82 of the speed before, 0.84 of `serde_json`'s
  (the block jsonstreamplace's measurement, four rounds beside the base
  on one build VM).
- **Every writer refuses the nesting its reader refuses**: the text
  writers and `to_value` refuse an array or object nested 128 deep
  ("recursion limit exceeded"), the 128th level the reader refuses, and
  the canonical writer one nested deeper than 64, its reader's bound,
  however deep (`Error::Deep`, with no place), where upstream wrote any
  depth and a value nested deep enough overflowed the stack. `wiped` drops
  a `Value` however deep, one level at a time, where the value's own drop
  recurses.
- **What the reader copies it wipes** (forgottenjoin, roadmap M3.104): the
  scratch a string or a number is copied into is wiped before it is
  written again, when it outgrows its room and when the deserializer goes
  (`src/scratch.rs`, `atomos-secret`'s `Zeroize`); the value a member
  named twice held, which the second replaces, and the values a read
  refused inside a value had built are wiped as `wiped` wipes them --
  upstream neither, so a password a Varlink frame carried stayed in memory
  given back. A value read whole and refused for what follows it
  (`from_slice::<Value>` of a document with characters after it) is
  dropped unwiped; a caller that may read a secret reads through a
  `Deserializer`, calls its `end` itself and wipes the value by `wiped`
  where it refuses, as atomos-varlink's `message::read` does. The wipe is
  a call of its own, never inlined and skipped where nothing was written:
  inlined before every string, its barrier made reading a `&str` half as
  fast. It costs the strings with escapes what writing their length in
  zeros costs: reading a `&str` of control escapes at 0.82 of the speed
  before, 0.85 of `serde_json`'s, a stream of escaped strings at 0.80 to
  0.98, the rest within a tenth (the same measurement).
- **`Error::fault`**, atomos's own: the one wording of a JSON fault by its
  category, never what was read, beside upstream's `classify`.
- **`tri!` is `?`**, since atomos writes control flow without macros.
- **No code that nothing runs** (line coverage, CONTRIBUTING §7): the
  `Value` deserializers' size hints are their iterators' exact lengths,
  where upstream matched a lower and an upper bound that are always
  alike; the byte-wise `\u` decoding is the reader trait's default, which
  the stream reader takes and the slice reader overrides, instead of a
  copy in the stream reader and a delegating one in the `&str` reader,
  which never runs; the hexadecimal digit tables are two literal tables, the
  second's values 16 times the first's as upstream's are, instead of two
  tables a `const fn` built at compile time; in `src/lexical`, upstream's
  `large_powers.rs` and `large_powers64.rs` (the large powers of 5) and
  the big-integer addition, subtraction and Karatsuba multiplication only
  they used are not taken: upstream takes them once a big integer and the
  power come to 64 limbs together, which a parsed float never does -- the
  exact comparison is reached only within the moderate path's exponents
  (10^-350 to 10^309), so a power of 5 stays below 1120 (39 limbs at most
  with `b+h`) and a positive power multiplies at most 309 digits by at
  most `5^308` (27 limbs), and `imul_pow5` keeps the small powers alone,
  which is what runs; the exact comparison's radix exponent, which is 0
  for base 10, and the guards of a remainder and a power that are never 0
  there are gone, and the exponent's saturation is `i32::try_from`.
  `json!` hands each value to one function of the crate, `json_value`,
  which serialises it or panics saying why, where upstream's expansion
  `unwrap`s in every caller: the refusal's branch is the crate's, run by
  its own test, not a line in each caller that no run of it reaches.
- **atomos's own:** `canonical`, RFC 8785's canonical form for strings and
  integers within I-JSON's exact range, its writer on the crate's one string
  escaping and its reader the crate's one reader, held to the form's values
  (no member named twice, no nesting deeper than 64, integers alone) and
  then to the bytes the writer gives, each refusal at its line and column;
  its writer refuses a NaN or an infinity (RFC 8785 §3.2.2.3), which
  `to_value` refuses at its place as well, and a member a value writes
  twice, which a map would keep the last of in silence -- both through the
  value serializer's form, `Form::Canonical`. Firefox's form of the same
  values, every UTF-16 code unit of a string that is no printable ASCII
  character written as `\u` and four lowercase hexadecimal digits, is
  `to_ascii_string`, over which Mozilla's content signatures are taken, and
  `value_of` reads a value of a JSON text in any form, held to the form's
  values, before its canonical text is written again. A name's start is
  found by its quote before the solidi before it are counted, so that a long
  run of escaped solidi is counted once. It is the one canonical JSON of
  atomos: the release document model (decision 0314) reads and writes its
  documents by it and keeps no reader or writer of its own.
- **What the writer writes, the reader reads back, and a number is never
  read as another** (roadmap M3.422; the coordinator's ruling std-1 (a) on
  finding norms-r14-8; CONTRIBUTING §6a): a NaN or an infinity handed to
  the writer is refused, `FloatMustBeFinite`, at its place in the value --
  a JSON Pointer's steps (RFC 6901) through arrays, struct fields and enum
  variants, a map's member named without its key, which is data and may be
  a secret (C-SECRET-1) -- where upstream writes `null`, a text that reads
  back as no number (RFC 8259 section 6 has no text of them; IEEE 754
  (2019) sections 6.2 and 7 make them values no reader may lose in
  silence). `to_value` refuses it too, with the writer's own error at the
  same place, where upstream makes it `Value::Null`: a `Value` holds no
  float that is not finite, and a `null` made of one reads back as no
  number. `json!` alone makes it `null` as upstream does, through the
  value serializer's crate-private form `Form::Lenient`, which only
  `json_value` asks for: `json!` has no way to say an error but to end its
  caller's program, and `From<f64>` makes `null` as upstream does. And a
  number other than zero nearer zero than the least float other than zero,
  which upstream reads as zero, is refused, `NumberUnderflows`, at the
  place where it is found to be, on every path a number is read by -- as
  one past the greatest is refused (REQ-NUM-3's rule, REQ-FORMAT-312); a
  zero written with any exponent reads as zero of its sign. A reader that
  asks for numbers as written (`Deserializer::numbers_as_written`, jq's) is
  handed such a number as its text, as it is handed one past the greatest,
  by the one predicate of a number no double is near: `jq .` writes
  `1e-400` back as `1E-400`, as jq 1.7.1 does.
- **A refusal's place is atomos's one place type** (CONTRIBUTING §6, "A
  refusal names its place"; decision 0248): `Error::location` gives
  `atomos-text-location`'s `Location`, its column counted in characters
  as every reader of a text format counts it, and its lines ended by a
  line feed, a carriage return and a line feed, or a carriage return
  alone, as `Lines` ends them, where upstream counts bytes, ends a line
  at a line feed alone and keeps the line and column as two numbers;
  `line()` and `column()` are read from it, and the message's words are
  upstream's.

## Changes taken

The changes the crate's code cites are serde_json's own, each in the
version it follows; the crate takes none beyond it.

- `serde_json` pull request 149 -> `src/value/mod.rs` -- `to_value` takes its argument by value, which suits iterator adapters and `Option` and `Result` consumers
- `serde_json` issue 160 -> `src/de.rs` -- reading an `io::Read` by `from_reader` is slower than reading the whole input into memory and reading that; `from_reader`'s documentation says so and points to `BufReader`
- `serde_json` issue 520 -> `tests/regression.rs` -- an `f32` in an adjacently tagged enum read back as the same `f32`, a regression of 1.0.38 upstream mended
- `serde_json` issue 795 -> `src/value/de.rs`, `tests/regression.rs` -- an unknown field of a struct variant read from a `Value` by a visitor of its own is refused
- `serde_json` issue 845 -> `tests/regression.rs` -- an integer read by `deserialize_any` from a number and from a string; upstream's defect was `arbitrary_precision`'s, a feature the crate does not have, and the test holds the behaviour
- `serde_json` issue 953 -> `src/de.rs`, `tests/regression.rs` -- an integer beyond `u64::MAX` followed by a lone decimal point is refused, as a smaller one is
- `serde_json` issue 979 -> `src/de.rs`, `tests/regression.rs` -- an enum's variant named by an object member whose name is no string is refused
- `serde_json` issue 1083 -> `src/read.rs`, `tests/regression.rs` -- a byte beyond UTF-8 in a string is refused at its own place, not at the string's start
- `serde_json` issue 1110 -> `src/read.rs`, `tests/regression.rs` -- the place of a refused unicode code point is the code point's own
- `serde_json` issue 1364 -> `src/de.rs`, `tests/regression.rs` -- a map key read as a boolean from a key holding a character of several bytes made an invalid `&str` in safe code; the key is refused at its end, its characters intact and never said (C-SECRET-1)
- `serde_json` pull request 1408 -> `src/value/ser.rs`, `tests/write.rs` -- a map key of `Some` is written by `to_value` as its value, as the text writer writes it, and so by the canonical writer, which writes through the value serializer
- `serde_json` pull request 1409 -> `src/de.rs`, `tests/read.rs` -- a refusal of nesting leaves the depth as it was, so that a deserializer read again keeps its bound of 128; the crate refuses before it lowers the depth, where upstream lowers it and raises it again

## Upstream tests

serde_json 1.0.158's `tests/` holds seven test targets -- `test.rs` (96
tests), `map.rs` (4), `debug.rs` (9), `stream.rs` (11), `regression.rs`
over `tests/regression/*.rs` (14 in 8 files), `lexical.rs` over
`tests/lexical/*.rs` (35 in 7 files) and `compiletest.rs` (1, running 10
`trybuild` cases in `tests/ui/`) -- 170 tests, and a macro module,
`tests/macros/mod.rs`. Each test is listed here, with the atomos test that
ports it or why it does not apply. Every ported test is named for what it
holds (§5d rule 21). Tests that needed a crate the workspace does not hold
(`serde_bytes`, `indoc`, `automod`) are rewritten without it. Tests of
removed features (`arbitrary_precision`, `raw_value`, `preserve_order`,
`unbounded_depth`, `no_std`) are not ported.

Where upstream's assertion is kept, the port asserts the same thing. Where
upstream only ran code, the port asserts the result (`num.rs`, the
`json!` macro's cases, serde_json issue 845's test). The message the
port of serde_json issue 795's test expects, and the place the port of
issue 1364's names, are checked against the unchanged serde_json too.

`tests/test.rs`'s helpers `test_encode_ok`, `test_pretty_encode_ok`,
`test_parse_ok`, `test_parse_unusual_ok`, `test_parse_err` and
`test_parse_slice_err` become `tests/common/mod.rs`'s `encodes_as`,
`pretty_encodes_as`, `reads_as`, `reads_unusually_as`, `refuses_with` and
`refuses_bytes_with`. The removed `Deserializer::from_str` is replaced by
`Deserializer::from_slice`, and `reads_as` also asserts `end()`.
`test_fromstr_parse_err` is written out in `tests/read.rs`'s
`a_number_parses_from_its_text_alone`. `tests/macros/mod.rs`'s
`json_str!`, `pretty_str!` and `pretty_str_impl!` are kept as they are, in
`tests/common/mod.rs`, alongside upstream's `treemap!` from `test.rs`.
Upstream's `tests/regression.rs` gathers its directory with `automod`; in
atomos, `tests/regression.rs` is one target holding every port. The
lexical parts are private to the crate, so each of `tests/lexical/*.rs` is
ported as a unit test module of its part, `src/lexical/<part>/tests.rs`;
`tests/lexical/math.rs`'s helper `from_u32` is ported in its 64-bit
variant alone, since the crate's limb is 64 bits on every target.

The crate's tests beyond upstream's: `tests/json_test_suite.rs` runs
JSONTestSuite at commit 1ef36fa012 (MIT), vendored in
`tests/fixtures/json-test-suite/` with its `LICENSE` and `SHA256SUMS`;
`tests/differential.rs` holds the crate against the unchanged serde_json
1.0.158 by proptest, with round-trip properties; `tests/measured.rs`
measures every reader and writer against the unchanged serde_json
(measurement 0444); the line-coverage tests `tests/data_model.rs` (serde's
data model through the text writer and reader, map keys, `collect_str`,
failing writers), `tests/refusals.rs` (every refusal by every reader,
error places, I/O failures), `tests/map.rs`, `tests/number.rs`,
`tests/value_model.rs` (the `Value` as a serde `Deserializer` and
`Serializer`, conversions, indexing) and `tests/floats.rs`, which drives
`src/lexical` through `atomos_json::from_str` and checks the result
against std's `str::parse`, beyond the parts' own unit tests;
`tests/canonical.rs` for `canonical`, with canonicaljson-rs's full example
at commit 8b4a6559dc1b (MIT), the serializer Mozilla's Remote Settings server
signs by, vendored in `tests/fixtures/canonicaljson-rs/` with its `LICENSE`,
its input written again with JSON's escapes for what is not ASCII; additions to the ported files
(`tests/write.rs`'s `every_writer_writes_the_same_bytes` and
`a_float_that_is_not_finite_is_refused_at_its_place` and
`a_refused_float_s_place_escapes_a_field_s_name_as_a_pointer_does`,
`tests/read.rs`'s `a_number_nearer_zero_than_a_float_holds_is_refused`,
`a_number_parses_from_its_text_alone`,
`a_refusal_s_fault_is_the_wording_of_its_category` and
`a_unicode_escape_takes_every_hexadecimal_digit_and_no_other`,
`tests/value.rs`'s `the_json_macro_panics_on_a_value_that_is_no_json`,
`src/lexical/math/tests.rs`'s `zero_is_the_big_integer_of_no_limbs` and
`the_longer_big_integer_is_the_greater`, and `tests/data_model.rs`'s
`an_empty_tuple_variant_reads_back_from_a_value`); and the fuzz targets
`read_json` and `read_canonical_json`.

- `serde_json:tests/test.rs` `test_write_null` -> `tests/write.rs` `the_unit_is_written_as_null` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_write_u64` -> `tests/write.rs` `an_unsigned_integer_is_written_as_its_digits` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_write_i64` -> `tests/write.rs` `a_signed_integer_is_written_with_its_sign` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_write_f64` -> `tests/write.rs` `a_float_is_written_as_its_shortest_round_trip_text` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_encode_nonfinite_float_yields_null` -> `tests/write.rs` `a_float_that_is_not_finite_is_refused_as_a_value_at_its_place` -- asserts the refusal, at each place, where upstream asserts `null`; and `json!`'s `null`, as upstream's
- `serde_json:tests/test.rs` `test_write_str` -> `tests/write.rs` `a_string_is_written_between_quotation_marks` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_write_bool` -> `tests/write.rs` `a_boolean_is_written_as_its_literal` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_write_char` -> `tests/write.rs` `a_character_is_written_as_a_string_escaped_where_json_asks` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_write_list` -> `tests/write.rs` `a_sequence_is_written_in_brackets_compact_and_indented` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_write_object` -> `tests/write.rs` `a_map_is_written_in_braces_compact_and_indented` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_write_tuple` -> `tests/write.rs` `a_tuple_is_written_as_an_array` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_write_enum` -> `tests/write.rs` `an_enum_variant_is_written_as_its_name_or_a_member_named_so` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_write_option` -> `tests/write.rs` `an_option_is_written_as_null_or_its_contents` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_write_newtype_struct` -> `tests/write.rs` `a_newtype_struct_is_written_as_its_field` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_deserialize_number_to_untagged_enum` -> `tests/read.rs` `a_number_deserialises_into_an_untagged_enum` -- also through `&Number`
- `serde_json:tests/test.rs` `test_parse_null` -> `tests/read.rs` `null_reads_as_the_unit_and_its_prefixes_are_refused` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_parse_bool` -> `tests/read.rs` `a_boolean_literal_reads_and_a_misspelling_is_refused` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_parse_char` -> `tests/read.rs` `a_string_of_one_character_reads_as_a_character` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_parse_number_errors` -> `tests/read.rs` `a_malformed_or_too_large_number_is_refused_where_it_fails` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_parse_i64` -> `tests/read.rs` `a_negative_integer_reads_as_an_i64` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_parse_u64` -> `tests/read.rs` `an_unsigned_integer_reads_as_a_u64` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_parse_negative_zero` -> `tests/read.rs` `a_negative_zero_reads_with_its_sign` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_negative_zero_value` -> `tests/read.rs` `a_negative_zero_value_keeps_its_sign` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_parse_f64` -> `tests/read.rs` `a_decimal_text_reads_as_the_nearest_f64` -- both halves: the `arbitrary_precision` gate is gone and its cases always apply
- `serde_json:tests/test.rs` `test_value_as_f64` -> `tests/read.rs` `a_number_beyond_the_largest_float_is_refused_as_a_value` -- its `arbitrary_precision` half is not ported: tests the `arbitrary_precision` feature, which the crate does not have: no member asks for a number kept as its text, and every float is read to the double nearest it
- `serde_json:tests/test.rs` `test_roundtrip_f64` -> `tests/write.rs` `a_float_written_reads_back_as_the_same_float` -- gated on `float_roundtrip` upstream; the crate always reads floats exactly, so the test is ungated
- `serde_json:tests/test.rs` `test_roundtrip_f32` -> `tests/write.rs` `an_f32_written_reads_back_as_the_same_f32` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_serialize_char` -> `tests/write.rs` `a_character_key_converts_to_a_string_key` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_malicious_number` -- not ported: tests the `arbitrary_precision` feature, which the crate does not have: no member asks for a number kept as its text, and every float is read to the double nearest it
- `serde_json:tests/test.rs` `test_parse_number` -> `tests/read.rs` `a_decimal_text_reads_as_a_number_of_its_float`, `tests/read.rs` `a_number_parses_from_its_text_alone` -- its `FromStr for Number` cases in the second, which adds an empty text, a lone sign, a letter and an exponent beyond range, each also held to serde_json's message; its `arbitrary_precision` cases are not ported: tests the `arbitrary_precision` feature, which the crate does not have: no member asks for a number kept as its text, and every float is read to the double nearest it
- `serde_json:tests/test.rs` `test_number_from_value_precision` -- not ported: tests the `arbitrary_precision` feature, which the crate does not have: no member asks for a number kept as its text, and every float is read to the double nearest it
- `serde_json:tests/test.rs` `test_parse_string` -> `tests/read.rs` `a_string_reads_unescaped_and_is_refused_where_it_fails` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_parse_list` -> `tests/read.rs` `an_array_reads_as_a_sequence_or_a_tuple` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_parse_object` -> `tests/read.rs` `an_object_reads_as_a_map` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_parse_struct` -> `tests/read.rs` `a_struct_reads_from_an_object_or_an_array_of_its_fields` -- also asserts the value read from a `Value`
- `serde_json:tests/test.rs` `test_parse_option` -> `tests/read.rs` `an_option_reads_null_as_none` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_parse_enum_errors` -> `tests/read.rs` `an_enum_is_refused_for_each_way_it_misses_a_variant` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_parse_enum` -> `tests/read.rs` `an_enum_reads_from_its_name_or_a_member_named_so` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_parse_trailing_whitespace` -> `tests/read.rs` `whitespace_after_a_value_is_read_past` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_multiline_errors` -> `tests/read.rs` `a_refusal_names_its_line_and_column` -- adds `line()`/`column()`
- `serde_json:tests/test.rs` `test_missing_option_field` -> `tests/read.rs` `an_absent_optional_field_reads_as_none` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_missing_nonoption_field` -> `tests/read.rs` `an_absent_required_field_is_refused_named` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_missing_renamed_field` -> `tests/read.rs` `a_renamed_optional_field_reads_by_its_new_name` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_serialize_seq_with_no_len` -> `tests/write.rs` `a_sequence_without_its_length_is_written_alike` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_serialize_map_with_no_len` -> `tests/write.rs` `a_map_without_its_length_is_written_alike` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_deserialize_from_stream` -> `tests/read.rs` `a_value_is_read_from_a_stream_that_stays_open` -- runs over a Unix socket pair instead of TCP on the fixed port `localhost:20000`, which parallel test runs would contend for
- `serde_json:tests/test.rs` `test_serialize_rejects_adt_keys` -> `tests/write.rs` `a_map_keyed_by_an_option_is_refused` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_bytes_ser` -> `tests/write.rs` `bytes_are_written_as_an_array_of_numbers` -- `serde_bytes::Bytes` replaced by a type calling serde's `serialize_bytes`
- `serde_json:tests/test.rs` `test_byte_buf_ser` -> `tests/write.rs` `bytes_are_written_as_an_array_of_numbers` -- `serde_bytes::ByteBuf` replaced by a type calling serde's `serialize_bytes`
- `serde_json:tests/test.rs` `test_byte_buf_de` -> `tests/read.rs` `an_array_of_numbers_reads_as_bytes` -- `serde_bytes::ByteBuf` replaced by a type calling serde's `deserialize_byte_buf`
- `serde_json:tests/test.rs` `test_byte_buf_de_invalid_surrogates` -> `tests/read.rs` `a_lone_surrogate_read_as_bytes_is_kept_as_wtf_8` -- `serde_bytes::ByteBuf` replaced by a type calling serde's `deserialize_byte_buf`
- `serde_json:tests/test.rs` `test_byte_buf_de_surrogate_pair` -> `tests/read.rs` `a_surrogate_pair_read_as_bytes_is_one_character`, `tests/read.rs` `a_lone_surrogate_read_as_bytes_is_kept_as_wtf_8` -- the second's last case too; `serde_bytes::ByteBuf` replaced by a type calling serde's `deserialize_byte_buf`
- `serde_json:tests/test.rs` `test_raw_de_invalid_surrogates` -- not ported: tests `RawValue` (`## Not taken`: `serde_json:src/raw.rs`)
- `serde_json:tests/test.rs` `test_raw_de_surrogate_pair` -- not ported: tests `RawValue` (`## Not taken`: `serde_json:src/raw.rs`)
- `serde_json:tests/test.rs` `test_byte_buf_de_multiple` -> `tests/read.rs` `several_strings_read_as_bytes_each` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_json_pointer` -> `tests/value.rs` `a_json_pointer_resolves_as_rfc_6901_says` -- adds a pointer without its leading solidus and an index past the end
- `serde_json:tests/test.rs` `test_json_pointer_mut` -> `tests/value.rs` `a_json_pointer_resolves_mutably_to_the_same_values` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_stack_overflow` -> `tests/read.rs` `nesting_deeper_than_128_is_refused` -- adds objects
- `serde_json:tests/test.rs` `test_recursion_limit_after_error` -> `tests/read.rs` `a_read_after_a_refusal_of_nesting_has_its_whole_depth` -- asserts what upstream asserts, and the depth of the value read again
- `serde_json:tests/test.rs` `test_disable_recursion_limit` -- not ported: tests the `unbounded_depth` feature, which the crate does not have: nesting 128 deep is refused, so that no input exhausts the stack
- `serde_json:tests/test.rs` `test_integer_key` -> `tests/write.rs` `an_integer_key_is_written_and_read_as_a_string_of_its_digits` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_integer128_key` -> `tests/write.rs` `a_128_bit_integer_key_is_written_and_read_whole` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_float_key` -> `tests/write.rs` `a_float_key_is_written_and_read_as_a_string_of_its_text` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_deny_non_finite_f32_key` -> `tests/write.rs` `an_f32_key_that_is_not_finite_is_refused` -- asserts the message
- `serde_json:tests/test.rs` `test_deny_non_finite_f64_key` -> `tests/write.rs` `an_f64_key_that_is_not_finite_is_refused` -- asserts the message
- `serde_json:tests/test.rs` `test_some_map_key` -> `tests/write.rs` `a_map_keyed_by_some_is_written_by_every_writer_alike` -- asserts what upstream asserts, and the canonical writer alike
- `serde_json:tests/test.rs` `test_boolean_key` -> `tests/write.rs` `a_boolean_key_is_written_and_read_as_a_string` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_borrowed_key` -> `tests/read.rs` `a_map_key_reads_borrowed` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_effectively_string_keys` -> `tests/write.rs` `a_key_that_is_a_string_in_effect_is_written_as_one` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_json_macro` -> `tests/value.rs` `the_json_macro_takes_expressions_with_generic_arguments` -- asserts each value built
- `serde_json:tests/test.rs` `issue_220` -> `tests/read.rs` `a_newtype_variant_reads_only_from_an_object` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_partialeq_number` -> `tests/value.rs` `a_number_value_equals_its_primitive_either_way_round` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_partialeq_f32_out_of_range` -> `tests/value.rs` `a_number_beyond_f32_equals_no_infinite_f32` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_partialeq_string` -> `tests/value.rs` `a_string_value_equals_its_string_either_way_round` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_partialeq_bool` -> `tests/value.rs` `a_boolean_value_equals_its_boolean_either_way_round` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_category` -> `tests/read.rs` `a_refusal_is_classified_by_its_cause` -- the removed `is_data`, `is_syntax`, `is_eof` and `is_io` replaced by `classify()`
- `serde_json:tests/test.rs` `test_into_io_error` -> `tests/read.rs` `a_refusal_becomes_an_io_error_of_its_kind` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_borrow` -> `tests/read.rs` `a_string_without_an_escape_reads_borrowed` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `null_invalid_type` -> `tests/read.rs` `null_is_refused_as_a_string` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_integer128` -> `tests/write.rs` `a_128_bit_integer_is_written_and_read_to_its_extremes` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_integer128_to_value` -> `tests/write.rs` `a_128_bit_integer_converts_to_a_value_within_64_bits` -- adds `i128` below `i64::MIN`
- `serde_json:tests/test.rs` `test_borrowed_raw_value` -- not ported: tests `RawValue` (`## Not taken`: `serde_json:src/raw.rs`)
- `serde_json:tests/test.rs` `test_raw_value_in_map_key` -- not ported: tests `RawValue` (`## Not taken`: `serde_json:src/raw.rs`), and needs `ref-cast`, which the workspace does not hold
- `serde_json:tests/test.rs` `test_boxed_raw_value` -- not ported: tests `RawValue` (`## Not taken`: `serde_json:src/raw.rs`)
- `serde_json:tests/test.rs` `test_raw_value_from_string_unchecked` -- not ported: tests `RawValue` (`## Not taken`: `serde_json:src/raw.rs`), by `unsafe` code, which the crate forbids
- `serde_json:tests/test.rs` `test_raw_value_from_string_unchecked_debug_asserts_whitespace` -- not ported: tests `RawValue` (`## Not taken`: `serde_json:src/raw.rs`)
- `serde_json:tests/test.rs` `test_raw_value_from_string_unchecked_debug_asserts_well_formed` -- not ported: tests `RawValue` (`## Not taken`: `serde_json:src/raw.rs`)
- `serde_json:tests/test.rs` `test_raw_invalid_utf8` -- not ported: tests `RawValue` (`## Not taken`: `serde_json:src/raw.rs`); its `Value` half, a byte beyond UTF-8 refused at column 2, is held by `tests/regression.rs` `a_bad_byte_at_a_string_s_start_is_refused_at_itself`
- `serde_json:tests/test.rs` `test_serialize_unsized_value_to_raw_value` -- not ported: tests `RawValue` (`## Not taken`: `serde_json:src/raw.rs`)
- `serde_json:tests/test.rs` `test_invalid_fake_raw_value` -- not ported: tests `RawValue` (`## Not taken`: `serde_json:src/raw.rs`); its marker key is an ordinary key in atomos-json
- `serde_json:tests/test.rs` `test_nested_fake_raw_value` -- not ported: tests `RawValue` (`## Not taken`: `serde_json:src/raw.rs`)
- `serde_json:tests/test.rs` `test_borrow_in_map_key` -> `tests/read.rs` `a_map_key_reads_borrowed_from_a_value` -- asserts the map read
- `serde_json:tests/test.rs` `test_value_display` -> `tests/write.rs` `display_shows_a_value_as_the_writer_writes_it` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `test_value_into_deserializer` -> `tests/read.rs` `a_value_deserialises_through_serde_s_map_deserializer` -- asserts what upstream asserts
- `serde_json:tests/test.rs` `hash_positive_and_negative_zero` -> `tests/value.rs` `both_zeros_are_equal_numbers_and_hash_alike` -- its `arbitrary_precision` branch is not ported: tests the `arbitrary_precision` feature, which the crate does not have: no member asks for a number kept as its text, and every float is read to the double nearest it
- `serde_json:tests/test.rs` `test_control_character_search` -> `tests/read.rs` `a_control_character_in_a_string_is_refused_at_its_place` -- asserts what upstream asserts
- `serde_json:tests/map.rs` `test_preserve_order` -> `tests/value.rs` `an_object_keeps_its_members_in_key_order` -- the key order kept; the `preserve_order` order is not ported: tests the `preserve_order` feature, which the crate does not have: a map is a `BTreeMap`, its members in key order
- `serde_json:tests/map.rs` `test_shift_insert` -- not ported: tests the `preserve_order` feature, which the crate does not have: a map is a `BTreeMap`, its members in key order
- `serde_json:tests/map.rs` `test_append` -> `tests/value.rs` `appending_a_map_moves_its_members` -- asserts what upstream asserts
- `serde_json:tests/map.rs` `test_retain` -> `tests/value.rs` `retaining_keeps_the_members_the_predicate_keeps` -- asserts what upstream asserts
- `serde_json:tests/debug.rs` `number` -> `tests/value.rs` `debug_shows_a_number_with_its_text` -- asserts what upstream asserts
- `serde_json:tests/debug.rs` `value_null` -> `tests/value.rs` `debug_shows_null_as_its_variant` -- asserts what upstream asserts
- `serde_json:tests/debug.rs` `value_bool` -> `tests/value.rs` `debug_shows_a_boolean_as_its_variant` -- asserts what upstream asserts
- `serde_json:tests/debug.rs` `value_number` -> `tests/value.rs` `debug_shows_a_number_value_as_its_variant` -- asserts what upstream asserts
- `serde_json:tests/debug.rs` `value_string` -> `tests/value.rs` `debug_shows_a_string_as_its_variant` -- asserts what upstream asserts
- `serde_json:tests/debug.rs` `value_array` -> `tests/value.rs` `debug_shows_an_array_as_its_variant` -- asserts what upstream asserts
- `serde_json:tests/debug.rs` `value_object` -> `tests/value.rs` `debug_shows_an_object_as_its_variant` -- asserts what upstream asserts
- `serde_json:tests/debug.rs` `error` -> `tests/value.rs` `debug_shows_a_refusal_with_its_place` -- asserts what upstream asserts
- `serde_json:tests/debug.rs` `indented` -> `tests/value.rs` `alternate_debug_shows_a_value_indented` -- `indoc!` replaced by `concat!` of the same lines
- `serde_json:tests/regression/issue1004.rs` `test` -- not ported: tests the `arbitrary_precision` feature, which the crate does not have: no member asks for a number kept as its text, and every float is read to the double nearest it
- `serde_json:tests/regression/issue1083.rs` `invalid_utf8_after_escape_reports_the_bad_byte` -> `tests/regression.rs` `a_bad_byte_after_an_escape_is_refused_at_itself` -- asserts what upstream asserts
- `serde_json:tests/regression/issue1083.rs` `invalid_utf8_inside_string_reports_the_bad_byte` -> `tests/regression.rs` `a_bad_byte_inside_a_string_is_refused_at_itself` -- asserts what upstream asserts
- `serde_json:tests/regression/issue1083.rs` `invalid_utf8_at_start_of_string` -> `tests/regression.rs` `a_bad_byte_at_a_string_s_start_is_refused_at_itself` -- asserts what upstream asserts
- `serde_json:tests/regression/issue1083.rs` `invalid_utf8_raw_value_matches_value` -- not ported: tests `RawValue` (`## Not taken`: `serde_json:src/raw.rs`)
- `serde_json:tests/regression/issue1083.rs` `invalid_utf8_in_multiline_raw_value` -- not ported: tests `RawValue` (`## Not taken`: `serde_json:src/raw.rs`)
- `serde_json:tests/regression/issue1364.rs` `map_key_deserialize_bool_keeps_full_key` -> `tests/regression.rs` `a_boolean_key_refused_is_said_by_its_kind_at_its_end` -- asserts the whole message, the key said by its kind alone (C-SECRET-1), and serde_json's place of it
- `serde_json:tests/regression/issue1364.rs` `map_key_deserialize_bool_multibyte_key_is_valid_utf8` -> `tests/regression.rs` `a_boolean_key_of_wide_characters_refused_is_placed_by_its_characters` -- the key written as `\u{e9}` in the source, which CONTRIBUTING §1 holds to ASCII, placed by its characters and never said (C-SECRET-1)
- `serde_json:tests/regression/issue1364.rs` `map_key_deserialize_bool_true_still_works` -> `tests/regression.rs` `a_true_key_reads_as_a_boolean` -- adds `"false"`
- `serde_json:tests/regression/issue520.rs` `test` -> `tests/regression.rs` `an_f32_in_a_tagged_enum_converts_back_exactly` -- asserts what upstream asserts
- `serde_json:tests/regression/issue795.rs` `test` -> `tests/regression.rs` `a_struct_variant_left_unread_is_refused` -- asserts both messages; adds a one-field variant read
- `serde_json:tests/regression/issue845.rs` `test` -> `tests/regression.rs` `an_integer_reads_by_any_from_a_number_or_a_string` -- asserts the integers, which upstream printed
- `serde_json:tests/regression/issue953.rs` `test` -> `tests/regression.rs` `an_integer_with_a_lone_decimal_point_is_refused` -- asserts what upstream asserts
- `serde_json:tests/regression/issue979.rs` `test` -> `tests/regression.rs` `an_enum_keyed_by_no_string_is_refused` -- `Deserializer::from_slice` for the removed `from_str`
- `serde_json:tests/lexical/algorithm.rs` `float_fast_path_test` -> `src/lexical/algorithm/tests.rs` `the_fast_path_takes_exact_f32_values_and_refuses_the_rest` -- asserts what upstream asserts
- `serde_json:tests/lexical/algorithm.rs` `double_fast_path_test` -> `src/lexical/algorithm/tests.rs` `the_fast_path_takes_exact_f64_values_and_refuses_the_rest` -- asserts what upstream asserts
- `serde_json:tests/lexical/algorithm.rs` `moderate_path_test` -> `src/lexical/algorithm/tests.rs` `the_moderate_path_rounds_correctly_or_says_it_cannot` -- asserts what upstream asserts
- `serde_json:tests/lexical/exponent.rs` `scientific_exponent_test` -> `src/lexical/exponent/tests.rs` `the_scientific_exponent_saturates_instead_of_overflowing` -- asserts what upstream asserts
- `serde_json:tests/lexical/exponent.rs` `mantissa_exponent_test` -> `src/lexical/exponent/tests.rs` `the_mantissa_exponent_saturates_instead_of_overflowing` -- asserts what upstream asserts
- `serde_json:tests/lexical/float.rs` `normalize_test` -> `src/lexical/float/tests.rs` `normalising_shifts_the_mantissa_up_to_its_top_bit` -- asserts what upstream asserts
- `serde_json:tests/lexical/float.rs` `round_to_f32_test` -> `src/lexical/float/tests.rs` `rounding_to_f32_gives_its_mantissa_and_exponent` -- asserts what upstream asserts
- `serde_json:tests/lexical/float.rs` `round_to_f64_test` -> `src/lexical/float/tests.rs` `rounding_to_f64_gives_its_mantissa_and_exponent` -- upstream lists its 1e-150 case twice, the first copy labelled 1e-250; the port uses the real 1e-250 pair, taken from `normalize_test`
- `serde_json:tests/lexical/float.rs` `from_float` -> `src/lexical/float/tests.rs` `an_f32_and_its_f64_widening_make_the_same_extended_float` -- asserts what upstream asserts
- `serde_json:tests/lexical/float.rs` `to_f32_test` -> `src/lexical/float/tests.rs` `an_extended_float_turns_into_the_nearest_f32` -- asserts what upstream asserts
- `serde_json:tests/lexical/float.rs` `to_f64_test` -> `src/lexical/float/tests.rs` `an_extended_float_turns_into_the_nearest_f64` -- asserts what upstream asserts
- `serde_json:tests/lexical/float.rs` `mul_test` -> `src/lexical/float/tests.rs` `multiplying_extended_floats_gives_their_product` -- asserts what upstream asserts
- `serde_json:tests/lexical/float.rs` `imul_test` -> `src/lexical/float/tests.rs` `multiplying_in_place_gives_the_same_product` -- asserts what upstream asserts
- `serde_json:tests/lexical/math.rs` `compare_test` -> `src/lexical/math/tests.rs` `big_integers_compare_from_their_most_significant_limb` -- asserts what upstream asserts
- `serde_json:tests/lexical/math.rs` `hi64_test` -> `src/lexical/math/tests.rs` `the_high_64_bits_are_shifted_up_to_the_top_bit` -- asserts what upstream asserts
- `serde_json:tests/lexical/math.rs` `bit_length_test` -> `src/lexical/math/tests.rs` `the_bit_length_counts_up_to_the_top_set_bit` -- asserts what upstream asserts
- `serde_json:tests/lexical/math.rs` `iadd_small_test` -> `src/lexical/math/tests.rs` `adding_a_small_integer_carries_across_limbs` -- asserts what upstream asserts
- `serde_json:tests/lexical/math.rs` `imul_small_test` -> `src/lexical/math/tests.rs` `multiplying_by_a_small_integer_carries_across_limbs` -- asserts what upstream asserts
- `serde_json:tests/lexical/math.rs` `shl_test` -> `src/lexical/math/tests.rs` `shifting_left_moves_bits_across_limbs` -- asserts what upstream asserts
- `serde_json:tests/lexical/num.rs` `as_primitive_test` -> `src/lexical/num/tests.rs` `each_primitive_casts_to_every_other` -- asserts the values, where upstream only ran the code
- `serde_json:tests/lexical/num.rs` `number_test` -> `src/lexical/num/tests.rs` `each_number_orders_and_adds_as_its_primitive` -- asserts the sum, where upstream only ran the code
- `serde_json:tests/lexical/num.rs` `integer_test` -> `src/lexical/num/tests.rs` `each_integer_s_zero_masks_every_bit_away` -- asserts the result, where upstream only ran the code
- `serde_json:tests/lexical/num.rs` `float_test` -> `src/lexical/num/tests.rs` `a_float_reads_back_from_its_bits_and_splits_by_its_masks` -- asserts the masks and `pow10`, where upstream only ran the code
- `serde_json:tests/lexical/parse.rs` `parse_f32_test` -> `src/lexical/parse/tests.rs` `an_f32_parses_to_the_nearest_float_a_tie_to_even` -- asserts what upstream asserts
- `serde_json:tests/lexical/parse.rs` `parse_f64_test` -> `src/lexical/parse/tests.rs` `an_f64_parses_to_the_nearest_float_a_tie_to_even`, `src/lexical/parse/tests.rs` `an_f64_parses_to_the_nearest_float_where_others_failed` -- split in two: the halfway cases, and strtod's, glibc's, the random tests' and rust-lexical issue 20's cases
- `serde_json:tests/lexical/rounding.rs` `lower_n_mask_test` -> `src/lexical/rounding/tests.rs` `the_lower_n_mask_sets_the_n_lowest_bits` -- asserts what upstream asserts
- `serde_json:tests/lexical/rounding.rs` `lower_n_halfway_test` -> `src/lexical/rounding/tests.rs` `the_halfway_point_of_n_bits_is_their_top_bit` -- asserts what upstream asserts
- `serde_json:tests/lexical/rounding.rs` `nth_bit_test` -> `src/lexical/rounding/tests.rs` `the_nth_bit_is_one_shifted_left_n_places` -- asserts what upstream asserts
- `serde_json:tests/lexical/rounding.rs` `internal_n_mask_test` -> `src/lexical/rounding/tests.rs` `the_internal_mask_sets_n_bits_below_a_bit` -- asserts what upstream asserts
- `serde_json:tests/lexical/rounding.rs` `round_nearest_test` -> `src/lexical/rounding/tests.rs` `rounding_to_nearest_says_whether_above_or_at_halfway` -- asserts what upstream asserts
- `serde_json:tests/lexical/rounding.rs` `round_downward_test` -> `src/lexical/rounding/tests.rs` `rounding_downward_drops_the_shifted_bits` -- asserts what upstream asserts
- `serde_json:tests/lexical/rounding.rs` `round_nearest_tie_even_test` -> `src/lexical/rounding/tests.rs` `rounding_to_nearest_breaks_a_tie_to_even` -- asserts what upstream asserts
- `serde_json:tests/lexical/rounding.rs` `round_to_float_test` -> `src/lexical/rounding/tests.rs` `rounding_to_a_float_fits_its_mantissa_and_least_exponent` -- asserts what upstream asserts
- `serde_json:tests/lexical/rounding.rs` `avoid_overflow_test` -> `src/lexical/rounding/tests.rs` `avoiding_overflow_shifts_the_mantissa_up_where_it_fits` -- asserts what upstream asserts
- `serde_json:tests/lexical/rounding.rs` `round_to_native_test` -> `src/lexical/rounding/tests.rs` `rounding_to_native_holds_overflow_subnormals_and_ties` -- asserts what upstream asserts
- `serde_json:tests/stream.rs` `test_json_stream_newlines` -> `tests/stream.rs` `texts_follow_one_another_with_white_space_between_them_or_none` -- asserts what upstream asserts, over a slice and a reader, but the byte offset, which the crate's stream does not keep
- `serde_json:tests/stream.rs` `test_json_stream_trailing_whitespaces` -> `tests/stream.rs` `white_space_after_the_last_text_ends_the_stream` -- asserts what upstream asserts, over a slice and a reader, but the byte offset, which the crate's stream does not keep
- `serde_json:tests/stream.rs` `test_json_stream_truncated` -> `tests/stream.rs` `a_text_cut_short_is_an_error_at_the_end_of_the_input` -- asserts what upstream asserts, over a slice and a reader, but the byte offset, which the crate's stream does not keep
- `serde_json:tests/stream.rs` `test_json_stream_truncated_decimal` -> `tests/stream.rs` `a_text_cut_short_is_an_error_at_the_end_of_the_input` -- asserts what upstream asserts, over a slice and a reader, but the byte offset, which the crate's stream does not keep
- `serde_json:tests/stream.rs` `test_json_stream_truncated_negative` -> `tests/stream.rs` `a_text_cut_short_is_an_error_at_the_end_of_the_input` -- asserts what upstream asserts, over a slice and a reader, but the byte offset, which the crate's stream does not keep
- `serde_json:tests/stream.rs` `test_json_stream_truncated_exponent` -> `tests/stream.rs` `a_text_cut_short_is_an_error_at_the_end_of_the_input` -- asserts what upstream asserts, over a slice and a reader, but the byte offset, which the crate's stream does not keep
- `serde_json:tests/stream.rs` `test_json_stream_empty` -> `tests/stream.rs` `an_empty_stream_has_no_text` -- asserts what upstream asserts, over a slice and a reader, but the byte offset, which the crate's stream does not keep
- `serde_json:tests/stream.rs` `test_json_stream_primitive` -> `tests/stream.rs` `texts_of_every_kind_end_where_a_delimiter_begins` -- asserts what upstream asserts, over a slice and a reader, but the byte offset, which the crate's stream does not keep
- `serde_json:tests/stream.rs` `test_json_stream_invalid_literal` -> `tests/stream.rs` `a_literal_or_a_number_run_into_another_is_refused_where_it_runs_on` -- asserts what upstream asserts, over a slice and a reader, but the byte offset, which the crate's stream does not keep
- `serde_json:tests/stream.rs` `test_json_stream_invalid_number` -> `tests/stream.rs` `a_literal_or_a_number_run_into_another_is_refused_where_it_runs_on` -- asserts what upstream asserts, over a slice and a reader, but the byte offset, which the crate's stream does not keep
- `serde_json:tests/stream.rs` `test_error` -> `tests/stream.rs` `nothing_follows_the_first_error` -- asserts what upstream asserts, over a slice and a reader, but the byte offset, which the crate's stream does not keep
- `serde_json:tests/compiletest.rs` -- not ported: its one test runs `trybuild` over `tests/ui/`, and the workspace holds no `trybuild`; each case pins rustc's exact diagnostic text for a misuse of `json!`, which changes with the compiler the workspace moves to at every stable release (§2); the forms the macro accepts are held by `tests/value.rs` `the_json_macro_takes_expressions_with_generic_arguments` and by every `json!` in the tests
- `serde_json:tests/ui/` -- not ported: the ten `trybuild` cases `tests/compiletest.rs` runs (`missing_colon`, `missing_comma`, `missing_value`, `not_found`, `parse_expr`, `parse_key`, `unexpected_after_array_element`, `unexpected_after_map_entry`, `unexpected_colon`, `unexpected_comma`), for the reason of that line
- `serde_json` documentation examples: 106 -- 73 are the crate's doc tests (67 as upstream wrote them but for the crate's name, 6 changed to the crate's interface; two of `src/value/mod.rs`'s module examples stand in `src/lib.rs`); 33 are not: `src/raw.rs`'s 7 (`## Not taken`), `src/map.rs`'s 11 of the entry members the crate does not keep (`Entry::key`, `Entry::and_modify`, `VacantEntry`'s and `OccupiedEntry`'s accessors), `src/de.rs`'s 5 (`disable_recursion_limit` of `unbounded_depth`, `StreamDeserializer` and its `byte_offset`, and the two of `deserialize_bytes`, which need `serde_bytes`, their behaviour held by `tests/read.rs` `an_array_of_numbers_reads_as_bytes` and `a_lone_surrogate_read_as_bytes_is_kept_as_wtf_8`), `src/number.rs`'s 3 (`as_str` of `arbitrary_precision`, and `from_i128` and `from_u128`, crate-private), `src/value/mod.rs`'s 3 (a module example of `from_str` into a `Value`, `is_f64` and `as_null`, which the crate does not keep), `src/lib.rs`'s 2 of `json!`, whose own examples stand in `src/macros.rs`, `src/error.rs`'s 1 of `io_error_kind`, which the crate does not keep, and `src/value/ser.rs`'s 1, which names `value::Serializer`, crate-private

## Names

- `serde_json:src/de.rs` `overflow` -> `src/de.rs` `significand_overflows` -- the macro made a function for each bound, the significand's
- `serde_json:src/de.rs` `check_recursion` -> `src/de.rs` `Deserializer::descend` -- the macro made a method, `Deserializer::ascend` its way back
- `serde_json:src/iter.rs` `LineColIterator::line` -> `src/iter.rs` `LineColIterator::location` -- the line and the column given as one `Location`
- `serde_json:src/iter.rs` `LineColIterator::col` -> `src/iter.rs` `LineColIterator::location` -- the line and the column given as one `Location`
- `serde_json:src/lexical/float.rs` `ExtendedFloat::normalize` -> `src/lexical/float/mod.rs` `ExtendedFloat::normalise`
- `serde_json:src/lexical/math.rs` `normalize` -> `src/lexical/math/mod.rs` `normalise`
- `serde_json:src/read.rs` `HEX0` -> `src/read.rs` `HEX` -- a literal table, built by no `const fn`
- `serde_json:src/read.rs` `HEX1` -> `src/read.rs` `HEX_HIGH` -- a literal table, built by no `const fn`
- `serde_json:src/read.rs` `Position` -> `src/read.rs` `place` -- a position is `atomos-text-location`'s `Location`, which `place` makes
- `serde_json:src/ser.rs` `CharEscape` -> `src/ser.rs` `write_escape` -- an escape is its text, a slice of a table, which `write_escape` writes

## Not taken

What of serde_json's units the crate does not take, and why (the units
are `ci/adopted/serde_json.units`).

- `serde_json:src/io/` -- the `no_std` stand-in for `std::io`: atomos builds every crate with the standard library, whose `io` the crate uses directly
- `serde_json:src/raw.rs` -- `RawValue`, a value kept as the text it was read from: a member reads a value whole into a `Value` or a type of its own, and where a value's bytes matter -- a digest, a signature -- RFC 8785's canonical form (`src/canonical.rs`) writes the one text it is judged by, so no text is carried as its sender wrote it

## Files

- `serde_json:src/de.rs` -> `src/de.rs` -- the deserializer with `StreamDeserializer` but its byte offset, taken in since jq reads its input as a stream of texts (roadmap M24.46) and made by `Deserializer::into_stream` (serde_json's `into_iter`, renamed as Clippy asks); without the public paths of `from_str`'s and `new`'s constructors, the raw-value, arbitrary-precision and unbounded-depth paths, and the skip paths (`ignore_value`, `ignore_integer`, `ignore_decimal`, `ignore_exponent`), a value passed over read as any value is, `tri!` written as `?`, its per-byte steps marked `#[inline]`, a string's scratch emptied at its first escape and wiped, a refusal's place a `Location` counted in characters, a fraction's count of digits an `i64` saturated at the bounds of an `i32` once, a written exponent an `i64` added to it first, a fraction's leading zeros and an integer's trailing zeros before a long significand a shift of the exponent, a refusal of nesting refused before the depth is lowered, a number other than zero that reads as zero refused, and, where the caller asks (`Deserializer::numbers_as_written`, for jq's numbers), a number that no `i64`, `u64` or `f64` holds handed to `visit_newtype_struct` as its text, recorded by the one reader as it reads the number, in place of upstream's arbitrary-precision feature, which held every number of a whole program as text: the crate keeps what the workspace calls (CONTRIBUTING §5d rule 47), writes control flow without macros, is as fast as upstream but for measurement 0444's six rows of 32, each within 4 %, and where it reads what it passes over and wipes what it copies -- a typed read of the S3 model from bytes at 0.84 of upstream's speed, a `&str` of control escapes at 0.85 (the block jsonstreamplace's measurement) -- each departure named in roadmap M3.104, names a refusal's place as every text reader of atomos does, holds every count an input drives in the shipped profile, where upstream wrapped the count and refused a number it should read or read it wrong, refuses in a value passed over what it refuses in a value read, reads no number as another, where upstream read one too near zero as zero, wipes the copies it makes as it reads, and gives back a number as written to the one reader that asks, nothing changed for the rest; not-forwarded: waits for the owner
- `serde_json:src/error.rs` -> `src/error.rs` -- the error and its category without the predicates no member asks (`is_data`, `is_syntax`, `is_eof`, `is_io`, `io_error_kind`), and with `fault`, the one wording of a fault by its category, `location`, its place as `atomos-text-location`'s `Location`, and the refusals of a float that is not finite, at its place in the value, and of a number that reads as zero: the crate keeps what the workspace calls, a refusal never quotes what was read, and a place is counted as every text reader of atomos counts it
- `serde_json:src/iter.rs` -> `src/iter.rs` -- the stream's line and column counter giving a `Location`, a line ended by a line feed, a carriage return and a line feed, or a carriage return alone, the bytes that continue a character counted when a string read ends and handed over then, those of the line it ends on alone, and a place within the string read given by the bytes after it: a place is counted in characters as every text reader of atomos counts it, and counting characters at every byte made a stream's reading up to 11 % slower (measurement 0444)
- `serde_json:src/lexical/algorithm.rs` -> `src/lexical/algorithm/mod.rs` -- unchanged but for names and format
- `serde_json:tests/lexical/algorithm.rs` -> `src/lexical/algorithm/tests.rs` -- a unit test module of its part, its tests named for what they hold and documented: the part is private to the crate, and §5d rule 21 names a test for what it holds
- `serde_json:src/lexical/bhcomp.rs` -> `src/lexical/bhcomp.rs` -- the exact comparison's radix exponent, which is 0 for base 10, and the guard of a remainder that is never 0 there taken out, a `debug_assert!` holding the second, and a digit's value taken without `unwrap`: no line stands that no run reaches (line coverage, CONTRIBUTING §7)
- `serde_json:src/lexical/bignum.rs` -> `src/lexical/bignum.rs` -- unchanged but for names
- `serde_json:src/lexical/cached.rs` -> `src/lexical/cached.rs` -- unchanged but for names and format
- `serde_json:src/lexical/cached_float80.rs` -> `src/lexical/cached_float80.rs` -- unchanged but for format
- `serde_json:src/lexical/digit.rs` -> `src/lexical/digit.rs` -- `to_digit` gives the digit's value itself, not an `Option`, asserting in a debug build that it is a digit: every caller hands a byte read as a digit already, so the `None` no run reaches is gone (CONTRIBUTING §7)
- `serde_json:src/lexical/errors.rs` -> `src/lexical/errors.rs` -- unchanged but for names and format
- `serde_json:src/lexical/exponent.rs` -> `src/lexical/exponent/mod.rs` -- a length saturated into `i32` by `i32::try_from` with `i32::MAX` for the rest, in place of a branch: one expression of the same value, with no arm that no run reaches (CONTRIBUTING §7)
- `serde_json:tests/lexical/exponent.rs` -> `src/lexical/exponent/tests.rs` -- unchanged but for names and format
- `serde_json:src/lexical/float.rs` -> `src/lexical/float/mod.rs` -- unchanged but for names and format
- `serde_json:tests/lexical/float.rs` -> `src/lexical/float/tests.rs` -- a unit test module of its part, its tests named for what they hold, their cases tables of one assertion helper, and the case upstream lists twice -- its 1e-150 pair, the first copy labelled 1e-250 -- given the real 1e-250 pair, taken from `normalize_test`: the part is private to the crate, §5d rule 21 names a test for what it holds, and a case tests what its label says
- `serde_json:src/lexical/math.rs` -> `src/lexical/math/mod.rs` -- the big-integer addition, subtraction and Karatsuba multiplication only the large powers of 5 used taken out, and the limb 64 bits alone: upstream takes them once a big integer and the power come to 64 limbs together, which a parsed float never does (CONTRIBUTING §7), and atomos builds for 64-bit machines alone
- `serde_json:tests/lexical/math.rs` -> `src/lexical/math/tests.rs` -- a unit test module of its part, its tests named for what they hold, its helper `from_u32` in its 64-bit variant alone, and two tests of its own: the part is private to the crate, §5d rule 21 names a test for what it holds, and the limb is 64 bits on every machine atomos builds for
- `serde_json:src/lexical/mod.rs` -> `src/lexical/mod.rs` -- the large powers' modules and the 32-bit tables' gates taken out, its entry points visible to the crate alone, and its parts documented: the large powers never run for a parsed float, the limb is 64 bits, and the crate keeps each item at the narrowest visibility its callers need
- `serde_json:src/lexical/num.rs` -> `src/lexical/num/mod.rs` -- unchanged but for names and format
- `serde_json:tests/lexical/num.rs` -> `src/lexical/num/tests.rs` -- a unit test module of its part, its tests named for what they hold, each asserting what the method gives, the language's own operation the oracle, where upstream only called each method: a test that asserts nothing holds nothing
- `serde_json:src/lexical/parse.rs` -> `src/lexical/parse/mod.rs` -- a digit's value taken from `to_digit` without `unwrap`: `src/lexical/digit.rs` gives the digit itself, since every caller hands one
- `serde_json:tests/lexical/parse.rs` -> `src/lexical/parse/tests.rs` -- a unit test module of its part, its tests named for what they hold, and `parse_f64_test` split in two, the halfway cases and the cases other parsers failed: the part is private to the crate, and §5d rule 21 names a test for what it holds
- `serde_json:src/lexical/rounding.rs` -> `src/lexical/rounding/mod.rs` -- unchanged but for names and format
- `serde_json:tests/lexical/rounding.rs` -> `src/lexical/rounding/tests.rs` -- unchanged but for names and format
- `serde_json:src/lexical/shift.rs` -> `src/lexical/shift.rs` -- unchanged but for names and format
- `serde_json:src/lexical/small_powers.rs` -> `src/lexical/small_powers.rs` -- the 32-bit tables taken out: the limb is 64 bits, the only width of the machines atomos builds for
- `serde_json:src/lib.rs` -> `src/lib.rs` -- the crate's root with its documentation rewritten for atomos, its features gone (`std` and exact floats always), its modules private with each kept item reachable by one path, `tri!` gone, and `json_value`, which `json!` hands each value to, making a NaN or an infinity `null` through `Form::Lenient`: no member asked for another feature, the crate keeps what the workspace calls, control flow is written without macros, and a refusal's branch stands once in the crate, run by its own test
- `serde_json:src/macros.rs` -> `src/macros.rs` -- the expansion's `to_value(..).unwrap()` one call of the crate's `json_value`, `vec!` named by `::std`, and the `json_internal_vec!` old Rocket used left out: the refusal's branch is the crate's, run by its own test, and the crate owes no caller outside atomos a compatibility
- `serde_json:src/map.rs` -> `src/map.rs` -- the map a `BTreeMap` always, without `preserve_order`'s members and the entry's members no member calls (`Entry::key`, `Entry::and_modify`, `OccupiedEntry::remove_entry`): no member asks for insertion order, and the crate keeps what the workspace calls (CONTRIBUTING §5d rule 47)
- `serde_json:src/number.rs` -> `src/number.rs` -- the number without its arbitrary-precision form, `from_i128` and `from_u128` crate-private: no member asks for a number kept as its text, and the crate keeps what the workspace calls
- `serde_json:src/read.rs` -> `src/read.rs` -- the three readers without the raw-value paths, a `&str`'s strings sliced from its text or decoded into a `String`, a slice's string scan indexed by count, a code point encoded into an array, the hexadecimal tables two literal tables, a place counted in characters, a stream's string counting the bytes that continue one since its last line end, the readers' `ignore_str` gone, a string read to be passed over as any string is, the scratch the crate's wiped one, and the byte-wise `\u` decoding the reader trait's default: upstream's `unsafe` is replaced by safe code of the same work, the crate forbids `unsafe`, a place is counted as every text reader of atomos counts it, and no line stands that no run reaches (CONTRIBUTING §7)
- `serde_json:src/ser.rs` -> `src/ser.rs` -- text written through a crate-private `Output` (a `String` directly, a stream by its bytes), two escape tables -- a control character's at six times its value, any other's at twice it -- giving each escape's text in place of `CharEscape`, the next byte to escape found eight bytes at a time, `Formatter` and `Serializer` crate-private, a float that is not finite refused at its place in the value where upstream wrote `null`, an array or object nested 128 deep refused, the raw-value and arbitrary-precision paths left out, and a newtype named `NUMBER_AS_WRITTEN` written as the number its text is, the text held to JSON's grammar by the one reader (`write_number_str`, upstream's arbitrary-precision formatter method, kept for it): upstream made a `String` by `from_utf8_unchecked` and declared a branch unreachable, which the crate forbids, the crate is at least as fast as upstream (measurement 0444), no member writes JSON by another formatter, no writer writes what the reader refuses or nests deeper than the stack holds, and a text that reads back as no number is no text of the value (RFC 8259 section 6)
- `serde_json:src/value/de.rs` -> `src/value/de.rs` -- the size hints their iterators' exact lengths, the raw-value and arbitrary-precision paths left out, the value a member named twice held and the values a refused read built wiped, and an empty array handed to a tuple variant's visitor as every other array, for a `Value` and a `&Value` alike: upstream's two bounds are always alike, a copy a reader drops may be a secret, and upstream reads `V()`'s `{"V":[]}` back by `visit_unit`, which derive's visitor refuses; forwarded: <https://github.com/serde-rs/json/pull/1342>
- `serde_json:src/value/from.rs` -> `src/value/from.rs` -- the `arbitrary_precision` conversions of `i128` and `u128` left out: the crate has no such feature, since no member asks for one
- `serde_json:src/value/index.rs` -> `src/value/index.rs` -- unchanged but for names and format
- `serde_json:src/value/mod.rs` -> `src/value/mod.rs` -- `Display` writing to the formatter through `Output`, the serializer's fragments gathered in 512 bytes, the members no member calls (`is_f64`, `as_null`, `sort_all_objects`) left out, and `wiped`, atomos's own: upstream buffered bytes and wrote them by `from_utf8_unchecked`, which the crate forbids, it is at least as fast as upstream (measurement 0444), the crate keeps what the workspace calls, and a value dropped may hold a secret
- `serde_json:src/value/partial_eq.rs` -> `src/value/partial_eq.rs` -- unchanged but for names and format
- `serde_json:src/value/ser.rs` -> `src/value/ser.rs` -- the value serializer crate-private, with a form, `Form::Canonical`, that refuses a NaN, an infinity and a member written twice, `Form::Value`, `to_value`'s, that refuses a NaN or an infinity at its place as the writer does, and `Form::Lenient`, `json!`'s alone, that makes it `null`, an array or object nested 128 deep refused, in the canonical form one nested 65 deep, the raw-value and arbitrary-precision paths left out, and a number as written (`NUMBER_AS_WRITTEN`) refused, as a value holds none: `canonical` writes RFC 8785's form through it, which `to_value` would keep the last member of in silence, `to_value` and the writer say the same of a float that is not finite, a number as written would become a string in silence, and no writer nests deeper than its reader reads
- own -> `src/canonical.rs` -- RFC 8785's canonical form and Firefox's ASCII one, atomos's own: its writers and its readers on the crate's own reader
- own -> `src/scratch.rs` -- the reader's scratch, wiped before it is written again, when it grows and when it goes, atomos's own: a document may carry a secret
- own -> `src/styled.rs` -- JSON written for a person to read, atomos's own (roadmap M24.46, jq's output): indented by a text of the caller's choice, every character beyond ASCII escaped where asked, each kind of value coloured on a terminal, on the crate's one serializer
