# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| serde_json | crates.io | 1.0.157 | 1.0.157 | MIT OR Apache-2.0 |

This crate, atomos's one reader and writer of JSON, is adopted code:
**serde_json** 1.0.157 (repository <https://github.com/serde-rs/json>,
crates.io's `serde_json-1.0.157.crate`, SHA-256
`debc07d7854b58dfc9e9b75c1ed833dbc8fa7e5a1458fc0c7e33d217567eb9cc`), taken
in on 2026-12-27 (block jsonadopt, roadmap M3.104; the owner, 2026-12-20:
serde_json adopted as atomos-json, as atomos-yaml is ours, serde staying the
shared interface), trimmed to what the workspace calls and held to atomos's
rules, as decision 0007's amendment of 2026-12-27 records. serde_json is
named here as the origin only; the code is atomos's own, held to atomos's
whole standard, and compatible with nothing upstream. Upstream is watched:
the CI driver (`cargo xtask adopted`) fails the `deps` stage where an
advisory names the version followed, and a newer serde_json release that
changes a file named below is a dated work item. The crate's origin is
declared in its manifest's `[package.metadata.atomos.origin]`, the upstream
files it follows are hashed in `ci/adopted/serde_json.sha256` and its units
listed in `ci/adopted/serde_json.units`, and stage 1's conformance rule
C-ORIGIN-1 holds the three equal.

1.0.157 is the release that fixed the three advisories of 2026-12-06
(RUSTSEC-2026-0649, RUSTSEC-2026-0650 and RUSTSEC-2026-0659, patched in
1.0.156 and 1.0.157), the workspace's floor before this adoption.

## Licence

serde_json is licensed MIT OR Apache-2.0, as its manifest says; atomos takes
it under Apache-2.0, atomos's own licence, whose text is the repository's
`LICENSE` (and `LICENSES/Apache-2.0.txt`), the same text as serde_json's
`LICENSE-APACHE` in that release. serde_json ships no `NOTICE` file and its
source files carry no copyright notice, so section 4(c) of the licence asks
nothing to be retained beyond the attribution here. Its authors, as its
manifest names them: Erick Tryzelaar and David Tolnay. Section 4(b) asks
every changed file to say that it was changed: every source file taken from
serde_json says so in its header, naming the file it follows.

## What was changed, and what is atomos's own

- **Its features are gone.** The crate is what serde_json is with `std` and
  `float_roundtrip` on -- the workspace turned `float_roundtrip` on through
  `atomos-forecasts` and `atomos-varlink`, so every float is read to the
  double nearest it -- and `arbitrary_precision`, `raw_value`,
  `preserve_order`, `unbounded_depth` and `alloc` off, their code removed:
  no member asked for them. The limb width of the exact float parser is
  64 bits, the only width of the machines atomos builds for; the 32-bit
  tables are not taken.
- **No `unsafe` code.** serde_json 1.0.157 has nine `unsafe` sites beyond
  its raw values; each is replaced by safe code of the same work, and the
  crate forbids `unsafe` at its root: the string scan's word-at-a-time
  search indexes its chunk by its count, not by pointer arithmetic; a
  string read from a `&str` with no escape is sliced from the input's own
  text, which is text already, and one with escapes is decoded into a
  `String`, its runs the input's text and each escape a character, so it
  is text without a check; a decoded code point is encoded into an array; the serializer
  writes text into a `String` directly through `Output`, never bytes made
  text unchecked, and its escape table gives each escape's text, so no
  branch is declared unreachable.
- **Trimmed to what the workspace calls** (CONTRIBUTING §5d rule 47): the
  items no member uses are gone, the modules private, each kept item
  reachable by one path from the root, `Category` among them at the root,
  as members name it.
- **An empty tuple variant reads back from a `Value`.** serde_json writes
  `V()` to a `Value` as `{"V":[]}` but reads that `Value` back by
  `visit_unit`, which derive's tuple-variant visitor refuses ("invalid
  type: null, expected tuple variant") while reading the same text works;
  atomos-json hands the empty array to the visitor as every other array,
  for a `Value` and a `&Value` alike.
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
  counted in the scratch space in one pass when a string read ends, less
  those its escapes decoded to (byte by byte where a string is passed
  over), and handed over then; the stream's next byte is inlined into
  each loop that reads a string; an ASCII code point of a `\u` escape is
  pushed as its byte, inlined; the writer takes a run of escaped bytes
  without scanning again, and writes each escape as a slice of a length
  the compiler knows, a control character's from a table at six times its
  value, any other's from one at twice it, chosen by one branch (the
  profile of measurement 0444 of 2026-12-28, roadmap M3.333).
- **Every count an input drives holds in the shipped profile**, whose
  overflow checks stop a program where upstream's build wraps (R96-9,
  roadmap M3.333): a fraction's count of digits is an `i64`, a written
  exponent added to it there, the sum saturated at the bounds of an `i32`
  once, in the function that makes the float (a count saturating at each
  digit read the floats at 0.956 of `serde_json`'s speed from a `&str`
  against 0.984 with the wide count, 0.960 against 1.008 from a `&[u8]`:
  measurement 0444, ten rounds of each in turn), so `0.`, 2^31 + 1 zeros
  and a one read as 0.0, and with `e2147483647` after them as 0.001, where
  upstream wrapped the count and refused both as out of range; a
  fraction's leading zeros
  before a significand longer than 64 bits are kept as a shift of the
  exponent, never written out as digits; and a refusal of nesting leaves
  the depth as it was, where upstream lowered it below the refused level,
  so that a deserializer read again keeps its bound of 128.
- **`Error::fault`**, atomos's own: the one wording of a JSON fault by its
  category, never what was read (the coordinator's ruling of 2026-12-27),
  beside upstream's `classify`.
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
  they used: upstream takes them once a big integer and the power come to
  64 limbs together, which a parsed float never does -- the exact
  comparison is reached only within the moderate path's exponents
  (10^-350 to 10^309), so a power of 5 stays below 1120 (39 limbs at most
  with `b+h`) and a positive power multiplies at most 309 digits by at
  most `5^308` (27 limbs), and `imul_pow5` keeps the small powers alone,
  which is what ran; the
  exact comparison's radix exponent, which is 0 for base 10, and the
  guards of a remainder and a power that are never 0 there, and the
  exponent's saturation is `i32::try_from`. `json!` hands each value to
  one function of the crate, `json_value`, which serialises it or panics
  saying why, where upstream's expansion `unwrap`s in every caller: the
  refusal's branch is the crate's, run by its own test, not a line in
  each caller that no run of it reaches.
- **atomos's own:** `canonical`, RFC 8785's canonical form for strings and
  integers within I-JSON's exact range, its writer on the crate's one
  string escaping and its reader the crate's one reader, held to the form's
  values (no member named twice, no nesting deeper than 64, integers alone)
  and then to the bytes the writer gives, each refusal at its line and
  column; its writer refuses a NaN or an infinity (RFC 8785 §3.2.2.3),
  which `to_value` writes as `null`, and a member a value writes twice,
  which a map would keep the last of in silence -- both through the value
  serializer's form, `Form::Canonical`. A name's start is found by its
  quote before the solidi before it are counted, so that a long run of
  escaped solidi is counted once. It replaces the release document model's
  own reader and writer (block docsjson1), which landed nowhere. Its
  `escaped` writes the characters a caller picks inside a JSON text's
  strings as JSON's `\u` escapes, the same value, as the release document's
  page carries the model in an HTML data block with no `<` in it (block
  docsjson2), which held a second writer of escapes of its own.
- **A refusal's place is atomos's one place type** (CONTRIBUTING §6, "A
  refusal names its place"; decision 0248): `Error::location` gives
  `atomos-text-location`'s `Location`, its column counted in characters
  as every reader of a text format counts it, and its lines ended by a
  line feed, a carriage return and a line feed, or a carriage return
  alone, as `Lines` ends them, where upstream counts bytes, ends a line
  at a line feed alone and keeps the line and column as two numbers;
  `line()` and `column()` are read from it, and the message's words are
  upstream's.

## Tests

serde_json 1.0.157's `tests/` holds 13 test files, 8 regression files, 7
lexical files, a macro module and 10 `trybuild` cases. Each is listed here,
with the atomos test that ports it or why it does not apply. Every ported
test is named for what it holds (§5d rule 21). Tests that needed a crate the
workspace does not hold (`serde_bytes`, `indoc`, `automod`) are rewritten
without it. Tests of removed features (`arbitrary_precision`, `raw_value`,
`preserve_order`, `unbounded_depth`, `no_std`) and of removed items
(`StreamDeserializer`) are declined.

Where upstream's assertion is kept, the port asserts the same thing. Where
upstream only ran code, the port asserts the result (`num.rs`, the
`json!` macro's cases, `issue845`). The two messages a port first expected
otherwise (issues 795 and 1364) are also checked against the unchanged
serde_json.

### `tests/test.rs` (102 tests)

| Upstream | atomos (`crates/atomos-json/tests/`) |
| --- | --- |
| `test_write_null` | `write.rs::the_unit_is_written_as_null` |
| `test_write_u64` | `write.rs::an_unsigned_integer_is_written_as_its_digits` |
| `test_write_i64` | `write.rs::a_signed_integer_is_written_with_its_sign` |
| `test_write_f64` | `write.rs::a_float_is_written_as_its_shortest_round_trip_text` |
| `test_encode_nonfinite_float_yields_null` | `write.rs::a_float_that_is_not_finite_converts_to_null` |
| `test_write_str` | `write.rs::a_string_is_written_between_quotation_marks` |
| `test_write_bool` | `write.rs::a_boolean_is_written_as_its_literal` |
| `test_write_char` | `write.rs::a_character_is_written_as_a_string_escaped_where_json_asks` |
| `test_write_list` | `write.rs::a_sequence_is_written_in_brackets_compact_and_indented` |
| `test_write_object` | `write.rs::a_map_is_written_in_braces_compact_and_indented` |
| `test_write_tuple` | `write.rs::a_tuple_is_written_as_an_array` |
| `test_write_enum` | `write.rs::an_enum_variant_is_written_as_its_name_or_a_member_named_so` |
| `test_write_option` | `write.rs::an_option_is_written_as_null_or_its_contents` |
| `test_write_newtype_struct` | `write.rs::a_newtype_struct_is_written_as_its_field` |
| `test_deserialize_number_to_untagged_enum` | `read.rs::a_number_deserialises_into_an_untagged_enum` (also through `&Number`) |
| `test_parse_null` | `read.rs::null_reads_as_the_unit_and_its_prefixes_are_refused` |
| `test_parse_bool` | `read.rs::a_boolean_literal_reads_and_a_misspelling_is_refused` |
| `test_parse_char` | `read.rs::a_string_of_one_character_reads_as_a_character` |
| `test_parse_number_errors` | `read.rs::a_malformed_or_too_large_number_is_refused_where_it_fails` |
| `test_parse_i64` | `read.rs::a_negative_integer_reads_as_an_i64` |
| `test_parse_u64` | `read.rs::an_unsigned_integer_reads_as_a_u64` |
| `test_parse_negative_zero` | `read.rs::a_negative_zero_reads_with_its_sign` |
| `test_negative_zero_value` | `read.rs::a_negative_zero_value_keeps_its_sign` |
| `test_parse_f64` | `read.rs::a_decimal_text_reads_as_the_nearest_f64` (both halves: the `arbitrary_precision` gate is gone and its cases always apply) |
| `test_value_as_f64` | `read.rs::a_number_beyond_the_largest_float_is_refused_as_a_value`; the `arbitrary_precision` half is declined |
| `test_roundtrip_f64` (gated on `float_roundtrip`) | `write.rs::a_float_written_reads_back_as_the_same_float`. atomos-json always reads floats exactly, so the test is ungated |
| `test_roundtrip_f32` | `write.rs::an_f32_written_reads_back_as_the_same_f32` |
| `test_serialize_char` | `write.rs::a_character_key_converts_to_a_string_key` |
| `test_malicious_number` | declined: `arbitrary_precision` |
| `test_parse_number` | `read.rs::a_decimal_text_reads_as_a_number_of_its_float`; its `FromStr for Number` cases in `read.rs::a_number_parses_from_its_text_alone` (adds an empty text, a lone sign, a letter and an exponent beyond range, each also held to serde_json's message); the `arbitrary_precision` cases declined |
| `test_number_from_value_precision` | declined: `arbitrary_precision` |
| `test_parse_string` | `read.rs::a_string_reads_unescaped_and_is_refused_where_it_fails` |
| `test_parse_list` | `read.rs::an_array_reads_as_a_sequence_or_a_tuple` |
| `test_parse_object` | `read.rs::an_object_reads_as_a_map` |
| `test_parse_struct` | `read.rs::a_struct_reads_from_an_object_or_an_array_of_its_fields` (now also asserts the value read from a `Value`) |
| `test_parse_option` | `read.rs::an_option_reads_null_as_none` |
| `test_parse_enum_errors` | `read.rs::an_enum_is_refused_for_each_way_it_misses_a_variant` |
| `test_parse_enum` | `read.rs::an_enum_reads_from_its_name_or_a_member_named_so` |
| `test_parse_trailing_whitespace` | `read.rs::whitespace_after_a_value_is_read_past` |
| `test_multiline_errors` | `read.rs::a_refusal_names_its_line_and_column` (adds `line()`/`column()`) |
| `test_missing_option_field` | `read.rs::an_absent_optional_field_reads_as_none` |
| `test_missing_nonoption_field` | `read.rs::an_absent_required_field_is_refused_named` |
| `test_missing_renamed_field` | `read.rs::a_renamed_optional_field_reads_by_its_new_name` |
| `test_serialize_seq_with_no_len` | `write.rs::a_sequence_without_its_length_is_written_alike` |
| `test_serialize_map_with_no_len` | `write.rs::a_map_without_its_length_is_written_alike` |
| `test_deserialize_from_stream` | `read.rs::a_value_is_read_from_a_stream_that_stays_open`. It runs over a Unix socket pair instead of TCP on the fixed port `localhost:20000`, which parallel test runs would contend for |
| `test_serialize_rejects_adt_keys` | `write.rs::a_map_keyed_by_an_option_is_refused` |
| `test_bytes_ser` | `write.rs::bytes_are_written_as_an_array_of_numbers` (`serde_bytes::Bytes` replaced by a type calling serde's `serialize_bytes`) |
| `test_byte_buf_ser` | `write.rs::bytes_are_written_as_an_array_of_numbers` (same rewrite) |
| `test_byte_buf_de` | `read.rs::an_array_of_numbers_reads_as_bytes` (`serde_bytes::ByteBuf` replaced by a type calling serde's `deserialize_byte_buf`) |
| `test_byte_buf_de_invalid_surrogates` | `read.rs::a_lone_surrogate_read_as_bytes_is_kept_as_wtf_8` (same rewrite) |
| `test_byte_buf_de_surrogate_pair` | `read.rs::a_surrogate_pair_read_as_bytes_is_one_character` and the last case of `read.rs::a_lone_surrogate_read_as_bytes_is_kept_as_wtf_8` |
| `test_raw_de_invalid_surrogates` | declined: `raw_value` |
| `test_raw_de_surrogate_pair` | declined: `raw_value` |
| `test_byte_buf_de_multiple` | `read.rs::several_strings_read_as_bytes_each` |
| `test_json_pointer` | `value.rs::a_json_pointer_resolves_as_rfc_6901_says` (adds a pointer without its leading solidus and an index past the end) |
| `test_json_pointer_mut` | `value.rs::a_json_pointer_resolves_mutably_to_the_same_values` |
| `test_stack_overflow` | `read.rs::nesting_deeper_than_128_is_refused` (adds objects) |
| `test_disable_recursion_limit` | declined: `unbounded_depth` |
| `test_integer_key` | `write.rs::an_integer_key_is_written_and_read_as_a_string_of_its_digits` |
| `test_integer128_key` | `write.rs::a_128_bit_integer_key_is_written_and_read_whole` |
| `test_float_key` | `write.rs::a_float_key_is_written_and_read_as_a_string_of_its_text` |
| `test_deny_non_finite_f32_key` | `write.rs::an_f32_key_that_is_not_finite_is_refused` (asserts the message) |
| `test_deny_non_finite_f64_key` | `write.rs::an_f64_key_that_is_not_finite_is_refused` (asserts the message) |
| `test_boolean_key` | `write.rs::a_boolean_key_is_written_and_read_as_a_string` |
| `test_borrowed_key` | `read.rs::a_map_key_reads_borrowed` |
| `test_effectively_string_keys` | `write.rs::a_key_that_is_a_string_in_effect_is_written_as_one` |
| `test_json_macro` | `value.rs::the_json_macro_takes_expressions_with_generic_arguments` (asserts each value built) |
| `issue_220` | `read.rs::a_newtype_variant_reads_only_from_an_object` |
| `test_partialeq_number` | `value.rs::a_number_value_equals_its_primitive_either_way_round` |
| `test_partialeq_f32_out_of_range` | `value.rs::a_number_beyond_f32_equals_no_infinite_f32` |
| `test_partialeq_string` | `value.rs::a_string_value_equals_its_string_either_way_round` |
| `test_partialeq_bool` | `value.rs::a_boolean_value_equals_its_boolean_either_way_round` |
| `test_category` | `read.rs::a_refusal_is_classified_by_its_cause` (the removed `is_data`/`is_syntax`/`is_eof`/`is_io` replaced by `classify()`) |
| `test_into_io_error` | `read.rs::a_refusal_becomes_an_io_error_of_its_kind` |
| `test_borrow` | `read.rs::a_string_without_an_escape_reads_borrowed` |
| `null_invalid_type` | `read.rs::null_is_refused_as_a_string` |
| `test_integer128` | `write.rs::a_128_bit_integer_is_written_and_read_to_its_extremes` |
| `test_integer128_to_value` | `write.rs::a_128_bit_integer_converts_to_a_value_within_64_bits` (adds `i128` below `i64::MIN`) |
| `test_borrowed_raw_value` | declined: `raw_value` |
| `test_raw_value_in_map_key` | declined: `raw_value` (and `ref-cast`) |
| `test_boxed_raw_value` | declined: `raw_value` |
| `test_raw_value_from_string_unchecked` | declined: `raw_value` (and `unsafe`, forbidden in atomos-json) |
| `test_raw_value_from_string_unchecked_debug_asserts_whitespace` | declined: `raw_value` |
| `test_raw_value_from_string_unchecked_debug_asserts_well_formed` | declined: `raw_value` |
| `test_raw_invalid_utf8` | declined: `raw_value`. Its `Value` half (a byte beyond UTF-8 refused at column 2) is held by `regression.rs::a_bad_byte_at_a_string_s_start_is_refused_at_itself` |
| `test_serialize_unsized_value_to_raw_value` | declined: `raw_value` |
| `test_invalid_fake_raw_value` | declined: `raw_value` (its marker key is an ordinary key in atomos-json) |
| `test_nested_fake_raw_value` | declined: `raw_value` |
| `test_borrow_in_map_key` | `read.rs::a_map_key_reads_borrowed_from_a_value` (asserts the map read) |
| `test_value_display` | `write.rs::display_shows_a_value_as_the_writer_writes_it` |
| `test_value_into_deserializer` | `read.rs::a_value_deserialises_through_serde_s_map_deserializer` |
| `hash_positive_and_negative_zero` | `value.rs::both_zeros_are_equal_numbers_and_hash_alike` (the `arbitrary_precision` branch declined) |
| `test_control_character_search` | `read.rs::a_control_character_in_a_string_is_refused_at_its_place` |

The helpers `test_encode_ok`, `test_pretty_encode_ok`, `test_parse_ok`,
`test_parse_unusual_ok`, `test_parse_err` and `test_parse_slice_err` become
`common/mod.rs`'s `encodes_as`, `pretty_encodes_as`, `reads_as`,
`reads_unusually_as`, `refuses_with` and `refuses_bytes_with`. The removed
`Deserializer::from_str` is replaced by `Deserializer::from_slice`, and
`reads_as` also asserts `end()`. `test_fromstr_parse_err` is written out
in `a_number_parses_from_its_text_alone`.

### `tests/macros/mod.rs`

`json_str!`, `pretty_str!` and `pretty_str_impl!` are kept as they are, in
`common/mod.rs`, alongside upstream's `treemap!` from `test.rs`.

### `tests/map.rs` (4 tests)

| Upstream | atomos |
| --- | --- |
| `test_preserve_order` | `value.rs::an_object_keeps_its_members_in_key_order` (the `preserve_order` order declined) |
| `test_shift_insert` | declined: `preserve_order` |
| `test_append` | `value.rs::appending_a_map_moves_its_members` |
| `test_retain` | `value.rs::retaining_keeps_the_members_the_predicate_keeps` |

### `tests/debug.rs` (9 tests)

| Upstream | atomos |
| --- | --- |
| `number` | `value.rs::debug_shows_a_number_with_its_text` |
| `value_null` | `value.rs::debug_shows_null_as_its_variant` |
| `value_bool` | `value.rs::debug_shows_a_boolean_as_its_variant` |
| `value_number` | `value.rs::debug_shows_a_number_value_as_its_variant` |
| `value_string` | `value.rs::debug_shows_a_string_as_its_variant` |
| `value_array` | `value.rs::debug_shows_an_array_as_its_variant` |
| `value_object` | `value.rs::debug_shows_an_object_as_its_variant` |
| `error` | `value.rs::debug_shows_a_refusal_with_its_place` |
| `indented` | `value.rs::alternate_debug_shows_a_value_indented` (`indoc!` replaced by `concat!` of the same lines) |

### `tests/regression.rs` and `tests/regression/*.rs` (13 tests)

Upstream's `regression.rs` gathers the directory with `automod`. In atomos,
`tests/regression.rs` is one target holding every port.

| Upstream | atomos (`regression.rs`) |
| --- | --- |
| `issue1004.rs` `test` | declined: `arbitrary_precision` |
| `issue1083.rs` `invalid_utf8_after_escape_reports_the_bad_byte` | `a_bad_byte_after_an_escape_is_refused_at_itself` |
| `issue1083.rs` `invalid_utf8_inside_string_reports_the_bad_byte` | `a_bad_byte_inside_a_string_is_refused_at_itself` |
| `issue1083.rs` `invalid_utf8_at_start_of_string` | `a_bad_byte_at_a_string_s_start_is_refused_at_itself` |
| `issue1083.rs` `invalid_utf8_raw_value_matches_value` | declined: `raw_value` |
| `issue1083.rs` `invalid_utf8_in_multiline_raw_value` | declined: `raw_value` |
| `issue1364.rs` `map_key_deserialize_bool_keeps_full_key` | `a_boolean_key_refused_is_named_whole` (asserts the whole message, and serde_json's) |
| `issue1364.rs` `map_key_deserialize_bool_multibyte_key_is_valid_utf8` | `a_boolean_key_of_wide_characters_refused_is_named_whole` (the key written as `\u{e9}` in the source, which §1 holds to ASCII) |
| `issue1364.rs` `map_key_deserialize_bool_true_still_works` | `a_true_key_reads_as_a_boolean` (adds `"false"`) |
| `issue520.rs` `test` | `an_f32_in_a_tagged_enum_converts_back_exactly` |
| `issue795.rs` `test` | `a_struct_variant_left_unread_is_refused` (asserts both messages; adds a one-field variant read) |
| `issue845.rs` `test` | `an_integer_reads_by_any_from_a_number_or_a_string` (asserts the integers, which upstream printed) |
| `issue953.rs` `test` | `an_integer_with_a_lone_decimal_point_is_refused` |
| `issue979.rs` `test` | `an_enum_keyed_by_no_string_is_refused` (`Deserializer::from_slice` for the removed `from_str`) |

### `tests/stream.rs` (11 tests)

Declined: `StreamDeserializer` and `Deserializer::into_iter` are not kept,
and nothing in the workspace reads a stream of several values. The
declined tests are `test_json_stream_newlines`,
`test_json_stream_trailing_whitespaces`, `test_json_stream_truncated`,
`test_json_stream_truncated_decimal`, `test_json_stream_truncated_negative`,
`test_json_stream_truncated_exponent`, `test_json_stream_empty`,
`test_json_stream_primitive`, `test_json_stream_invalid_literal`,
`test_json_stream_invalid_number` and `test_error`. A single value read
through a reader that stays open is held by
`read.rs::a_value_is_read_from_a_stream_that_stays_open`, and a second
value read after the first by `common::reads_as`.

### `tests/compiletest.rs` and `tests/ui/*` (10 cases)

Declined: they run `trybuild`, which the workspace does not hold, and each
one pins rustc's exact diagnostic text for a misuse of `json!`. That text
changes with the compiler, which the workspace moves to every stable
release (§2). The cases are `missing_colon`, `missing_comma`,
`missing_value`, `not_found`, `parse_expr`, `parse_key`,
`unexpected_after_array_element`, `unexpected_after_map_entry`,
`unexpected_colon` and `unexpected_comma`. The forms the macro accepts are
held by `value.rs::the_json_macro_takes_expressions_with_generic_arguments`
and by every `json!` in the tests.

### `tests/lexical.rs` and `tests/lexical/*.rs` (36 tests)

The parts are private to the crate, so each topic file is ported as a
unit test module of its part, `src/lexical/<part>/tests.rs`.

| Upstream (`tests/lexical/*.rs`) | atomos (`src/lexical/*/tests.rs`) |
| --- | --- |
| algorithm.rs `float_fast_path_test` | `algorithm::the_fast_path_takes_exact_f32_values_and_refuses_the_rest` |
| algorithm.rs `double_fast_path_test` | `algorithm::the_fast_path_takes_exact_f64_values_and_refuses_the_rest` |
| algorithm.rs `moderate_path_test` | `algorithm::the_moderate_path_rounds_correctly_or_says_it_cannot` |
| exponent.rs `scientific_exponent_test` | `exponent::the_scientific_exponent_saturates_instead_of_overflowing` |
| exponent.rs `mantissa_exponent_test` | `exponent::the_mantissa_exponent_saturates_instead_of_overflowing` |
| float.rs `normalize_test` | `float::normalising_shifts_the_mantissa_up_to_its_top_bit` |
| float.rs `round_to_f32_test` | `float::rounding_to_f32_gives_its_mantissa_and_exponent` |
| float.rs `round_to_f64_test` | `float::rounding_to_f64_gives_its_mantissa_and_exponent`. Upstream lists its 1e-150 case twice, the first copy labelled 1e-250. The port uses the real 1e-250 pair, taken from `normalize_test` |
| float.rs `from_float` | `float::an_f32_and_its_f64_widening_make_the_same_extended_float` |
| float.rs `to_f32_test` | `float::an_extended_float_turns_into_the_nearest_f32` |
| float.rs `to_f64_test` | `float::an_extended_float_turns_into_the_nearest_f64` |
| float.rs `mul_test` | `float::multiplying_extended_floats_gives_their_product` |
| float.rs `imul_test` | `float::multiplying_in_place_gives_the_same_product` |
| math.rs `compare_test` | `math::big_integers_compare_from_their_most_significant_limb` |
| math.rs `hi64_test` | `math::the_high_64_bits_are_shifted_up_to_the_top_bit` |
| math.rs `bit_length_test` | `math::the_bit_length_counts_up_to_the_top_set_bit` |
| math.rs `iadd_small_test` | `math::adding_a_small_integer_carries_across_limbs` |
| math.rs `imul_small_test` | `math::multiplying_by_a_small_integer_carries_across_limbs` |
| math.rs `shl_test` | `math::shifting_left_moves_bits_across_limbs` |
| math.rs helper `from_u32`, its `fast_arithmetic = "32"` variant | declined: atomos-json's limb is 64 bits on every target. The 64-bit variant is ported |
| num.rs `as_primitive_test` | `num::each_primitive_casts_to_every_other` (now asserts the values) |
| num.rs `number_test` | `num::each_number_orders_and_adds_as_its_primitive` (now asserts the sum) |
| num.rs `integer_test` | `num::each_integer_s_zero_masks_every_bit_away` (now asserts) |
| num.rs `float_test` | `num::a_float_reads_back_from_its_bits_and_splits_by_its_masks` (now asserts the masks and `pow10`) |
| parse.rs `parse_f32_test` | `parse::an_f32_parses_to_the_nearest_float_a_tie_to_even` |
| parse.rs `parse_f64_test` | split in two: `parse::an_f64_parses_to_the_nearest_float_a_tie_to_even` (the halfway cases) and `parse::an_f64_parses_to_the_nearest_float_where_others_failed` (strtod's, glibc's, the random tests' and issue 20's cases) |
| rounding.rs `lower_n_mask_test` | `rounding::the_lower_n_mask_sets_the_n_lowest_bits` |
| rounding.rs `lower_n_halfway_test` | `rounding::the_halfway_point_of_n_bits_is_their_top_bit` |
| rounding.rs `nth_bit_test` | `rounding::the_nth_bit_is_one_shifted_left_n_places` |
| rounding.rs `internal_n_mask_test` | `rounding::the_internal_mask_sets_n_bits_below_a_bit` |
| rounding.rs `round_nearest_test` | `rounding::rounding_to_nearest_says_whether_above_or_at_halfway` |
| rounding.rs `round_downward_test` | `rounding::rounding_downward_drops_the_shifted_bits` |
| rounding.rs `round_nearest_tie_even_test` | `rounding::rounding_to_nearest_breaks_a_tie_to_even` |
| rounding.rs `round_to_float_test` | `rounding::rounding_to_a_float_fits_its_mantissa_and_least_exponent` |
| rounding.rs `avoid_overflow_test` | `rounding::avoiding_overflow_shifts_the_mantissa_up_where_it_fits` |
| rounding.rs `round_to_native_test` | `rounding::rounding_to_native_holds_overflow_subnormals_and_ties` |

### Beyond upstream

These have no upstream counterpart:

- `json_test_suite.rs`: JSONTestSuite at commit 1ef36fa012 (MIT),
  vendored in `tests/fixtures/json-test-suite/` with its `LICENSE` and
  `SHA256SUMS`.
- `canonical.rs`: canonicaljson-rs's full example at commit 8b4a6559dc1b
  (MIT), the serializer Mozilla's Remote Settings server signs by,
  vendored in `tests/fixtures/canonicaljson-rs/` with its `LICENSE`, its
  input written again with JSON's escapes for what is not ASCII.
- `differential.rs`: proptest against the unchanged serde_json 1.0.157,
  with round-trip properties.
- The line-coverage tests: `data_model.rs` (serde's data model through the
  text writer and reader, map keys, `collect_str`, failing writers),
  `refusals.rs` (every refusal by every reader, error places, I/O
  failures), `map.rs`, `number.rs`, `value_model.rs` (the `Value` as a
  serde `Deserializer` and `Serializer`, conversions, indexing) and
  `floats.rs`.
- Additions to the ported files: `write.rs::every_writer_writes_the_same_bytes`,
  `write.rs::a_float_that_is_not_finite_is_written_as_null`,
  `read.rs::a_number_parses_from_its_text_alone`,
  `read.rs::a_refusal_s_fault_is_the_wording_of_its_category`,
  `read.rs::a_unicode_escape_takes_every_hexadecimal_digit_and_no_other`,
  `read.rs::a_read_after_a_refusal_of_nesting_has_its_whole_depth`,
  `read.rs::an_exponent_below_the_least_i32_reads_as_zero`,
  `read.rs::a_fraction_longer_than_an_i32_counts_scales_by_its_exponent`,
  `read.rs::a_long_fraction_longer_than_an_i32_counts_scales_by_its_exponent`,
  `read.rs::a_string_s_escapes_count_as_they_stand_in_the_input`,
  `write.rs::every_ascii_character_is_written_as_serde_json_writes_it`,
  `floats.rs::a_fraction_s_leading_zeros_before_a_long_significand_scale_it`,
  the unit tests of `de.rs`,
  `value.rs::the_json_macro_panics_on_a_value_that_is_no_json`,
  `math::zero_is_the_big_integer_of_no_limbs`,
  `math::the_longer_big_integer_is_the_greater` and
  `data_model.rs::an_empty_tuple_variant_reads_back_from_a_value`.
- The fuzz targets `read_json` and `read_canonical_json`.

`tests/floats.rs` drives `src/lexical` through `atomos_json::from_str`
and checks the result against std's `str::parse`, beyond the parts'
own unit tests.

## Not taken

- `serde_json:src/io/` -- the `no_std` stand-in for `std::io`; atomos
  builds with the standard library, whose `io` the crate uses directly
- `serde_json:src/raw.rs` -- `RawValue`, a value kept as its text; no member
  asks for one

## Files

- `serde_json:src/de.rs` -> `src/de.rs` -- the deserializer; `StreamDeserializer`, `from_str`'s and `new`'s public paths and the raw-value and arbitrary-precision paths left out
- `serde_json:src/error.rs` -> `src/error.rs` -- the error and its category; the predicates no member asks left out
- `serde_json:src/iter.rs` -> `src/iter.rs` -- the line and column counter of a stream read
- `serde_json:src/lexical/algorithm.rs` -> `src/lexical/algorithm/mod.rs`
- `serde_json:tests/lexical/algorithm.rs` -> `src/lexical/algorithm/tests.rs`
- `serde_json:src/lexical/bhcomp.rs` -> `src/lexical/bhcomp.rs`
- `serde_json:src/lexical/bignum.rs` -> `src/lexical/bignum.rs`
- `serde_json:src/lexical/cached.rs` -> `src/lexical/cached.rs`
- `serde_json:src/lexical/cached_float80.rs` -> `src/lexical/cached_float80.rs`
- `serde_json:src/lexical/digit.rs` -> `src/lexical/digit.rs`
- `serde_json:src/lexical/errors.rs` -> `src/lexical/errors.rs`
- `serde_json:src/lexical/exponent.rs` -> `src/lexical/exponent/mod.rs`
- `serde_json:tests/lexical/exponent.rs` -> `src/lexical/exponent/tests.rs`
- `serde_json:src/lexical/float.rs` -> `src/lexical/float/mod.rs`
- `serde_json:tests/lexical/float.rs` -> `src/lexical/float/tests.rs`
- `serde_json:src/lexical/math.rs` -> `src/lexical/math/mod.rs`
- `serde_json:tests/lexical/math.rs` -> `src/lexical/math/tests.rs`
- `serde_json:src/lexical/mod.rs` -> `src/lexical/mod.rs`
- `serde_json:src/lexical/num.rs` -> `src/lexical/num/mod.rs`
- `serde_json:tests/lexical/num.rs` -> `src/lexical/num/tests.rs`
- `serde_json:src/lexical/parse.rs` -> `src/lexical/parse/mod.rs`
- `serde_json:tests/lexical/parse.rs` -> `src/lexical/parse/tests.rs`
- `serde_json:src/lexical/rounding.rs` -> `src/lexical/rounding/mod.rs`
- `serde_json:tests/lexical/rounding.rs` -> `src/lexical/rounding/tests.rs`
- `serde_json:src/lexical/shift.rs` -> `src/lexical/shift.rs`
- `serde_json:src/lexical/small_powers.rs` -> `src/lexical/small_powers.rs`
- `serde_json:src/lib.rs` -> `src/lib.rs` -- the crate's root: its documentation rewritten for atomos, its features gone -- std and exact floats always
- `serde_json:src/macros.rs` -> `src/macros.rs` -- `json!`
- `serde_json:src/map.rs` -> `src/map.rs` -- the map, a `BTreeMap` always (no `preserve_order`)
- `serde_json:src/number.rs` -> `src/number.rs` -- the number, its arbitrary-precision form left out
- `serde_json:src/read.rs` -> `src/read.rs` -- the three readers; a `&str`'s strings sliced from its text or decoded into a `String`, and a slice's string scan indexed by count, where upstream used `unsafe`; a code point encoded into an array, not written through a pointer; a place counted in characters, a stream's string counting the bytes that continue one
- `serde_json:src/ser.rs` -> `src/ser.rs` -- the serializer, writing text through a crate-private `Output` -- a `String` directly, a stream by its bytes -- where upstream wrote bytes and made a `String` with `from_utf8_unchecked`; the escape table's text for each escape, no unreachable hint; `Formatter`, `Serializer` and `CharEscape` crate-private
- `serde_json:src/value/de.rs` -> `src/value/de.rs`
- `serde_json:src/value/from.rs` -> `src/value/from.rs`
- `serde_json:src/value/index.rs` -> `src/value/index.rs`
- `serde_json:src/value/mod.rs` -> `src/value/mod.rs` -- the value; `Display` writing to the formatter through `Output`, where upstream buffered bytes and wrote them with `from_utf8_unchecked`
- `serde_json:src/value/partial_eq.rs` -> `src/value/partial_eq.rs`
- `serde_json:src/value/ser.rs` -> `src/value/ser.rs`
- own -> `src/canonical.rs` -- RFC 8785's canonical form, atomos's own: its writer and its reader on the crate's own reader
