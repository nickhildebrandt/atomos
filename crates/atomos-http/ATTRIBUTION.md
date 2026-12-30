# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| ureq-proto | crates.io | 0.7.2 | 0.7.2 | MIT OR Apache-2.0 |

This crate's messages -- a client's and a server's state machines, a
content's framing and its chunked coding -- are adopted code:
**ureq-proto** 0.7.2 (repository <https://github.com/algesten/ureq-proto>,
crates.io's `ureq-proto-0.7.2.crate`, SHA-256
`cab9375d563e483ef4fa1268fbd7c0fefc0e39598920872e1e7eff4f05210b57`), taken
in, restructured and held to atomos's rules, as decision 0395 records on
the owner's decision D-20261226-1648 (roadmap M4.225). Its heads are not:
they are read and written by the crate's own reader (decision 0336), and
ureq-proto's reader, `httparse`, is the tests' reference only. ureq-proto
is named here as the origin only; the code is atomos's own, held to
atomos's whole standard, and compatible with nothing upstream. Upstream is
watched: the CI driver (`cargo xtask adopted`) fails the `deps` stage where
an advisory names the version followed (the manifest's `follows`), and the
upstream watch (`upstream-watch`) makes a newer ureq-proto release a work
item (decision 0125 §6).

## Licence

ureq-proto is licensed "MIT OR Apache-2.0", at the recipient's option.
atomos takes it under the **Apache License, Version 2.0**, atomos's own
licence (the text is in `LICENSES/Apache-2.0.txt`). The MIT notice travels
with the crate all the same, word for word from `LICENSE-MIT.txt` in that
release:

    Copyright 2022 Martin Algesten

    Permission is hereby granted, free of charge, to any person obtaining a
    copy of this software and associated documentation files (the
    "Software"), to deal in the Software without restriction, including
    without limitation the rights to use, copy, modify, merge, publish,
    distribute, sublicense, and/or sell copies of the Software, and to
    permit persons to whom the Software is furnished to do so, subject to
    the following conditions:

    The above copyright notice and this permission notice shall be included
    in all copies or substantial portions of the Software.

    THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
    OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
    MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
    IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
    CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
    TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
    SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

Its author, as its manifest names him: Martin Algesten. atomos's changes
are licensed Apache-2.0. Every adopted source file says in the first
paragraph of its documentation which files of ureq-proto it follows and
what is atomos's own.

## What atomos changed

The crate keeps ureq-proto's design -- sans-IO, bytes in and bytes out,
each state of an exchange a type its transition consumes -- and reads it
onto its own reader of heads (decision 0336), its own message model
(`Request`, `Response`, `Fields`, `Authority`, which HTTP/1.1, HTTP/2 and
HTTP/3 share) and a strict framing: one `Content-Length` of one number, or
one `Transfer-Encoding` of `chunked` alone, never both. Every length is
bounded by the caller's limits, a refusal consumes the machine, and a
connection is used again only from a `Done` that says it may be. HTTP/1.1
is the only version read and written. A module of this crate follows these
parts of ureq-proto (the relations are in `## Files`):

- `server` -- the states and their diagram (`src/server/mod.rs`),
  `RecvRequest` as `Receiving`, `Send100` as `Expecting`, `RecvBody` as
  `Content`, `ProvideResponse` as `Answer`, `SendResponse` and `SendBody`
  as `Answer::respond` and `Sending`, and the framing fields a response is
  given, written by the machine alone (`src/server/amended.rs`).
- `client` -- the states and their diagram (`src/client/mod.rs`),
  `Prepare` as `Idle::request` and `Requesting`, `SendRequest` as
  `Requesting::send`, `Await100` as `Awaiting`, `SendBody` as `Uploading`,
  `RecvResponse` as `Receiving`, `RecvBody` as `Downloading`, and the
  framing fields a request is given, written by the machine alone
  (`src/client/amended.rs`).
- `content` -- `BodyReader` and `BodyWriter` as `Decoder` and `Encoder`
  (`src/body.rs`) and `Dechunker`, its states one reading of a chunk's
  line (`src/chunk.rs`).
- `framing` -- the body mode a head asks (`src/body.rs`), and which method
  and status allow a content (`src/ext.rs`'s `MethodExt` and
  `StatusCodeExt`).
- the reasons a connection closes, `server::Close` and `client::Close` --
  `src/close_reason.rs`'s `CloseReason`, one enum a side, each reason one
  the machine reaches.
- the refusals, `server::Refused`, `client::Failed`, `Malformed` and
  `Unframed` -- `src/error.rs`'s `Error`, split by where a refusal arises,
  each said with what was refused.
- the crate root -- `src/lib.rs`'s sans-IO design, and `src/ext.rs`'s
  `HeaderIterExt::has` as `Fields::lists`.

What the crate leaves out of the files it follows, and why (the units it
takes nothing of are in `## Not taken`):

- **The `http` crate's types**: the crate's own `Request`, `Response`,
  `Fields` and `Authority` are the message model HTTP/1.1, HTTP/2 and
  HTTP/3 share; no crate of atomos's reaches a message through `http`.
- **HTTP/1.0** -- its requests, its keep-alive, `src/server/test/http10.rs`:
  the owner's rule of no legacy (decision 0395). A head of 1.0 is refused,
  a server answers `505`.
- **Redirects**, `src/client/redirect.rs` and `amended.rs`'s joining of a
  `Location`: a policy of the client above the machine, which
  atomos-http-agent's `src/agent.rs` follows (decision 0405, roadmap
  M4.244).
- **Credentials from a URI's user information** (`amended.rs`'s Basic
  `Authorization`): a URI's user information is refused, not sent.
- **`Host` made from the URI** (`amended.rs`): the caller gives `Host`,
  exactly once, and the machine refuses a request without it.
- **Header casing kept as sent**, `src/client/rawheaders.rs`
  (`HeaderCasing`, `header_raw`): a field's name is written as the caller
  wrote it; no second spelling is carried.
- **Writing into the caller's fixed slices** (`src/util.rs`'s `Writer`)
  and the partial writes it makes: the machines write into a `Vec<u8>` the
  driver owns and drains, so no state is held for a write cut short.
- **`ArrayVec`** (`src/util.rs`): a field list is a `Vec` of the crate's
  own `Fields`.
- **The hexadecimal dump of every byte at the trace level**
  (`src/util.rs`'s `log_data`) and the `log` crate: the crate logs nothing;
  its driver says what happened.
- **`force_send_body`, `force_recv_body`, `allow_non_standard_methods`**:
  a content is sent and read exactly as the framing table says, and a
  method is any token.
- **`consume_direct_*` and `stop_on_chunk_boundary`**: the decoder hands
  out ranges of the bytes given it and copies nothing, so there is nothing
  to read around.
- **A server's content on `HEAD` and `CONNECT` passed over**
  (`src/server/recvreq.rs` reads no `Content-Length` of either): taking the
  bytes that follow for the next request is a desynchronisation; a `HEAD`
  with a content is framed like any other request, and a `CONNECT` with
  one is refused (`Unframed::Contentless`).
- **A chunk's extensions and the trailer section read leniently**
  (`src/chunk.rs`): extensions are read to RFC 9112 section 7.1.1's grammar
  and bounded, trailers by the head reader and bounded.
- **`compare_lowercase_ascii` and `find_crlf`** (`src/util.rs`): the
  grammar of decision 0336 does both.
- **Scheme and authority helpers on `http`'s types** (`src/ext.rs`'s
  `SchemeExt`, `AuthorityExt`) and the redirect's status test
  (`src/ext.rs`'s `StatusExt`): `Scheme` and `Authority` are the crate's
  own, and redirects are atomos-http-agent's.

## Changes taken

- `ureq-proto` pull request 44, commit `8da19ce134cc` -> `tests/advisories.rs` -- a field name of 65,536 bytes or more in a response's head made 0.6's `src/parser.rs` abort on `http`'s limit; upstream returns an error since 0.7.0. The crate takes no code of it, since its own head reader (decision 0336) bounds every line before it holds one; `tests/advisories.rs` holds the class

## Upstream tests

Every `#[test]` of ureq-proto 0.7.2 -- 298 in 27 files -- is ported to
atomos's harness or named here with why it does not apply: 182 ported,
116 not. Each atomos test that ports one says so on a line above it too,
`// Ports ureq-proto 0.7.2: <file> <test>`: `tests/server.rs` for the
server's, `tests/client.rs` and `tests/content.rs` for the client's and
the content's. The reasons a test is not ported are few, and each is a
part not taken (`## What atomos changed`): HTTP/1.0; redirects, a URI's
credentials and a `Host` made from a URI (the client's policy,
atomos-http-agent's); `force_send_body`, `force_recv_body`,
`allow_non_standard_methods`; writing into a caller's fixed slice and
`consume_direct_*`; a leniency atomos refuses; and upstream's own
internals. `src/server/test/scenario.rs`, `src/server/test/mod.rs`,
`src/client/test/scenario.rs` and `src/client/test/mod.rs` hold no tests:
they are the harness the tests stand on, whose place the helpers of
`tests/server.rs` and `tests/client.rs` take. `src/close_reason.rs`,
`src/lib.rs`, `src/client/prepare.rs` and the other state files hold
none either.

- `ureq-proto:src/body.rs` `content_length_single_values` -> `tests/content.rs` `a_length_is_one_field_of_decimal_digits_alone_leading_zeros_and_all` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/body.rs` `content_length_repeats_must_agree` -> `tests/content.rs` `a_length_is_one_field_of_decimal_digits_alone_leading_zeros_and_all` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/body.rs` `content_length_must_be_digits` -> `tests/content.rs` `a_length_is_one_field_of_decimal_digits_alone_leading_zeros_and_all` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/body.rs` `test_calculate_max_input` -- not ported: tests how much input fits a caller's output slice; the machines write into a `Vec<u8>` the driver owns, so no such sum is made
- `ureq-proto:src/body.rs` `chunked_finish_requires_buffer_capacity` -> `tests/content.rs` `an_empty_piece_ends_no_chunked_content_and_its_end_is_written_once` -- ported alone
- `ureq-proto:src/body.rs` `response_reader_detects_chunked_in_lists_and_repeated_headers` -- not ported: takes a `Transfer-Encoding` list or repeated lines naming `chunked` for chunks; `src/framing.rs` refuses any `Transfer-Encoding` but one field of `chunked` alone
- `ureq-proto:src/body.rs` `request_reader_rejects_codings_other_than_chunked` -> `tests/content.rs` `chunked_alone_is_the_one_coding_that_frames_a_request` -- ported alone
- `ureq-proto:src/chunk.rs` `test_dechunk_size` -> `tests/content.rs` `a_chunk_s_line_is_taken_only_once_it_has_ended` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/chunk.rs` `test_dechunk_size_meta` -> `tests/content.rs` `a_chunk_s_line_is_taken_only_once_it_has_ended` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/chunk.rs` `test_dechunk_size_not_meta` -> `tests/content.rs` `a_chunk_s_line_is_taken_only_once_it_has_ended` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/chunk.rs` `test_dechunk_data` -> `tests/content.rs` `a_chunk_s_data_and_its_end_are_read_as_they_come_one_chunk_at_a_time` -- ported together with 1 more upstream test, as the `// Ports` line above it lists
- `ureq-proto:src/chunk.rs` `test_dechunk_one_chunk_at_a_time` -> `tests/content.rs` `a_chunk_s_data_and_its_end_are_read_as_they_come_one_chunk_at_a_time` -- ported together with 1 more upstream test, as the `// Ports` line above it lists
- `ureq-proto:src/error.rs` `test_bad_header` -> `tests/client.rs` `a_field_s_name_and_value_and_a_target_are_held_to_their_grammar` -- ported together with 1 more upstream test, as the `// Ports` line above it lists
- `ureq-proto:src/error.rs` `test_unsupported_version` -- not ported: tests a version chosen for a request, a version other than HTTP/1.0 and HTTP/1.1; atomos writes HTTP/1.1 alone (decision 0395)
- `ureq-proto:src/error.rs` `test_method_version_mismatch` -- not ported: tests a version chosen for a request, a method that HTTP/1.0 does not have; atomos writes HTTP/1.1 alone (decision 0395)
- `ureq-proto:src/error.rs` `test_too_many_host_headers` -> `tests/client.rs` `a_framing_field_from_the_caller_and_a_host_not_given_once_are_refused` -- ported together with 6 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/error.rs` `test_signed_content_length_header` -> `tests/client.rs` `a_framing_field_from_the_caller_and_a_host_not_given_once_are_refused` -- ported together with 6 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/error.rs` `test_list_content_length_header` -> `tests/client.rs` `a_framing_field_from_the_caller_and_a_host_not_given_once_are_refused` -- ported together with 6 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/error.rs` `test_too_many_content_length_headers` -> `tests/client.rs` `a_framing_field_from_the_caller_and_a_host_not_given_once_are_refused` -- ported together with 6 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/error.rs` `test_bad_host_header` -> `tests/client.rs` `a_host_that_names_no_authority_is_refused_from_the_caller` -- ported alone
- `ureq-proto:src/error.rs` `test_bad_authorization_header` -- not ported: tests `Authorization` made from a URI's credentials; a URI's user information is refused, never sent (`src/authority.rs`)
- `ureq-proto:src/error.rs` `test_bad_content_length_header` -> `tests/client.rs` `a_framing_field_from_the_caller_and_a_host_not_given_once_are_refused` -- ported together with 6 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/error.rs` `test_output_overflow` -- not ported: tests a write into a caller's fixed slice, its overflow; the machines write into a `Vec<u8>` the driver owns and drains (`## Not taken`: `ureq-proto:src/util.rs`)
- `ureq-proto:src/error.rs` `test_chunk_len_not_ascii` -> `tests/client.rs` `a_malformed_chunk_line_in_an_answer_fails_the_exchange` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/error.rs` `test_chunk_len_not_a_number` -> `tests/client.rs` `a_malformed_chunk_line_in_an_answer_fails_the_exchange` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/error.rs` `test_chunk_expected_crlf` -> `tests/client.rs` `a_malformed_chunk_line_in_an_answer_fails_the_exchange` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/error.rs` `test_body_content_after_finish` -- not ported: writes after the content's end; `finish` consumes the state that writes, so the call does not compile
- `ureq-proto:src/error.rs` `test_body_larger_than_content_length` -> `tests/client.rs` `a_request_s_content_is_written_as_its_length_frames_it_and_never_past_it` -- ported together with 7 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/error.rs` `test_http_parse_fail` -> `tests/client.rs` `an_answer_s_head_that_does_not_read_fails_the_exchange` -- ported together with 1 more upstream test, as the `// Ports` line above it lists
- `ureq-proto:src/error.rs` `test_http_parse_too_many_headers` -> `tests/client.rs` `an_answer_s_head_that_does_not_read_fails_the_exchange` -- ported together with 1 more upstream test, as the `// Ports` line above it lists
- `ureq-proto:src/error.rs` `test_no_location_header` -- not ported: tests a redirect's `Location`, none given, which atomos-http-agent's `src/agent.rs` reads (decision 0405)
- `ureq-proto:src/error.rs` `test_bad_location_header` -- not ported: tests a redirect's `Location`, one that does not read, which atomos-http-agent's `src/agent.rs` reads (decision 0405)
- `ureq-proto:src/error.rs` `test_100_continue_with_headers_is_accepted` -> `tests/client.rs` `interim_answers_before_the_final_one_are_passed_over_whether_asked_for_or_not` -- ported together with 7 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/error.rs` `test_body_is_chunked` -- not ported: tests `consume_direct_write` on a chunked content; the encoder writes into a `Vec<u8>` the driver owns, so there is nothing to write around
- `ureq-proto:src/error.rs` `test_from_httparse_error` -- not ported: converts `httparse`'s errors; `httparse` is the tests' reference only (decision 0336), and the crate's head reader says its own `Error`
- `ureq-proto:src/ext.rs` `has_is_case_insensitive` -> `tests/content.rs` `a_listed_element_is_found_in_any_case_in_any_field_of_its_name_and_nowhere_else` -- ported together with 4 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/ext.rs` `has_finds_element_in_list` -> `tests/content.rs` `a_listed_element_is_found_in_any_case_in_any_field_of_its_name_and_nowhere_else` -- ported together with 4 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/ext.rs` `has_across_repeated_lines` -> `tests/content.rs` `a_listed_element_is_found_in_any_case_in_any_field_of_its_name_and_nowhere_else` -- ported together with 4 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/ext.rs` `has_no_partial_or_wrong_header_match` -> `tests/content.rs` `a_listed_element_is_found_in_any_case_in_any_field_of_its_name_and_nowhere_else` -- ported together with 4 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/ext.rs` `has_expect_100_is_case_insensitive` -> `tests/content.rs` `a_listed_element_is_found_in_any_case_in_any_field_of_its_name_and_nowhere_else` -- ported together with 4 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/parser.rs` `ensure_no_half_response` -> `tests/content.rs` `a_head_past_its_limit_of_fields_is_refused_and_never_read_in_part` -- ported alone
- `ureq-proto:src/parser.rs` `error_on_invalid_authority` -> `tests/content.rs` `a_target_with_a_byte_no_uri_holds_is_refused_and_no_form_its_method_takes_either` -- ported alone
- `ureq-proto:src/parser.rs` `error_on_invalid_status_code` -> `tests/content.rs` `a_status_from_one_hundred_to_five_hundred_and_ninety_nine_is_read_and_no_other` -- ported together with 1 more upstream test, as the `// Ports` line above it lists
- `ureq-proto:src/parser.rs` `error_on_invalid_status_code_partial` -- not ported: reads a head in part, its status; the one head reader (decision 0336) reads a head only whole
- `ureq-proto:src/parser.rs` `error_on_too_long_header_name` -> `tests/content.rs` `a_field_s_name_is_read_to_its_line_s_limit_and_refused_one_byte_past_it` -- ported alone
- `ureq-proto:src/parser.rs` `error_on_too_long_header_name_partial` -- not ported: reads a head in part, a field name past its limit; the one head reader (decision 0336) reads a head only whole
- `ureq-proto:src/parser.rs` `partial_response_keeps_headers_after_empty_value` -- not ported: reads a head in part, its fields after an empty value; the one head reader (decision 0336) reads a head only whole
- `ureq-proto:src/parser.rs` `boundary_status_codes_parse` -> `tests/content.rs` `a_status_from_one_hundred_to_five_hundred_and_ninety_nine_is_read_and_no_other` -- ported together with 1 more upstream test, as the `// Ports` line above it lists
- `ureq-proto:src/util.rs` `array_vec_equality_uses_active_elements` -- not ported: tests upstream's `ArrayVec` (`## Not taken`: `ureq-proto:src/util.rs`); a field list is the crate's own `Fields`
- `ureq-proto:src/util.rs` `array_vec_partial_eq_supports_non_eq_elements` -- not ported: tests upstream's `ArrayVec` (`## Not taken`: `ureq-proto:src/util.rs`); a field list is the crate's own `Fields`
- `ureq-proto:src/util.rs` `array_vec_default_supports_non_copy_elements_and_large_capacities` -- not ported: tests upstream's `ArrayVec` (`## Not taken`: `ureq-proto:src/util.rs`); a field list is the crate's own `Fields`
- `ureq-proto:src/util.rs` `array_vec_default_supports_zero_capacity` -- not ported: tests upstream's `ArrayVec` (`## Not taken`: `ureq-proto:src/util.rs`); a field list is the crate's own `Fields`
- `ureq-proto:src/util.rs` `array_vec_try_push_checks_capacity` -- not ported: tests upstream's `ArrayVec` (`## Not taken`: `ureq-proto:src/util.rs`); a field list is the crate's own `Fields`
- `ureq-proto:src/client/amended.rs` `join_things` -- not ported: joins a redirect's `Location` to the request's URI, which atomos-http-agent's `src/agent.rs` does above the machine (decision 0405)
- `ureq-proto:src/client/amended.rs` `join_absolute_uri` -- not ported: joins a redirect's `Location` to the request's URI, which atomos-http-agent's `src/agent.rs` does above the machine (decision 0405)
- `ureq-proto:src/client/amended.rs` `join_root_relative_path` -- not ported: joins a redirect's `Location` to the request's URI, which atomos-http-agent's `src/agent.rs` does above the machine (decision 0405)
- `ureq-proto:src/client/amended.rs` `join_relative_path` -- not ported: joins a redirect's `Location` to the request's URI, which atomos-http-agent's `src/agent.rs` does above the machine (decision 0405)
- `ureq-proto:src/client/amended.rs` `join_network_path_reference` -- not ported: joins a redirect's `Location` to the request's URI, which atomos-http-agent's `src/agent.rs` does above the machine (decision 0405)
- `ureq-proto:src/client/amended.rs` `join_network_path_reference_keeps_base_scheme` -- not ported: joins a redirect's `Location` to the request's URI, which atomos-http-agent's `src/agent.rs` does above the machine (decision 0405)
- `ureq-proto:src/client/amended.rs` `join_network_path_reference_keeps_authority_details` -- not ported: joins a redirect's `Location` to the request's URI, which atomos-http-agent's `src/agent.rs` does above the machine (decision 0405)
- `ureq-proto:src/client/amended.rs` `request_writer_detects_chunked_in_lists_and_repeated_headers` -- not ported: takes a `Transfer-Encoding` list or repeated lines naming `chunked` for chunks; `src/framing.rs` refuses any `Transfer-Encoding` but one field of `chunked` alone
- `ureq-proto:src/client/mod.rs` `get_simple` -> `tests/client.rs` `a_request_without_content_is_written_whole_and_its_answer_read_next` -- ported together with 5 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/mod.rs` `head_simple` -> `tests/client.rs` `a_request_without_content_is_written_whole_and_its_answer_read_next` -- ported together with 5 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/mod.rs` `head_without_body` -> `tests/client.rs` `a_request_without_content_is_written_whole_and_its_answer_read_next` -- ported together with 5 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/mod.rs` `head_with_body_despite_method` -- not ported: tests `force_send_body`, a content sent where the method or status allows none; a content is sent exactly as `src/framing.rs`'s table says
- `ureq-proto:src/client/mod.rs` `post_simple` -> `tests/client.rs` `a_request_s_content_is_written_as_its_length_frames_it_and_never_past_it` -- ported together with 7 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/mod.rs` `post_small_output` -- not ported: tests a write into a caller's fixed slice; the machines write into a `Vec<u8>` the driver owns and drains (`## Not taken`: `ureq-proto:src/util.rs`)
- `ureq-proto:src/client/mod.rs` `post_with_short_content_length` -> `tests/client.rs` `a_request_s_content_is_written_as_its_length_frames_it_and_never_past_it` -- ported together with 7 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/mod.rs` `post_with_short_body_input` -> `tests/client.rs` `a_request_s_content_is_written_as_its_length_frames_it_and_never_past_it` -- ported together with 7 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/mod.rs` `post_with_chunked` -> `tests/client.rs` `a_request_s_content_is_written_as_chunks_and_ended_by_the_last` -- ported together with 3 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/mod.rs` `post_without_body` -> `tests/client.rs` `a_request_s_content_is_written_as_chunks_and_ended_by_the_last` -- ported together with 3 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/mod.rs` `post_streaming` -> `tests/client.rs` `a_request_s_content_is_written_as_chunks_and_ended_by_the_last` -- ported together with 3 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/mod.rs` `post_streaming_with_size` -> `tests/client.rs` `a_request_s_content_is_written_as_its_length_frames_it_and_never_past_it` -- ported together with 7 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/mod.rs` `post_streaming_after_end` -- not ported: writes after the content's end; `finish` consumes the state that writes, so the call does not compile
- `ureq-proto:src/client/mod.rs` `post_streaming_too_much` -> `tests/client.rs` `a_request_s_content_is_written_as_its_length_frames_it_and_never_past_it` -- ported together with 7 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/mod.rs` `username_password_uri` -- not ported: tests credentials taken from a URI's user information, a name and a password; a URI's user information is refused, never sent (`src/authority.rs`)
- `ureq-proto:src/client/mod.rs` `username_uri` -- not ported: tests credentials taken from a URI's user information, a name; a URI's user information is refused, never sent (`src/authority.rs`)
- `ureq-proto:src/client/mod.rs` `password_uri` -- not ported: tests credentials taken from a URI's user information, a password; a URI's user information is refused, never sent (`src/authority.rs`)
- `ureq-proto:src/client/mod.rs` `override_auth_header` -- not ported: tests credentials taken from a URI's user information, given way to an `Authorization` of the caller; a URI's user information is refused, never sent (`src/authority.rs`)
- `ureq-proto:src/client/mod.rs` `non_standard_port` -- not ported: tests a `Host` or a target made from a URI, a port other than the scheme's; the caller gives `Host` exactly once, and the machine refuses a request without it
- `ureq-proto:src/client/mod.rs` `non_standard_method_not_allowed` -- not ported: tests `allow_non_standard_methods`; a method is any token here
- `ureq-proto:src/client/mod.rs` `non_standard_method_when_allowed` -- not ported: tests `allow_non_standard_methods`; a method is any token here
- `ureq-proto:src/client/mod.rs` `ensure_reasonable_stack_sizes` -- not ported: asserts the sizes of upstream's types, which the crate does not have
- `ureq-proto:src/client/mod.rs` `connect` -> `tests/client.rs` `a_connect_is_written_in_authority_form_and_its_tunnel_ends_the_exchange` -- ported together with 1 more upstream test, as the `// Ports` line above it lists
- `ureq-proto:src/client/mod.rs` `connect_read_body` -- not ported: tests `force_recv_body`, a content read where the method or status allows none; a content is read exactly as `src/framing.rs`'s table says
- `ureq-proto:src/client/mod.rs` `connect_send_body_fails` -> `tests/client.rs` `a_connect_request_is_refused_content` -- ported alone
- `ureq-proto:src/client/mod.rs` `connect_send_body_with_footgun` -- not ported: tests `force_send_body`, a content sent where the method or status allows none; a content is sent exactly as `src/framing.rs`'s table says
- `ureq-proto:src/client/mod.rs` `query_no_slash` -- not ported: tests a `Host` or a target made from a URI, a query without a path; the caller gives `Host` exactly once, and the machine refuses a request without it
- `ureq-proto:src/client/rawheaders.rs` `typed_and_raw_headers_keep_map_order_incrementally` -> `tests/client.rs` `fields_are_written_in_the_order_and_the_case_they_were_given` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/rawheaders.rs` `preserves_mixed_duplicates_and_typed_headers_incrementally` -> `tests/client.rs` `fields_are_written_in_the_order_and_the_case_they_were_given` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/rawheaders.rs` `remove_and_reappend_uses_latest_explicit_casing` -- not ported: removes a field and adds it again, its casing; a request is built by adding fields only, in the caller's order and case
- `ureq-proto:src/client/rawheaders.rs` `validates_names_and_values` -> `tests/client.rs` `a_field_s_name_and_value_and_a_target_are_held_to_their_grammar` -- ported together with 1 more upstream test, as the `// Ports` line above it lists
- `ureq-proto:src/client/rawheaders.rs` `amendments_do_not_consume_original_ordinals` -- not ported: removes a field and adds it again, amended by the machine beside the caller's; a request is built by adding fields only, in the caller's order and case
- `ureq-proto:src/client/rawheaders.rs` `raw_headers_still_participate_in_protocol_validation` -> `tests/client.rs` `a_framing_field_from_the_caller_and_a_host_not_given_once_are_refused` -- ported together with 6 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/rawheaders.rs` `redirect_removes_sensitive_values_and_keeps_remaining_casing` -- not ported: tests following a redirect, its credentials dropped, which atomos-http-agent's `src/agent.rs` does above the machine (decision 0405)
- `ureq-proto:src/client/rawheaders.rs` `removed_metadata_does_not_affect_regenerated_headers` -- not ported: tests a `Host` or a target made from a URI, made again after the caller's was removed; the caller gives `Host` exactly once, and the machine refuses a request without it
- `ureq-proto:src/client/test/state_await_100.rs` `proceed_without_100_continue` -> `tests/client.rs` `a_request_awaiting_continue_sends_its_content_on_a_100_or_once_it_waits_no_longer` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_await_100.rs` `proceed_after_100_continue` -> `tests/client.rs` `a_request_awaiting_continue_sends_its_content_on_a_100_or_once_it_waits_no_longer` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_await_100.rs` `proceed_after_403` -> `tests/client.rs` `a_final_answer_while_awaiting_continue_leaves_the_content_unsent_and_closes` -- ported together with 3 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_await_100.rs` `proceed_after_200` -> `tests/client.rs` `a_final_answer_while_awaiting_continue_leaves_the_content_unsent_and_closes` -- ported together with 3 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_await_100.rs` `proceed_after_403_with_headers` -> `tests/client.rs` `a_final_answer_while_awaiting_continue_leaves_the_content_unsent_and_closes` -- ported together with 3 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_await_100.rs` `proceed_after_100_continue_with_headers` -> `tests/client.rs` `a_request_awaiting_continue_sends_its_content_on_a_100_or_once_it_waits_no_longer` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_await_100.rs` `consume_102_processing_and_continue_waiting` -> `tests/client.rs` `an_interim_answer_while_awaiting_continue_is_passed_over_and_the_wait_goes_on` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_await_100.rs` `consume_103_early_hints_and_continue_waiting` -> `tests/client.rs` `an_interim_answer_while_awaiting_continue_is_passed_over_and_the_wait_goes_on` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_await_100.rs` `consume_multiple_1xx_then_100_continue` -> `tests/client.rs` `an_interim_answer_while_awaiting_continue_is_passed_over_and_the_wait_goes_on` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_await_100.rs` `switching_protocols_101_stops_body_send` -> `tests/client.rs` `a_switch_while_awaiting_continue_is_taken_for_an_offer_alone` -- ported alone
- `ureq-proto:src/client/test/state_cleanup.rs` `reuse_without_send_body` -> `tests/client.rs` `a_framed_exchange_leaves_its_connection_fit_for_the_next_request` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_cleanup.rs` `reuse_with_send_body` -> `tests/client.rs` `a_framed_exchange_leaves_its_connection_fit_for_the_next_request` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_cleanup.rs` `reuse_without_recv_body` -> `tests/client.rs` `a_framed_exchange_leaves_its_connection_fit_for_the_next_request` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_cleanup.rs` `reuse_after_redirect` -- not ported: tests following a redirect, its connection reused, which atomos-http-agent's `src/agent.rs` does above the machine (decision 0405)
- `ureq-proto:src/client/test/state_cleanup.rs` `close_due_to_http10` -- not ported: tests HTTP/1.0, a close by default; atomos speaks HTTP/1.1 alone: a head of HTTP/1.0 is refused, and a server answers it `505` (decision 0395)
- `ureq-proto:src/client/test/state_cleanup.rs` `http10_response_persistence` -- not ported: tests HTTP/1.0, a response kept alive; atomos speaks HTTP/1.1 alone: a head of HTTP/1.0 is refused, and a server answers it `505` (decision 0395)
- `ureq-proto:src/client/test/state_cleanup.rs` `http10_response_without_body_must_close` -- not ported: tests HTTP/1.0, a response without content; atomos speaks HTTP/1.1 alone: a head of HTTP/1.0 is refused, and a server answers it `505` (decision 0395)
- `ureq-proto:src/client/test/state_cleanup.rs` `amended_connection_close_must_close` -> `tests/client.rs` `the_client_s_close_is_written_by_the_machine_and_ends_the_connection` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_cleanup.rs` `successful_connect_is_not_reusable` -> `tests/client.rs` `a_connect_is_written_in_authority_form_and_its_tunnel_ends_the_exchange` -- ported together with 1 more upstream test, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_cleanup.rs` `unframed_redirect_is_close_delimited` -- not ported: tests following a redirect, its content to the close, which atomos-http-agent's `src/agent.rs` does above the machine (decision 0405)
- `ureq-proto:src/client/test/state_cleanup.rs` `close_due_to_client_connection_close` -> `tests/client.rs` `the_client_s_close_is_written_by_the_machine_and_ends_the_connection` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_cleanup.rs` `close_due_to_server_connection_close` -> `tests/client.rs` `the_server_s_close_in_any_case_and_any_list_ends_the_connection` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_cleanup.rs` `close_due_to_not_100_continue` -> `tests/client.rs` `a_final_answer_while_awaiting_continue_leaves_the_content_unsent_and_closes` -- ported together with 3 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_cleanup.rs` `close_due_to_close_delimited_body` -> `tests/client.rs` `a_content_to_the_close_is_read_whole_and_ended_by_the_close_alone` -- ported together with 1 more upstream test, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_cleanup.rs` `close_due_to_server_connection_close_capitalized` -> `tests/client.rs` `the_server_s_close_in_any_case_and_any_list_ends_the_connection` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_cleanup.rs` `close_due_to_server_connection_close_in_list` -> `tests/client.rs` `the_server_s_close_in_any_case_and_any_list_ends_the_connection` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_cleanup.rs` `close_due_to_client_connection_close_capitalized` -> `tests/client.rs` `the_client_s_close_is_written_by_the_machine_and_ends_the_connection` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_prepare.rs` `proceed_without_amended_headers` -> `tests/client.rs` `a_request_without_content_is_written_whole_and_its_answer_read_next` -- ported together with 5 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_prepare.rs` `proceed_with_amended_headers` -> `tests/client.rs` `fields_are_written_in_the_order_and_the_case_they_were_given` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_recv_body.rs` `recv_body_close_delimited` -> `tests/client.rs` `a_content_to_the_close_is_read_whole_and_ended_by_the_close_alone` -- ported together with 1 more upstream test, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_recv_body.rs` `recv_body_chunked_partial` -> `tests/client.rs` `an_answer_s_chunks_are_read_as_they_come_each_chunk_s_data_where_it_lies` -- ported together with 1 more upstream test, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_recv_body.rs` `recv_body_chunked_full` -> `tests/client.rs` `an_answer_s_chunks_are_read_as_they_come_each_chunk_s_data_where_it_lies` -- ported together with 1 more upstream test, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_recv_body.rs` `recv_body_chunked_stop_boundary` -- not ported: tests `stop_on_chunk_boundary`; every reading stops at a chunk's end here anyway
- `ureq-proto:src/client/test/state_recv_body.rs` `recv_body_content_length` -> `tests/client.rs` `an_answer_s_length_is_read_across_readings_to_its_end` -- ported alone
- `ureq-proto:src/client/test/state_recv_response.rs` `receive_incomplete_response` -> `tests/client.rs` `an_answer_is_waited_for_until_its_head_is_whole_and_then_read_with_its_fields` -- ported together with 1 more upstream test, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_recv_response.rs` `receive_complete_response` -> `tests/client.rs` `an_answer_is_waited_for_until_its_head_is_whole_and_then_read_with_its_fields` -- ported together with 1 more upstream test, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_recv_response.rs` `partial_redirect_with_empty_header_value` -- not ported: tests following a redirect, its head taken in part, which atomos-http-agent's `src/agent.rs` does above the machine (decision 0405)
- `ureq-proto:src/client/test/state_recv_response.rs` `accepted_partial_redirect_does_not_wait_for_eof` -- not ported: tests following a redirect, its head taken in part, which atomos-http-agent's `src/agent.rs` does above the machine (decision 0405)
- `ureq-proto:src/client/test/state_recv_response.rs` `prepended_100_continue` -> `tests/client.rs` `interim_answers_before_the_final_one_are_passed_over_whether_asked_for_or_not` -- ported together with 7 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_recv_response.rs` `expect_100_without_100_continue` -> `tests/client.rs` `interim_answers_before_the_final_one_are_passed_over_whether_asked_for_or_not` -- ported together with 7 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_recv_response.rs` `unsolicited_100_continue_on_get` -> `tests/client.rs` `interim_answers_before_the_final_one_are_passed_over_whether_asked_for_or_not` -- ported together with 7 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_recv_response.rs` `unsolicited_102_processing` -> `tests/client.rs` `interim_answers_before_the_final_one_are_passed_over_whether_asked_for_or_not` -- ported together with 7 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_recv_response.rs` `unsolicited_103_early_hints` -> `tests/client.rs` `interim_answers_before_the_final_one_are_passed_over_whether_asked_for_or_not` -- ported together with 7 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_recv_response.rs` `multiple_1xx_responses_in_sequence` -> `tests/client.rs` `interim_answers_before_the_final_one_are_passed_over_whether_asked_for_or_not` -- ported together with 7 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_recv_response.rs` `switching_protocols_101_returned` -> `tests/client.rs` `a_switch_answers_an_offer_and_leaves_what_follows_it_to_the_new_protocol` -- ported alone
- `ureq-proto:src/client/test/state_recv_response.rs` `multiple_103_before_final_response` -> `tests/client.rs` `interim_answers_before_the_final_one_are_passed_over_whether_asked_for_or_not` -- ported together with 7 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_recv_response.rs` `duplicate_identical_content_length_is_accepted` -- not ported: takes equal `Content-Length`s repeated for one; `src/framing.rs` refuses a `Content-Length` other than one field of one number, as `tests/server.rs` `hyper_s_length_rules_are_held_strictly_by_the_server` and `tests/client.rs` `an_answer_s_length_other_than_one_field_of_one_number_is_refused` assert
- `ureq-proto:src/client/test/state_recv_response.rs` `duplicate_differing_content_length_is_rejected` -> `tests/client.rs` `an_answer_s_length_other_than_one_field_of_one_number_is_refused` -- ported together with 3 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_recv_response.rs` `content_length_list_with_differing_values_is_rejected` -> `tests/client.rs` `an_answer_s_length_other_than_one_field_of_one_number_is_refused` -- ported together with 3 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_recv_response.rs` `content_length_with_sign_is_rejected` -> `tests/client.rs` `an_answer_s_length_other_than_one_field_of_one_number_is_refused` -- ported together with 3 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_recv_response.rs` `empty_content_length_is_rejected` -> `tests/client.rs` `an_answer_s_length_other_than_one_field_of_one_number_is_refused` -- ported together with 3 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_redirect.rs` `without_recv_body` -- not ported: tests following a redirect, which atomos-http-agent's `src/agent.rs` does above the machine (decision 0405)
- `ureq-proto:src/client/test/state_redirect.rs` `with_recv_body` -- not ported: tests following a redirect, which atomos-http-agent's `src/agent.rs` does above the machine (decision 0405)
- `ureq-proto:src/client/test/state_redirect.rs` `with_recv_body_0` -- not ported: tests following a redirect, which atomos-http-agent's `src/agent.rs` does above the machine (decision 0405)
- `ureq-proto:src/client/test/state_redirect.rs` `absolute_url` -- not ported: tests following a redirect, which atomos-http-agent's `src/agent.rs` does above the machine (decision 0405)
- `ureq-proto:src/client/test/state_redirect.rs` `relative_url_absolute_path` -- not ported: tests following a redirect, which atomos-http-agent's `src/agent.rs` does above the machine (decision 0405)
- `ureq-proto:src/client/test/state_redirect.rs` `relative_url_relative_path` -- not ported: tests following a redirect, which atomos-http-agent's `src/agent.rs` does above the machine (decision 0405)
- `ureq-proto:src/client/test/state_redirect.rs` `relative_url_parent_relative` -- not ported: tests following a redirect, which atomos-http-agent's `src/agent.rs` does above the machine (decision 0405)
- `ureq-proto:src/client/test/state_redirect.rs` `relative_url_dot_relative` -- not ported: tests following a redirect, which atomos-http-agent's `src/agent.rs` does above the machine (decision 0405)
- `ureq-proto:src/client/test/state_redirect.rs` `relative_url_dot_dotdot_relative` -- not ported: tests following a redirect, which atomos-http-agent's `src/agent.rs` does above the machine (decision 0405)
- `ureq-proto:src/client/test/state_redirect.rs` `relative_url_parent_overflow_relative` -- not ported: tests following a redirect, which atomos-http-agent's `src/agent.rs` does above the machine (decision 0405)
- `ureq-proto:src/client/test/state_redirect.rs` `last_location_header` -- not ported: tests following a redirect, which atomos-http-agent's `src/agent.rs` does above the machine (decision 0405)
- `ureq-proto:src/client/test/state_redirect.rs` `change_redirect_methods` -- not ported: tests following a redirect, which atomos-http-agent's `src/agent.rs` does above the machine (decision 0405)
- `ureq-proto:src/client/test/state_redirect.rs` `keep_auth_header_never` -- not ported: tests following a redirect, which atomos-http-agent's `src/agent.rs` does above the machine (decision 0405)
- `ureq-proto:src/client/test/state_redirect.rs` `keep_auth_header_same_host` -- not ported: tests following a redirect, which atomos-http-agent's `src/agent.rs` does above the machine (decision 0405)
- `ureq-proto:src/client/test/state_redirect.rs` `dont_keep_auth_header_different_host` -- not ported: tests following a redirect, which atomos-http-agent's `src/agent.rs` does above the machine (decision 0405)
- `ureq-proto:src/client/test/state_redirect.rs` `dont_keep_cookie_header` -- not ported: tests following a redirect, which atomos-http-agent's `src/agent.rs` does above the machine (decision 0405)
- `ureq-proto:src/client/test/state_redirect.rs` `dont_keep_content_length` -- not ported: tests following a redirect, which atomos-http-agent's `src/agent.rs` does above the machine (decision 0405)
- `ureq-proto:src/client/test/state_redirect.rs` `can_set_cookie_on_redirected_request` -- not ported: tests following a redirect, which atomos-http-agent's `src/agent.rs` does above the machine (decision 0405)
- `ureq-proto:src/client/test/state_send_body.rs` `write_with_content_length` -> `tests/client.rs` `a_request_s_content_is_written_as_its_length_frames_it_and_never_past_it` -- ported together with 7 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_send_body.rs` `write_with_content_length_empty_slices` -> `tests/client.rs` `a_request_s_content_is_written_as_its_length_frames_it_and_never_past_it` -- ported together with 7 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_send_body.rs` `write_with_chunked` -> `tests/client.rs` `a_request_s_content_is_written_as_chunks_and_ended_by_the_last` -- ported together with 3 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_send_body.rs` `send_body_despite_method` -- not ported: tests `force_send_body`, a content sent where the method or status allows none; a content is sent exactly as `src/framing.rs`'s table says
- `ureq-proto:src/client/test/state_send_request.rs` `write_request` -> `tests/client.rs` `a_request_without_content_is_written_whole_and_its_answer_read_next` -- ported together with 5 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_send_request.rs` `short_buffer` -- not ported: tests a write into a caller's fixed slice; the machines write into a `Vec<u8>` the driver owns and drains (`## Not taken`: `ureq-proto:src/util.rs`)
- `ureq-proto:src/client/test/state_send_request.rs` `proceed_without_body` -> `tests/client.rs` `a_request_without_content_is_written_whole_and_its_answer_read_next` -- ported together with 5 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_send_request.rs` `proceed_with_body` -> `tests/client.rs` `a_sent_request_goes_on_as_its_content_and_its_expectation_call_for` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_send_request.rs` `proceed_with_await_100` -> `tests/client.rs` `a_sent_request_goes_on_as_its_content_and_its_expectation_call_for` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_send_request.rs` `proceed_without_body_and_expect_100` -> `tests/client.rs` `a_sent_request_goes_on_as_its_content_and_its_expectation_call_for` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_send_request.rs` `conflicting_body_headers_are_rejected` -> `tests/client.rs` `a_framing_field_from_the_caller_and_a_host_not_given_once_are_refused` -- ported together with 6 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_send_request.rs` `absolute_form_request_line` -- not ported: tests the absolute form of a request's target made from a URI; a proxy's absolute form is atomos-http-agent's to give (decision 0405), and the caller gives `Host` exactly once
- `ureq-proto:src/client/test/state_send_request.rs` `absolute_form_keeps_host_header` -- not ported: tests the absolute form of a request's target made from a URI, its `Host`; a proxy's absolute form is atomos-http-agent's to give (decision 0405), and the caller gives `Host` exactly once
- `ureq-proto:src/client/test/state_send_request.rs` `absolute_form_leaves_out_userinfo` -- not ported: tests the absolute form of a request's target made from a URI, its user information; a proxy's absolute form is atomos-http-agent's to give (decision 0405), and the caller gives `Host` exactly once
- `ureq-proto:src/client/test/state_send_request.rs` `absolute_form_does_not_apply_to_connect` -- not ported: tests the absolute form of a request's target made from a URI, on `CONNECT`; a proxy's absolute form is atomos-http-agent's to give (decision 0405), and the caller gives `Host` exactly once
- `ureq-proto:src/server/amended.rs` `response_writer_detects_chunked_in_lists_and_repeated_headers` -- not ported: takes a `Transfer-Encoding` list or repeated lines naming `chunked` for chunks; `src/framing.rs` refuses any `Transfer-Encoding` but one field of `chunked` alone
- `ureq-proto:src/server/amended.rs` `response_rejects_content_length_with_listed_chunked` -> `tests/server.rs` `a_response_that_frames_itself_twice_is_refused` -- ported together with 1 more upstream test, as the `// Ports` line above it lists
- `ureq-proto:src/server/mod.rs` `get_simple` -> `tests/server.rs` `a_get_is_read_and_answered_with_the_framing_its_caller_states` -- ported alone
- `ureq-proto:src/server/mod.rs` `post_with_100_continue` -> `tests/server.rs` `an_expectation_is_met_with_100_continue_and_the_chunks_are_read` -- ported together with 1 more upstream test, as the `// Ports` line above it lists
- `ureq-proto:src/server/mod.rs` `post_with_content_length` -> `tests/server.rs` `a_length_s_content_is_read_whole_and_ends_there` -- ported together with 1 more upstream test, as the `// Ports` line above it lists
- `ureq-proto:src/server/mod.rs` `head_response_with_representation_length` -> `tests/server.rs` `a_head_s_answer_says_the_length_it_would_have_and_sends_none` -- ported alone
- `ureq-proto:src/server/mod.rs` `head_response_with_body_and_footgun` -- not ported: tests `force_send_body`, a content sent where the method or status allows none; a content is sent exactly as `src/framing.rs`'s table says
- `ureq-proto:src/server/mod.rs` `post_streaming` -> `tests/server.rs` `chunks_are_read_to_the_last_and_nothing_after_it` -- ported together with 3 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/server/mod.rs` `post_small_input` -> `tests/server.rs` `every_beginning_of_a_head_is_waited_for_and_read_once_whole` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/server/mod.rs` `post_with_short_content_length` -> `tests/server.rs` `a_length_s_content_takes_its_length_and_no_byte_more` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/server/mod.rs` `post_streaming_too_much` -> `tests/server.rs` `a_length_s_content_takes_its_length_and_no_byte_more` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/server/mod.rs` `post_streaming_after_end` -> `tests/server.rs` `chunks_are_read_to_the_last_and_nothing_after_it` -- ported together with 3 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/server/mod.rs` `post_with_short_body_input` -> `tests/server.rs` `a_length_s_content_takes_its_length_and_no_byte_more` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/server/mod.rs` `non_standard_method_is_ok` -> `tests/server.rs` `an_extension_method_is_read_and_answered` -- ported alone
- `ureq-proto:src/server/mod.rs` `ensure_reasonable_stack_sizes` -- not ported: asserts the sizes of upstream's types, which the crate does not have
- `ureq-proto:src/server/mod.rs` `connect` -> `tests/server.rs` `a_2xx_to_connect_is_written_bare_and_makes_the_connection_a_tunnel` -- ported alone
- `ureq-proto:src/server/mod.rs` `connect_read_body` -- not ported: tests `force_recv_body`, a content read where the method or status allows none; a content is read exactly as `src/framing.rs`'s table says
- `ureq-proto:src/server/mod.rs` `connect_send_body_fails` -> `tests/server.rs` `a_connect_with_content_is_refused_and_its_2xx_frames_none` -- ported alone
- `ureq-proto:src/server/mod.rs` `connect_send_body_with_footgun` -- not ported: tests `force_send_body`, a content sent where the method or status allows none; a content is sent exactly as `src/framing.rs`'s table says
- `ureq-proto:src/server/test/http10.rs` `without_length_is_close_delimited` -- not ported: tests HTTP/1.0; atomos speaks HTTP/1.1 alone: a head of HTTP/1.0 is refused, and a server answers it `505` (decision 0395)
- `ureq-proto:src/server/test/http10.rs` `keep_alive_without_length_closes` -- not ported: tests HTTP/1.0; atomos speaks HTTP/1.1 alone: a head of HTTP/1.0 is refused, and a server answers it `505` (decision 0395)
- `ureq-proto:src/server/test/http10.rs` `keep_alive_with_content_length_stays_open` -- not ported: tests HTTP/1.0; atomos speaks HTTP/1.1 alone: a head of HTTP/1.0 is refused, and a server answers it `505` (decision 0395)
- `ureq-proto:src/server/test/http10.rs` `keep_alive_with_server_close` -- not ported: tests HTTP/1.0; atomos speaks HTTP/1.1 alone: a head of HTTP/1.0 is refused, and a server answers it `505` (decision 0395)
- `ureq-proto:src/server/test/http10.rs` `keep_alive_header_already_present_is_not_repeated` -- not ported: tests HTTP/1.0; atomos speaks HTTP/1.1 alone: a head of HTTP/1.0 is refused, and a server answers it `505` (decision 0395)
- `ureq-proto:src/server/test/http10.rs` `keep_alive_head_without_length_stays_open` -- not ported: tests HTTP/1.0; atomos speaks HTTP/1.1 alone: a head of HTTP/1.0 is refused, and a server answers it `505` (decision 0395)
- `ureq-proto:src/server/test/http10.rs` `keep_alive_204_stays_open` -- not ported: tests HTTP/1.0; atomos speaks HTTP/1.1 alone: a head of HTTP/1.0 is refused, and a server answers it `505` (decision 0395)
- `ureq-proto:src/server/test/http10.rs` `caller_transfer_encoding_is_dropped` -- not ported: tests HTTP/1.0; atomos speaks HTTP/1.1 alone: a head of HTTP/1.0 is refused, and a server answers it `505` (decision 0395)
- `ureq-proto:src/server/test/http10.rs` `unsupported_transfer_coding_is_rejected` -- not ported: tests HTTP/1.0; atomos speaks HTTP/1.1 alone: a head of HTTP/1.0 is refused, and a server answers it `505` (decision 0395)
- `ureq-proto:src/server/test/http10.rs` `close_delimited_direct_write` -- not ported: tests HTTP/1.0; atomos speaks HTTP/1.1 alone: a head of HTTP/1.0 is refused, and a server answers it `505` (decision 0395)
- `ureq-proto:src/server/test/http10.rs` `close_delimited_direct_write_after_finish_is_rejected` -- not ported: tests HTTP/1.0; atomos speaks HTTP/1.1 alone: a head of HTTP/1.0 is refused, and a server answers it `505` (decision 0395)
- `ureq-proto:src/server/test/http10.rs` `http11_without_length_is_still_chunked` -> `tests/server.rs` `an_answer_without_content_says_its_length_and_chunks_only_when_told` -- ported alone
- `ureq-proto:src/server/test/http10.rs` `keep_alive_response_connection_close_token_closes` -- not ported: tests HTTP/1.0; atomos speaks HTTP/1.1 alone: a head of HTTP/1.0 is refused, and a server answers it `505` (decision 0395)
- `ureq-proto:src/server/test/http10.rs` `close_delimited_response_does_not_advertise_keep_alive` -- not ported: tests HTTP/1.0; atomos speaks HTTP/1.1 alone: a head of HTTP/1.0 is refused, and a server answers it `505` (decision 0395)
- `ureq-proto:src/server/test/http10.rs` `close_delimited_response_preserves_other_connection_tokens` -- not ported: tests HTTP/1.0; atomos speaks HTTP/1.1 alone: a head of HTTP/1.0 is refused, and a server answers it `505` (decision 0395)
- `ureq-proto:src/server/test/state_cleanup.rs` `http10_with_keep_alive` -- not ported: tests HTTP/1.0's keep-alive; atomos speaks HTTP/1.1 alone: a head of HTTP/1.0 is refused, and a server answers it `505` (decision 0395)
- `ureq-proto:src/server/test/state_cleanup.rs` `reuse_connection` -> `tests/server.rs` `a_zero_length_answer_ends_the_exchange_and_keeps_the_connection` -- ported together with 1 more upstream test, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_cleanup.rs` `close_due_to_client_connection_close` -> `tests/server.rs` `a_client_s_close_in_any_case_or_list_closes_after_the_answer` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_cleanup.rs` `close_due_to_server_connection_close` -> `tests/server.rs` `a_server_closes_by_asking_the_machine_and_never_by_a_field` -- ported together with 1 more upstream test, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_cleanup.rs` `close_due_to_server_connection_close_token` -> `tests/server.rs` `a_server_closes_by_asking_the_machine_and_never_by_a_field` -- ported together with 1 more upstream test, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_cleanup.rs` `close_due_to_http10` -- not ported: tests HTTP/1.0, a close by default; atomos speaks HTTP/1.1 alone: a head of HTTP/1.0 is refused, and a server answers it `505` (decision 0395)
- `ureq-proto:src/server/test/state_cleanup.rs` `close_due_to_client_connection_close_capitalized` -> `tests/server.rs` `a_client_s_close_in_any_case_or_list_closes_after_the_answer` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_cleanup.rs` `close_due_to_client_connection_close_in_list` -> `tests/server.rs` `a_client_s_close_in_any_case_or_list_closes_after_the_answer` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_cleanup.rs` `http10_with_keep_alive_capitalized` -- not ported: tests HTTP/1.0's keep-alive in capitals; atomos speaks HTTP/1.1 alone: a head of HTTP/1.0 is refused, and a server answers it `505` (decision 0395)
- `ureq-proto:src/server/test/state_provide_response.rs` `provide_successful_response` -> `tests/server.rs` `an_answer_is_written_with_its_status_its_fields_and_its_framing` -- ported together with 3 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_provide_response.rs` `provide_error_response` -> `tests/server.rs` `an_answer_is_written_with_its_status_its_fields_and_its_framing` -- ported together with 3 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_provide_response.rs` `provide_response_after_reject_100` -> `tests/server.rs` `an_expectation_answered_first_closes_after_any_final_answer` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_provide_response.rs` `provide_final_non_error_response_after_reject_100` -> `tests/server.rs` `an_expectation_answered_first_closes_after_any_final_answer` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_provide_response.rs` `error_when_providing_informational_after_reject_100` -> `tests/server.rs` `an_interim_status_and_a_204_with_content_are_refused_as_answers` -- ported together with 1 more upstream test, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_provide_response.rs` `provide_response_with_content_length` -> `tests/server.rs` `an_answer_is_written_with_its_status_its_fields_and_its_framing` -- ported together with 3 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_provide_response.rs` `provide_response_with_chunked_encoding` -> `tests/server.rs` `an_answer_is_written_with_its_status_its_fields_and_its_framing` -- ported together with 3 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_provide_response.rs` `provide_response_with_signed_content_length_is_rejected` -> `tests/server.rs` `a_length_given_as_a_caller_s_field_is_refused_whatever_its_value` -- ported together with 1 more upstream test, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_provide_response.rs` `provide_response_with_content_length_list_is_rejected` -> `tests/server.rs` `a_length_given_as_a_caller_s_field_is_refused_whatever_its_value` -- ported together with 1 more upstream test, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_provide_response.rs` `representation_headers_without_body` -> `tests/server.rs` `head_and_304_write_the_framing_they_speak_of_and_end_the_exchange` -- ported together with 1 more upstream test, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_provide_response.rs` `representation_headers_reject_content_length_and_transfer_encoding_together` -> `tests/server.rs` `a_response_that_frames_itself_twice_is_refused` -- ported together with 1 more upstream test, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_provide_response.rs` `forbidden_status_body_headers_still_rejected` -> `tests/server.rs` `an_interim_status_and_a_204_with_content_are_refused_as_answers` -- ported together with 1 more upstream test, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_provide_response.rs` `zero_length_response_skips_send_body` -> `tests/server.rs` `a_zero_length_answer_ends_the_exchange_and_keeps_the_connection` -- ported together with 1 more upstream test, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_recv_body.rs` `read_content_length_body` -> `tests/server.rs` `a_length_s_content_is_read_whole_and_ends_there` -- ported together with 1 more upstream test, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_recv_body.rs` `read_chunked_body` -> `tests/server.rs` `chunks_are_read_to_the_last_and_nothing_after_it` -- ported together with 3 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_recv_body.rs` `read_chunked_body_in_parts` -> `tests/server.rs` `chunks_fed_in_parts_are_each_read_in_order` -- ported alone
- `ureq-proto:src/server/test/state_recv_body.rs` `proceed_to_provide_response` -> `tests/server.rs` `an_answer_after_the_content_keeps_the_connection_and_before_it_closes` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_recv_body.rs` `proceed_before_body_ended` -> `tests/server.rs` `an_answer_after_the_content_keeps_the_connection_and_before_it_closes` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_recv_body.rs` `read_after_end` -> `tests/server.rs` `chunks_are_read_to_the_last_and_nothing_after_it` -- ported together with 3 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_recv_body.rs` `consume_direct_read` -- not ported: tests `consume_direct_read`; the decoder hands out ranges of the bytes given it and copies nothing, so there is nothing to read around
- `ureq-proto:src/server/test/state_recv_body.rs` `direct_read_after_buffered_read` -- not ported: tests `consume_direct_read` after a buffered read; the decoder hands out ranges of the bytes given it and copies nothing, so there is nothing to read around
- `ureq-proto:src/server/test/state_recv_body.rs` `direct_read_rejects_chunked` -- not ported: tests `consume_direct_read` on a chunked content; the decoder hands out ranges of the bytes given it and copies nothing, so there is nothing to read around
- `ureq-proto:src/server/test/state_recv_body.rs` `abandon_unread_body` -> `tests/server.rs` `content_left_unread_closes_the_connection_however_it_is_framed` -- ported alone
- `ureq-proto:src/server/test/state_recv_body.rs` `abandon_completed_body_allows_reuse` -> `tests/server.rs` `an_answer_after_the_content_keeps_the_connection_and_before_it_closes` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_recv_body.rs` `abandon_with_every_close_reason` -- not ported: tests HTTP/1.0's reason to close among every reason; atomos speaks HTTP/1.1 alone: a head of HTTP/1.0 is refused, and a server answers it `505` (decision 0395)
- `ureq-proto:src/server/test/state_recv_request.rs` `parse_request` -> `tests/server.rs` `a_request_head_is_read_with_the_bytes_it_took_or_refused` -- ported together with 1 more upstream test, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_recv_request.rs` `incomplete_request` -> `tests/server.rs` `every_beginning_of_a_head_is_waited_for_and_read_once_whole` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_recv_request.rs` `malformed_request` -> `tests/server.rs` `a_request_head_is_read_with_the_bytes_it_took_or_refused` -- ported together with 1 more upstream test, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_recv_request.rs` `proceed_to_send_100` -> `tests/server.rs` `the_framing_and_the_expectation_choose_the_state_after_a_head` -- ported together with 5 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_recv_request.rs` `proceed_to_recv_body` -> `tests/server.rs` `the_framing_and_the_expectation_choose_the_state_after_a_head` -- ported together with 5 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_recv_request.rs` `proceed_to_provide_response` -> `tests/server.rs` `the_framing_and_the_expectation_choose_the_state_after_a_head` -- ported together with 5 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_recv_request.rs` `cannot_proceed_without_request` -> `tests/server.rs` `every_beginning_of_a_head_is_waited_for_and_read_once_whole` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_recv_request.rs` `proceed_to_provide_response_with_zero_length` -> `tests/server.rs` `the_framing_and_the_expectation_choose_the_state_after_a_head` -- ported together with 5 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_recv_request.rs` `proceed_to_recv_body_with_get` -> `tests/server.rs` `the_framing_and_the_expectation_choose_the_state_after_a_head` -- ported together with 5 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_recv_request.rs` `proceed_to_provide_response_with_head` -- not ported: passes over a `HEAD` request's `Content-Length`; a request's framing alone decides its content, never its method (`src/framing.rs`'s `request`), since bytes passed over would be read as the next request
- `ureq-proto:src/server/test/state_recv_request.rs` `proceed_to_provide_response_with_head_expect` -> `tests/server.rs` `an_expectation_without_content_is_answered_straight_away` -- ported together with 1 more upstream test, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_recv_request.rs` `proceed_to_send_100_with_get_chunked` -> `tests/server.rs` `the_framing_and_the_expectation_choose_the_state_after_a_head` -- ported together with 5 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_recv_request.rs` `duplicate_identical_content_length_is_accepted` -- not ported: takes equal `Content-Length`s repeated for one; `src/framing.rs` refuses a `Content-Length` other than one field of one number, as `tests/server.rs` `hyper_s_length_rules_are_held_strictly_by_the_server` and `tests/client.rs` `an_answer_s_length_other_than_one_field_of_one_number_is_refused` assert
- `ureq-proto:src/server/test/state_recv_request.rs` `duplicate_differing_content_length_is_rejected` -> `tests/server.rs` `a_length_other_than_one_number_is_refused_with_400` -- ported together with 3 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_recv_request.rs` `content_length_with_sign_is_rejected` -> `tests/server.rs` `a_length_other_than_one_number_is_refused_with_400` -- ported together with 3 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_recv_request.rs` `content_length_list_with_differing_values_is_rejected` -> `tests/server.rs` `a_length_other_than_one_number_is_refused_with_400` -- ported together with 3 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_recv_request.rs` `empty_content_length_is_rejected` -> `tests/server.rs` `a_length_other_than_one_number_is_refused_with_400` -- ported together with 3 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_recv_request.rs` `unframed_requests_have_no_body` -> `tests/server.rs` `a_request_without_framing_has_no_content_and_the_next_request_follows` -- ported alone
- `ureq-proto:src/server/test/state_recv_request.rs` `unframed_request_with_expect_skips_100_continue` -> `tests/server.rs` `an_expectation_without_content_is_answered_straight_away` -- ported together with 1 more upstream test, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_recv_request.rs` `request_with_non_chunked_transfer_encoding_is_rejected` -> `tests/server.rs` `a_coding_other_than_chunked_alone_is_refused_with_400` -- ported together with 4 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_recv_request.rs` `request_with_transfer_encoding_and_content_length_is_rejected` -> `tests/server.rs` `a_coding_beside_a_length_is_refused_whatever_either_says` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_recv_request.rs` `head_and_connect_reject_conflicting_body_headers` -> `tests/server.rs` `a_coding_beside_a_length_is_refused_whatever_either_says` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_recv_request.rs` `strict_request_transfer_encoding` -> `tests/server.rs` `a_coding_other_than_chunked_alone_is_refused_with_400` -- ported together with 4 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_recv_request.rs` `unsupported_request_transfer_coding` -> `tests/server.rs` `a_coding_other_than_chunked_alone_is_refused_with_400` -- ported together with 4 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_recv_request.rs` `unsupported_coding_with_quoted_comma` -> `tests/server.rs` `a_coding_other_than_chunked_alone_is_refused_with_400` -- ported together with 4 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_recv_request.rs` `malformed_unsupported_coding_is_bad_header` -> `tests/server.rs` `a_coding_other_than_chunked_alone_is_refused_with_400` -- ported together with 4 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_recv_request.rs` `http10_request_transfer_encoding_is_rejected` -- not ported: tests HTTP/1.0, a `Transfer-Encoding` on it; atomos speaks HTTP/1.1 alone: a head of HTTP/1.0 is refused, and a server answers it `505` (decision 0395)
- `ureq-proto:src/server/test/state_recv_request.rs` `chunked_request_transfer_encoding` -> `tests/server.rs` `chunked_in_any_case_frames_a_request_and_a_list_around_it_is_refused` -- ported alone
- `ureq-proto:src/server/test/state_recv_request.rs` `transfer_encoding_and_content_length_conflict_even_for_invalid_codings` -> `tests/server.rs` `a_coding_beside_a_length_is_refused_whatever_either_says` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_recv_request.rs` `http10_rejects_every_transfer_encoding` -- not ported: tests HTTP/1.0, every `Transfer-Encoding` on it; atomos speaks HTTP/1.1 alone: a head of HTTP/1.0 is refused, and a server answers it `505` (decision 0395)
- `ureq-proto:src/server/test/state_send_100.rs` `accept_100_continue` -> `tests/server.rs` `an_expectation_is_met_with_100_continue_and_the_chunks_are_read` -- ported together with 1 more upstream test, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_send_100.rs` `reject_100_continue` -> `tests/server.rs` `an_expectation_answered_first_closes_after_any_final_answer` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_send_100.rs` `short_buffer` -- not ported: tests a write into a caller's fixed slice; the machines write into a `Vec<u8>` the driver owns and drains (`## Not taken`: `ureq-proto:src/util.rs`)
- `ureq-proto:src/server/test/state_send_body.rs` `write_response_body` -> `tests/server.rs` `a_length_s_content_is_written_as_it_is_and_then_the_exchange_ends` -- ported together with 1 more upstream test, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_send_body.rs` `write_chunked_response_body` -> `tests/server.rs` `chunks_are_written_in_lower_case_hexadecimal_and_ended_once` -- ported together with 1 more upstream test, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_send_body.rs` `calculate_max_input` -- not ported: tests how much input fits a caller's output slice; the machines write into a `Vec<u8>` the driver owns, so no such sum is made
- `ureq-proto:src/server/test/state_send_body.rs` `proceed_to_cleanup` -> `tests/server.rs` `a_length_s_content_is_written_as_it_is_and_then_the_exchange_ends` -- ported together with 1 more upstream test, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_send_body.rs` `proceed_before_finished_panics` -> `tests/server.rs` `a_length_s_content_is_held_to_its_length_both_ways` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_send_body.rs` `error_writing_after_finished` -> `tests/server.rs` `a_length_s_content_is_held_to_its_length_both_ways` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_send_body.rs` `error_writing_more_than_content_length` -> `tests/server.rs` `a_length_s_content_is_held_to_its_length_both_ways` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_send_body.rs` `consume_direct_write` -- not ported: tests `consume_direct_write`; the encoder writes into a `Vec<u8>` the driver owns, so there is nothing to write around
- `ureq-proto:src/server/test/state_send_body.rs` `error_consuming_more_than_content_length` -- not ported: tests `consume_direct_write`, past the length; the encoder writes into a `Vec<u8>` the driver owns, so there is nothing to write around
- `ureq-proto:src/server/test/state_send_body.rs` `error_consuming_direct_write_with_chunked` -- not ported: tests `consume_direct_write` on a chunked content; the encoder writes into a `Vec<u8>` the driver owns, so there is nothing to write around
- `ureq-proto:src/server/test/state_send_body.rs` `chunked_finish_waits_for_output_capacity` -> `tests/server.rs` `chunks_are_written_in_lower_case_hexadecimal_and_ended_once` -- ported together with 1 more upstream test, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_send_response.rs` `write_response` -> `tests/server.rs` `an_answer_s_head_is_written_whole_and_its_content_follows` -- ported together with 1 more upstream test, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_send_response.rs` `short_buffer` -- not ported: tests a write into a caller's fixed slice; the machines write into a `Vec<u8>` the driver owns and drains (`## Not taken`: `ureq-proto:src/util.rs`)
- `ureq-proto:src/server/test/state_send_response.rs` `proceed_to_send_body` -> `tests/server.rs` `an_answer_s_head_is_written_whole_and_its_content_follows` -- ported together with 1 more upstream test, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_send_response.rs` `proceed_to_cleanup` -> `tests/server.rs` `head_and_304_write_the_framing_they_speak_of_and_end_the_exchange` -- ported together with 1 more upstream test, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_send_response.rs` `proceed_before_finished_panics` -- not ported: writes a head in parts across a small output and proceeds before it is whole; a head is written whole in one transition
- `ureq-proto:src/server/test/state_send_response.rs` `buffer_overflow` -- not ported: tests a write into a caller's fixed slice, its overflow; the machines write into a `Vec<u8>` the driver owns and drains (`## Not taken`: `ureq-proto:src/util.rs`)
- `ureq-proto` documentation examples: 3 -- none ported as a doc test: `src/client/mod.rs`'s and `src/server/mod.rs`'s walk one exchange through upstream's `Call` and `Reply` with a caller's fixed output slice, and `src/server/recvbody.rs`'s reads a content by `consume_direct_read`, none of which the crate keeps; the machines' whole exchanges are held by `tests/client.rs` and `tests/server.rs`, and the states are shown by the diagrams of `src/client.rs` and `src/server.rs`

## Names

The states of `Call<State>` and `Reply<State>` (`Prepare`, `SendRequest`,
`Await100`, `SendBody`, `RecvResponse`, `RecvBody`, `Cleanup`;
`RecvRequest`, `Send100`, `RecvBody`, `ProvideResponse`, `SendResponse`,
`SendBody`, `Cleanup`) are made by a macro in `src/client/mod.rs` and
`src/server/mod.rs`, not declared there by name; the types they became
are named in `## What atomos changed` and `## Files`.

- `ureq-proto:src/body.rs` `BodyReader` -> `src/content.rs` `Decoder`
- `ureq-proto:src/body.rs` `BodyWriter` -> `src/content.rs` `Encoder`
- `ureq-proto:src/chunk.rs` `Dechunker` -> `src/content.rs` `Decoder` -- its states are the decoder's readings of a chunked content
- `ureq-proto:src/error.rs` `Error` -> `src/content.rs` `Malformed` -- the refusals of a content's reading
- `ureq-proto:src/error.rs` `Error::ChunkLenNotAscii` -> `src/content.rs` `Malformed::ChunkLine`
- `ureq-proto:src/error.rs` `Error::ChunkLenNotANumber` -> `src/content.rs` `Malformed::ChunkLine`
- `ureq-proto:src/error.rs` `Error::ChunkExpectedCrLf` -> `src/content.rs` `Malformed::ChunkEnd`
- `ureq-proto:src/error.rs` `Error::BodyLargerThanContentLength` -> `src/content.rs` `Unwritten::Excess`
- `ureq-proto:src/body.rs` `BodyMode` -> `src/framing.rs` `Delimitation`
- `ureq-proto:src/body.rs` `BodyMode::NoBody` -> `src/framing.rs` `Framing::Empty`
- `ureq-proto:src/body.rs` `BodyMode::LengthDelimited` -> `src/framing.rs` `Framing::Length`
- `ureq-proto:src/body.rs` `BodyMode::Chunked` -> `src/framing.rs` `Framing::Chunked`
- `ureq-proto:src/body.rs` `BodyMode::CloseDelimited` -> `src/framing.rs` `Delimitation::Close`
- `ureq-proto:src/body.rs` `response_body_allowed` -> `src/framing.rs` `response` -- whether a response has content, and how it is delimited, in one reading
- `ureq-proto:src/body.rs` `parse_content_length` -> `src/framing.rs` `of` -- both framing fields read in one
- `ureq-proto:src/ext.rs` `MethodExt` -> `src/framing.rs` `Method`
- `ureq-proto:src/ext.rs` `StatusCodeExt` -> `src/framing.rs` `response` -- which status allows a content, decided with the method in one function
- `ureq-proto:src/error.rs` `Error` -> `src/framing.rs` `Unframed` -- the refusals of a content's framing
- `ureq-proto:src/error.rs` `Error::ConflictingBodyHeaders` -> `src/framing.rs` `Unframed::Both`
- `ureq-proto:src/error.rs` `Error::BadTransferEncodingHeader` -> `src/framing.rs` `Unframed::Coding`
- `ureq-proto:src/error.rs` `Error::UnsupportedTransferCoding` -> `src/framing.rs` `Unframed::Coding`
- `ureq-proto:src/error.rs` `Error::BadContentLengthHeader` -> `src/framing.rs` `Unframed::Length`
- `ureq-proto:src/error.rs` `Error::TooManyContentLengthHeaders` -> `src/framing.rs` `Unframed::Length`
- `ureq-proto:src/ext.rs` `HeaderIterExt` -> `src/lib.rs` `Fields::lists`
- `ureq-proto:src/close_reason.rs` `CloseReason` -> `src/client.rs` `Close`
- `ureq-proto:src/close_reason.rs` `CloseReason::ClientConnectionClose` -> `src/client.rs` `Close::Client`
- `ureq-proto:src/close_reason.rs` `CloseReason::ServerConnectionClose` -> `src/client.rs` `Close::Server`
- `ureq-proto:src/close_reason.rs` `CloseReason::Not100Continue` -> `src/client.rs` `Close::Unsent`
- `ureq-proto:src/close_reason.rs` `CloseReason::CloseDelimitedBody` -> `src/client.rs` `Close::Delimited`
- `ureq-proto:src/close_reason.rs` `CloseReason::ConnectTunnel` -> `src/client.rs` `Close::Tunnel`
- `ureq-proto:src/close_reason.rs` `CloseReason::ProtocolSwitch` -> `src/client.rs` `Close::Switched`
- `ureq-proto:src/error.rs` `Error` -> `src/client.rs` `Failed` -- the refusals of a client's exchange
- `ureq-proto:src/error.rs` `Error::HttpParseFail` -> `src/client.rs` `Failed::Head`
- `ureq-proto:src/close_reason.rs` `CloseReason` -> `src/server.rs` `Close`
- `ureq-proto:src/close_reason.rs` `CloseReason::ClientConnectionClose` -> `src/server.rs` `Close::Client`
- `ureq-proto:src/close_reason.rs` `CloseReason::ServerConnectionClose` -> `src/server.rs` `Close::Server`
- `ureq-proto:src/close_reason.rs` `CloseReason::UnreadRequestBody` -> `src/server.rs` `Close::Unread`
- `ureq-proto:src/close_reason.rs` `CloseReason::ConnectTunnel` -> `src/server.rs` `Close::Tunnel`
- `ureq-proto:src/close_reason.rs` `CloseReason::ProtocolSwitch` -> `src/server.rs` `Close::Switched`
- `ureq-proto:src/error.rs` `Error` -> `src/server.rs` `Refused` -- the refusals of a server's exchange
- `ureq-proto:src/error.rs` `Error::HttpParseFail` -> `src/server.rs` `Refused::Head`
- `ureq-proto:src/error.rs` `Error::BadHostHeader` -> `src/server.rs` `Refused::Hostless`
- `ureq-proto:src/error.rs` `Error::TooManyHostHeaders` -> `src/server.rs` `Refused::Hostless`

## Not taken

What of its upstream's `src/` the crate did not take, a unit each, and why
(CONTRIBUTING §5d rule 47; the units are `ci/adopted/ureq-proto.units`).
Within the units it follows, it did not take `src/client/redirect.rs` and
`src/client/rawheaders.rs` (`## What atomos changed`), and the tests under
`src/client/test/` and `src/server/test/` are ported to `tests/`
(`## Upstream tests`), so none of these is a file the crate keeps.

- `ureq-proto:src/parser.rs` -- the reader of heads: decision 0336's reader (`src/grammar.rs`, `src/request.rs`, `src/response.rs`) is the one reader, and `httparse` takes a line feed alone
- `ureq-proto:src/util.rs` -- the writer into a caller's fixed slices, `ArrayVec`, the trace dump and the byte helpers: the machines write into a `Vec<u8>`, a field list is the crate's own `Fields`, the crate logs nothing, and the grammar of decision 0336 (`src/grammar.rs`) compares and finds lines

## Files

- `ureq-proto:src/client/amended.rs` -> `src/client.rs` -- the framing fields written by the machine alone from the caller's `Framing`, every one of them refused from the caller, and no `Host`, `Authorization` or redirect target made from a URI: a framing field the caller writes beside the machine's frames one request two ways, the caller gives `Host` exactly once, a URI's user information is refused, and redirects are atomos-http-agent's (decision 0405)
- `ureq-proto:src/client/await100.rs` -> `src/client.rs` -- `Await100` as `Awaiting`, its interim answers counted against a limit over the whole exchange and a `101` taken only for an offered switch: a run of interim answers without end would hold a client for good, and a switch nobody offered hands the connection to a protocol the client does not speak; not-forwarded: waits for the owner
- `ureq-proto:src/client/mod.rs` -> `src/client.rs` -- the states and their diagram kept, `Call<State>` split into a type per state each consumed by its transition, a failure consuming the machine, and HTTP/1.1 alone: a connection is used again only from a `Done` that says it may be, never after an error, and atomos speaks no legacy version (decision 0395)
- `ureq-proto:src/client/prepare.rs` -> `src/client.rs` -- `Prepare` as `Idle::request` and `Requesting`, the request the crate's own `Request` with a `Framing` beside it in place of `http`'s, and `force_send_body` and `allow_non_standard_methods` left out: one message model serves HTTP/1.1, HTTP/2 and HTTP/3, a content is sent exactly as the framing table says, and a method is any token
- `ureq-proto:src/client/recvbody.rs` -> `src/client.rs` -- `RecvBody` as `Downloading`, each reading a range of the input in place of a copy, and `stop_on_chunk_boundary` left out: the decoder copies nothing, and every reading stops at a chunk's end anyway
- `ureq-proto:src/client/recvresp.rs` -> `src/client.rs` -- `RecvResponse` as `Receiving`, the head read whole by decision 0336's reader, a `101` refused where no switch was offered, and `force_recv_body` and HTTP/1.0's keep-alive left out: the strict reading is the one every reader agrees with, and atomos speaks HTTP/1.1 alone
- `ureq-proto:src/client/sendbody.rs` -> `src/client.rs` -- `SendBody` as `Uploading`, written into a `Vec<u8>` the driver owns and ended by `finish` with its trailers, with `consume_direct_write` and `calculate_max_input` left out: no state is held for a write cut short
- `ureq-proto:src/client/sendreq.rs` -> `src/client.rs` -- `SendRequest` as `Requesting::send`, the head written whole in one transition and the target written as the caller gave it, no absolute form made from a URI: a head is never left half written, and a proxy's target is atomos-http-agent's to give (decision 0405)
- `ureq-proto:src/close_reason.rs` -> `src/client.rs` -- `CloseReason`'s client side as `client::Close`, the first reason kept, bytes past an answer a reason of their own (`Close::Excess`), and HTTP/1.0's default close left out: each reason is one the client reaches, and bytes no request asked for would be read as the next request's answer
- `ureq-proto:src/error.rs` -> `src/client.rs` -- a client's refusals as `client::Failed`, each with its cause beneath it, interim answers past their limit and a switch nobody offered among them: a refusal is said where it arises, with what was refused, never in one enum for every party
- `ureq-proto:src/server/amended.rs` -> `src/server.rs` -- the framing fields a response is given written by the machine alone, every one refused from the caller, and HTTP/1.0's keep-alive and close-delimited answers left out: a framing field written beside the caller's frames one response two ways, and atomos speaks HTTP/1.1 alone (decision 0395)
- `ureq-proto:src/server/mod.rs` -> `src/server.rs` -- the states and their diagram kept, `Reply<State>` split into a type per state each consumed by its transition, and the next request reached only from `Done::next`: a step out of order cannot be written, and a connection is reused only once its request's content was read
- `ureq-proto:src/server/provres.rs` -> `src/server.rs` -- `ProvideResponse` as `Answer`, the response the crate's own `Response` with a `Framing` beside it, a switch by `Answer::switch`, and `force_send_body` left out: one message model serves every version, and a content is sent exactly as the framing table says
- `ureq-proto:src/server/recvbody.rs` -> `src/server.rs` -- `RecvBody` as `Content`, each reading a range of the input, a content left unread read off by `Discarding` or the connection closed, and `consume_direct_read` and `stop_on_chunk_boundary` left out: the decoder copies nothing, and the bytes of an unread content are never read as the next request
- `ureq-proto:src/server/recvreq.rs` -> `src/server.rs` -- `RecvRequest` as `Receiving`, the head read by decision 0336's reader, `Host` and the authority judged, an expectation other than `100-continue` refused, a request's content framed by its fields whatever its method and a `CONNECT`'s refused, and HTTP/1.1 alone: a request read as strictly as every reader agrees on is never taken for another (RFC 9112 section 11.2); not-needed: upstream closes the connection after a `HEAD`'s or a `CONNECT`'s content it passes over since ureq-proto pull request 73, after the version followed
- `ureq-proto:src/server/send100.rs` -> `src/server.rs` -- `Send100` as `Expecting`, `accept` as `go_on` writing the `100 Continue` into the driver's `Vec<u8>` and `reject` as `answer`: the machines write into a buffer the driver owns
- `ureq-proto:src/server/sendbody.rs` -> `src/server.rs` -- `SendBody` as `Sending`, written into a `Vec<u8>` the driver owns and ended by `finish` with its trailers, with `consume_direct_write` and `calculate_max_input` left out: no state is held for a write cut short
- `ureq-proto:src/server/sendres.rs` -> `src/server.rs` -- `SendResponse` as `Answer::respond`, the head written whole in one transition: a head is never left half written, so no state waits for the rest of it
- `ureq-proto:src/close_reason.rs` -> `src/server.rs` -- `CloseReason`'s server side as `server::Close`, the first reason kept, and HTTP/1.0's default close left out: each reason is one the server reaches
- `ureq-proto:src/error.rs` -> `src/server.rs` -- a server's refusals as `server::Refused`, each with the status it is answered with and its answer written whole: a refused request is answered and its connection closed, never read on
- `ureq-proto:src/body.rs` -> `src/content.rs` -- `BodyReader` and `BodyWriter` as `Decoder` and `Encoder`, each reading a range of its input in place of a copy, a content bounded by the caller's limits, and trailers written and read: a driver hands a content's bytes on as they are, and a content past its reader's limits is refused by name
- `ureq-proto:src/chunk.rs` -> `src/content.rs` -- `Dechunker`'s states as the decoder's readings, a chunk's line judged whole with a line feed or a carriage return alone refused, its size held to sixteen digits, its extensions read to RFC 9112 section 7.1.1's grammar and bounded, and its trailer section read by the head reader and bounded: a chunk's line read leniently is how two parties disagree on where a message ends; not-needed: upstream reads a request's chunk-size line strictly since ureq-proto pull request 74, after the version followed
- `ureq-proto:src/error.rs` -> `src/content.rs` -- a content that does not read as `Malformed` and one not written as framed as `Unwritten`, each naming what broke: a content's refusal is said where it arises, apart from a head's
- `ureq-proto:src/body.rs` -> `src/framing.rs` -- the body mode a head asks as `Framing` and `Delimitation`, one `Content-Length` of one number or one `Transfer-Encoding` of `chunked` alone and never both, equal lengths repeated and codings before `chunked` refused: two parties that frame one message two ways are how a request is smuggled (RFC 9112 section 11.2)
- `ureq-proto:src/ext.rs` -> `src/framing.rs` -- `MethodExt::allow_request_body` and `StatusCodeExt::body_allowed` as one table by `Method` and status in `response` and `passed`, a request's content framed by its fields whatever its method: a request's framing alone decides its content, so no bytes are passed over to be read as the next request
- `ureq-proto:src/error.rs` -> `src/framing.rs` -- a framing that does not read as `Unframed`, a length above the reader's limit and a `CONNECT`'s content among them: a framing's refusal is said apart from a head's, with the status it is answered with
- `ureq-proto:src/lib.rs` -> `src/lib.rs` -- the sans-IO design kept, bytes in and bytes out and no runtime, and the crate's own message model (`Request`, `Response`, `Fields`, `Limits`, `Error`) in place of the `http` crate's: HTTP/1.1, HTTP/2 and HTTP/3 share one model of a message, and every length is bounded by the caller
- `ureq-proto:src/ext.rs` -> `src/lib.rs` -- `HeaderIterExt::has` as `Fields::lists`, a value read as bytes in place of `http`'s text and its empty elements passed over: a field's value is bytes, and RFC 9110 section 5.6.1 asks a recipient to pass over empty elements
- own -> `src/authority.rs`
- own -> `src/forwarding.rs`
- own -> `src/grammar.rs`
- own -> `src/multipart.rs` -- written from RFC 7578 and RFC 2046 section 5.1; ureq-proto reads no body's format
- own -> `src/observer/body.rs`
- own -> `src/observer/head.rs`
- own -> `src/observer/mod.rs`
- own -> `src/observer/tests.proptest-regressions`
- own -> `src/observer/tests.rs`
- own -> `src/observer/uri.rs`
- own -> `src/parameter.rs` -- written from RFC 9110 sections 5.6.4, 5.6.6, 8.3.1 and 11; ureq-proto reads no parameter, media type or challenge
- own -> `src/request.rs`
- own -> `src/response.rs`
