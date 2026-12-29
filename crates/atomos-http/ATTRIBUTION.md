# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| ureq-proto | crates.io | 0.7.2 | 0.7.3 | MIT OR Apache-2.0 |

This crate's messages -- a client's and a server's state machines, a
content's framing and its chunked coding -- are adopted code:
**ureq-proto** 0.7.2 (repository <https://github.com/algesten/ureq-proto>,
crates.io's `ureq-proto-0.7.2.crate`, SHA-256
`cab9375d563e483ef4fa1268fbd7c0fefc0e39598920872e1e7eff4f05210b57`), taken
in, restructured and held to atomos's rules, as decision 0395 records on
the owner's decision D-20261226-1648; it follows **0.7.3** (crates.io's
`ureq-proto-0.7.3.crate` of 2026-12-26, SHA-256
`c52bf72dd94070b2931265ffa590a5a6db92a6878e1795ce0c5591196edb0704`), whose
every change is read below, and the one commit on upstream's main after
it, 4c4ba58 (2026-12-27). The crate's heads are not adopted: they are
read and written by the crate's own reader (decision 0336), and ureq-proto's reader,
`httparse`, is the tests' reference only. ureq-proto is named here as the
origin only; the code is atomos's own, held to atomos's whole standard, and
compatible with nothing upstream. Upstream is watched: the CI driver
(`cargo xtask adopted`) fails the `deps` stage where an advisory names the
version followed (the manifest's `follows`), and the upstream watch
(`upstream-watch`) makes a newer ureq-proto release a dated work item
(decision 0125 §6).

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
are licensed Apache-2.0. Every adopted source file says in its header which
part of ureq-proto it follows and what is atomos's own.

## What was taken, file by file

One line per module of this crate and the upstream files it follows.

- `server` -- `src/server/mod.rs` (the states and their diagram),
  `src/server/recvreq.rs` (`RecvRequest` as `Receiving`),
  `src/server/send100.rs` (`Send100` as `Expecting`),
  `src/server/recvbody.rs` (`RecvBody` as `Content`),
  `src/server/provres.rs` (`ProvideResponse` as `Answer`),
  `src/server/sendres.rs` and `src/server/sendbody.rs` (`SendResponse` and
  `SendBody` as `Answer::respond` and `Sending`), `src/server/amended.rs`
  (the framing fields a response is given, written by the machine alone).
- `client` -- `src/client/mod.rs` (the states and their diagram),
  `src/client/prepare.rs` (`Prepare` as `Idle::request` and `Requesting`),
  `src/client/sendreq.rs` (`SendRequest` as `Requesting::send`),
  `src/client/await100.rs` (`Await100` as `Awaiting`),
  `src/client/sendbody.rs` (`SendBody` as `Uploading`),
  `src/client/recvresp.rs` (`RecvResponse` as `Receiving`),
  `src/client/recvbody.rs` (`RecvBody` as `Downloading`),
  `src/client/amended.rs` (the framing fields a request is given, written by
  the machine alone).
- `content` -- `src/body.rs` (`BodyReader` and `BodyWriter` as `Decoder`
  and `Encoder`) and `src/chunk.rs` (`Dechunker`, its states as one
  reading of a chunk's line).
- `framing` -- `src/body.rs` (the body mode a head asks) and `src/ext.rs`
  (`MethodExt` and `StatusExt`: which method and status allow a content).
- the reasons a connection closes, `server::Close` and `client::Close` --
  `src/close_reason.rs` (`CloseReason`, one enum a side, each reason one
  the machine reached).
- the refusals, `server::Refused`, `client::Failed`, `Malformed` and
  `Unframed` -- `src/error.rs` (`Error`, split by where a refusal arises,
  each said with what was refused).
- the crate root -- `src/lib.rs` (the sans-IO design: bytes in and bytes
  out, the caller's input and output, no runtime).

## What was left out, and why

- **The reader of heads**, `src/parser.rs` (`httparse` behind three
  functions): decision 0336's reader is the one reader, and `httparse`
  takes a line feed alone.
- **The `http` crate's types**: the crate's own `Request`, `Response`,
  `Fields` and `Authority` are the message model HTTP/1.1, HTTP/2 and
  HTTP/3 share; no crate of atomos's reaches a message through `http`.
- **HTTP/1.0** -- its requests, its keep-alive, `src/server/test/http10.rs`:
  the owner's rule of no legacy. A head of 1.0 is refused, a server answers
  `505`.
- **Redirects**, `src/client/redirect.rs` and `amended.rs`'s joining of a
  `Location`: a policy of the client above the machine (03-httpsclient).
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
  bytes that follow for the next request is a desynchronisation; a
  `CONNECT` with a content and a `HEAD` with one are framed like any other.
- **A chunk's extensions and the trailer section read leniently**
  (`src/chunk.rs`): extensions are read to RFC 9112 section 7.1.1's grammar
  and bounded, trailers by the head reader and bounded.
- **`compare_lowercase_ascii` and `find_crlf`** (`src/util.rs`): the
  grammar of decision 0336 does both.
- **Scheme and authority helpers on `http`'s types** (`src/ext.rs`'s
  `SchemeExt`, `AuthorityExt`, `HeaderIterExt`): `Scheme` and `Authority`
  are the crate's own.

## What 0.7.3 changed, and what atomos does with it

Each change of 0.7.3 to the files followed (`ci/adopted/ureq-proto.sha256`
keeps them at 0.7.3), by upstream's commit or issue, and the one after it:

- **A chunk's size line read strictly** (074f1a9, issue #72): a line feed
  alone, a carriage return without one, a `+` and white space around the
  size refused -- on upstream's server; its client still reads white space
  around the size, for servers that pad. The server's side held already;
  **the client's padding departs, by decision 0395 point 4** (one decoder
  for both machines, the grammar of RFC 9112 section 7.1 alone): a padded
  size is refused (`Malformed::ChunkLine`), and upstream's padded case is
  ported as its inverse in `tests/content.rs`; upstream's hidden request is
  `a_chunk_s_line_ended_by_a_line_feed_alone_hides_no_request` in
  `tests/advisories.rs`.
- **A response framed by its last coding** (49f19fb, issue #76): `gzip,
  chunked` in chunks, any other list to the close, a length beside it
  passed over. **Departs, by decision 0395 point 3**: a
  `Transfer-Encoding` other than one field of `chunked` alone is refused,
  and so is one beside a length; the precedence table is ported as its
  inverse.
- **Interim answers** (83d6cdc, issue #77): every `1xx` but `101` passed
  over, the client waiting on -- held -- and an interim answer's framing
  fields passed over unread. **Departs, by decision 0395 point 3**: a
  `1xx`'s framing fields frame nothing and must still read (RFC 9112
  section 6.3 rule 1); upstream's case is ported as its inverse.
- **A `101` while waiting for `100 Continue`** (`client/await100.rs`):
  upstream hands it back as a switch. **atomos refuses it**
  (`client::Failed::Uncontinued`): RFC 9110 section 7.8 has a server that
  switches after `Expect: 100-continue` send the `100` first, whether the
  client waited for it or not.
- **A content its method passes over** (4757342, issue #71): upstream's
  server reads no `Content-Length` of a `HEAD` or a `CONNECT` and since
  0.7.3 closes the connection after them. Not taken, as at 0.7.2: a
  `HEAD`'s content is framed like any (decision 0395 point 3) and a
  `CONNECT` with content refused (point 5); upstream's three cases are
  ported with atomos's reading.
- **A token beside bytes past ASCII** (db3dae1, issue #78): an element of
  `Connection` that was no UTF-8 hid `close`. Held by construction:
  `Fields::lists` cuts bytes at their commas and compares bytes
  (`src/lib.rs`'s test of a listed element holds upstream's value).
- **`QUERY`** (f7c5bc7): a method that carries content. Nothing to take:
  any token is a method, and every request's content is framed by its
  fields alone.
- **HTTP/1.0 with `Transfer-Encoding`** (`client/mod.rs`,
  `check_http10_framing`): closes the connection. Not taken: HTTP/1.0 is
  refused (decision 0395 point 2); upstream's two cases are ported as
  refusals by the version.
- **Redirects** (057355a, 5759e89, e938711, b71a791, ce6d99a: a
  `Location` joined like curl's, the content's fields and `Host` dropped
  as a method or a host changes, an empty `Location` no redirect) and
  **credentials from a URI percent-decoded** (`client/sendreq.rs`): not
  taken, as at 0.7.2 -- a redirect is the one client's policy above the
  machine (`atomos-http-agent`, decision 0405), its `Location` resolved
  by `atomos-uri` (RFC 3986 section 5), and a URI's user information is
  refused. What of them the one client's policy holds is ported there
  (below).
- **A chunked content ended when the output was full** (4c4ba58, issue
  #82, on main after 0.7.3): upstream's encoder, writing into a caller's
  slice, wrote the last chunk while data still came. Excluded by
  construction: `Encoder::write` appends to a growing `Vec` and writes
  nothing for no data; its client's and server's tests are carried as one
  property, `any_content_written_by_its_framing_reads_back_the_same_in_any_splits`
  in `tests/content.rs`.

## Upstream's tests

Every `#[test]` of ureq-proto 0.7.2 -- 298 in 27 files -- and every one
0.7.3 adds -- 27, and one it renames, 325 in 0.7.3 -- is ported to atomos's
harness or named here with why it does not apply. Each atomos test that
ports one says so on a line above it, `// Ports ureq-proto 0.7.2: <file>
<test>` or `// Ports ureq-proto 0.7.3: ...`, so that the map is in the tests
themselves: `tests/server.rs` for the server's, `tests/client.rs` and
`tests/content.rs` for the client's and the content's, `tests/advisories.rs`
for a smuggling case, and `atomos-http-agent`'s `src/client.rs` for the
redirects the one client's policy holds. A test that asserts what decision
0395 refuses is ported as its inverse: the same input, refused, the reason
named. The reasons a test is not ported are few, and each is a
part not taken above: HTTP/1.0; redirects, a URI's credentials and a `Host`
made from a URI (the client's policy, 03-httpsclient); `force_send_body`,
`force_recv_body`, `allow_non_standard_methods`; writing into a caller's
fixed slice and `consume_direct_*`; a leniency atomos refuses (asserted the
other way); and upstream's own internals.

- `src/server/mod.rs` -- 17: 13 ported; not: `force_send_body` and
  `force_recv_body` (3), the sizes of upstream's types.
- `src/server/amended.rs` -- 2: 1 ported; not: a `Transfer-Encoding` list
  taken as chunks (refused here).
- `src/server/test/state_recv_request.rs` -- 30: 26 ported; not: a
  `HEAD`'s content passed over (the CL.0 desynchronisation, asserted the
  other way), equal lengths merged (refused here), HTTP/1.0 (2).
- `src/server/test/state_send_100.rs` -- 3: 2 ported; not: a write into a
  fixed slice.
- `src/server/test/state_provide_response.rs` -- 13: all ported.
- `src/server/test/state_send_response.rs` -- 6: 3 ported; not: writes into
  a fixed slice (2), a head written in parts (a head is written whole in
  one transition).
- `src/server/test/state_recv_body.rs` -- 12: 8 ported; not:
  `consume_direct_read` (3), HTTP/1.0's reasons to close.
- `src/server/test/state_send_body.rs` -- 11: 7 ported; not: an output
  slice's arithmetic, `consume_direct_write` (3).
- `src/server/test/state_cleanup.rs` -- 9: 6 ported; not: HTTP/1.0 (3).
  0.7.3 adds 3, all ported with atomos's reading:
  `reuse_connection_after_forced_head_body` and
  `reuse_connection_after_method_without_body` (a `HEAD`'s content read
  like any, the connection kept; a length written as a list refused) and
  `close_due_to_body_ignored_by_method` (the content never read as a
  request; on `CONNECT` refused).
- `src/server/test/http10.rs` -- 15: 1 ported (its answer `505`); not:
  HTTP/1.0 (14).
- `src/server/test/scenario.rs`, `src/server/test/mod.rs` -- no tests: the
  harness the tests above stand on, whose place `tests/server.rs`'s
  helpers take.
- `src/client/mod.rs` -- 27: 13 ported; not: `force_send_body` and
  `force_recv_body` (3), a write into a fixed slice, a write after the end
  (it does not compile: the state is consumed), credentials from a URI (4),
  `Host` and a target from a URI (2), `allow_non_standard_methods` (2), the
  sizes of upstream's types.
- `src/client/amended.rs` -- 8: none ported: URI joining for redirects (7),
  a `Transfer-Encoding` list taken as chunks (refused here). 0.7.3 adds 6,
  none ported: a `Location` joined like curl's -- raw bytes escaped, a
  fragment alone resolved to the base's directory --, where `atomos-uri`
  resolves a reference by RFC 3986 section 5.2 and refuses one outside its
  grammar (`atomos-http-agent`'s
  `a_location_is_read_against_the_address_it_came_from` holds RFC 3986
  section 5.4's examples).
- `src/client/rawheaders.rs` -- 8: 4 ported; not: the removal and
  re-adding of fields (2: a request is built by adding fields only), a
  redirect's, a `Host` from a URI.
- `src/client/test/state_prepare.rs` -- 2: both ported.
- `src/client/test/state_send_request.rs` -- 11: 6 ported; not: a write
  into a fixed slice, the absolute form and `Host` made from a URI (4).
  0.7.3 adds 1, not ported: `userinfo_is_percent_decoded`, credentials
  from a URI (refused here).
- `src/client/test/state_send_body.rs` -- 4: 3 ported; not:
  `force_send_body`.
- `src/client/test/state_await_100.rs` -- 10: all ported.
- `src/client/test/state_recv_response.rs` -- 17: 14 ported; not: a
  partial head taken for a redirect (2), equal lengths merged (refused
  here). 0.7.3 adds 2, both ported: `empty_location_waits_for_complete_response`
  (a head not ended is waited for) and `interim_response_ignores_body_framing`
  (as its inverse: a `1xx` whose length is no number fails the exchange).
- `src/client/test/state_recv_body.rs` -- 5: 4 ported; not:
  `stop_on_chunk_boundary` (every reading stops at a chunk's end anyway).
- `src/client/test/state_redirect.rs` -- 18: none ported: redirects. 0.7.3
  renames `change_redirect_methods` to `redirect_methods_and_body_headers`
  and adds 8; of these 9, the one client's policy holds 8, ported in
  `atomos-http-agent`'s `src/client.rs`:
  `redirect_methods_and_body_headers`,
  `dont_keep_body_headers_when_method_changes`,
  `dont_keep_partial_upload_range_or_trailer_on_see_other`,
  `dont_keep_upload_digests_or_last_modified_on_see_other` and
  `keep_content_type_when_method_is_retained` as one test of the content's
  fields; `empty_location_stops_redirect`; and
  `keep_host_header_only_for_same_host` and
  `returning_to_original_host_does_not_restore_host_override` as one test
  of a caller's `Host`. Not ported: `relative_url_query_fragment_and_dot_segments`,
  a `Location` joined like curl's (as `amended.rs`'s above).
- `src/client/test/state_cleanup.rs` -- 17: 12 ported; not: redirects (2),
  HTTP/1.0 (3). 0.7.3 adds 3, all ported:
  `forced_head_body_with_non_final_chunked_requires_close` (as its inverse:
  a `HEAD`'s answer framed `chunked, gzip` refused) and
  `http10_transfer_encoding_prevents_keep_alive_even_for_head` and
  `http10_transfer_encoding_prevents_keep_alive_on_interim_responses` (as
  refusals: an answer in HTTP/1.0 fails the exchange by its version).
- `src/client/test/scenario.rs`, `src/client/test/mod.rs` -- no tests: the
  harness, whose place `tests/client.rs`'s helpers take.
- `src/error.rs` -- 23: 14 ported; not: a version chosen and HTTP/1.0 (2),
  `Authorization` made from a URI (1), a fixed slice's overflow, a write
  after the end, redirects' `Location` (2), `consume_direct_write`, the
  conversion of `httparse`'s errors.
- `src/body.rs` -- 7: 5 ported; not: an output slice's arithmetic, a
  `Transfer-Encoding` list taken as chunks (refused here). 0.7.3 adds 1,
  ported as its inverse: `response_transfer_encoding_overrides_content_length`
  (every row of its table refused).
- `src/chunk.rs` -- 5: all ported. 0.7.3 adds 3, all ported:
  `test_dechunk_size_malformed`, `test_dechunk_size_padding` (its strict
  rows as they are, its lenient rows as their inverse) and
  `test_dechunk_size_hidden_request` (in `tests/advisories.rs`).
- `src/parser.rs` -- 8: 5 ported, on the one head reader; not: a head read
  in part (3: a head is read only whole).
- `src/ext.rs` -- 5: all ported.
- `src/util.rs` -- 5: none ported: `ArrayVec`, not taken.
- `src/close_reason.rs`, `src/lib.rs` -- no tests.
- 4c4ba58 (main, after 0.7.3) -- its client's and its server's test of a
  chunked body written while the output was full, carried as one property
  (above).

Of 0.7.3's 325 tests, then, each counted once however many atomos tests
port it: 194 are ported here -- 0.7.2's 182 and 12 of the 27 0.7.3 adds,
6 of these as their inverse or as a refusal by the version --, 8 in
`atomos-http-agent` -- 7 that 0.7.3 adds and the one it renames, which
0.7.2's count named as not applying --, and 123 are named above with why
they do not apply.

**Its documentation examples.** ureq-proto 0.7.2 carries three runnable
examples (CONTRIBUTING §5d rule 47 counts them among its tests); 0.7.3
changes none:

- `src/server/mod.rs` (an exchange through every state) and
  `src/server/recvbody.rs` (a content read in pieces): ported as one, the
  example of `server`'s module documentation (`src/server.rs`).
- `src/client/mod.rs` (an exchange through every state of the client):
  not ported -- the client machine has one driver, `atomos-http-agent`
  (decision 0405, `ci/owners.tsv`'s grant of `client::Idle::new`), whose
  documentation shows a request made.

## Not taken

What of its upstream's `src/` the crate did not take, a unit each, and why
(CONTRIBUTING §5d rule 47; the units are `ci/adopted/<upstream>.units`).
Within the units it follows, it did not take `src/client/redirect.rs` and
`src/client/rawheaders.rs` (above), and the tests under `src/client/test/`
and `src/server/test/` are ported to `tests/` (above), so none of these is
a file the crate keeps.

- `ureq-proto:src/parser.rs` -- the reader of heads: decision 0336's reader is the one reader, and `httparse` takes a line feed alone
- `ureq-proto:src/util.rs` -- the writer into a caller's fixed slices, `ArrayVec`, the trace dump and the byte helpers: the machines write into a `Vec<u8>`, a field list is the crate's own `Fields`, the crate logs nothing, and the grammar of decision 0336 compares and finds lines

## Files

- `ureq-proto:src/client/amended.rs` -> `src/client.rs` -- the framing fields a request is given, written by the machine alone
- `ureq-proto:src/client/await100.rs` -> `src/client.rs` -- `Await100` as `Awaiting`
- `ureq-proto:src/client/mod.rs` -> `src/client.rs` -- the states and their diagram
- `ureq-proto:src/client/prepare.rs` -> `src/client.rs` -- `Prepare` as `Idle::request` and `Requesting`
- `ureq-proto:src/client/recvbody.rs` -> `src/client.rs` -- `RecvBody` as `Downloading`
- `ureq-proto:src/client/recvresp.rs` -> `src/client.rs` -- `RecvResponse` as `Receiving`
- `ureq-proto:src/client/sendbody.rs` -> `src/client.rs` -- `SendBody` as `Uploading`
- `ureq-proto:src/client/sendreq.rs` -> `src/client.rs` -- `SendRequest` as `Requesting::send`
- `ureq-proto:src/close_reason.rs` -> `src/client.rs` -- `CloseReason`'s client side as `client::Close`
- `ureq-proto:src/error.rs` -> `src/client.rs` -- a client's refusals as `client::Failed`
- `ureq-proto:src/server/amended.rs` -> `src/server.rs` -- the framing fields a response is given, written by the machine alone
- `ureq-proto:src/server/mod.rs` -> `src/server.rs` -- the states and their diagram
- `ureq-proto:src/server/provres.rs` -> `src/server.rs` -- `ProvideResponse` as `Answer`
- `ureq-proto:src/server/recvbody.rs` -> `src/server.rs` -- `RecvBody` as `Content`
- `ureq-proto:src/server/recvreq.rs` -> `src/server.rs` -- `RecvRequest` as `Receiving`
- `ureq-proto:src/server/send100.rs` -> `src/server.rs` -- `Send100` as `Expecting`
- `ureq-proto:src/server/sendbody.rs` -> `src/server.rs` -- `SendBody` as `Sending`
- `ureq-proto:src/server/sendres.rs` -> `src/server.rs` -- `SendResponse` as `Answer::respond`
- `ureq-proto:src/close_reason.rs` -> `src/server.rs` -- `CloseReason`'s server side as `server::Close`
- `ureq-proto:src/error.rs` -> `src/server.rs` -- a server's refusals as `server::Refused`
- `ureq-proto:src/body.rs` -> `src/content.rs` -- `BodyReader` and `BodyWriter` as `Decoder` and `Encoder`
- `ureq-proto:src/chunk.rs` -> `src/content.rs` -- `Dechunker`, its states as one reading of a chunk's line
- `ureq-proto:src/error.rs` -> `src/content.rs` -- a content that does not read as `Malformed`
- `ureq-proto:src/body.rs` -> `src/framing.rs` -- the body mode a head asks
- `ureq-proto:src/ext.rs` -> `src/framing.rs` -- `MethodExt` and `StatusExt`: which method and status allow a content
- `ureq-proto:src/error.rs` -> `src/framing.rs` -- a framing that does not read as `Unframed`
- `ureq-proto:src/lib.rs` -> `src/lib.rs` -- the sans-IO design: bytes in and bytes out, the caller's input and output, no runtime
- own -> `src/authority.rs`
- own -> `src/forwarding.rs`
- own -> `src/grammar.rs`
- own -> `src/multipart.rs` -- written from RFC 7578 and RFC 2046 section 5.1; ureq-proto reads no body's format
- own -> `src/parameter.rs` -- written from RFC 9110 sections 5.6.4, 5.6.6, 8.3.1 and 11; ureq-proto reads no parameter, media type or challenge
- own -> `src/request.rs`
- own -> `src/response.rs`
