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
the owner's decision D-20261226-1648. Its heads are not: they are read and
written by the crate's own reader (decision 0336), and ureq-proto's reader,
`httparse`, is not taken: the tests hold the crate to llhttp v9.5.0's
cases and to httparse 1.10.1's recorded answers (below). ureq-proto is named here as the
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

## Upstream's tests

Every `#[test]` of ureq-proto 0.7.2 -- 298 in 27 files -- is ported to
atomos's harness or named here with why it does not apply. Each atomos test
that ports one says so on a line above it, `// Ports ureq-proto 0.7.2:
<file> <test>`, so that the map is in the tests themselves: `tests/server.rs`
for the server's, `tests/client.rs` and `tests/content.rs` for the client's
and the content's. The reasons a test is not ported are few, and each is a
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
  a `Transfer-Encoding` list taken as chunks (refused here).
- `src/client/rawheaders.rs` -- 8: 4 ported; not: the removal and
  re-adding of fields (2: a request is built by adding fields only), a
  redirect's, a `Host` from a URI.
- `src/client/test/state_prepare.rs` -- 2: both ported.
- `src/client/test/state_send_request.rs` -- 11: 6 ported; not: a write
  into a fixed slice, the absolute form and `Host` made from a URI (4).
- `src/client/test/state_send_body.rs` -- 4: 3 ported; not:
  `force_send_body`.
- `src/client/test/state_await_100.rs` -- 10: all ported.
- `src/client/test/state_recv_response.rs` -- 17: 14 ported; not: a
  partial head taken for a redirect (2), equal lengths merged (refused
  here).
- `src/client/test/state_recv_body.rs` -- 5: 4 ported; not:
  `stop_on_chunk_boundary` (every reading stops at a chunk's end anyway).
- `src/client/test/state_redirect.rs` -- 18: none ported: redirects.
- `src/client/test/state_cleanup.rs` -- 17: 12 ported; not: redirects (2),
  HTTP/1.0 (3).
- `src/client/test/scenario.rs`, `src/client/test/mod.rs` -- no tests: the
  harness, whose place `tests/client.rs`'s helpers take.
- `src/error.rs` -- 23: 14 ported; not: a version chosen and HTTP/1.0 (2),
  `Authorization` made from a URI (1), a fixed slice's overflow, a write
  after the end, redirects' `Location` (2), `consume_direct_write`, the
  conversion of `httparse`'s errors.
- `src/body.rs` -- 7: 5 ported; not: an output slice's arithmetic, a
  `Transfer-Encoding` list taken as chunks (refused here).
- `src/chunk.rs` -- 5: all ported.
- `src/parser.rs` -- 8: 5 ported, on the one head reader; not: a head read
  in part (3: a head is read only whole).
- `src/ext.rs` -- 5: all ported.
- `src/util.rs` -- 5: none ported: `ArrayVec`, not taken.
- `src/close_reason.rs`, `src/lib.rs` -- no tests.

### Beyond upstream

These have no upstream counterpart:

- `tests/llhttp.rs`: llhttp v9.5.0's cases of HTTP/1.1 messages (commit
  51a7cb1fbc, MIT, Copyright (c) 2018 Fedor Indutny), kept in
  `tests/fixtures/llhttp/` with its `LICENSE` and `SHA256SUMS`.
- `tests/recorded.rs`: the answers httparse 1.10.1 (MIT OR Apache-2.0)
  gave over a seeded corpus of atomos's own, recorded in
  `tests/fixtures/recorded/` by the recipe in `make-fixtures.rs` beside
  them; httparse is no dependency of the crate.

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
- own -> `src/request.rs`
- own -> `src/response.rs`
