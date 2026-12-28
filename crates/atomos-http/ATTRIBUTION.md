# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| h2 | crates.io | 0.4.21 | 0.4.21 | MIT |
| ureq-proto | crates.io | 0.7.2 | 0.7.2 | MIT OR Apache-2.0 |

This crate's messages -- a client's and a server's state machines, a
content's framing and its chunked coding -- are adopted code:
**ureq-proto** 0.7.2 (repository <https://github.com/algesten/ureq-proto>,
crates.io's `ureq-proto-0.7.2.crate`, SHA-256
`cab9375d563e483ef4fa1268fbd7c0fefc0e39598920872e1e7eff4f05210b57`), taken
in, restructured and held to atomos's rules, as decision 0395 records on
the owner's decision D-20261226-1648. Its heads are not: they are read and
written by the crate's own reader (decision 0336), and ureq-proto's reader,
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
- own -> `src/parameter.rs` -- written from RFC 9110 sections 5.6.4, 5.6.6 and 11; ureq-proto reads no parameter or challenge
- own -> `src/request.rs`
- own -> `src/response.rs`

# HTTP/2, from h2

The crate's HTTP/2, its module `http2` -- its frames, its field compression
(HPACK) and its streams' state machine with the counters that bound a
flood -- is adopted code too: **h2** 0.4.21 (repository
<https://github.com/hyperium/h2>, crates.io's `h2-0.4.21.crate`, SHA-256
`b634322c4924093fe6a6e05ecbe5717cd3c6014934455f4ae8e5cf14ba3264a8`),
taken in, made a connection without any input or output, one owner and no
lock, and held to atomos's rules, as decision 0436 records on the owner's
grant of 2026-12-26 (hc-3) and his decision D-20261226-1648. Every change
of h2's after 0.4.21 up to 2026-12-28 was read (8d9fbb8, 025dae2, 8cdf34a,
242a0fb, 8a62a7d, 0ef48bf, 39a3c7c); the one that bounds a client's
buffered interim responses (0ef48bf) is held here by `Limits::interim`.
h2 is named here as the origin only; the code is atomos's own, held to
atomos's whole standard, and compatible with nothing upstream. Upstream is
watched as ureq-proto is (`cargo xtask adopted`, `upstream-watch`).

## Licence of h2

h2 is licensed MIT. atomos takes it under the **Apache License, Version
2.0**, atomos's own licence; the MIT notice travels with the crate, word for
word from `LICENSE` in that release:

    Copyright (c) 2017 h2 authors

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

Its authors, as its manifest names them: Carl Lerche and Sean McArthur.
atomos's changes are licensed Apache-2.0. Every adopted source file says in
its header which part of h2 it follows and what is atomos's own.

## What was left out of h2, and why

- **The asynchronous connection**: `Arc<Mutex<Inner>>`, the stored wakers,
  the handles (`SendRequest`, `SendStream`, `RecvStream`, `ResponseFuture`,
  `Connection` as a future), `tokio`, `tokio-util`'s `FramedRead` and
  `FramedWrite`, `futures-core`, `atomic-waker`: one owner drives one
  machine by `receive`, `event` and `transmit`, and commands by stream.
- **The `bytes`, `http`, `indexmap`, `slab`, `fnv` and `tracing` crates**:
  the standard library's buffers and maps, the crate's own `Request`,
  `Response`, `Fields` and `Authority`, no log.
- **Buffered sending** (`proto/streams/buffer.rs`, `prioritize.rs`'s
  queues and capacity assignment): `send` writes into the frames not yet
  transmitted what the windows and `Limits::output` allow and says how
  much; no queue holds the rest, which stays the caller's.
- **The priority tree** (`frame/priority.rs`'s dependency applied,
  `prioritize.rs`'s scheduling): RFC 9113 section 5.3 deprecated it;
  PRIORITY frames are read, checked and ignored.
- **Server push** (`PUSH_PROMISE` sent or received, `SETTINGS_ENABLE_PUSH`
  1, `client::PushPromises`, `server::SendPushedResponse`): refused, a
  connection error where a server sends one.
- **The extended CONNECT protocol** (RFC 8441, `ext.rs`'s `Protocol`,
  `SETTINGS_ENABLE_CONNECT_PROTOCOL`): not offered.
- **A reset stream's queue by a clock** (`reset_stream_duration`): the
  streams reset by this endpoint are remembered by count, the oldest let go,
  as h2 0.4.21 does past its maximum.
- **h2's defaults** (no limit of streams, a field list of 16 MiB): every
  limit is the caller's `Limits`, conservative by default (API-1118).
- **GOAWAY's debug data sent**: GOAWAY carries the code alone. A peer's
  debug data is handed to the caller in `Event::GoAway`, for its
  diagnostics.
- **`from_utf8_unchecked`**, h2's one `unsafe` line (`hpack/header.rs`):
  the crate forbids `unsafe`.

Within `hpack/`, which is followed whole: `header.rs`'s typed `Header`,
`Name` and `BytesStr` with h2's one `from_utf8_unchecked` (names and
values are bytes here, judged by the layer above); the decoder's
refusals of UTF-8, a status and a pseudo-field (the layer above's), and
`InvalidRepresentation` and `InvalidIntegerPrefix`, which no input can
reach; `NeedMore` and a block decoded in parts (a block is decoded
whole); fields without a name; the encoder's scratch buffers (it writes
into the caller's); the `ControlFlow` stop; the tracing spans. Added: a
block after a lowered table size must begin with the size update the
lowering owes (RFC 7541 section 4.2; nghttp2 refuses it the same way, h2
does not), and a sensitive field is never looked up in the dynamic
table.

## Upstream's tests of h2

Every test of h2 0.4.21 is ported to atomos's harness or named here with
why it does not apply. Each atomos test that ports one says so on a line
above it, `// Ports h2 0.4.21: <file> <test>`, so that the map is in the
tests themselves: `tests/http2/` (its modules `exchanges`, `streams`,
`flow`, `connection` and `advisories`) for the repository's suite, the
unit tests of `src/http2/` for those of `src/`. The suite of h2's
repository, `tests/h2-tests/tests/` with its harness `h2-support`, runs on
Tokio against a mock peer; it is rewritten against the connection
without input or output, frames written by hand in and frames read out.
The reasons a test is not ported are few, each a part not taken above:
the asynchronous handles and their wakers; buffered sending and its
capacity reservation; server push; the extended CONNECT protocol; a
builder's option of h2's that is a `Limits` field here or nothing; Tokio's
input and output errors; and tests h2 leaves empty or commented out.
Where h2 and atomos answer differently, the test asserts atomos's answer
and says h2's beside it, with why.

Of the repository's suite, 171 of 256 are ported:

- `client_request.rs` -- 47: 40 ported (`request_stream_id_overflows` as
  a unit test of `src/http2/connection.rs`, its first identifier set
  where h2's builder sets it); not: the extended CONNECT protocol (4), a
  handle moved to another task, a pending-open queue's handle dropped,
  an empty ignored test.
- `codec_read.rs` -- 15: 10 ported; not: server push, empty ignored tests
  (4).
- `codec_write.rs` -- 4: 3 ported; not: a zero-length write of Tokio's.
- `flow_control.rs` -- 53: 26 ported; not: buffered sending and capacity
  reservation (19), `set_target_window_size` at run time (2), wakers (2),
  empty ignored tests (4).
- `go_away.rs` -- 9: 4 ported; not: Tokio's input and output errors (5).
- `hammer.rs` -- 1: none ported: 5,000 TCP connections on threads.
- `informational_responses.rs` -- 10: 9 ported; not: a byte budget over
  interim responses (their number is bounded, `Limits::interim`).
- `ping_pong.rs` -- 5: 3 ported; not: a PING of the user's (no command
  sends one), the `PingPong` handle.
- `prioritization.rs` -- 7: 5 ported; not: a timing variant of a ported
  test, a pending-open queue.
- `push_promise.rs` -- 13: 1 ported (push refused); not: server push (11),
  an empty ignored test.
- `server.rs` -- 47: 35 ported; not: server push (6), the extended
  CONNECT protocol (3), `poll_reset` on a used handle, `http::Extensions`,
  an empty ignored test.
- `stream_states.rs` -- 40: 32 ported; not: buffered sending (3), server
  push (2), a reset stream's expiry by a clock, a test commented out, and
  a server's HEADERS on a client's idle stream, which h2 resets and atomos
  ends the connection for (RFC 9113 section 5.1.1).
- `trailers.rs` -- 5: 3 ported; not: a waker, an empty ignored test.

Of `src/`, outside `hpack/`:

- `frame/data.rs` -- 4: all ported.
- `frame/headers.rs` -- 6: 3 ported by the requests' tests (CONNECT's,
  OPTIONS's and every other's pseudo-fields); not: a block decoded in
  parts, the extended CONNECT protocol, `http`'s header map's capacity.
- `frame/mod.rs` -- 1: ported by the frames' readers' tests.
- `error.rs` -- 1: not: a conversion of h2's error types.
- `codec/framed_read.rs` -- 1: not: `http`'s header map's reservation.
- `proto/connection.rs` -- 3: 2 ported; not: a budget configured by a
  builder.
- `proto/streams/counts.rs` -- 8: 7 ported; not: a budget resized with
  charges outstanding (the budget is the connection's window's, fixed).
- `proto/streams/flow_control.rs` -- 1: ported.
- `proto/streams/recv.rs` -- 1: not: the receive buffer, which is not
  taken.
- `proto/streams/state.rs` -- 3: all ported.

Of `hpack/`: `decoder.rs` -- 5: 4 ported; not: `test_peek_u8`, a helper
not taken. `encoder.rs` -- 20: all ported, the two sensitive fields' by
name. `huffman/` -- 12: all ported, h2's seeded loops as property tests.
`test/fixture.rs` -- 382, a story each, of twelve implementations: all
ported, one test an implementation, every story carried (below).
`test/fuzz.rs` -- 2: one ported as a property test; `hpack_fuzz_seeded`
is commented out upstream. `header.rs` and `table.rs` have no tests.
RFC 7541 Appendix C's examples are atomos's own tests besides.

## HPACK's test stories

`tests/fixtures/hpack/` holds every story h2's `test/fixture.rs` tests of
**hpack-test-case** (<https://github.com/http2jp/hpack-test-case>, as h2
carries them at commit `d1a9b403a6fc180c47e720274ad8f819d5187716`, its
`fixtures/hpack/`), all twelve implementations: stories 00 to 31 of
`go-hpack`, `haskell-http2-linear`, `haskell-http2-linear-huffman`,
`haskell-http2-naive`, `haskell-http2-naive-huffman`,
`haskell-http2-static`, `haskell-http2-static-huffman`, `nghttp2`,
`node-http2-hpack` and `python-hpack`, and 00 to 30 of
`nghttp2-16384-4096` and `nghttp2-change-table-size`, which have no story
31 -- 382 stories. `raw-data/`, the stories' unencoded header lists, h2
does not test, and it is not carried. Converted from JSON to lines, each
file's head saying how. A story's fields are the same in all twelve
implementations -- compared story by story and case by case before they
were folded, none differs -- so they stand once, in `stories.txt`; each
implementation's file holds only its own: each story's name and the
SHA-256 of its JSON file, each case's table size and wire. Twelve files
of fields and wire, 33,248,801 bytes, became these thirteen, 17,124,779
bytes. Licensed MIT; the notice, word for word from the repository's
`LICENSE`:

    Copyright (c) 2013 HTTP/2 Japan Community

    Permission is hereby granted, free of charge, to any person obtaining
    a copy of this software and associated documentation files (the
    "Software"), to deal in the Software without restriction, including
    without limitation the rights to use, copy, modify, merge, publish,
    distribute, sublicense, and/or sell copies of the Software, and to
    permit persons to whom the Software is furnished to do so, subject to
    the following conditions:

    The above copyright notice and this permission notice shall be
    included in all copies or substantial portions of the Software.

    THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
    EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
    MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
    NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE
    LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
    OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION
    WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

## Not taken

- `h2:src/ext.rs` -- the extended CONNECT protocol of RFC 8441, not offered
- `h2:src/fuzz_bridge.rs` -- a door into the asynchronous internals for h2's own fuzzing; the connection's input is its fuzzing door here

## Files

- `h2:src/lib.rs` -> `src/http2/mod.rs` -- the module's design, its errors' split
- `h2:src/client.rs` -> `src/http2/mod.rs` -- what a client may do, as `Client`'s commands and events
- `h2:src/server.rs` -> `src/http2/mod.rs` -- what a server may do, as `Server`'s commands and events
- `h2:src/share.rs` -> `src/http2/mod.rs` -- sending content within the windows and giving a window back, as `send`, `capacity` and `consume`
- `h2:src/error.rs` -> `src/http2/mod.rs` -- the errors, as `Violation`, `Ending` and `Unsendable`
- `h2:src/proto/mod.rs` -> `src/http2/mod.rs` -- the limits' defaults, as `Limits`
- `h2:src/frame/mod.rs` -> `src/http2/frame.rs` -- the frame types and the read of a frame's payload
- `h2:src/frame/head.rs` -> `src/http2/frame.rs` -- a frame's head, as `Head`
- `h2:src/frame/stream_id.rs` -> `src/http2/frame.rs` -- `StreamId`
- `h2:src/frame/reason.rs` -> `src/http2/frame.rs` -- `Reason` as `ErrorCode`
- `h2:src/frame/util.rs` -> `src/http2/frame.rs` -- padding removed, as `unpadded`
- `h2:src/frame/data.rs` -> `src/http2/frame.rs` -- DATA read and written
- `h2:src/frame/headers.rs` -> `src/http2/frame.rs` -- HEADERS' and CONTINUATION's fragments read and a block written in frames
- `h2:src/frame/priority.rs` -> `src/http2/frame.rs` -- PRIORITY read and checked
- `h2:src/frame/reset.rs` -> `src/http2/frame.rs` -- RST_STREAM read and written
- `h2:src/frame/settings.rs` -> `src/http2/frame.rs` -- SETTINGS read, checked and written
- `h2:src/frame/ping.rs` -> `src/http2/frame.rs` -- PING read and written
- `h2:src/frame/go_away.rs` -> `src/http2/frame.rs` -- GOAWAY read and written
- `h2:src/frame/window_update.rs` -> `src/http2/frame.rs` -- WINDOW_UPDATE read and written
- `h2:src/frame/headers.rs` -> `src/http2/fields.rs` -- the pseudo-fields and a field list's checks, as `read` and `Malformed`
- `h2:src/proto/peer.rs` -> `src/http2/fields.rs` -- what a side expects of a field block
- `h2:src/proto/streams/state.rs` -> `src/http2/stream.rs` -- a stream's states, as each half's `Half`
- `h2:src/proto/streams/flow_control.rs` -> `src/http2/stream.rs` -- a window, as `Window` and `Receiving`
- `h2:src/proto/streams/stream.rs` -> `src/http2/stream.rs` -- a stream's record, as `Stream`
- `h2:src/codec/mod.rs` -> `src/http2/connection.rs` -- the frames read from the receive buffer and written to the send buffer
- `h2:src/codec/framed_read.rs` -> `src/http2/connection.rs` -- a frame's size and a field block's CONTINUATION frames bounded
- `h2:src/codec/framed_write.rs` -> `src/http2/connection.rs` -- frames written whole
- `h2:src/codec/error.rs` -> `src/http2/connection.rs` -- a frame's refusals
- `h2:src/proto/connection.rs` -> `src/http2/connection.rs` -- the connection's phases and its end
- `h2:src/proto/error.rs` -> `src/http2/connection.rs` -- a stream's and a connection's errors told apart
- `h2:src/proto/go_away.rs` -> `src/http2/connection.rs` -- going away
- `h2:src/proto/ping_pong.rs` -> `src/http2/connection.rs` -- PING answered and counted
- `h2:src/proto/settings.rs` -> `src/http2/connection.rs` -- SETTINGS applied and acknowledged
- `h2:src/proto/streams/counts.rs` -> `src/http2/connection.rs` -- the streams counted against the limits
- `h2:src/proto/streams/recv.rs` -> `src/http2/connection.rs` -- what is received on a stream, its windows and its floods
- `h2:src/proto/streams/send.rs` -> `src/http2/connection.rs` -- what is sent on a stream
- `h2:src/proto/streams/streams.rs` -> `src/http2/connection.rs` -- the streams kept and the reset ones remembered
- `h2:src/proto/streams/store.rs` -> `src/http2/connection.rs` -- the streams by number, in a map
- `h2:src/proto/streams/prioritize.rs` -> `src/http2/connection.rs` -- the connection's send window shared by the streams
- `h2:src/proto/streams/mod.rs` -> `src/http2/connection.rs` -- the streams' configuration, as `Limits`
- `h2:src/hpack/mod.rs` -> `src/http2/hpack/mod.rs` -- the module's parts
- `h2:src/hpack/header.rs` -> `src/http2/hpack/mod.rs` -- a field's size in the dynamic table
- `h2:src/hpack/header.rs` -> `src/http2/hpack/table.rs` -- the fields never indexed by value (`skip_value_index`)
- `h2:src/hpack/decoder.rs` -> `src/http2/hpack/mod.rs` -- `DecoderError` as `Undecodable`
- `h2:src/hpack/decoder.rs` -> `src/http2/hpack/static_table.rs` -- the static table, generated from RFC 7541 Appendix A by `tests/hpack_tables.rs`
- `h2:src/hpack/decoder.rs` -> `src/http2/hpack/decoder.rs` -- the decoder, its integers, strings and dynamic table
- `h2:src/hpack/encoder.rs` -> `src/http2/hpack/encoder.rs` -- the encoder and its size updates
- `h2:src/hpack/table.rs` -> `src/http2/hpack/table.rs` -- the encoder's table and its Robin Hood index
- `h2:src/hpack/huffman/mod.rs` -> `src/http2/hpack/huffman/mod.rs` -- the Huffman code's entry points
- `h2:src/hpack/huffman/decode.rs` -> `src/http2/hpack/huffman/decode.rs` -- the decoder, twelve bits a look
- `h2:src/hpack/huffman/decode.rs` -> `src/http2/hpack/huffman/table.rs` -- the fast table, carried as data
- `h2:src/hpack/huffman/encode.rs` -> `src/http2/hpack/huffman/encode.rs` -- the encoder
- `h2:src/hpack/huffman/table.rs` -> `src/http2/hpack/huffman/table.rs` -- generated from RFC 7541 Appendix B by `tests/hpack_tables.rs`
- `h2:src/hpack/test/mod.rs` -> `src/http2/hpack/tests.rs` -- the tests' module
- `h2:src/hpack/test/fixture.rs` -> `src/http2/hpack/tests.rs` -- hpack-test-case's stories
- `h2:src/hpack/test/fuzz.rs` -> `src/http2/hpack/tests.rs` -- random field lists encoded and decoded; RFC 7541 Appendix C's examples beside them are atomos's own
- own -> `src/http2/hpack/harness.rs` -- the fuzz target's way in
