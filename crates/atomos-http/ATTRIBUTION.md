# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| h2 | crates.io | 0.4.21 | 0.4.21 | MIT |
| ureq-proto | crates.io | 0.7.2 | 0.7.3 | MIT OR Apache-2.0 |

This crate's messages -- a client's and a server's state machines, a
content's framing and its chunked coding -- are adopted code:
**ureq-proto** 0.7.2 (repository <https://github.com/algesten/ureq-proto>,
crates.io's `ureq-proto-0.7.2.crate`, SHA-256
`cab9375d563e483ef4fa1268fbd7c0fefc0e39598920872e1e7eff4f05210b57`), taken
in, restructured and held to atomos's rules, as decision 0395 records on
the owner's decision D-20261226-1648 (roadmap M4.225). It follows
**0.7.3** (crates.io's `ureq-proto-0.7.3.crate` of 2026-12-26, SHA-256
`c52bf72dd94070b2931265ffa590a5a6db92a6878e1795ce0c5591196edb0704`), whose
every change is read below, and the one commit on upstream's main after
it, 4c4ba58 (2026-12-27). Its heads are not adopted: they are read and
written by the crate's own reader (decision 0336), and
ureq-proto's reader, `httparse`, is the tests' reference only. ureq-proto
is named here as the origin only; the code is atomos's own, held to
atomos's whole standard, and compatible with nothing upstream. Upstream is
watched: the CI driver (`cargo xtask __adopted`) fails the `deps` stage where
an advisory names the version followed (the manifest's `follows`), and the
upstream watch (`upstream-watch`) makes a newer ureq-proto release a work
item (decision 0125 §6).

The crate's HTTP/2, its module `http2` -- its frames, its field compression
(HPACK) and its streams' state machine with the counters that bound a
flood -- is adopted code too: **h2** 0.4.21 (repository
<https://github.com/hyperium/h2>, crates.io's `h2-0.4.21.crate`, SHA-256
`b634322c4924093fe6a6e05ecbe5717cd3c6014934455f4ae8e5cf14ba3264a8`),
taken in, made a connection without any input or output, one owner and no
lock, and held to atomos's rules, as decision 0436 records on the owner's
grant of 2026-12-26 (hc-3) and his decision D-20261226-1648. Every change
of h2's after 0.4.21 up to 2026-12-31 was read whole (8d9fbb8, 025dae2,
8cdf34a, 242a0fb, 8a62a7d, 0ef48bf, 39a3c7c, in no release yet); the five
that change a file followed are each a line of `## Changes taken`, taken
or declined with its reason, and the two others change an example and
the repository's CI alone. h2 is named here as the origin only; the code
is atomos's own, held to atomos's whole standard, and compatible with
nothing upstream. Upstream is watched as ureq-proto is (`cargo xtask
__adopted`, `upstream-watch`).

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

### h2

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
the first paragraph of its documentation which files of h2 it follows and
what is atomos's own.

### HPACK's test stories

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

### What ureq-proto 0.7.3 changed, and what atomos does with it

Each change of 0.7.3 to the files followed (`ci/adopted/ureq-proto.sha256`
keeps them at 0.7.3), by upstream's commit or issue, and the one after it:

- **A chunk's size line read strictly** (074f1a9, ureq-proto issue 72): a
  line feed alone, a carriage return without one, a `+` and white space
  around the size refused -- on upstream's server; its client still reads
  white space around the size, for servers that pad. The server's side
  held already; **the client's padding departs, by decision 0395 point 4**
  (one decoder for both machines, the grammar of RFC 9112 section 7.1
  alone): a padded size is refused (`Malformed::ChunkLine`), and
  upstream's padded case is ported as its inverse in `tests/content.rs`;
  upstream's hidden request is
  `a_chunk_s_line_ended_by_a_line_feed_alone_hides_no_request` in
  `tests/advisories.rs`.
- **A response framed by its last coding** (49f19fb, ureq-proto issue 76):
  `gzip, chunked` in chunks, any other list to the close, a length beside
  it passed over. **Departs, by decision 0395 point 3**: a
  `Transfer-Encoding` other than one field of `chunked` alone is refused,
  and so is one beside a length; the precedence table is ported as its
  inverse.
- **Interim answers** (83d6cdc, ureq-proto issue 77): every `1xx` but
  `101` passed over, the client waiting on -- held -- and an interim
  answer's framing fields passed over unread. **Departs, by decision 0395
  point 3**: a `1xx`'s framing fields frame nothing and must still read
  (RFC 9112 section 6.3 rule 1); upstream's case is ported as its inverse.
- **A `101` while waiting for `100 Continue`** (`client/await100.rs`):
  upstream hands it back as a switch. **atomos refuses it**
  (`client::Failed::Uncontinued`): RFC 9110 section 7.8 has a server that
  switches after `Expect: 100-continue` send the `100` first, whether the
  client waited for it or not.
- **A content its method passes over** (4757342, ureq-proto issue 71):
  upstream's server reads no `Content-Length` of a `HEAD` or a `CONNECT`
  and since 0.7.3 closes the connection after them. Not taken, as at
  0.7.2: a `HEAD`'s content is framed like any (decision 0395 point 3) and
  a `CONNECT` with content refused (point 5); upstream's three cases are
  ported with atomos's reading.
- **A token beside bytes past ASCII** (db3dae1, ureq-proto issue 78): an
  element of `Connection` that was no UTF-8 hid `close`. Held by
  construction: `Fields::lists` cuts bytes at their commas and compares
  bytes (`src/lib.rs`'s test of a listed element holds upstream's value).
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
  (`## Upstream tests`).
- **A chunked content ended when the output was full** (4c4ba58,
  ureq-proto issue 82, on main after 0.7.3): upstream's encoder, writing
  into a caller's slice, wrote the last chunk while data still came.
  Excluded by construction: `Encoder::write` appends to a growing `Vec`
  and writes nothing for no data; its client's and server's tests are
  carried as one property,
  `any_content_written_by_its_framing_reads_back_the_same_in_any_splits`
  in `tests/content.rs`.

### What was left out of h2, and why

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
- **The `431` a server writes itself** (h2's answer to a request past its
  field list): such a request, as a malformed one, is handed to the caller
  before any frame is written and answered with the caller's problem
  (API-500), the stream reset after it only where the request had not
  ended.
- **`Reason`'s constants of the codes this machine never sends**
  (`SETTINGS_TIMEOUT`, `INADEQUATE_SECURITY`, `HTTP_1_1_REQUIRED`): a
  received code is kept by its number and named by `ErrorCode::word`.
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

## Changes taken

- `ureq-proto` pull request 44, commit `8da19ce134cc` -> `tests/advisories.rs` -- a field name of 65,536 bytes or more in a response's head made 0.6's `src/parser.rs` abort on `http`'s limit; upstream returns an error since 0.7.0. The crate takes no code of it, since its own head reader (decision 0336) bounds every line before it holds one; `tests/advisories.rs` holds the class
- `ureq-proto` issue 72, commit `074f1a9` -> `tests/content.rs`, `tests/advisories.rs` -- a chunk's size line read strictly (0.7.3); the crate takes no code of it: its one decoder already read RFC 9112 section 7.1's grammar alone, and refuses the padding upstream's client still reads (decision 0395 point 4); its cases are ported, the padded ones as their inverse, and upstream's hidden request is held in `tests/advisories.rs`
- `ureq-proto` issue 78, commit `db3dae1` -> `src/lib.rs` -- an element of a list beside bytes past ASCII hid `close` (0.7.3); the crate takes no code of it, since `Fields::lists` compares bytes, and its test of a listed element holds upstream's value
- `ureq-proto` issue 82, commit `4c4ba58` -> `tests/content.rs` -- a chunked content ended while data still came when the output was full (on main after 0.7.3); excluded by construction, the encoder appending to a growing `Vec`; its client's and its server's tests are carried as one property
- `h2` pull request 1016, commit `8d9fbb8` -> `tests/http2/streams.rs` -- "ignore small data frames from the budget when reset", after the version followed: h2 0.4.21 charged its budget of small DATA frames for frames it discarded on a stream it had reset. The crate takes no code of it, since it never charged them: such a frame is passed over before the budget is asked, its window given back at once and nothing of it held (`src/http2/connection.rs`'s `data_unheld`), an empty one counted among the frames that carry nothing; where h2 still credits the budget for a discarded frame of 256 bytes or more, the crate credits it nothing, a frame passed over neither costing nor earning; `tests/http2/streams.rs` holds the class with its breaker
- `h2` pull request 1020, commit `025dae2` -> `tests/http2/connection.rs` -- "preserve header size and validation size across CONTINUATION frames", after the version followed: h2 0.4.21 decoded a field block fragment by fragment and counted its size again from the fields it kept, so a discarded field counted for nothing, and a malformed one was forgotten where its fragment ended inside a later field. The crate takes no code of it, since a block is decoded once, whole, after its last CONTINUATION frame, every field counted as it is decoded, kept or not (`src/http2/fields.rs`'s `read`); `tests/http2/connection.rs` holds the class, cut between fields and inside them, with its breakers
- `h2` pull request 1019, commit `8cdf34a` -> `src/http2/fields.rs` -- "never reserve a header block below an empty map's first allocation", after the version followed: declined, since it mends the reservation of `http`'s `HeaderMap` from h2's hint of earlier blocks' fields, and the crate keeps neither: a block's fields share one allocation made at its exact size once the block is read
- `h2` pull request 1037, commit `8a62a7d` -> `tests/http2/connection.rs` -- "properly discard queued PUSH_PROMISES removed by GOAWAY", after the version followed: declined, since server push is not offered (`## What atomos changed`), so no promise is ever written or queued for a GOAWAY to discard, and no frame waits in a queue to be scheduled: each is written whole as it arises; the test of a client's GOAWAY before the server's answer says so
- `h2` pull request 1038, commit `0ef48bf` -> `src/http2/mod.rs`, `src/http2/connection.rs`, `tests/http2/exchanges.rs` -- "limit buffered 1xx responses per stream by count and decoded byte size", after the version followed: taken in part. Its count: interim responses past `Limits::interim` reset the stream with `ENHANCE_YOUR_CALM` as there, counted over the stream's life rather than while queued (decision 0436 point 4), so a server that sends more than the limit on one stream has it reset however promptly the caller takes them; one that ends its stream stays malformed, `PROTOCOL_ERROR` (RFC 9113 section 8.1). Its byte budget is not taken, since the machine queues no interim response: it reads no frame while an event waits, so it holds one at a time, each bounded by `Limits::field_list`
- `h2` issue 246 -> `tests/http2/streams.rs` -- a RST_STREAM a peer sent on a stream both sides had ended made h2 panic, mended upstream before 0.4.21; the crate takes no code of it, and `tests/http2/streams.rs` holds the case: the reset passed over, no GOAWAY

## Upstream tests

Every `#[test]` of ureq-proto 0.7.3 -- 325 in 27 files: 0.7.2's 298, one
of them renamed, and 27 that 0.7.3 adds -- is ported to atomos's harness
or named here with why it does not apply: 194 ported, 131 not, 8 of these
ported in atomos-http-agent's `src/client.rs`, the one client's policy of
redirects. Each atomos test that ports one says so on a line above it too,
`// Ports ureq-proto 0.7.2: <file> <test>` or `// Ports ureq-proto 0.7.3:
<file> <test>`: `tests/server.rs` for the server's, `tests/client.rs` and
`tests/content.rs` for the client's and the content's, `tests/advisories.rs`
for a smuggling case. A test that asserts what decision 0395 refuses is
ported as its inverse: the same input, refused, the reason named. The reasons a test is not ported are few, and each is a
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
- `ureq-proto:src/body.rs` `response_transfer_encoding_overrides_content_length` -> `tests/client.rs` `an_answer_framed_by_a_list_of_codings_is_refused_whatever_its_last_coding` -- ported together with 1 more upstream test, as its inverse: every row of its table refused (decision 0395 point 3), as the `// Ports` line above it lists
- `ureq-proto:src/chunk.rs` `test_dechunk_size` -> `tests/content.rs` `a_chunk_s_line_is_taken_only_once_it_has_ended` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/chunk.rs` `test_dechunk_size_meta` -> `tests/content.rs` `a_chunk_s_line_is_taken_only_once_it_has_ended` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/chunk.rs` `test_dechunk_size_not_meta` -> `tests/content.rs` `a_chunk_s_line_is_taken_only_once_it_has_ended` -- ported together with 2 more upstream tests, as the `// Ports` line above it lists
- `ureq-proto:src/chunk.rs` `test_dechunk_data` -> `tests/content.rs` `a_chunk_s_data_and_its_end_are_read_as_they_come_one_chunk_at_a_time` -- ported together with 1 more upstream test, as the `// Ports` line above it lists
- `ureq-proto:src/chunk.rs` `test_dechunk_one_chunk_at_a_time` -> `tests/content.rs` `a_chunk_s_data_and_its_end_are_read_as_they_come_one_chunk_at_a_time` -- ported together with 1 more upstream test, as the `// Ports` line above it lists
- `ureq-proto:src/chunk.rs` `test_dechunk_size_malformed` -> `tests/content.rs` `a_chunk_s_line_without_a_size_of_digits_at_its_start_is_refused` -- ported alone
- `ureq-proto:src/chunk.rs` `test_dechunk_size_padding` -> `tests/content.rs` `a_chunk_s_size_is_read_from_its_line_s_start_and_white_space_only_before_a_semicolon` -- ported alone: its strict rows as they are, its lenient rows as their inverse (decision 0395 point 4)
- `ureq-proto:src/chunk.rs` `test_dechunk_size_hidden_request` -> `tests/advisories.rs` `a_chunk_s_line_ended_by_a_line_feed_alone_hides_no_request` -- ported alone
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
- `ureq-proto:src/client/amended.rs` `already_encoded_location_is_borrowed` -- not ported: tests a `Location` joined like curl's; atomos-uri resolves a reference by RFC 3986 section 5.2 and refuses one outside its grammar, for atomos-http-agent (decision 0405)
- `ureq-proto:src/client/amended.rs` `join_bare_dot_segments_and_empty_base_path` -- not ported: tests a `Location` joined like curl's; atomos-uri resolves a reference by RFC 3986 section 5.2 and refuses one outside its grammar, for atomos-http-agent (decision 0405)
- `ureq-proto:src/client/amended.rs` `join_dot_segments_with_authority` -- not ported: tests a `Location` joined like curl's; atomos-uri resolves a reference by RFC 3986 section 5.2 and refuses one outside its grammar, for atomos-http-agent (decision 0405)
- `ureq-proto:src/client/amended.rs` `join_encodes_location` -- not ported: tests a `Location` joined like curl's; atomos-uri resolves a reference by RFC 3986 section 5.2 and refuses one outside its grammar, for atomos-http-agent (decision 0405)
- `ureq-proto:src/client/amended.rs` `join_parent_at_root` -- not ported: tests a `Location` joined like curl's; atomos-uri resolves a reference by RFC 3986 section 5.2 and refuses one outside its grammar, for atomos-http-agent (decision 0405)
- `ureq-proto:src/client/amended.rs` `join_query_empty_and_fragments` -- not ported: tests a `Location` joined like curl's; atomos-uri resolves a reference by RFC 3986 section 5.2 and refuses one outside its grammar, for atomos-http-agent (decision 0405)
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
- `ureq-proto:src/client/test/state_await_100.rs` `switching_protocols_101_stops_body_send` -> `tests/client.rs` `a_switch_is_taken_for_an_offer_alone_and_only_after_the_continue_it_expected` -- ported alone: a `101` before the `100` the request expected is refused (RFC 9110 section 7.8), where 0.7.3 takes it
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
- `ureq-proto:src/client/test/state_cleanup.rs` `forced_head_body_with_non_final_chunked_requires_close` -> `tests/client.rs` `an_answer_framed_by_a_list_of_codings_is_refused_whatever_its_last_coding` -- ported together with 1 more upstream test, as its inverse: a `HEAD`'s answer framed `chunked, gzip` refused, as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_cleanup.rs` `http10_transfer_encoding_prevents_keep_alive_even_for_head` -> `tests/client.rs` `an_answer_in_http_1_0_fails_the_exchange_however_it_frames_itself` -- ported together with 1 more upstream test, as a refusal by the version (decision 0395 point 2), as the `// Ports` line above it lists
- `ureq-proto:src/client/test/state_cleanup.rs` `http10_transfer_encoding_prevents_keep_alive_on_interim_responses` -> `tests/client.rs` `an_answer_in_http_1_0_fails_the_exchange_however_it_frames_itself` -- ported together with 1 more upstream test, as a refusal by the version (decision 0395 point 2), as the `// Ports` line above it lists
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
- `ureq-proto:src/client/test/state_recv_response.rs` `empty_location_waits_for_complete_response` -> `tests/client.rs` `a_redirect_s_head_not_yet_ended_is_waited_for_whatever_its_location` -- ported alone
- `ureq-proto:src/client/test/state_recv_response.rs` `interim_response_ignores_body_framing` -> `tests/client.rs` `an_interim_answer_whose_length_is_no_number_fails_the_exchange` -- ported alone, as its inverse: a `1xx`'s framing fields must still read (RFC 9112 section 6.3 rule 1)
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
- `ureq-proto:src/client/test/state_redirect.rs` `keep_auth_header_never` -- not ported: tests following a redirect, which atomos-http-agent's `src/agent.rs` does above the machine (decision 0405)
- `ureq-proto:src/client/test/state_redirect.rs` `keep_auth_header_same_host` -- not ported: tests following a redirect, which atomos-http-agent's `src/agent.rs` does above the machine (decision 0405)
- `ureq-proto:src/client/test/state_redirect.rs` `dont_keep_auth_header_different_host` -- not ported: tests following a redirect, which atomos-http-agent's `src/agent.rs` does above the machine (decision 0405)
- `ureq-proto:src/client/test/state_redirect.rs` `dont_keep_cookie_header` -- not ported: tests following a redirect, which atomos-http-agent's `src/agent.rs` does above the machine (decision 0405)
- `ureq-proto:src/client/test/state_redirect.rs` `dont_keep_content_length` -- not ported: tests following a redirect, which atomos-http-agent's `src/agent.rs` does above the machine (decision 0405)
- `ureq-proto:src/client/test/state_redirect.rs` `can_set_cookie_on_redirected_request` -- not ported: tests following a redirect, which atomos-http-agent's `src/agent.rs` does above the machine (decision 0405)
- `ureq-proto:src/client/test/state_redirect.rs` `redirect_methods_and_body_headers` -- not ported: the one client's policy above the machine holds it, ported in atomos-http-agent's `src/client.rs`, `a_redirect_that_makes_the_request_a_get_takes_none_of_the_content_s_fields`
- `ureq-proto:src/client/test/state_redirect.rs` `dont_keep_body_headers_when_method_changes` -- not ported: the one client's policy above the machine holds it, ported in atomos-http-agent's `src/client.rs`, `a_redirect_that_makes_the_request_a_get_takes_none_of_the_content_s_fields`
- `ureq-proto:src/client/test/state_redirect.rs` `dont_keep_partial_upload_range_or_trailer_on_see_other` -- not ported: the one client's policy above the machine holds it, ported in atomos-http-agent's `src/client.rs`, `a_redirect_that_makes_the_request_a_get_takes_none_of_the_content_s_fields`
- `ureq-proto:src/client/test/state_redirect.rs` `dont_keep_upload_digests_or_last_modified_on_see_other` -- not ported: the one client's policy above the machine holds it, ported in atomos-http-agent's `src/client.rs`, `a_redirect_that_makes_the_request_a_get_takes_none_of_the_content_s_fields`
- `ureq-proto:src/client/test/state_redirect.rs` `keep_content_type_when_method_is_retained` -- not ported: the one client's policy above the machine holds it, ported in atomos-http-agent's `src/client.rs`, `a_redirect_that_makes_the_request_a_get_takes_none_of_the_content_s_fields`
- `ureq-proto:src/client/test/state_redirect.rs` `empty_location_stops_redirect` -- not ported: the one client's policy above the machine holds it, ported in atomos-http-agent's `src/client.rs`, `an_answer_whose_location_is_empty_is_taken_as_it_came`
- `ureq-proto:src/client/test/state_redirect.rs` `keep_host_header_only_for_same_host` -- not ported: the one client's policy above the machine holds it, ported in atomos-http-agent's `src/client.rs`, `a_host_named_by_the_caller_follows_the_same_host_and_never_comes_back`
- `ureq-proto:src/client/test/state_redirect.rs` `returning_to_original_host_does_not_restore_host_override` -- not ported: the one client's policy above the machine holds it, ported in atomos-http-agent's `src/client.rs`, `a_host_named_by_the_caller_follows_the_same_host_and_never_comes_back`
- `ureq-proto:src/client/test/state_redirect.rs` `relative_url_query_fragment_and_dot_segments` -- not ported: tests a `Location` joined like curl's, as `client/amended.rs`'s; atomos-uri resolves it by RFC 3986 section 5.2 for atomos-http-agent (decision 0405)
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
- `ureq-proto:src/client/test/state_send_request.rs` `userinfo_is_percent_decoded` -- not ported: tests credentials taken from a URI's user information; a URI's user information is refused, never sent (`src/authority.rs`)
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
- `ureq-proto:src/server/test/state_cleanup.rs` `reuse_connection_after_forced_head_body` -> `tests/server.rs` `a_head_s_content_is_read_like_any_and_a_request_without_content_keeps_its_connection` -- ported together with 1 more upstream test, with atomos's reading: a `HEAD`'s content read like any, the connection kept, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_cleanup.rs` `reuse_connection_after_method_without_body` -> `tests/server.rs` `a_head_s_content_is_read_like_any_and_a_request_without_content_keeps_its_connection` -- ported together with 1 more upstream test, with atomos's reading, as the `// Ports` line above it lists
- `ureq-proto:src/server/test/state_cleanup.rs` `close_due_to_body_ignored_by_method` -> `tests/server.rs` `a_content_on_head_is_never_read_as_the_next_request_and_one_on_connect_is_refused` -- ported alone, with atomos's reading: the content never read as a request, and on `CONNECT` refused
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

### Upstream's tests of h2

Every test of h2 0.4.21, and every test the five commits after it in
`## Changes taken` add (seven: three of 0ef48bf's, one each of 8d9fbb8's,
025dae2's, 8cdf34a's and 8a62a7d's), is ported to atomos's harness or
named here with why it does not apply; each count below holds them, each
line saying which are a commit's. Each atomos test that ports one says so
on a line above it, `// Ports h2 0.4.21: <file> <test>`, or with the
commit's hash for a test of those commits (`// Ports h2 0ef48bf: <file>
<test>`), so that the map is in the tests themselves: `tests/http2/` (its
modules `exchanges`, `streams`, `flow`, `connection` and `advisories`) for
the repository's suite, the unit tests of `src/http2/` for those of
`src/`. The suite of h2's repository, `tests/h2-tests/tests/` with its
harness `h2-support`, runs on Tokio against a mock peer; it is rewritten
against the connection without input or output, frames written by hand in
and frames read out. The reasons a test is not ported are few, each a part
not taken above: the asynchronous handles and their wakers; buffered
sending and its capacity reservation; server push; the extended CONNECT
protocol; a builder's option of h2's that is a `Limits` field here or
nothing; Tokio's input and output errors; and tests h2 leaves empty or
commented out. Where h2 and atomos answer differently, the test asserts
atomos's answer and says h2's beside it, with why.

Of the repository's suite, 172 of 256 are ported:

- `h2:tests/h2-tests/tests/client_request.rs` -> `tests/http2/connection.rs`, `tests/http2/exchanges.rs`, `tests/http2/streams.rs`, `src/http2/connection.rs` -- 47: 40 ported (`request_stream_id_overflows` as a unit test of `src/http2/connection.rs`, its first identifier set where h2's builder sets it); not: the extended CONNECT protocol (4), a handle moved to another task, a pending-open queue's handle dropped, an empty ignored test
- `h2:tests/h2-tests/tests/codec_read.rs` -> `tests/http2/connection.rs` -- 15: 10 ported; not: server push, empty ignored tests (4)
- `h2:tests/h2-tests/tests/codec_write.rs` -> `tests/http2/connection.rs` -- 4: 3 ported; not: a zero-length write of Tokio's
- `h2:tests/h2-tests/tests/flow_control.rs` -> `tests/http2/advisories.rs`, `tests/http2/connection.rs`, `tests/http2/exchanges.rs`, `tests/http2/flow.rs` -- 53: 26 ported; not: buffered sending and capacity reservation (19), `set_target_window_size` at run time (2), wakers (2), empty ignored tests (4)
- `h2:tests/h2-tests/tests/go_away.rs` -> `tests/http2/connection.rs`, `tests/http2/streams.rs` -- 9: 4 ported; not: Tokio's input and output errors (5)
- `h2:tests/h2-tests/tests/hammer.rs` -- not ported: its 1 test, 5,000 TCP connections on threads
- `h2:tests/h2-tests/tests/informational_responses.rs` -> `tests/http2/exchanges.rs` -- 10: all ported, three of them 0ef48bf's, the byte budget's over interim responses asserting atomos's answer, none queued
- `h2:tests/h2-tests/tests/ping_pong.rs` -> `tests/http2/connection.rs` -- 5: 3 ported; not: a PING of the user's (no command sends one), the `PingPong` handle
- `h2:tests/h2-tests/tests/prioritization.rs` -> `tests/http2/exchanges.rs`, `tests/http2/flow.rs` -- 7: 5 ported; not: a timing variant of a ported test, a pending-open queue
- `h2:tests/h2-tests/tests/push_promise.rs` -> `tests/http2/connection.rs` -- 13: 1 ported (push refused); not: server push (11), an empty ignored test
- `h2:tests/h2-tests/tests/server.rs` -> `tests/http2/advisories.rs`, `tests/http2/connection.rs`, `tests/http2/exchanges.rs`, `tests/http2/flow.rs`, `tests/http2/streams.rs` -- 47: 35 ported; not: server push (6, one of them 8a62a7d's, its promise discarded at GOAWAY), the extended CONNECT protocol (3), `poll_reset` on a used handle, `http::Extensions`, an empty ignored test
- `h2:tests/h2-tests/tests/stream_states.rs` -> `tests/http2/advisories.rs`, `tests/http2/connection.rs`, `tests/http2/streams.rs` -- 40: 32 ported, one of them 8d9fbb8's; not: buffered sending (3), server push (2), a reset stream's expiry by a clock, a test commented out, and a server's HEADERS on a client's idle stream, which h2 resets and atomos ends the connection for (RFC 9113 section 5.1.1)
- `h2:tests/h2-tests/tests/trailers.rs` -> `tests/http2/exchanges.rs` -- 5: 3 ported; not: a waker, an empty ignored test

Of `src/`, outside `hpack/`:

- `h2:src/frame/data.rs` -> `src/http2/frame.rs` -- 4: all ported
- `h2:src/frame/headers.rs` -> `tests/http2/connection.rs`, `tests/http2/exchanges.rs` -- 7: 4 ported, by the requests' tests (CONNECT's, OPTIONS's and every other's pseudo-fields) and a block's size across its fragments as a connection's test, 025dae2's; not: a block decoded in parts, the extended CONNECT protocol, `http`'s header map's capacity
- `h2:src/frame/mod.rs` -> `src/http2/frame.rs` -- 1: ported by the frames' readers' tests
- `h2:src/error.rs` -- not ported: its 1 test, a conversion of h2's error types
- `h2:src/codec/framed_read.rs` -- not ported: its 2 tests, `http`'s header map's reservation, the second 8cdf34a's
- `h2:src/proto/connection.rs` -> `tests/http2/advisories.rs` -- 3: 2 ported; not: a budget configured by a builder
- `h2:src/proto/streams/counts.rs` -> `tests/http2/advisories.rs` -- 8: 7 ported; not: a budget resized with charges outstanding (the budget is the connection's window's, fixed)
- `h2:src/proto/streams/flow_control.rs` -> `src/http2/stream.rs` -- 1: ported
- `h2:src/proto/streams/recv.rs` -- not ported: its 1 test, of the receive buffer, which is not taken
- `h2:src/proto/streams/state.rs` -> `tests/http2/streams.rs` -- 3: all ported

Of `hpack/`, `header.rs` and `table.rs` have no tests; RFC 7541 Appendix
C's examples are atomos's own tests besides:

- `h2:src/hpack/decoder.rs` -> `src/http2/hpack/decoder.rs` -- 5: 4 ported; not: `test_peek_u8`, a helper not taken
- `h2:src/hpack/encoder.rs` -> `src/http2/hpack/encoder.rs` -- 20: all ported, the two sensitive fields' by name
- `h2:src/hpack/huffman/` -> `src/http2/hpack/huffman/decode.rs`, `src/http2/hpack/huffman/encode.rs`, `src/http2/hpack/huffman/mod.rs` -- 12: all ported, h2's seeded loops as property tests
- `h2:src/hpack/test/fixture.rs` -> `src/http2/hpack/tests.rs` -- 382, a story each, of twelve implementations: all ported, one test an implementation, every story carried (`## Licence`, HPACK's test stories)
- `h2:src/hpack/test/fuzz.rs` -> `src/http2/hpack/tests.rs` -- 2: one ported as a property test; `hpack_fuzz_seeded` is commented out upstream
- `h2` documentation examples: 41 -- none ported as a doc test: `src/client.rs`'s 21, `src/server.rs`'s 16 and `src/share.rs`'s 3 drive h2's asynchronous handles (`SendRequest`, `SendStream`, `Connection` as a future) on Tokio, which the module does not take, and `src/frame/mod.rs`'s one, marked `ignore`, shows a macro h2 does not export; the eight other fenced blocks of the files followed -- `src/lib.rs`'s manifest, `src/hpack/decoder.rs`'s five layouts and the diagrams of `src/proto/streams/flow_control.rs` and `src/proto/streams/state.rs` -- are text, no doc test; a connection's whole exchanges are held by `tests/http2/`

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

### Of h2

- `h2:src/frame/reason.rs` `Reason` -> `src/http2/frame.rs` `ErrorCode` -- RFC 9113 section 7 names them error codes
- `h2:src/frame/stream_id.rs` `StreamId::ZERO` -> `src/http2/frame.rs` `StreamId::CONNECTION`
- `h2:src/frame/stream_id.rs` `StreamId::is_zero` -> `src/http2/frame.rs` `StreamId::is_connection`
- `h2:src/frame/stream_id.rs` `StreamId::is_client_initiated` -> `src/http2/frame.rs` `StreamId::by_client`
- `h2:src/frame/stream_id.rs` `StreamId::next_id` -> `src/http2/frame.rs` `StreamId::next`
- `h2:src/frame/util.rs` `strip_padding` -> `src/http2/frame.rs` `unpadded`
- `h2:src/error.rs` `Error` -> `src/http2/mod.rs` `Violation` -- a peer's connection error, which this endpoint ends the connection for
- `h2:src/error.rs` `Error` -> `src/http2/mod.rs` `Ending` -- how a connection ended
- `h2:src/error.rs` `Error` -> `src/http2/mod.rs` `Unsendable` -- why a command cannot be carried out
- `h2:src/hpack/decoder.rs` `DecoderError` -> `src/http2/hpack/mod.rs` `Undecodable`
- `h2:src/proto/streams/state.rs` `State` -> `src/http2/stream.rs` `Half` -- one direction of a stream, each with its own state
- `h2:src/proto/streams/flow_control.rs` `FlowControl` -> `src/http2/stream.rs` `Receiving` -- the window a stream receives on; the sending side's is `Window`, h2's name

## Not taken

What of its upstreams' `src/` the crate did not take, a unit each, and why
(CONTRIBUTING §5d rule 47; the units are `ci/adopted/ureq-proto.units` and
`ci/adopted/h2.units`). Within the units of ureq-proto it follows, it did
not take `src/client/redirect.rs` and
`src/client/rawheaders.rs` (`## What atomos changed`), and the tests under
`src/client/test/` and `src/server/test/` are ported to `tests/`
(`## Upstream tests`), so none of these is a file the crate keeps.

- `ureq-proto:src/parser.rs` -- the reader of heads: decision 0336's reader (`src/grammar.rs`, `src/request.rs`, `src/response.rs`) is the one reader, and `httparse` takes a line feed alone
- `ureq-proto:src/util.rs` -- the writer into a caller's fixed slices, `ArrayVec`, the trace dump and the byte helpers: the machines write into a `Vec<u8>`, a field list is the crate's own `Fields`, the crate logs nothing, and the grammar of decision 0336 (`src/grammar.rs`) compares and finds lines
- `h2:src/ext.rs` -- the extended CONNECT protocol of RFC 8441, not offered
- `h2:src/fuzz_bridge.rs` -- a door into the asynchronous internals for h2's own fuzzing; the connection's input is its fuzzing door here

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
- `h2:src/lib.rs` -> `src/http2/mod.rs` -- the module's design and its errors' split, as one machine a connection with no handle, future or waker: one owner drives one machine by `receive`, `event` and `transmit`, and commands by stream (decision 0436)
- `h2:src/client.rs` -> `src/http2/mod.rs` -- what a client may do, as `Client`'s commands and events, its form written anew: no handle, no future, no waker, one owner (decision 0436)
- `h2:src/server.rs` -> `src/http2/mod.rs` -- what a server may do, as `Server`'s commands and events, its form written anew: no handle, no future, no waker, one owner (decision 0436)
- `h2:src/share.rs` -> `src/http2/mod.rs` -- sending content within the windows and giving a window back, as `send`, `capacity` and `consume`, with no buffered sending: `send` writes what the windows and `Limits::output` allow and says how much, and no queue holds the rest, which stays the caller's
- `h2:src/error.rs` -> `src/http2/mod.rs` -- the errors, as `Violation`, `Ending` and `Unsendable`, with no input or output error among them: the connection reads and writes no socket, its driver does
- `h2:src/proto/mod.rs` -> `src/http2/mod.rs` -- the limits' defaults, as `Limits`, each the caller's and conservative by default: h2's defaults, no limit of streams and a field list of 16 MiB, leave a server that sets nothing open to the floods of 2023 to 2026 (API-1118)
- `h2:src/frame/mod.rs` -> `src/http2/frame.rs` -- the frame types and the read of a frame's payload, each refusal named by the error code RFC 9113 gives it, and PUSH_PROMISE left out: a refusal is answered as the section defining its frame asks, and server push is refused (RFC 9113 section 8.4)
- `h2:src/frame/head.rs` -> `src/http2/frame.rs` -- a frame's head, as `Head`, read from its nine bytes and written into the caller's buffer: the standard library's buffers serve in place of the `bytes` crate
- `h2:src/frame/stream_id.rs` -> `src/http2/frame.rs` -- `StreamId`, the identifier after the last `None` in place of `StreamIdOverflow` and its methods named in whole words: an `Option` says what an error type of its own said, and atomos names by its rules (`## Names`)
- `h2:src/frame/reason.rs` -> `src/http2/frame.rs` -- `Reason` as `ErrorCode`: RFC 9113 section 7 names them error codes
- `h2:src/frame/util.rs` -> `src/http2/frame.rs` -- padding removed, as `unpadded`, a slice of the payload in place of a trimmed `Bytes`: the standard library's slices serve in place of the `bytes` crate
- `h2:src/frame/data.rs` -> `src/http2/frame.rs` -- DATA read, and written into the caller's buffer: the connection writes every frame into a buffer the driver sends
- `h2:src/frame/headers.rs` -> `src/http2/frame.rs` -- HEADERS' and CONTINUATION's fragments read, a priority in HEADERS read only to be judged, and a block written in frames into the caller's buffer: RFC 9113 section 5.3.2 deprecated the priority signal, and the connection writes every frame into a buffer the driver sends
- `h2:src/frame/priority.rs` -> `src/http2/frame.rs` -- PRIORITY read and checked, its dependency never applied: RFC 9113 section 5.3 deprecated the priority tree
- `h2:src/frame/reset.rs` -> `src/http2/frame.rs` -- RST_STREAM read, and written into the caller's buffer: the connection writes every frame into a buffer the driver sends
- `h2:src/frame/settings.rs` -> `src/http2/frame.rs` -- SETTINGS read, checked and written, the extended CONNECT's setting left out: RFC 8441's extended CONNECT is not offered
- `h2:src/frame/ping.rs` -> `src/http2/frame.rs` -- PING read, and written into the caller's buffer: the connection writes every frame into a buffer the driver sends
- `h2:src/frame/go_away.rs` -> `src/http2/frame.rs` -- GOAWAY read, and written with the code alone, a peer's debug data handed to the caller in `Event::GoAway`: debug data is the peer's diagnostics, and this endpoint sends none
- `h2:src/frame/window_update.rs` -> `src/http2/frame.rs` -- WINDOW_UPDATE read, and written into the caller's buffer: the connection writes every frame into a buffer the driver sends
- `h2:src/frame/headers.rs` -> `src/http2/fields.rs` -- the pseudo-fields and a field list's checks, as `read` and `Malformed`, over the block read whole and every field decoded counted toward its size, kept or not, read into the crate's own `Request`, `Response` and `Fields`, names held to lower case and values to RFC 9110's grammar, `:authority` and `Host` agreeing, `:scheme` the connection's own, a `101` refused, trailers held to the rules of HTTP/1.1's and the extended CONNECT's `:protocol` left out: one message model serves every version of HTTP, two fields naming two authorities are RUSTSEC-2026-0388's class, and a field not counted, or a malformed one forgotten between fragments, is decoded without bound; not-needed: upstream counts every field across a block's fragments and keeps a malformed one since h2 pull request 1020, after the version followed
- `h2:src/proto/peer.rs` -> `src/http2/fields.rs` -- what a side expects of a field block, as `Expected`, read into the crate's own `Request` and `Response` in place of the `http` crate's: one message model serves every version of HTTP
- `h2:src/proto/streams/state.rs` -> `src/http2/stream.rs` -- a stream's states, as each half's `Half`, the states reserved by PUSH_PROMISE left out: server push is not offered and is refused (RFC 9113 section 8.4)
- `h2:src/proto/streams/flow_control.rs` -> `src/http2/stream.rs` -- a window, as `Window` and `Receiving`, a receiving window granted again as the caller says it consumed what came: content is handed out of the receive buffer without a copy, so the peer is granted only what the caller let go
- `h2:src/proto/streams/stream.rs` -> `src/http2/stream.rs` -- a stream's record, as `Stream`, with no waker or queue, the caller's hold on a stream the peer opened counted until the caller lets it go: work a reset cancels is never more than the streams allowed (CVE-2023-44487)
- `h2:src/codec/mod.rs` -> `src/http2/connection.rs` -- the frames read from the receive buffer and written to the send buffer, with no `tokio-util` framed reader or writer: the driver gives the bytes it read and sends what was written, so the machine keeps no input or output
- `h2:src/codec/framed_read.rs` -> `src/http2/connection.rs` -- a frame's size and a field block's CONTINUATION frames bounded, each limit the caller's; every field block decoded whole before its stream's fate is decided, one on a stream reset or past this endpoint's GOAWAY as much as any, a PRIORITY frame of the wrong length a stream error, and on an idle stream the connection's (RFC 9113 section 6.4; the coordinator's ruling h2pad-1), and a SETTINGS frame whose length is no multiple of six, an acknowledgement with a payload and a PING of other than eight bytes refused as `FRAME_SIZE_ERROR`: h2 answers a HEADERS frame whose stream depends on itself before decoding its block, so the peer's HPACK table and h2's part (RFC 7541 section 2.3.2), ends the connection for a PRIORITY frame's length on a stream that is not idle, where RFC 9113 section 6.3 asks a stream error, and answers `PROTOCOL_ERROR` where sections 6.5 and 6.7 ask `FRAME_SIZE_ERROR` (decision 0436); not-forwarded: waits for the owner
- `h2:src/codec/framed_write.rs` -> `src/http2/connection.rs` -- frames written whole, into a buffer the driver sends and only as far as `Limits::output` allows, and no frame read while what was written holds that bound: everything a connection holds before `transmit`, the caller's content and its own replies alike, is bounded however wide a peer opens its windows and however little it reads
- `h2:src/codec/error.rs` -> `src/http2/connection.rs` -- a frame's refusals, each said with the section of RFC 9113 it breaks: a refusal is said where it arises, with what was refused
- `h2:src/proto/connection.rs` -> `src/http2/connection.rs` -- the connection's phases and its end, one owner in place of `Arc<Mutex<Inner>>` and events in place of wakers: one machine a connection, owned by its driver, as §14 asks (decision 0436)
- `h2:src/proto/error.rs` -> `src/http2/connection.rs` -- a stream's and a connection's errors told apart, with no input or output error: the connection reads and writes no socket, its driver does
- `h2:src/proto/go_away.rs` -> `src/http2/connection.rs` -- going away, GOAWAY carrying the code and the last stream processed alone: this endpoint sends no debug data
- `h2:src/proto/ping_pong.rs` -> `src/http2/connection.rs` -- PING answered and counted in a span the driver begins, with no PING of the user's and no `PingPong` handle: no command sends one, and the machine keeps no clock
- `h2:src/proto/settings.rs` -> `src/http2/connection.rs` -- SETTINGS applied when they are acknowledged, and counted in a span the driver begins: a flood of SETTINGS ends the connection with `ENHANCE_YOUR_CALM`, and the machine keeps no clock (decision 0436)
- `h2:src/proto/streams/counts.rs` -> `src/http2/connection.rs` -- the streams counted against the limits, a reset stream held against them until the caller lets its work go, and a DATA frame on a stream this endpoint reset charged to no budget: the peer cannot open more work than the limit by resetting (CVE-2023-44487), and a frame passed over holds nothing; not-needed: upstream charges a small one to no budget since h2 pull request 1016, after the version followed
- `h2:src/proto/streams/recv.rs` -> `src/http2/connection.rs` -- what is received on a stream, its windows and its floods, content handed out of the receive buffer without a copy, and a server's HEADERS on a client's idle stream ending the connection: the caller takes content where it lies, and RFC 9113 section 5.1.1 asks a connection error where h2 resets the stream; not-forwarded: waits for the owner
- `h2:src/proto/streams/send.rs` -> `src/http2/connection.rs` -- what is sent on a stream, written only as far as the windows and `Limits::output` allow: no queue holds a caller's content
- `h2:src/proto/streams/streams.rs` -> `src/http2/connection.rs` -- the streams kept and the reset ones remembered by count, the oldest let go, never by a clock: the machine keeps no clock, and h2 0.4.21 lets the oldest go past its maximum as well
- `h2:src/proto/streams/store.rs` -> `src/http2/connection.rs` -- the streams by number, in a map of the standard library's in place of `slab` and `indexmap`: the crate keeps its one dependency, `thiserror` (decision 0436)
- `h2:src/proto/streams/prioritize.rs` -> `src/http2/connection.rs` -- the connection's send window shared by the streams, with no queues, no capacity assigned and no scheduling: buffered sending is not taken, and RFC 9113 section 5.3 deprecated the priority tree
- `h2:src/proto/streams/mod.rs` -> `src/http2/connection.rs` -- the streams' configuration, as `Limits`, each limit the caller's: a server that sets nothing is bounded all the same (API-1118)
- `h2:src/hpack/mod.rs` -> `src/http2/hpack/mod.rs` -- the module's parts, names and values as bytes judged by the layer above: RFC 9113 section 8.2 is the layer above's, which reads what the decoder hands it
- `h2:src/hpack/header.rs` -> `src/http2/hpack/mod.rs` -- a field's size in the dynamic table, of a name and a value as bytes in place of the typed `Header`, `Name` and `BytesStr`: the crate forbids `unsafe`, and h2's one `from_utf8_unchecked` goes with the typed header
- `h2:src/hpack/header.rs` -> `src/http2/hpack/table.rs` -- the fields never indexed by value (`skip_value_index`), a field's sensitivity judged by its name and a sensitive field never matched against the dynamic table at all: a sensitive value is never compressed against what the table holds (RFC 7541 section 7.1)
- `h2:src/hpack/decoder.rs` -> `src/http2/hpack/mod.rs` -- `DecoderError` as `Undecodable`, each refusal a sentence naming RFC 7541's section, and `InvalidRepresentation` and `InvalidIntegerPrefix`, which no input can reach, left out: a refusal says the rule it breaks
- `h2:src/hpack/decoder.rs` -> `src/http2/hpack/static_table.rs` -- the static table, generated from RFC 7541 Appendix A by `tests/hpack_tables.rs`: a table a published source defines is generated from that source (CONTRIBUTING §5d rule 7)
- `h2:src/hpack/decoder.rs` -> `src/http2/hpack/decoder.rs` -- the decoder, its integers, strings and dynamic table, its fields handed out borrowed and a block decoded whole, its refusals of UTF-8, a status and a pseudo-field and `NeedMore` left out, a block after a lowered table size refused where it does not begin with the size update the lowering owes, and a third size update at a block's start refused: nothing is allocated for a field but the table's entry, the layer above judges a field, and RFC 7541 section 4.2 asks the update, which nghttp2 refuses the same way and h2 does not, and lets an encoder signal two updates at most, where h2 and nghttp2 take any number; not-forwarded: waits for the owner
- `h2:src/hpack/encoder.rs` -> `src/http2/hpack/encoder.rs` -- the encoder and its size updates, its fields names and values of bytes written straight after the caller's block, with no scratch buffer of its own: the encoder writes into the caller's buffer, so nothing is copied twice
- `h2:src/hpack/table.rs` -> `src/http2/hpack/table.rs` -- the encoder's table and its Robin Hood index, names and values as bytes hashed by FNV-1a written here: neither the `fnv` crate nor h2's typed header is taken
- `h2:src/hpack/huffman/mod.rs` -> `src/http2/hpack/huffman/mod.rs` -- the Huffman code's entry points, the tests' random strings drawn by proptest rather than a seeded generator: a failing case is kept beside its test (CONTRIBUTING §5d rule 51)
- `h2:src/hpack/huffman/decode.rs` -> `src/http2/hpack/huffman/decode.rs` -- the decoder, twelve bits a look, decoding into a `Vec` it takes back on a refusal, with no cast: the crate's lints refuse a cast that may lose bits
- `h2:src/hpack/huffman/decode.rs` -> `src/http2/hpack/huffman/table.rs` -- the fast table, carried as data rather than built by a constant function: it is generated by `tests/hpack_tables.rs` and held to it
- `h2:src/hpack/huffman/encode.rs` -> `src/http2/hpack/huffman/encode.rs` -- the encoder, writing four octets at a time into a `Vec`, with no cast: the crate's lints refuse a cast that may lose bits
- `h2:src/hpack/huffman/table.rs` -> `src/http2/hpack/huffman/table.rs` -- generated from RFC 7541 Appendix B by `tests/hpack_tables.rs`, its layout h2's: a table a published source defines is generated from that source (CONTRIBUTING §5d rule 7)
- `h2:src/hpack/test/mod.rs` -> `src/http2/hpack/tests.rs` -- the tests' module, the decoder and the encoder held together in one file of `hpack`'s: the module's tests stand beside it
- `h2:src/hpack/test/fixture.rs` -> `src/http2/hpack/tests.rs` -- hpack-test-case's stories, carried in a plain form of lines and read with no JSON reader: the crate keeps its one dependency, and a story's fields stand once (`## Licence`, HPACK's test stories)
- `h2:src/hpack/test/fuzz.rs` -> `src/http2/hpack/tests.rs` -- random field lists encoded and decoded, drawn by proptest with the sizes acknowledged to the decoder one by one, and the decoder held to its bounds over any octets, RFC 7541 Appendix C's examples beside them atomos's own: a failing case is kept beside its test (CONTRIBUTING §5d rule 51)
- own -> `src/authority.rs`
- own -> `src/coding.rs`
- own -> `src/date.rs`
- own -> `src/forwarding.rs`
- own -> `src/grammar.rs`
- own -> `src/http2/hpack/harness.rs` -- the fuzz target's way in
- own -> `src/multipart.rs` -- written from RFC 7578 and RFC 2046 section 5.1; ureq-proto reads no body's format
- own -> `src/observer/body.rs`
- own -> `src/observer/head.rs`
- own -> `src/observer/mod.rs`
- own -> `src/observer/tests.proptest-regressions`
- own -> `src/observer/tests.rs`
- own -> `src/observer/uri.rs`
- own -> `src/parameter.rs` -- written from RFC 9110 sections 5.6.4, 5.6.6, 8.3.1 and 11; ureq-proto reads no parameter, media type or challenge
- own -> `src/range.rs` -- written from RFC 9110 section 14; ureq-proto reads no range
- own -> `src/request.rs`
- own -> `src/response.rs`
