# 0436 -- HTTP/2 adopted from h2 into `atomos-http`, one machine a connection

**Date:** 2026-12-28 · **Status:** accepted 2026-12-28, the record of the
owner's grant of 2026-12-26 12:00 (hc-3 a, in writing: "h2 is adopted and
rebuilt to our design"; his condition for all adopted code: optimised for
speed, security and stability, measured against the original and not
slower in any case) and of his decision D-20261226-1648 (adopted code of
one piece, no legacy), its details decided by the block http2 within §4,
§5a and §5d · follows [decision 0149](0149-the-event-loop-adopted-from-calloop.md)
(adoption the one way to take in another's code),
[0395](0395-http-1-1-s-messages-adopted-from-ureq-proto.md) (HTTP/1.1's
messages, the model this one shares) and the owner's D-20261225-0902 (one
HTTP library of atomos's own) · **Paragraphs:** §3, §4, §5, §5a, §5d rules
28, 47, 51, §14 · roadmap M4.275, M4.255 · the API standard's API-1114,
API-1116, API-1118 · measurement
[0502](../measurements/0502-http-2-against-h2-and-hyper.md)

## Context

The owner's library of HTTP (D-20261225-0902) needs HTTP/2 for the edge,
the API servers and the one client, on the one message model HTTP/1.1
has had since decision 0395. The study httpcore named HTTP/2 the riskiest
layer atomos writes: h2, the protocol under hyper, had four RustSec
advisories since 2023 and more than twenty-five flow-control and reset
fixes in its 2026 changelog, and its server defaults -- a field list of 16
MiB, no limit of streams -- were the HPACK bomb in Pingora
(RUSTSEC-2026-0389).

h2 0.4.21, the newest release (the h2 authors, MIT), holds a complete and
long-tested reading of RFC 7540 and 7541: frames, HPACK with its Huffman
table, the streams' states, flow control, the flood counters added after
Rapid Reset, CONTINUATION and MadeYouReset. Its shape is not atomos's: it
is asynchronous through and through -- `Arc<Mutex<Inner>>` shared by every
handle, stored wakers, `tokio-util`'s framed reader and writer, about 170
sites coupled to the runtime -- which §14 refuses, and it was read for this
record against RFC 9113, with these findings among others:

- a HEADERS frame whose stream depends on itself is answered with a stream
  error before its field block is decoded, so the peer's HPACK table and
  h2's part (RFC 7541 section 2.3.2 asks every block decoded);
- a SETTINGS frame whose length is no multiple of six, an acknowledgement
  with a payload and a PING of other than eight bytes end the connection
  with `PROTOCOL_ERROR` where RFC 9113 sections 6.5 and 6.7 ask
  `FRAME_SIZE_ERROR`;
- a PRIORITY frame of the wrong length ends the connection where RFC 9113
  section 6.3 asks a stream error of `FRAME_SIZE_ERROR`, the second of
  MadeYouReset's triggers;
- every limit is a builder's option whose default is none or generous,
  so a server that sets nothing is open to the floods of 2023 to 2026.

## Decision

1. **h2's frames, HPACK and streams are adopted into `atomos-http`'s
   module `http2`** (the crate's manifest, `ci/adopted/h2.sha256` and
   `.units`, the crate's `ATTRIBUTION.md`): `frame/` and `hpack/` as the
   pure code they are, `codec/`'s framing behind the connection's
   `receive(&[u8])` and `transmit`, `proto/`'s streams, flow control,
   settings, PING and GOAWAY with their flood counters. h2's asynchronous
   client, server and handles (`client.rs`, `server.rs`, `share.rs`) are
   not taken: what they let a caller do is written anew as commands.
   `bytes`, `http`, `indexmap`, `slab`, `fnv` and `tracing` are not taken
   either; the crate keeps its one dependency, `thiserror`.
2. **One owner a connection** (§14): `Client` and `Server` are each one
   machine, owned by their driver, without a lock, a waker or a handle.
   The driver gives the bytes it read (`receive`, which takes at most a
   frame and its head and says how many), takes events (`event`: a
   message's head, an interim response, content, trailers, a reset, a
   window opened, the peer going away, the end) and sends what was written
   (`transmit`). It commands by stream: a request, a response, an interim
   response, content, trailers, a reset, a window given back
   (`consume`), going away.
3. **No queue of a caller's content, and what is written bounded**:
   `send` writes what the windows and `Limits::output` allow into the
   frames not yet transmitted -- a copy, as every frame written is -- and
   says how much; `Event::Window` says when the windows let more go, and
   `transmit` empties the output. However wide a peer opens its windows
   (up to 2^31-1), the content a connection holds before `transmit` is at
   most `Limits::output` (2 MiB in `STANDARD`, twice the connection's
   window). Content received is handed out of the receive buffer as a
   borrowed slice, and granted again only as the caller says it consumed
   it. h2's queue of buffered DATA and its assignment of capacity to
   streams are not taken.

   **Amended 2026-12-31** (block http2bound, roadmap M4.324;
   archreview-r146 R146-3): the bound is every byte the machine writes,
   its own replies -- PING and SETTINGS acknowledgements, `RST_STREAM`,
   GOAWAY -- as much as the caller's content: while what it wrote and has
   not transmitted holds `Limits::output` or more, it takes nothing
   (`receive` says 0) and reads no frame, so that a peer that never reads
   stops being read, and the output holds at most the bound and the
   replies to one frame (h2 0.4.21 sends a pending reply before it reads
   on). Measured on the base by the block's probe (atomos-build8, release):
   10^6 PINGs at 99 a span, transmit withheld, held 17,000,009 bytes; the
   test that replaces it holds the output within 2 MiB and 17 bytes over a
   thousand spans. The resets of malformed requests (point 4 as amended)
   come on top: those a caller's late answer writes, and those
   `next_span` writes for the ones left unanswered, 13 bytes each and at
   most one a stream. A field block's buffers are given back to 4 KiB
   each once it is read or written, and `Footprint` says the buffers the
   machine holds and its tables' sizes (`buffers`, `tables`). The
   block's probe, one block of 100 KB past the field list: the heap after
   it held 570,098 bytes on the base, for the connection's life, and
   holds 287,873 on the block's tree, of which the probe's own two copies
   of the block take 262,216; `Footprint::buffers` then says 24,601.
4. **Every limit is the caller's** (`Limits`, API-1118), each announced
   where RFC 9113 has a setting and held whether or not the peer heeds
   it; `Limits::STANDARD`, the server library's default: 100 streams at
   once, a field list of 64 KiB decoded at 32 bytes a field, a dynamic
   table of 4 KiB, frames of 16 KiB, a stream's window of 256 KiB and the
   connection's of 1 MiB, 8 CONTINUATION frames a block, 200 resets
   received and 200 sent because of the peer a span, 100 PING, 20
   SETTINGS and 100 frames that carry nothing a span (empty DATA that
   ends nothing, PRIORITY, empty CONTINUATION that ends nothing, unknown
   types, an unasked PING's acknowledgement, a GOAWAY after the first),
   1,000 streams a connection's life, 8 interim responses. Past a count
   of a span, or the CONTINUATION frames of a block, the connection ends
   with GOAWAY and `ENHANCE_YOUR_CALM`; past the streams at once a stream
   is refused (`REFUSED_STREAM`), past the interim responses reset; past
   the streams of its life the connection goes away gracefully (GOAWAY,
   `NO_ERROR`); a field list past the limit is a `431` on its stream, and
   past four times it the connection's end. A span is the driver's:
   `next_span` begins one, so the machine keeps no clock. The brief's
   pending-accept streams are no limit of their own: events are pulled
   and nothing waits to be accepted, so a request not yet taken is one of
   the streams at once (`Limits::streams`), counted until its work is let
   go.

   **Amended 2026-12-31** (block http2bound, roadmap M4.324;
   archreview-r146 Q2-2; norms-r22-3 and the coordinator's ruling
   h2answers-1 (1)(c) of 2026-12-30): the frames that carry nothing count
   a field block on a stream this endpoint reset -- decoded whole all the
   same, its fields handed to nobody (RFC 7541 section 2.3.2, RFC 9113
   section 4.3), as is one on a stream opened past this endpoint's
   GOAWAY -- and a `WINDOW_UPDATE` on a
   stream closed (10^5 blocks of 60 references on a stream reset held a
   core 3.9 s on the base in the block's probe, atomos-build8, release,
   and never ended the connection; it now ends within the span's count).
   A block on a stream opened past this endpoint's GOAWAY is counted so
   once more than `Limits::streams` of them came since it, the requests a
   peer may have had open before it read the GOAWAY. A span lets one more
   frame that carries nothing pass for every stream that closed or was
   reset in it or in the span before, the frame a peer may send before
   it learns of the close, a round trip later
   (RFC 9113 section 6.9 makes a `WINDOW_UPDATE` after END_STREAM no
   error), so that a client's last update racing each answer passes while
   a flood on one stream is still counted (the review of http2bound,
   decisions 1 (b) and 2 (c), as the coordinator ruled them on
   2026-12-31). A malformed request's small DATA frames cost the
   budget of small frames as any stream's, given back when it closes.
   Every string of such a block is decoded and checked as any, its
   padding and an EOS in it a decoding error and the connection's end
   with COMPRESSION_ERROR (RFC 7541 section 5.2; the coordinator's ruling
   h2pad-1 of 2026-12-31, D-20261231-1330, finding norms-r36-5). A request whose field block decoded whole and is
   malformed, or past the field list, is no `431` of the machine's own: it
   is handed to the caller (`Event::Malformed`, `Malformed::Large` for the
   field list) before any frame is written, and its stream kept for the
   caller's one final response, its problem (`400` or `431`; API-500,
   API-505); the stream is closed by it where the request had ended, reset
   with `PROTOCOL_ERROR` after it where it had not, and reset by the
   machine where no answer came when the second span after it begins. Its
   content is passed over, its window granted again to the connection
   alone; it counts among the streams at once and among the streams this
   endpoint resets because of its peer. Malformed trailers keep the reset
   alone. A field block's size updates are two at most (RFC 7541 section
   4.2; archreview-r152 R152-6), a third a decoding error, which h2 0.4.21
   and libnghttp2 1.64.0 take. A server's peer that opens a stream of a
   number below one it opened since is a connection error,
   `PROTOCOL_ERROR` (RFC 9113 section 5.1.1), as h2 0.4.21 ends it; a
   client's peer answering a stream gone stays `STREAM_CLOSED`. The
   machine forgets a stream closed both ways, so a HEADERS on a stream
   once opened and since closed meets the same `PROTOCOL_ERROR`: where
   h2spec's "closed" group (its section 5.1) reads `STREAM_CLOSED` for it,
   that line is owed to 06-httpproof's deviations file (norms-r22 item
   1 (a)).
5. **A reset stream holds its place until the caller lets it go**: a
   request the peer reset is an `Event::Reset`, and the stream counts
   against the streams at once until the server's caller says
   `abandon`; the peer cannot open more work than the limit by resetting
   (CVE-2023-44487). The streams this endpoint reset are remembered by
   count, the oldest forgotten first, so frames still in flight for them
   are taken without a connection error.
6. **RFC 9113, not 7540**: no priority tree -- PRIORITY is read, checked
   (its length a stream error, its dependency on itself a stream error)
   and ignored; no server push -- `SETTINGS_ENABLE_PUSH` is 0, a
   `PUSH_PROMISE` a connection error; no extended CONNECT (RFC 8441).
   Every field block is decoded before its stream's fate is decided, so
   the dynamic table never parts from the peer's.

   **Amended 2026-12-31** (block http2bound, roadmap M4.324; norms-r22-3,
   the coordinator's ruling h2answers-1 (2)(a) of 2026-12-30): a PRIORITY
   frame whose stream depends on itself is read, its length checked, and
   passed over with the frames that carry nothing, never answered with a
   reset: RFC 9113 section 6.4 forbids a `RST_STREAM` on an idle stream,
   and the rule of the dependency on itself is RFC 7540 section 5.3.1's.
   A HEADERS frame's dependency on itself stays a stream error. A
   PRIORITY frame of a wrong length is a stream error (RFC 9113 section
   6.3), FRAME_SIZE_ERROR, and on an idle stream, which no `RST_STREAM`
   may name (section 6.4), the connection's (section 5.4.1; the
   coordinator's ruling h2pad-1 of 2026-12-31). Every field block is
   still decoded whole (point 4 as amended).
7. **One message model**: a request read is the crate's `Request` with
   one canonical `Authority`, its target's form and the length it said
   (`Inbound`), a response the crate's `Response`; `:authority` and `Host`
   must name the same authority (RUSTSEC-2026-0388), compared as
   canonical, at least one is there, `Host` at most once; a request's
   `cookie` crumbs are joined into one field by "; " (RFC 9113 section
   8.2.3), so that it goes on to an application or to HTTP/1.1 as one. Pseudo-fields come first and once, names
   in lower case and of a token's characters, values of a field's; the
   connection-specific fields (`connection`, `keep-alive`,
   `proxy-connection`, `transfer-encoding`, `upgrade`) and `te` other than
   `trailers` are refused (API-1116); every `content-length` must agree,
   and the content's sum must equal it. A client writes a request's
   `Host` as `:authority` and never sends `Host`; trailers are judged by
   the same rule as HTTP/1.1's.
8. **h2c stays out of this block**: prior knowledge on a route and on a
   Unix listener is 04-httpserver's (the coretech-r4 addendum); the
   machine takes `http` as its scheme for it. **The one client offers
   `h2` by ALPN** (decision 0405 point 5) once its driver multiplexes a
   connection's streams for several callers, which needs the one core's
   outbound connection: that is 04-httpserver's, which builds the
   outbound connection (its item 7(c)), the coordinator's ruling of
   2026-12-28 on this block's review; roadmap row M4.255 carries it
   there.

## Measurement

Measurement [0502](../measurements/0502-http-2-against-h2-and-hyper.md)
compares the machine with h2 0.4.21 as published and with hyper, in time
and allocations per message, memory per connection and throughput, as
the owner's condition asks: ahead of both on every figure, in both runs.
Run 1, on a build VM at load 54 of 64 processors, a whole exchange of
both sides on one thread:

| Case | atomos-http | h2 0.4.21 | hyper 1.13.1 |
|---|---|---|---|
| `GET`, 1 KiB response | 5.9 us, 26 allocations | 10.1 us, 35 | 12.2 us, 39 |
| `POST` of 16 KiB, `204` | 4.0 us, 15 | 8.4 us, 23 | 11.4 us, 28 |
| `GET`, 256 KiB response | 16.0 us, 26; 16.4 GB/s | 37.3 us, 83; 7.0 GB/s | 40.3 us, 87; 6.5 GB/s |
| Sixteen 1 KiB `GET`s at once | 5.9 us, 26 | 9.3 us, 35.3 | 11.2 us, 39.3 |
| Handshake | 0.54 us, 8 | 5.1 us, 28 | 6.6 us, 37 |
| Idle connection, server / client | 1,675 / 1,645 bytes | 31,928 / 31,960 | 32,440 / 40,072 |

The first build allocated more than h2 on three cases (50 against 35 on
the 1 KiB `GET`): two allocations a field read, and `:path` and
`:authority` copied out of the block. A decoded block's fields now share
one buffer of their message's, and the pseudo-fields are read where they
lie. The change of `Field` reaches HTTP/1.1 too: measurement 0443's run H
holds its condition on that tree, faster than ureq-proto on all eight
cases with fewer allocations, once a field's bytes are copied into its
allocation as slices rather than one by one.

## Alternatives

- **h2 as published, on an executor of atomos's own** (the study's
  refused option, hc-3 b): it keeps the lock, the wakers and the handles,
  every upstream change is taken as it is, and the limits stay h2's
  builder's -- not one machine with one owner, and §14's rule bent for
  one crate.
- **A new implementation from RFC 9113 alone**: forgoes h2's
  years of findings, which its tests carry.
- **hyper's server and client**: asynchronous on Tokio, and h2 beneath.

## Consequences

- One HTTP/2 for every program: a fix to a flood is made once, in
  `atomos-http`, and every advisory h2 had is a test with its breaker
  (`tests/http2/advisories.rs`).
- h2 is watched as every adopted upstream (`cargo xtask adopted`,
  `upstream-watch`); a change of h2's is read against the files followed
  and taken over as a test first.
- The server library (04-httpserver) drives `Server` on the reactor; the
  proof by h2spec and a differential against nginx is 06-httpproof's.
