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
