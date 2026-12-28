# 0395 -- HTTP/1.1's messages and state machines, adopted from ureq-proto into `atomos-http`

**Date:** 2026-12-26 · **Status:** amended; accepted 2026-12-26, the record of the
owner's decision D-20261226-1648 (Nick, in writing: "ureq-proto is adopted
for HTTP/1.1 and made ours, as h2 is for HTTP/2. Everything adopted, HTTP
above all, is of one piece: one style, one spelling, one way of building,
modern, working together cleanly. Old legacy is supported no longer, in
general. Security, performance and stability are optimised to the
extreme."), its details decided by the block httpmessages within §4, §5a
and §5d · **Amended by:**
[0405](0405-the-one-https-client-drives-atomos-http-s-client-machine.md)
(2026-12-27): the HTTPS client drives the client machine, `ureq` gone ·
**Amends:** [0336](0336-one-reader-of-http-heads.md) (the crate
holds messages now, not heads alone) · follows
[decision 0149](0149-the-event-loop-adopted-from-calloop.md) (adoption the
one way to take in another's code) and the owner's D-20261225-0902 (one
HTTP library of atomos's own) · **Paragraphs:** §4, §5, §5a, §5d rules 22,
28, 45, 47 · roadmap M4.225, M3.238 · the API standard's API-1116

## Context

`atomos-http` read and wrote HTTP/1.1's heads (decision 0336); what
follows a head -- a content by its length or in chunks, the trailers, an
interim response, the next message on the connection -- every user framed
by hand: the harness answered a body in chunks `411`, the print service and
the harness's IPP printer kept chunk readers of their own, and the HTTPS
client let `ureq` and its protocol crate, ureq-proto, do it out of sight.
The owner's library of HTTP (D-20261225-0902) needs one model of a message
that HTTP/1.1, HTTP/2 and HTTP/3 share, and HTTP/1.1's part of it first.

ureq-proto 0.7.2, the newest release (Martin Algesten, MIT OR
Apache-2.0), is the sans-IO protocol under `ureq`: a client's and a
server's exchange as states that consume themselves on each transition,
bytes in and bytes out, nothing asynchronous, no allocation per byte. Its
shape is what atomos wants (§14: synchronous, no runtime); its reading is
not: it reads heads by `httparse`, which takes a line feed alone, and it
was read for this record against RFC 9112, hyper 1.x's
`proto/h1/role.rs` and the HTTP/1 framing advisories of 2025-26 (Pingora,
actix-http), with these findings among others:

- its server takes no `Content-Length` of a `HEAD` or a `CONNECT`
  request as a content, so the bytes that follow are read as the next
  request (a CL.0 desynchronisation);
- its chunk reader passes over extensions unread and takes the trailer
  section without judging it;
- it reads and writes HTTP/1.0, with its keep-alive, beside HTTP/1.1.

## Decision

1. **ureq-proto's state machines are adopted onto 0336's head reader**
   (the crate's manifest, `ci/adopted/ureq-proto.sha256` and
   `.units`, the crate's `ATTRIBUTION.md`), never with a second reader of heads: `httparse`
   stays the tests' reference, never linked, and the crate depends on no
   `http` crate -- its own `Request`, `Response` and `Fields` are the
   message model. ureq-proto's states are kept by name where they say what
   they are and renamed in atomos's vocabulary where they did not
   (`RecvRequest` is `Receiving`, `Send100` `Expecting`, `ProvideResponse`
   `Answer`); what atomos does not call is not taken, each part named in
   `ATTRIBUTION.md`.
2. **HTTP/1.1 alone** (the owner: no legacy). The version leaves the
   interface: a head of any other `HTTP/d.d` is refused as
   `Error::Version` -- a server answers it `505` and closes -- and
   nothing is written in another. A client refuses an answer in HTTP/1.0
   the same way. No obsolete form is read for an old peer's sake: no line
   feed alone, no carriage return alone, no field folded over lines, no
   `Transfer-Encoding` in a request of 1.0, no `Keep-Alive`, no
   `Proxy-Connection`. A request's target holds a URI's characters
   alone (RFC 3986 section 2) and no fragment, stricter than hyper, which
   refuses `<`, `>` and `` ` `` alone.
3. **One table of framing** (RFC 9112 section 6, `Framing`,
   `Delimitation`): a content is empty, of a length, or in chunks; a
   response's may run to the close. Exactly one `Content-Length` of digits
   within the caller's bound, or exactly one `Transfer-Encoding` that is
   `chunked` alone; both, a second of either, a coding other than
   `chunked`, a list of codings or a length that is no number is refused,
   and a server closes (API-1116). A response to `HEAD`, a `1xx`, a `204`
   and a `304` has no content whatever its fields say, and a framing field
   it holds must still read (RFC 9112 section 6.3, rule 1); a `2xx` to
   `CONNECT` none, its framing fields ignored as rule 2 asks of a client;
   a `CONNECT` request with content is refused (RFC 9110 section 9.3.6),
   so that its bytes are never the tunnel's to one party and the
   request's to another. The framing fields, `Connection`,
   `Upgrade`, `Expect`, `TE`, `Trailer`, `Keep-Alive` and
   `Proxy-Connection` are the machines' own: a caller's message holding one
   is refused as `Invalid::Framing`, and the machine writes them.
4. **One decoder and one encoder of a content** (`Decoder`, `Encoder`):
   the decoder hands out ranges of the bytes given it, copying nothing; a
   chunk's line is judged whole, its size at most sixteen hexadecimal
   digits, its extensions by RFC 9112 section 7.1.1's grammar and their
   bytes bounded over the whole content, every line ended by a carriage
   return and a line feed, the trailer section read by the head reader
   and bounded, a trailer that would frame, route or rule the connection
   -- a field of the machines' own, or `Host` -- refused when read and
   when written (RFC 9110 section 6.5.1); a refusal is final.
5. **A server's machine** (`server`): `Host` exactly once in every
   request, no user information in it, the absolute form's authority
   prevailing, one canonical `Authority` -- lower case, a default port
   dropped but a `CONNECT` target's, whose port is kept as written (a
   tunnel's target has no scheme to imply one, RFC 9110 section 9.3.6),
   a trailing dot dropped, an IPv6 address in RFC 5952's form, a
   name of letters, digits, `-` and `_` without percent-encoding, an IPv4
   address as four decimal numbers alone, so that `127.1` or `0x7f.0.0.1`
   never passes a list of hosts as another host;
   `Expect` `100-continue` alone, any other expectation `417`; after an
   answer given before the content was read, the content is read off
   (`Discarding`) or the connection closed (the 0.CL desynchronisation,
   James Kettle 2025); a `Refused` says its status (`400`, `413`, `414`,
   `417`, `431`, `505`) and the answer that closes; a `101` only to an
   upgrade offered, a tunnel only after a `2xx` to `CONNECT`, and the
   tunnel the connection's end whatever else would have closed it. A head
   that comes a byte at a time is read again only as a line ends or a
   limit nears, so that its reading costs no more than its lines' (a
   reading from its start at every byte would cost the square of its
   length).
6. **A client's machine** (`client`): one `Host`, at most the caller's
   number of interim responses, a `101` only to an upgrade asked, a
   close-delimited content ending the connection, bytes left after an
   answer's end ending it too; a connection is reused only through `Done::next`,
   so never after an error.
7. **An intermediary's request is a type** (`forwarding::Forwarded`), built
   only from a request a server read: the hop-by-hop fields and those
   `Connection` names stripped, `Host` the canonical authority and
   agreeing with the target, the target in origin form (`*` for an
   `OPTIONS` without a path, RFC 9112 section 3.2.4), a content on
   `GET`, `HEAD` or `OPTIONS` refused, `CONNECT` never forwarded. Every
   request forwarded and every answer passed back says the proxy in
   `Via` (RFC 9110 section 7.6.3, a MUST), written by the machine as
   `1.1 <pseudonym>` after any `Via` that came: the pseudonym a required
   argument, a token the caller chooses (`forwarding::Pseudonym`), so
   that the machine's own name never goes out by default and no proxy
   built here can leave itself out (the coordinator's ruling on the
   review, 2026-12-26). A field the proxy adds -- `Forwarded` (RFC 7239)
   among them -- goes through `Forwarded::with`, which refuses the
   machine's own fields, `Host` and `Via` (`Invalid::Forwarding`). An
   answer passed back (`forwarding::response`, a `Passed`) carries the
   framing the proxy's server machine writes it with: as the next hop
   framed it -- a `HEAD`'s and a `304`'s length too, written without
   content (RFC 9110 sections 8.6 and 9.3.2) -- in chunks where it was
   read to its close, none on a `1xx` and a `204`.
8. **Limits are the caller's** (`MessageLimits`): a head's (0336's
   `Limits`, whose `STANDARD` stays the one default), a content's length,
   the chunk extensions', the trailer section's and the interim responses'
   count; no other default.
9. **hyper's reading table** (`proto/h1/role.rs`, hyper 1.x) is read as
   rules, one test each where atomos reads the same or more strictly; its
   leniencies -- no `Host` checked, `chunked` given twice taken, `Expect`
   other than `100-continue` passed over, `Upgrade` taken without
   `Connection: upgrade` -- are not taken.

## Measurement

[Measurement 0443](../measurements/0443-http-1-1-s-messages-against-ureq-proto-and-hyper.md)
holds the program, the command that runs it again and every run's raw
figures. Time and allocations per message on a kept-alive connection, each side
driven over bytes in memory, release builds, the median of fifteen rounds
of each implementation interleaved (2026-12-26, atomos-build12, AMD EPYC
9V45, load 32 on 64 processors; a second run on atomos-build21 under load
186, and a third after the review's mends on atomos-build10 under load 80
to 140, ordered every case the same and counted the same allocations). ureq-proto 0.7.2 is the unchanged
original, driven as its documentation drives it, its `http` request and
response built per message; hyper 1.13.1 runs on Tokio's current-thread
runtime over an in-memory duplex, whose cost its figures include. Every
output was read back and compared first: the same bytes from all three, but
for ureq-proto's and hyper's field names in lower case.

| Exchange | Side | atomos-http | ureq-proto 0.7.2 | hyper 1.13.1 |
| --- | --- | --- | --- | --- |
| `GET`, a browser's head of 484 bytes; `200`, 1 KiB by length | server | 1121 ns, 20 allocations | 2235 ns, 29 | 1545 ns, 14 |
| | client | 1859 ns, 22 | 3307 ns, 30 | 3518 ns, 25 |
| `POST`, 4 KiB by length; `204` | server | 638 ns, 11 | 1120 ns, 12 | 1214 ns, 6 |
| | client | 516 ns, 10 | 1384 ns, 14 | 1622 ns, 11 |
| `POST`, four chunks of 1 KiB; `200`, 16 bytes | server | 784 ns, 12 | 1536 ns, 14 | 2315 ns, 7 |
| | client | 646 ns, 12 | 1532 ns, 15 | 2076 ns, 11 |
| `GET`; `200`, four chunks of 1 KiB | server | 1082 ns, 20 | 2105 ns, 29 | 1645 ns, 14 |
| | client | 1130 ns, 22 | 2461 ns, 30 | 3851 ns, 23 |

The first build of the adopted code was slower than ureq-proto on one case
(the server's `POST` by length, by 3 %) and allocated more on all eight,
two allocations a field. What made it faster: a field held in one
allocation, the grammar's character classes compiled to tables by
`matches!`, a line's end found eight bytes at a time, the methods RFC 9110
names and the reason phrases borrowed rather than copied, a length's digits
written on the stack, the method kept as a kind. Its heads alone still take
five times `httparse`'s time (a browser's request 1007 ns against 200 ns),
which scans with SIMD: the head reader is where to begin next.

## Alternatives

- **ureq-proto as a dependency, as published**: it reads by `httparse`,
  takes HTTP/1.0, depends on `http`, and its server takes a `HEAD`'s
  content for the next request; §5d rule 47 knows no third way.
- **hyper's `proto::h1`**: private, asynchronous, and bound to `tokio`'s
  buffers; its table is read instead (point 9).
- **HTTP/1.0 read for old clients**: two readings of one connection's
  framing are how requests are smuggled, and no peer atomos speaks to
  needs it (the owner: no legacy).

## Consequences

- The crate is no longer heads alone: decision 0336's reader is the one
  reader of a message's head and its trailers, under the machines.
- `Version` is gone; a request line and a status line are HTTP/1.1's.
  The harness's HTTP server (`atomos-testkit`'s `http.rs`) answers an
  HTTP/1.0 request `505`, as the server machine does, and closes.
- A proxy that answers `CONNECT` in HTTP/1.0 -- tinyproxy writes
  `HTTP/1.0 200 Connection established` -- opens no tunnel for the HTTPS
  client any more: its answer is read by this crate, which reads no
  HTTP/1.0 (the owner: no legacy). A proxy of atomos's own answers in
  HTTP/1.1.
- The TLS checker of the test service (`atomos-testd`'s `tls.rs`) finds a
  page answered in HTTP/1.0 -- `openssl s_server -www` writes
  `HTTP/1.0 200 ok` -- answered "in a version of HTTP other than 1.1",
  and asks no Strict-Transport-Security of it.
- The HTTPS client still asks through `ureq`; moving it onto the client
  machine is 03-httpsclient's, HTTP/2 on the same model 03-http2's. The
  harness's `411` for a body in chunks, the print service's own chunk
  reader (`atomos-printd`'s `http.rs`) and the harness's IPP printer
  (`atomos-testkit`'s `http_device.rs`) move onto the decoder with the
  servers (04-httpserver).
