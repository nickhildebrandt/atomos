# 0336 -- One reader and writer of HTTP/1.1's heads

**Date:** 2026-12-24 · **Status:** amended; accepted 2026-12-24, the
implementation details of roadmap M3.238, decided by the developer
session within §4, §5a and §5d rule 28 and the brief `httpheads`
(archreview-r6 R6-10), which left the crate's place and the adoption of
`httparse` to it · **Amended by:**
[0395](0395-http-1-1-s-messages-adopted-from-ureq-proto.md) (2026-12-26):
the crate holds HTTP/1.1's messages, their contents and the state machines
adopted from ureq-proto, and reads no version but 1.1 · **Amends:**
[0074](0074-the-cryptography-crate.md) (the test daemon's library holds
no HTTP reader) · **Paragraphs:** §4, §5, §5a, §5d rules 28, 30, 38 ·
roadmap M3.238

## Context

atomos read HTTP/1.1's heads by hand in some two dozen places: the HTTPS
client's proxy -- a request's line rewritten for a forward proxy, a
proxy's status line judged -- the test daemon's TLS checker, page and
provider, the harness's five servers and a dozen tests' own servers. One
of them was fuzzed (`read_https_head`, which took the text before the
first empty line). They differed in what ends a line, whether a head is
bounded, and whether what follows it is taken; one test's server read
from a socket with no bound at all, and one test crate kept a copy of a
harness server that had drifted from it. `httparse` 1.10.1, the reader of
hyper and of `ureq`'s protocol crate, was in the lock already, unused
directly.

## Decision

**One crate, `atomos-http`, a leaf**, reads and writes HTTP/1.1's heads
(RFC 9112): a request's line and fields, a response's status line and
fields, a request's body framing (section 6.3), without any input or
output -- but for `receive`, which takes a head off any `Read` a byte at a
time, so that what follows it, a body, a tunnel or the next request, is
left where it was. It depends on `thiserror` alone (and, since
2026-12-28, on `jiff`, whose calendar its reader of an HTTP date counts
in: roadmap M3.326). Every place above reads by it.
*Amended 2026-12-30* (block httpleftovers; archreview-r98 R98-9, archreview-r135 R135-13): `receive` takes a head off any `BufRead`,
consuming exactly its bytes, so that what follows it is left in the
caller's buffer, which a caller that hands its stream on hands with it;
it judges what came as the server's and the client's machines judge it,
reading the bytes so far again only where a line has ended or a limit is
reached, so that its answer is the reading's of the whole stream, and it
takes at most the head's limit and one byte past it. A read of a byte at
a time cost a call a byte and a reading of the head again at every line's
end, and answered otherwise than the reading of the whole on 108 streams
of archreview-r98's 4.16 M; the raw target `receive_http_stream` holds
both laws with those streams for its corpus.

- **A leaf, not a module of `atomos-https`** (§5d rule 28: the lowest
  crate every user may reach). `atomos-https`'s tests depend on the
  harness, so the harness could not depend on `atomos-https` without a
  cycle (§5d rule 30); the test daemon, which runs on the machine, would
  have linked `ureq` for a reader of bytes; and a server -- the S3
  gateway's, the serving loop's -- reads a head without a client.
- **Strict, as one request must read the same to every party** (RFC 9112
  section 11.2): a line ends in CRLF; a line feed alone, which section 2.2
  lets a recipient take for an end, is refused, as a carriage return that
  no line feed follows must be; a field folded over lines (section 5.2) and
  white space after the start line or before a field's colon (section
  5.1) are refused; a method and a field's name are tokens, a request's
  target visible ASCII, a value text without the white space around it; a
  version is 1.0 or 1.1, a status 100 to 599. A status line that ends after
  its status, without the space before an empty reason phrase, reads, as
  every client reads it. One empty line before a request is passed over
  (section 2.2 asks a server to pass over at least one), and a second is
  refused as no request line.
- **Bounded**: a line of 8 KiB, 100 fields and a head of 64 KiB by
  default (`Limits::STANDARD`: nginx's line, hyper's and Go's fields), each
  refused the moment it is outgrown, never at the stream's end; a caller
  sets its own (a proxy's answer to `CONNECT`, 16 KiB).
- **Judged only on whole lines**, so that any beginning of a head that
  reads is waited for and never refused, and a refusal names the line.
- **Built only as it reads**: a request line, a status line and a field
  are made by constructors that hold them to the readers' grammar, so a
  head written reads back as itself.
- **`httparse` is the reference, not the reader.** It accepts a line
  feed alone everywhere and has no switch to refuse it; taking it would
  have meant a second pass over every head to judge its line ends, and it
  writes nothing. The tests hold this reader to it (§4: what atomos builds
  is tested against a reference): wherever this reader takes a head,
  httparse takes the same method, target, version, status, fields and
  length; where httparse takes one this reader refuses, the refusal is
  one of the stricter readings above. It is a development dependency of
  `atomos-http` alone, and no crate links it.

## Measurement

Three heads as clients and servers send them -- a browser's request,
`ureq`'s, a CDN's answer, 940 bytes together -- read 200,000 times each
on atomos-build8, release build (`tests/reference.rs`, an ignored
measurement, 2026-12-24): **atomos-http 706 ns a head, 423 MiB/s;
httparse 360 ns, 830 MiB/s** (its SIMD). Half httparse's speed is three
quarters of a microsecond a head, beneath a TLS record's cost; no reader
in atomos reads heads at a rate where it shows. A server that does is the
place to measure again, and the scan for a line's end is where to begin.

## Alternatives

- **`httparse` as the reader**: rejected above -- lenient on the one
  point that matters, and no writer.
- **A module of `atomos-https`**: rejected above -- the cycle with the
  harness, and `ureq` in the test daemon.
- **Bare line feeds read, as section 2.2 allows**: two readers that differ
  on what ends a line are the classic way to smuggle a request; atomos
  writes CRLF, and every client and server it speaks to does.

## Consequences

- `atomos_testd::head` is gone; `read_https_head` is `read_http_head`, on
  `atomos-http`, and its corpus with it.
- A proxy whose answer to `CONNECT` is no head -- or one past 16 KiB, or a
  line past 8 KiB -- is refused as `Untunnelled::Statusless`, the reader's
  refusal said with it; `Untunnelled::Unending` went into it. A proxy that
  ends its lines with a line feed alone opens no tunnel.
- A forward proxy's request line is read and written by the crate; a
  method's name is told by its case (RFC 9110 section 9.1), so `get` is
  refused as a method other than GET, not as no request line. The line
  is atomos's own and bounded by nothing but its length. A forward
  proxy's answer whose status line the crate refuses -- a `407` ended by
  a line feed alone among them -- is refused as `Unforwarded::Statusless`
  rather than passed to `ureq`, whose reader takes a line feed alone, so
  that no proxy's `407` passes for the origin's answer.
- A server passes over one empty line before a request line, as RFC 9112
  section 2.2 asks, and refuses a second: empty lines without end would
  otherwise have the head read again at each, its limit the only bound.
- A field's list passes over its empty elements (RFC 9110 section
  5.6.1.2) where it frames a body; a framing field with none is refused.
- The harness has one HTTP/1.1 server, `atomos_testkit::http`, of which
  its directory, its mirror, its publisher, its receiver of logs and its
  scanner are configurations, and on which the tests' own ordinary
  servers stand; every head it reads is read by `receive`, each socket
  through `Uninterrupted` (§5d rule 38). A request's body is read after
  its length; one in chunks is answered `411 Length Required` (RFC 9112
  section 6.3), so that no second reader of chunks stands in the harness.
  Chunked coding is this crate's to read when a server of atomos's needs
  it (24-servingloop, 47-s3fork).
- Not every head is written by the crate yet; these writers remain by hand,
  each to move onto it:
  - the HTTPS client's `CONNECT` request and the forwarded request's
    credentials (`atomos-https` `proxy.rs`): the credentials are held in
    a `SecretBox`, which a `Request`'s plain bytes cannot hold, so the
    crate needs a writer that writes into one first;
  - the test daemon's request to `/` in its TLS checker (`handshake.rs`,
    `format!`);
  - the answers of the test daemon's page and dyndns provider (`page.rs`,
    `provider.rs`, `write!`): a field taken from a file of terms could
    write a head the reader refuses, which a `Response` would refuse to
    build.

## Amended 2026-12-26: messages, not heads alone (decision 0395)

The crate holds HTTP/1.1's messages now: a content's framing, the chunked
coding and its trailers, and a client's, a server's and an
intermediary's state machines adopted from ureq-proto 0.7.2 (decision
0395, roadmap M4.225). It is still pure -- no input or output but
`receive`, nothing asynchronous, `thiserror` its one dependency, and
`jiff` beside it since 2026-12-28 for HTTP's dates (roadmap M3.326) -- and
this record's reader is still the one reader of a head, under the machines
and of a trailer section. The version 1.0 left it: a head of any version
but HTTP/1.1 is refused as `Error::Version`, which a server answers `505`,
and `Version` is gone from the interface. `Request::body` and its `Body`
are `Request::framing` and `Framing`, the length bounded by the caller. A
request's target holds the characters a URI holds (RFC 3986 section 2):
the visible ones no URI holds -- `"`, `<`, `>`, `\`, `^`, `` ` ``, `{`, `|`,
`}` -- and a fragment's `#` are refused as `Error::Target`, stricter
than hyper, which refuses `<`, `>` and `` ` `` alone.

## Amended 2026-12-29: the authority read by atomos-uri (block uriref)

The reader of a request target's authority moved down into `atomos-uri`,
the one reader of URI references (decision 0366, amended 2026-12-29): an
IPv4 address only as four decimal numbers, an IPv6 address only in
brackets, a name's labels by `is_name_label`, every refusal saying what
was expected and the byte it stands at. `atomos-http` keeps HTTP's rules
on top of it -- no user information (RFC 9110 section 4.2.4), a host that
is not empty (section 4.2.1), `http` and `https` alone in the absolute
form, a scheme's own port dropped -- and depends on `thiserror` and
`atomos-uri`, a leaf below it that does no input or output either; it is
still pure.
