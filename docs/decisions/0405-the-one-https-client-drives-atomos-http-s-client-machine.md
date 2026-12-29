# 0405 -- The one HTTPS client drives atomos-http's client machine; ureq and ureq-proto leave

**Date:** 2026-12-27 · **Status:** amended; accepted 2026-12-27, the implementation
details of the brief 03-httpsclient, decided by the block httpsclient
within §4, §5a and §5d under the owner's D-20261226-1648 ("one style, one
spelling ... Old legacy is supported no longer") · **Amends:**
[0305](0305-escl-over-ipp-usb.md) (a response over a link is read by the
client machine, not by a framing of its own on ureq-proto's reader) and
[0395](0395-http-1-1-s-messages-adopted-from-ureq-proto.md) (its
consequence "the HTTPS client still asks through `ureq`" is done) ·
**Amended by:** the coordinator's ruling of 2026-12-29 (block
httpconformance, roadmap M4.284, archreview-r98 R98-9: point 7's fields
of a content a redirect to `GET` drops, a closed list, and an empty
`Location` as none) and the amendment of 2026-12-31 (block connectanswer,
the coordinator's ruling of 2026-12-30 on httprules-1 (a): a tunnel opens
on any `2xx`, point 8), both at the end · **Paragraphs:** §4, §5, §5d rules 22, 38, 45 · roadmap M4.244, M0.50

## Context

Decision 0395 adopted ureq-proto's state machines into `atomos-http` and
left the HTTPS client on `ureq`, with `ureq-proto` 0.6.4 beside it as the
reader of a response's head over IPP over USB (0305). Two readers of every
answer stood in the workspace, the foreign one with a remote abort
(archreview-r80 R80-2: ureq-proto 0.6.4's `parser.rs:65` `expect` on a
field name of 65,536 bytes, fixed upstream in 0.7.0 by its PR #44, no
advisory). The proxy step, the TLS step and the TCP step were already
atomos's own; what `ureq` added was a driver, a pool and its own
timeouts, which the crate held to its policy by `clippy.toml` rules over
`ureq`'s constructors.

## Decision

1. **One reader of an answer, one driver.** The one client's driver
   writes every request and reads every answer through atomos-http's
   client machine (`client::Idle` to `Done`), over TCP, TLS, a proxy's
   tunnel -- its `CONNECT` asked and its answer read by the same machine
   to its final head, a byte at a time, `Untunnelled::Framed` still
   judging the answer's fields (**amended 2026-12-31**, below: that
   variant is gone, and any `2xx` opens the tunnel) -- or a link alike. The driver is a crate
   of its own, `atomos-http-agent`, generic over the stream it is handed
   (`Stream`, `Connect`) and holding no TLS and no network: `atomos-https`
   adds the trust and the network on it -- the resolver, TCP, the proxies,
   TLS -- and its `Client` is the driver's client made with them, so that
   a program that relays HTTP over a device's links (atomos-ippusb,
   01-usbprint) asks through the driver alone and links no OpenSSL. One
   driver, no feature: the coordinator's ruling on the review of
   httpsclient, 2026-12-27. The head is read by decision 0336's reader within
   `Limits::STANDARD` (a line of 8 KiB, 100 fields, a head of 64 KiB); a
   content by the machine's decoder within its own limits (extensions and
   trailers 16 KiB, 16 interim answers). HTTP/1.0 is refused, a proxy's
   `CONNECT` answer included. `ureq`, `ureq-proto` and the two crates only
   they brought (`percent-encoding`, `utf8-zero`; `httparse` in the fuzz
   workspace) leave both locks.
2. **Every wait bounded by the policy's steps.** A request's whole
   deadline and each step's time (resolve, connect with the tunnel and the
   handshake, send, answer, body) are one `Times`; a read that passes the
   nearer of its step's and the whole deadline is said as that step's
   `Failure::Late`, a peer silent past the policy's silence as
   `StoodStill`.
3. **A link reads what is certain.** Over IPP over USB the driver asks an
   interface for no more than the machine says is certain to come of the
   answer (`Downloading::certain`: one byte of a head or a chunk's line,
   the rest of a length, a chunk's data and the least of its end), so that
   no transfer takes a byte of the next answer; stray bytes before a
   status line are passed over within 64 KiB; an answer abandoned is read
   on to its end by the same machine or the interface reset, as 0305 said;
   an answer whose content ends with the close alone, which a link never
   makes, is refused at its head (`Failure::Unbounded`,
   `Downloading::close_delimited`). `crate::framing` goes.
4. **Connection reuse is the machine's verdict.** A connection is kept
   only where `Done::next` says the exchange finished cleanly, for at most
   15 s and three a host, ten in all by default. A request whose kept
   connection is found closed or reset before any byte of an answer --
   never one whose time ran out -- is asked once more on a fresh
   connection where its method is idempotent and its body can be sent
   again (RFC 9112 section 9.3.1) -- over TLS too, where the server's end
   without its closure is said as `Incomplete`; a `POST` is never asked
   twice by the client.
5. **The seam for HTTP/2.** Every TLS connection offers `http/1.1` alone
   by ALPN (`tls::Client::offering`, `tls::Device::offering`); a server
   that speaks none of it ends the handshake with its alert, said as TLS's
   refusal. The protocol agreed is read in one place, `atomos-https`'s
   `Trust::secured`: none or `http/1.1` is taken, any other refused as
   TLS's refusal naming it. 03-http2 adds `h2` to the offer and its driver
   behind that place (roadmap M4.255).
6. **One resolver.** `resolver.rs` (lane dnsonce2's text, coretech-r18) is
   the one module: `socket_addresses`, `Remembering`, and the driver's
   `Addressing`. It asks `getaddrinfo` itself, through atomos-syscall's
   `net::netdb`, and asks again by `EAI_AGAIN`'s code, never glibc's words
   (M0.50, ruling 8 of coretech-r17).
7. **Redirects as before, and stricter.** `301`, `302` and `303` become
   `GET` (a `HEAD` stays) and drop the body's `Content-Type`, `307` and
   `308` keep the method and a body that can be sent again, and are the
   answer for a `DELETE` -- a deletion is carried to no address its caller
   did not name, the redirect the caller's to follow or not;
   `Authorization` and `Cookie` are dropped on every hop, a caller's
   `Host` and `Proxy-Authorization` on a hop to another host; a `3xx`
   without `Location` is the answer. A `Location` is read and resolved
   against the address it came from by the one reader of URI references,
   `atomos-uri`'s `Reference` (RFC 3986 sections 4.1 and 5.2; a leaf on
   `thiserror` alone, Apache-2.0, built here for the brief 03-uriref, which
   adds its normalisation and moves the other readers onto it) -- a
   relative path merged with its directory, dot segments removed -- as
   a feed's CDN answers one (`Location: epss_scores-2026-12-27.csv.gz`);
   an address of a scheme not HTTP's is a redirect not followed.
8. **A tunnel's answer frames nothing.** A `2xx` to `CONNECT` that carries
   `Content-Length` or `Transfer-Encoding` opens no tunnel
   (`Untunnelled::Framed`, RFC 9110 section 9.3.6), where RFC 9112
   section 6.3 lets a client ignore them: the bytes after its head are
   the tunnel's or its content's, and no reading of them is safe.
   **Amended 2026-12-31** (below, "Amendment of 2026-12-31"): any `2xx`
   opens the tunnel, both fields ignored.
9. **One reader of a field's parameters and challenges** (archreview-r72,
   R72-10). atomos-http's private reader of a chunk's extensions is the
   public reader of RFC 9110's parameters and challenge lists
   (`parameter`: sections 5.6.4 to 5.6.6 and 11 -- a quoted-pair read,
   names compared without case, a repeated parameter refused, several
   challenges read), its writer beside it; atomos-oci's registry client
   reads `WWW-Authenticate` through it and takes the `Bearer` challenge,
   its own grammar gone, and the fuzz target `read_names` reads and writes
   back through the same grammar. The token's address is still escaped by
   atomos-oci itself (`Challenge::token_url`): atomos-uri's percent coder
   stands on train J alone, and the move onto it is 03-uriref's item 4.

## Measurement

In the tree, atomos-https's `tests/measured.rs`, a measurement run by hand
(CONTRIBUTING.md §5d rule 33):

```sh
cargo test --release --locked -p atomos-https --test measured -- --ignored --nocapture
```

It asks through the public API alone. The same file therefore ran
unchanged on develop 9cf6fc5870, the client on `ureq` 3.4.2, except for
one line: the link's client there is `atomos_https::Client::over`. Each
case's servers are the test's own, on the loopback or in memory. Each
answers from a buffer built once, through the same server code for both
clients.

The five cases:

- *kept*: a `GET` of 1 KiB over one kept connection.
- *fresh*: the same, a new connection for each request, which the server
  closes.
- *TLS*: *kept* over TLS.
- *chunked*: 1 MiB in chunks of 16 KiB.
- *link*: 1 KiB over an in-memory device link.

The time per request is the median of three runs, after 100 requests to
warm up. A run is 20,000 requests (*fresh* 5,000, *chunked* 500).

Allocations per request come from DHAT, counted from outside the program
since a counting allocator would need `unsafe`. The command is:

```sh
ATOMOS_MEASURED_CASE=<case> ATOMOS_MEASURED_ROUNDS=<n> \
  valgrind --tool=dhat <the test binary> --ignored \
  --exact the_one_client_s_time_per_request_in_every_case
```

It ran at n and 2n: 1,000 and 2,000; *fresh* 500 and 1,000; *chunked* 50
and 100. The difference of the two totals is divided by three times the
difference of n, because each count runs three times. The servers' own
per-request allocations stay in (only the TLS server makes any) and are
equal for both clients.

| Case | This client, time | `ureq`, time | This client, allocations / bytes | `ureq`, allocations / bytes |
| --- | --- | --- | --- | --- |
| kept | 29.9 us | 37.1 us | 29 / 2,357 | 49 / 8,170 |
| fresh | 328.9 us | 189.9 us | 46 / 23,477 | 65 / 275,199 |
| TLS | 40.1 us | 40.0 us | 35 / 69,176 | 66 / 76,854 |
| chunked | 470.4 us | 319.2 us | 92 / 8,423,750 | 114 / 8,396,665 |
| link | 14.5 us | 13.7 us | 36 / 53,409 | 65 / 289,412 |

For comparison, the *kept* case on hyper 1.13.1 (`client::conn::http1`,
tokio's current-thread runtime) took 22.0 us, with 11 allocations and
9,360 bytes per request. That bench lies out of the tree (hyper is no
dependency of the workspace), and its server is a plain loopback server
of the same shape.

The table's times come from one build machine of 64 cores (AMD EPYC
9V45), on 2026-12-27. The two trees ran one right after the other, at a
load of 86 and 84. The build machines were shared with other builds, at
loads from 35 to 186. Across all runs, on two such machines (six of this
client, five of `ureq`), the medians moved further than the two clients
differ in most cases:

| Case | This client | `ureq` |
| --- | --- | --- |
| kept | 28.2 to 32.5 us | 29.6 to 37.1 us |
| fresh | 119 to 486 us | 110 to 550 us |
| TLS | 36.3 to 40.1 us | 34.0 to 42.1 us |
| link | 10.3 to 14.6 us | 8.4 to 13.9 us |

*fresh* is dominated by the connection and by the test server's thread for
each connection. It came out faster for one client in some pairs and for
the other in the rest. Its system calls per request are the same for
both clients, except two more `setsockopt` calls for this one (strace).

*chunked* was the exception, and is mended. In the pairs above this
client was slower in all five, by 1.3 to 3.3 times (its medians 287 to
1,209 us, the original's 168 to 411 us). The cause, counted by `strace
-c` over 600 requests: per 1 MiB answer, this client and its server made
69 `recvfrom` and 140 `setsockopt` calls, the original 12 and 22. The
driver read 16 KiB at a time, where `ureq` reads up to 128 KiB, and each
read sets the socket's timeout anew (`Uninterrupted`, read by read).

A connection's read now asks for 16 KiB first and twice as much after
each read that filled what it asked for, up to 128 KiB
(`next_received`): a small answer is given no larger buffer to fill, a
large body is read in few reads. Counted the same way afterwards, over
900 requests (`ATOMOS_MEASURED_ROUNDS=200`: three runs of 200 after 100
each to warm up), a 1 MiB answer takes 11.3 `recvfrom` and 24.6
`setsockopt` calls, the original's 12 and 22. Its time in two runs on the
same machine, at a load of 84 to 116: 392 and 219 us, inside the
original's 168 to 411.

DHAT names
where the 29 are made: the answer's fields as the head reader takes them
and the vector that holds them, the request's fields, the address's
authority written into text twice (`Authority`'s `Display`, by
`Target::read`), the head's buffer and the body's, sized by its length.
hyper makes fewer, larger blocks. An `Address` read once into one text,
and the head's buffer kept with its connection, are roadmap M4.256's,
measured by this file.

## Alternatives

- **ureq 3 kept, its reader swapped**: ureq reads by ureq-proto alone, and
  its driver, pool and timeouts are what the policy had to be held to by
  rules over its constructors. Two state machines for one protocol.
- **hyper**: brings tokio; atomos's servers and clients are not async
  (decision 0381's reactor serves the servers), and hyper's own reader is
  httparse, which 0336 left behind.
- **The link's framing kept beside the machine**: a second reader of an
  answer's end, the one R80-2 found the abort in.

## Consequences

- `Failure` gains `Malformed` (no HTTP/1.1 answer) and `Unwritable` (a
  request the machine refuses to write -- a framing field of the caller's
  among them -- refused before any connection); `Incomplete` moves to
  `failure`; `Unbounded` says an answer over a link that only the close
  would end.
- The driver's crate `atomos-http-agent` stands below `atomos-https`:
  atomos-escl drives its scanner through it, whichever way the scanner is
  reached, and atomos-scand's links reach it without the trust store;
  `device_refusal` and `refused_by_proxy` stay `atomos-https`'s, the
  refusals of its TLS and its proxies. The resolver's clock is its own,
  private (`Clock`, `Monotonic`), and no longer TLS's.
- `clippy.toml`'s and `ci/owners.tsv`'s rows over `ureq`'s constructors,
  readers and types go; the two crates stay refused: their `crate` rows
  keep standing with no owner, a ban in `deny.toml` with no wrappers, so
  that no crate takes a second reader of answers back, nor the remote
  abort its field reader had (archreview-r80, R80-2).
- Tests that read HTTP/1.0 pages (`openssl s_server -www`) read a whole
  HTTP/1.1 answer instead (`-HTTP`).
- The differential against a server outside atomos runs in the guest
  (roadmap M4.254): every plain-HTTP page a project's test asks with `GET`
  or `HEAD` is read by Debian's curl and again by this client, as the test
  daemon's `ask-page` in the same namespace, and its claim fails where the
  two read the status, the media type or the content apart -- Debian's
  nginx in the QEMU project `applied`, named by its claim
  `applied::an_application_is_asked_as_its_people_ask_it_and_broken`.
  nginx is run by no host test: an external command no exception of §3
  grants.
- Not here, each carried by its row: the technologies table's row for the
  client's primitive (roadmap M0.509, the block onetechnology1, not on
  this base); HTTP/2 (roadmap M4.255, the brief 03-http2); the token
  address's escaping onto atomos-uri's percent coder (the brief 03-uriref,
  its item 4); fewer allocations per request (roadmap M4.256).

## Amended 2026-12-29: what a redirect to `GET` drops, and an empty `Location`

*By the coordinator's ruling of 2026-12-29 (block httpconformance,
roadmap M4.284; archreview-r98 R98-9).* Point 7 said a `301`, `302` or
`303` that makes a request a `GET` drops "the body's `Content-Type`", and
that a `3xx` "without `Location`" is the answer. A `GET` has no content,
so every field that describes the content it no longer carries goes, and
a `Location` that names nothing is no `Location`.

1. **A redirect that makes the request a `GET` drops every field that
   describes its content, by a closed list** (`atomos-http-agent`'s
   `CONTENT`, `REQ-HTTP-32`), each for its reason:
   - `Content-Encoding`, `Content-Language` and `Content-Type`: the
     representation's codings, language and media type (RFC 9110 sections
     8.4, 8.5, 8.3);
   - `Content-Length`: its length (section 8.6);
   - `Content-Location`: the address of the representation sent (section
     8.7);
   - `Last-Modified`: when the representation sent last changed (section
     8.8.2) -- these seven are the ones RFC 9110 section 15.4 item 5
     names;
   - `Content-Range`: the part of a representation the content is
     (section 14.4);
   - `Content-Digest`, `Repr-Digest`, `Digest` and `Content-MD5`: digests
     of the content or of the representation (RFC 9530; RFC 3230, which
     RFC 9530 obsoletes; RFC 1864, which RFC 7231 took out);
   - `Content-Disposition`: how the content is presented and named (RFC
     6266, RFC 7578).

   A `307` or `308` keeps the method and the content, and every one of
   them with it.
2. **An empty `Location` is none** (`REQ-HTTP-33`): the `3xx` it came on
   is the answer, handed to the caller as it came, whose status the
   caller judges as no success -- no redirect is followed and nothing is
   asked again.
3. **Credentials unchanged** (`REQ-HTTP-35`, `REQ-HTTP-36`): `Authorization`
   and `Cookie` are dropped on every hop, a caller's `Host` and
   `Proxy-Authorization` on a hop to another host, a caller's `Host` not
   restored by a later hop back to the first host.

## Amendment of 2026-12-31: a tunnel opens on any `2xx` (block connectanswer)

The coordinator's ruling of 2026-12-30 18:50 on httprules-1 (a) (the
standards review norms-r22, its finding norms-r22-1): comply.

Point 8 said that a `2xx` to `CONNECT` carrying `Content-Length` or
`Transfer-Encoding` opens no tunnel, refused as `Untunnelled::Framed`, and
read RFC 9112 section 6.3 as letting a client ignore the two fields. The
reading was wrong: RFC 9110 section 9.3.6 and RFC 9112 section 6.3, rule
2, both require a client to ignore them, since such an answer has no
content. The refusal was the one place where atomos broke that rule.
atomos-http's client machine already frames a `2xx` to `CONNECT` as empty
whatever its fields say. So behind a proxy that writes `Content-Length: 0`
on its `200 Connection established`, no atomos program could open an
HTTPS connection.

Point 8 now reads: **any `2xx` to `CONNECT` opens the tunnel, its
`Content-Length` and `Transfer-Encoding` ignored** (`Proxy::opened`).
`Untunnelled::Framed` goes. Ignoring the fields smuggles nothing:

- the client speaks first in a tunnel, its TLS ClientHello;
- the answer's head is read a byte at a time and nothing after it is
  taken (point 1);
- whatever a proxy sends after its head is the tunnel's, handed to TLS as
  it came, and a handshake refuses bytes that are no server's.

The tests hold the four framings -- `Content-Length: 0`, `Content-Length:
5`, `Transfer-Encoding: chunked`, and both -- each opening a tunnel with a
TLS exchange behind it. curl, through the same stand-in proxy, reads them
the same way. A proxy's bytes before the client's first end the handshake
with TLS's error, for both clients.
