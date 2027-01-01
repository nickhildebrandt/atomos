# 0382 -- QUIC's transport, `atomos-quic`, adopted from quinn-proto: what is taken, trimmed and watched

**Date:** 2026-12-25, amended 2026-12-29 and 2027-01-01 (item 8) · **Status:** accepted · **Paragraphs:** §3, §4, §5,
§5d, §6, §7 · follows [decision 0149](0149-the-event-loop-adopted-from-calloop.md)
(adoption the one way to take in another's code), [decision
0125](0125-atomos-syscall.md) §6 (adopted code watched), [decision
0074](0074-the-cryptography-crate.md) (the one cryptography crate),
[decision 0261](0261-atomos-openssl-the-one-openssl-boundary.md)
(OpenSSL's binding) and [decision 0256](0256-one-standard-of-logging-and-diagnosis.md)
(one standard of logging) · D-20261224-1337 (the first contact of two
devices, its transport and pre-filter), D-20261224-1338 (quinn-proto
adopted, "brought to its standards and improved"), D-20261224-1450-4
(what atomos never calls is removed), D-20261225-0414-8 (adopted code
tested in full) · roadmap M4.189, hand-over B

## Context

The link attestation between two atomos devices (D-20261224-1337) runs
over QUIC: a version of the project's own, derived from the contact key,
whose Initials open only for a keyholder, so that the contact port is
silent to everyone else. Its packet protection and TLS handshake are the
QUIC provider of `atomos-cryptography` (hand-over A, block quicprovider);
its transport -- packets, frames, streams, loss recovery, congestion
control, address validation, connection IDs -- is quinn-proto's,
adopted (D-20261224-1338). quinn-proto 0.11.19 is the newest release
(crates.io's index, read 2026-12-24; checksum
`0e750cca55fe4f0439a15d0bb529da9651e79993e8e72c61a899a36d462befbe`). It
does no input or output, which suits a transport the service drives from
its own loop, and it has no `unsafe` but two `from_u64_unchecked` calls.

As it stands it does not meet atomos's rules: its cryptography is a trait
implemented for rustls over ring or aws-lc-rs; it logs through `tracing`;
its randomness is `rand`'s; its connection IDs are random or keyed by a
hash that is no MAC; its hash maps are `rustc-hash`'s, which a peer's keys
can flood; it carries 0-RTT, address-validation tokens, a token cache, a
bloom filter of used tokens, qlog, BBR version 1, draft versions and
zero-length connection IDs; and about 400 `unwrap`, `expect`, `panic!` and
`assert!` stand outside its tests. A measurement for 05-quicbbr found its
receiver closing connections with INTERNAL_ERROR "too many gaps in stream
buffer" on a real path.

## Decision

1. **QUIC's transport is `atomos-quic`, adopted from quinn-proto 0.11.19**
   (the crate manifest's origin, `ci/adopted/quinn-proto.sha256` and
   `.units`, the crate's `ATTRIBUTION.md`), with no default feature of
   upstream's: no rustls, ring or aws-lc-rs, and `#![forbid(unsafe_code)]`
   -- the two unchecked varint constructions are gone, a varint's size
   computed instead.
2. **One cryptography, by construction.** quinn's `crypto` traits
   (`Session`, `PacketKey`, `HeaderKey`, `ServerConfig`, `ClientConfig`,
   the HMAC and AEAD key traits) become concrete types over
   `atomos_cryptography::quic` -- `Cryptography` the project's links,
   `Session` a connection's handshake by OpenSSL, `PacketKey` and
   `HeaderKey` the provider's -- since atomos has one provider and a trait
   with one implementation would be code nothing else calls. A failure of
   OpenSSL or of the random source ends the connection with
   INTERNAL_ERROR, refuses to start it or drops the datagram, and says
   which; nothing is sent under a key that could not be made.
3. **Randomness is `atomos-cryptography`'s.** What a peer must not guess --
   connection IDs, the packet numbers skipped against optimistic
   acknowledgement, path challenges, a stateless reset's padding, a
   client's first destination ID -- is drawn from the system's random
   source (`random::public`); what is only spread -- the key-update
   interval, the spin bit's choice, reserved transport parameters -- from
   a `Seeded` generator seeded from it; no configuration sets the seed.
   `rand` and `rand_pcg` are not dependencies.
4. **Connection IDs carry their own proof.** Every ID an endpoint issues is
   16 bytes: 8 random and the first 8 of HMAC-SHA-256 over them under the
   endpoint's key, compared in constant time. A stateless reset token is
   HMAC-SHA-256 of the ID under a second key. An endpoint sends a
   stateless reset only for an ID its key made, and never where it is
   switched off -- the link's ends switch it off (the pre-filter's step 5).
5. **A Retry token is atomos's one seal.** It binds the client's address,
   the client's first destination ID and the time it was issued, counted
   in milliseconds from the server configuration's own `Instant` -- no wall
   clock -- sealed with AES-256-GCM-SIV (`atomos_cryptography::seal`). A
   token that does not open, names another address or is stale validates
   nothing, and the attempt goes on as one without a token, so that the
   server retries it: RFC 9000 section 8.1.3 has a server close such an
   attempt with INVALID_TOKEN, a SHOULD this departs from because the
   link answers a keyed Initial with a Retry and nothing else.
6. **The pre-filter is part of the crate** (`prefilter`, and the link's
   `link::Transport`, which puts it in front of an endpoint), reading
   headers with the crate's own parser and running D-20261224-1337's steps
   0 to 6 as the specification's REQ-QUIC-11 and REQ-QUIC-12 state them.
   Its budgets are the generic cell rate algorithm on the caller's
   monotonic clock, per source -- an IPv4 address, an IPv6 /64 -- and
   over all sources, the table of sources bounded and swept at most once
   a second. An Initial to a destination ID shorter than RFC 9000 section
   7.2's 8 bytes is dropped at step 2 with those that do not open, since
   the endpoint would answer it with a close, and the link answers a
   keyed Initial with a Retry or not at all. The budgets come last, as
   D-20261224-1337 orders the steps: a stranger's datagram costs at most
   one Initial key derivation and one open before it is dropped, and
   spends no budget a keyholder needs. A keyholder's Initial captured
   and replayed from forged sources opens each time; so that it cannot
   spend the overall budget and the table of sources and lock its holder
   out, the pre-filter holds, before the budgets, each opened Initial's
   destination ID with the source it first came from, until the Retry
   token's lifetime (the server configuration's, 15 seconds unless set)
   has passed. A copy from that source goes on -- a retransmission, the
   second Initial of a ClientHello in two -- and one from any other is
   dropped as a replay without charging a budget. The table holds at
   most the caller's `Budgets::first_destinations` IDs; full, and with
   none of its IDs' lifetimes over, it holds no new ID, which then goes
   on to the budgets as before, and it never gives up an ID it holds:
   only an Initial that opens adds one, so a replayer can fill it only
   with captured IDs, and pushing out the oldest would hand it a
   holder's. What remains: a replay that reaches the end before its
   holder's own copy holds the ID for the forged source, and the holder's
   copy is dropped -- that attempt is lost, and the holder's next one,
   under a new destination ID, passes; a holder whose address changes
   within the lifetime likewise sends a new ID and passes. The
   coordinator decided this on the adoption's independent review.
7. **The receiver holds any arrangement within its window** (REQ-QUIC-4):
   the stream assembler's bound of 1,024 chunks, which closed connections
   with INTERNAL_ERROR on a lossy path, is replaced by a bound of memory
   proportional to the receive window, whatever the arrangement: data is
   held in blocks of 4,096 bytes, each with a bitmap of the bytes that
   arrived, so that a block costs the same whether one frame or a hundred
   filled it; at worst the assembler holds 1.14 times the window in
   order, 1.27 times it unordered. An unordered read's credit is returned
   as it is read, and gaps in the CRYPTO stream are held as any stream's
   are, never an error.
8. **Removed, as atomos never calls it** (D-20261224-1450-4): rustls and
   ring/aws-lc-rs glue (`crypto/rustls.rs`, `crypto/ring_like.rs`); BBR
   version 1 (`congestion/bbr/`), which 05-quicbbr measured sending
   without bound; qlog (`connection/qlog.rs`) and the controllers'
   metrics only qlog read; the bloom token log and the client's token
   cache (`bloom_token_log.rs`, `token_memory_cache.rs`) and the issuing of
   NEW_TOKEN address-validation tokens (a received one is ignored); 0-RTT,
   which the link's provider has no early data for; the draft versions;
   zero-length connection IDs and their index; `cids_exhausted`; the
   time-source abstraction over the wall clock; the drop warner of an
   unhandled attempt; the deprecated `initiate_key_update`;
   `validate_resumption_from`; `constant_time.rs`, replaced by
   `atomos_cryptography::secret::equal`; `tracing` and its spans; and the
   `arbitrary`, `wasm` and `fuzzing` configurations; NewReno, CUBIC
   being the one controller; and every setting, getter, conversion and
   method no code or test of atomos calls, found when every line of the
   crate was brought under test (CONTRIBUTING §7). The crate's
   `ATTRIBUTION.md` lists each under "Not taken".
   *Amended 2026-12-29 (archreview-r72 item 6):* a caller is product code
   or a queued brief, never only the crate's own tests -- a part only its
   ported tests call is removed too. So went the ACK frequency draft
   (`connection/ack_frequency.rs`, codepoint 0xff04de1b, with its
   `ACK_FREQUENCY` and `IMMEDIATE_ACK` frames and `min_ack_delay`),
   RFC 9221's `DATAGRAM` frames (`connection/datagrams.rs`, with
   `max_datagram_frame_size` and the datagram buffers) and the server's
   preferred address (RFC 9000 section 9.6), each with its settings,
   transport parameter, frames and ported tests; a frame of theirs is
   unknown, a `FRAME_ENCODING_ERROR`. Segmentation offload and path MTU
   discovery stay because the queued brief 05-http3 uses them -- its
   server sends with GSO and GRO and discovers the path's MTU, where the
   link turns discovery off (`link/mod.rs`); migration stays until
   05-http3's item 3a decides it, on or off, against the cBPF steering of
   its connection IDs.
   *Amended 2027-01-01 (quicharden; norms-r8's finding norms-r8-8, RFC 9000
   section 17.4):* the spin bit's setting returns,
   `TransportConfig::allow_spin`, which the link's transport profile
   calls: the section has an implementation let an administrator switch
   the bit off, which removing the setter had taken away, and the link,
   silent to everyone without the contact key, lets no observer on the
   path time its round trips. The link's connections run that profile
   (`link::profile`, REQ-QUIC-19) in place of the defaults every
   application gets -- one bidirectional stream the starting end opens, no
   unidirectional one, windows of 16 KiB -- so that one keyholder holds a
   window's worth of the answering end, not the 325.5 MB the defaults let
   it take (archreview-r160's figure; measurement 0594, in the same form,
   320,848 kB); an HTTP/3 server sets a profile of its own.
   *Amended 2027-01-01* (testsalonegone3): `ATTRIBUTION.md` lists a
   whole unit of upstream under "Not taken" and a part within a unit it
   follows under "What atomos changed", as C-ORIGIN-1 reads the one and
   its own header says of the other; so went, with their ported tests,
   the connection ID's lifetime and its retirement by age, padding to
   the MTU, the keep-alive timer, stream priorities, a connection's send
   window set and its stream limit read after its start, the count of
   send streams, `Endpoint::refuse`, `EndpointEvent::drained`,
   `EcnCodepoint::from_bits` and `VarInt::MAX_SIZE`.
9. **Logging.** quinn's `tracing` calls are removed, not translated: the
   transport is a library without input or output, and what it sees is
   returned to its caller -- an event, an error, a drop with its reason
   (`prefilter::Dropped::word`) -- which the service says through
   `atomos_journal` (decision 0256).
10. **Dependencies kept, each for a reason.** `bytes` -- the buffers a
    datagram and a stream's data are shared in without a copy, through
    every reader and writer of the crate; replacing it would rewrite the
    crate's every signature for no gain, and it is in the workspace
    already. `slab` -- an endpoint's connections and waiting attempts, each
    under a handle that stays its own while it lives, reused after; a
    `Vec<Option<_>>` with a free list is what it is. `tinyvec` -- the ranges
    of packet numbers an acknowledgement names, the first two inline
    without an allocation; its `alloc` feature alone. `thiserror` as every
    library's error. `rustc-hash`, `lru-slab`, `fastbloom`, `rand`,
    `rand_pcg`, `ring`, `aws-lc-rs`, `rustls`, `rustls-platform-verifier`,
    `tracing`, `qlog`, `arbitrary` and `web-time` are not dependencies.
11. **The readers of a peer's bytes are strict, and none panics.** Every
    `unwrap`, `expect` and panic a peer's bytes reach is a transport
    error RFC 9000 names, or a drop. A frame type written in more bytes
    than it needs is PROTOCOL_VIOLATION (RFC 9000 section 12.4); a
    transport parameter given twice is malformed (section 7.4); STREAM or
    CRYPTO data ending past 2^62 is FRAME_ENCODING_ERROR (section 19.8);
    an application's CONNECTION_CLOSE in an Initial or Handshake packet is
    PROTOCOL_VIOLATION (section 12.4's table); a RETIRE_CONNECTION_ID of
    an ID never issued is PROTOCOL_VIOLATION (section 19.16).
12. **One structure, atomos's names.** quinn's 4,000-line `connection`
    module is split by concern (handshake, reception, transmission,
    recovery, migration); each directory module holds its tests beside it;
    errors are named for what failed (`Misconfigured`, `Unstarted`,
    `Unaccepted`, `Lost`, `Unread`, `Unwritten`, ...) as CONTRIBUTING §6
    names them, never `...Error`. No compatibility with quinn's names is
    kept: adopted code owes upstream no compatibility.
13. **Watched.** The upstream watch (`upstream-watch`, decision 0125 §6)
    makes a newer quinn-proto release a dated work item, and
    `cargo xtask adopted compare` holds the followed files
    (`ci/adopted/quinn-proto.sha256`, every file of 0.11.19's `src/` but
    those removed) to the release's.

## Consequences

- The link's service (04-hostkeytpm) drives `link::Transport` from its own
  loop and journals its drops by their words.
- quinn's own tests come with the crate (rule 47, D-20261225-0414-8),
  ported to the provider's link, beside the crate's own: the pre-filter's
  decision table and budgets, a stream across 5 % loss, 25 % reordering
  and 1 % duplication, a flood from many sources in a network of the
  test's own, OpenSSL's QUIC client's Initial read and opened by the
  crate's header parser, and fuzz targets for every reader of a peer's
  bytes.
- `openssl s_server` of OpenSSL 3.5.10, the build machines', has no
  `-quic`; the differential against OpenSSL's server waits for 3.6.
- A correct BBR is 05-quicbbr's.
