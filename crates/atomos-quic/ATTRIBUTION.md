# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| quinn-proto | crates.io | 0.11.19 | 0.11.19 | MIT OR Apache-2.0 |

This crate, QUIC's transport for the link attestation between two atomos
devices, is adopted code: **quinn-proto** 0.11.19 (repository
<https://github.com/quinn-rs/quinn>, crates.io's `quinn-proto-0.11.19.crate`,
SHA-256 `0e750cca55fe4f0439a15d0bb529da9651e79993e8e72c61a899a36d462befbe`),
taken in, trimmed to what atomos calls, restructured and held to atomos's
rules, as decision 0382 records. quinn-proto is named here as the origin
only; the code is atomos's own, held to atomos's whole standard, and
compatible with nothing upstream. Upstream is watched: the CI driver
(`cargo xtask adopted`) fails the `deps` stage where an advisory names the
version followed (the manifest's `follows`), and the upstream watch
(`upstream-watch`) makes a newer quinn-proto release a dated work item
(decision 0125 §6). `ci/adopted/quinn-proto.sha256` holds the SHA-256 of
each upstream file `## Files` lists, as the release carries it.

## Licence

quinn-proto is licensed "MIT OR Apache-2.0". atomos takes it under the
**Apache License, Version 2.0**, atomos's own licence (the text is in
`LICENSES/Apache-2.0.txt`). The MIT notice travels with the crate all the
same, word for word from `LICENSE-MIT` in that release:

    Copyright (c) 2018 The quinn Developers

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

Its authors, as its licence names them: the quinn Developers. atomos's
changes are licensed Apache-2.0. Every source file says in its header which
file of quinn-proto it follows and what is atomos's own.

## What atomos changed

- **One cryptography.** The `crypto` module is concrete types over
  `atomos-cryptography`'s QUIC provider -- its handshake and keys as the
  transport's session and keys -- in place of upstream's traits and its
  rustls, ring and aws-lc-rs glue (decisions 0074, 0261). Randomness is
  `atomos-cryptography`'s; hashing is std's keyed one, which no peer's keys
  can flood. `rand`, `rand_pcg`, `rustc-hash`, `lru-slab` and `fastbloom`
  are gone.
- **Connection IDs and tokens of atomos's own.** One generator issues
  every connection ID: 8 random bytes and the first 8 of their
  HMAC-SHA-256 under the endpoint's key, in place of upstream's random and
  hash-keyed ones; every ID is 16 bytes, so zero-length IDs, the index of
  connections by address they need, and `cids_exhausted` are gone. The
  Retry token is sealed with AES-256-GCM-SIV and the reset token is an
  HMAC; a Retry token counts time from the server configuration's own
  `Instant`, not the wall clock (`TimeSource` and `StdSystemTime` are
  gone).
- **No panic a peer reaches.** Every `unwrap`, `expect` and panic a peer's
  bytes reach is the transport error RFC 9000 names, or a drop; keys the
  provider cannot make end the connection with INTERNAL_ERROR
  (REQ-QUIC-8). The stream assembler is written anew: blocks of 4,096
  bytes with arrival bitmaps, its memory bounded by the receive window in
  place of upstream's bound of 1,024 chunks, so that it holds any
  arrangement of a stream's data within the window granted (REQ-QUIC-4).
  A peer's maximum UDP payload learnt during a path MTU search restarts
  the search below it, where upstream panicked in debug builds.
- **What the link never does is gone.** 0-RTT -- its keys, packets, the
  acceptance and rejection of early data and its retransmission after a
  Retry -- since the link's provider has no early data and every
  attestation is a fresh `psk_dhe_ke` handshake. NEW_TOKEN tokens, the
  token store and log traits, the Bloom token log and the token cache:
  the link retries every attempt and resumes nothing, and a received
  NEW_TOKEN is ignored. The draft versions (`DEFAULT_SUPPORTED_VERSIONS`):
  an endpoint speaks the project's links' versions. BBR version 1, which
  was measured sending without bound, and NewReno: CUBIC is the
  controller, and with NewReno `Controller::into_any`, the default
  `Controller::on_ack`, `CubicConfig::initial_window` and
  `TransportConfig::congestion_controller_factory` went. The deprecated
  `Connection::initiate_key_update` and
  `TransportParameters::validate_resumption_from`. `constant_time.rs`,
  replaced by `atomos_cryptography::secret::equal`.
- **What the caller sees is returned to it.** qlog, its configuration and
  sink, and the controllers' `metrics()`, which only qlog read, are gone:
  the transport returns what it sees to its caller (decision 0256).
  `tracing` and every span and event, and `IncomingImproperDropWarner`,
  are gone: an attempt dropped unhandled is the caller's to see, not a log
  line's. The `arbitrary`, `wasm` (`web-time`) and `fuzzing`
  configurations and the `rustls`, `ring`, `aws-lc-rs`,
  `platform-verifier`, `log`, `qlog`, `bloom` and `lock_tracking` features
  are gone.
- **Trimmed to what atomos calls** (CONTRIBUTING §5d rule 47). Settings
  nothing sets: `EndpointConfig`'s `supported_versions` (`new` takes them),
  `grease_quic_bit`, `min_reset_interval` and `rng_seed`; `ServerConfig`'s
  `incoming_buffer_size` and `incoming_buffer_size_total` (their bounds
  stay); `TransportConfig`'s `send_fairness`, `packet_threshold`,
  `time_threshold`, `initial_rtt`, `persistent_congestion_threshold`,
  `crypto_buffer_size` and `allow_spin`; `MtuDiscoveryConfig`'s
  `interval`, `black_hole_cooldown` and `minimum_change`. Conversions and
  forms nothing uses: `Misconfigured` from `TryFromIntError` and
  `VarIntBoundsExceeded`; `Display` of `Dir` and `StreamId`; `StreamId`
  from and to integers; `TransportError` and `u64` from a `Code`; `VarInt`
  from `u8`; `DerefMut` of `ConnectionId`; `ConnectionHandle` into `usize`
  and the slab's `Index` by it; `io::Error` from `ClosedStream`;
  `Retransmits` from an iterator. The range sets' API beyond what the send
  buffer and acknowledgements call: the B-tree set keeps `insert`, `min`,
  `pop_min` and `is_empty`, the array set loses `subtract`, `contains`,
  `min` and `Clone`. Streams: `SendStream::write_chunks` with its
  `BytesArray`, `ByteSlice` and `BytesSource` sources and `Written` (a
  write takes a slice), `SendStream::stopped` and `priority` (the code
  comes in `StreamEvent::Stopped`), `RecvStream::received_reset` (a reset
  comes through `Chunks::next`), `Streams::remote_open_streams`. The
  endpoint's `ignore`, `incoming_buffer_bytes` and `Incoming`'s
  `local_ip`, `remote_address` and `orig_dst_cid`, and
  `EndpointEvent::is_drained`: an attempt is accepted, retried or refused,
  never dropped unanswered -- one dropped holds its slot and its route
  until the endpoint goes, which the link never does.
  `ProtectedInitialHeader`'s `token_pos`: the header holds its token.
  Accessors and helpers nothing calls: `Connection`'s `congestion_state`,
  `crypto_session`, `has_pending_retransmits`, `local_address_changed`,
  `local_ip`, `rtt` and `min_rtt` (`stats` returns the path's round-trip
  times) and `path_mtu` (the same as `current_mtu`); `Recv::reset_code`,
  which only `received_reset` asked; `PendingStreamsQueue::clear`, which
  only the rejection of 0-RTT called; `Streams::state`, of the `fuzzing`
  configuration; `Header::is_1rtt` (its callers ask `is_short`); and
  `VarInt::from_u64_unchecked`, so that no value is made unchecked.
- **Cut along its seams.** `connection/mod.rs` is split into the
  transmission, reception, recovery, handshake and migration of its child
  modules; a directory module holds its tests beside it in `tests.rs`
  (CONTRIBUTING §5d), where upstream kept them inside the file. The error
  types are named for what did not happen (`## Names`).
- **atomos's own.** The link attestation's pre-filter (`src/prefilter/`),
  its transport (`src/link/`) and its payload (`src/payload/`).

## Changes taken

- `quinn-proto` issue 1082 -> `src/connection/transmission.rs` -- a datagram sent at the full MTU while any anti-amplification budget is left

## Upstream tests

quinn-proto 0.11.19 brings 300 test functions in 26 files (313 cases:
`range_set/tests.rs`'s 13 run for both sets). Each was read and given a
verdict: 259 run here, and 41 test what was removed or what no end of
the link can build. A ported test keeps upstream's oracle and is renamed
for what it holds (CONTRIBUTING §7); its doc comment says `Adapted:` and
how wherever its body had to change beyond what every test changed alike
(tracing dropped, the OpenSSL PSK configuration in place of rustls
certificates, the server-name argument gone, the seeded generator in
place of `rand`). Besides the ports, the crate's own tests hold each
reader of a peer's bytes against its grammar and with any bytes, the
pre-filter's steps and budgets, the link's transport end to end with
loss, reordering and duplication, and a model-based property test of a
connection's states; the readers' fuzz targets are in `fuzz/README.md`.

- `quinn-proto:src/bloom_token_log.rs` `bloom_token_log_conversion` -- not ported: the Bloom token log is not taken
- `quinn-proto:src/bloom_token_log.rs` `expected_hits_zero` -- not ported: the Bloom token log is not taken
- `quinn-proto:src/bloom_token_log.rs` `identity_hash_test` -- not ported: the Bloom token log is not taken
- `quinn-proto:src/bloom_token_log.rs` `k_num_zero` -- not ported: the Bloom token log is not taken
- `quinn-proto:src/bloom_token_log.rs` `max_bytes_zero` -- not ported: the Bloom token log is not taken
- `quinn-proto:src/bloom_token_log.rs` `optimal_k_num_test` -- not ported: the Bloom token log is not taken
- `quinn-proto:src/bloom_token_log.rs` `turn_over` -- not ported: the Bloom token log is not taken
- `quinn-proto:src/cid_generator.rs` -> `src/cid_generator/tests.rs`
- `quinn-proto:src/cid_queue.rs` -> `src/cid_queue/tests.rs`
- `quinn-proto:src/congestion/bbr/min_max.rs` `test` -- not ported: BBR version 1 is not taken
- `quinn-proto:src/congestion/cubic.rs` -> `src/congestion/cubic/tests.rs`
- `quinn-proto:src/connection/ack_frequency.rs` -> `src/connection/ack_frequency/tests.rs`
- `quinn-proto:src/connection/assembler.rs` -> `src/connection/assembler/tests.rs` -- the tests of defragmentation (`compact`, `defrag_with_missing_prefix`, `defrag_read_chunk`, the `*_compact` variants) hold the same reads of the storage written anew, which has no defragmentation; those of the chunk bound (`ordered_lossless_stream_is_not_rejected`, `defrag_respects_max_chunks_at_rounding_boundary`, `bounded_chunks_*`) hold the bound by the receive window that replaced it, and that more gaps than upstream held within the window read back whole
- `quinn-proto:src/connection/datagrams.rs` -> `src/connection/datagrams/tests.rs`
- `quinn-proto:src/connection/mod.rs` -> `src/connection/tests.rs`, `src/tests.rs`
- `quinn-proto:src/connection/mtud.rs` -> `src/connection/mtud/tests.rs` -- `mtu_discovery_with_peer_max_udp_payload_size_during_search_panics`: a peer's maximum learnt during a search restarts the search below it, where upstream panicked in debug builds
- `quinn-proto:src/connection/pacing.rs` -> `src/connection/pacing/tests.rs`, `src/congestion/cubic/tests.rs` -- the burst derived from the window and the round trip held in CUBIC's tests, as CUBIC sets it
- `quinn-proto:src/connection/paths.rs` -> `src/connection/paths/tests.rs`
- `quinn-proto:src/connection/send_buffer.rs` -> `src/connection/send_buffer/tests.rs`
- `quinn-proto:src/connection/spaces.rs` -> `src/connection/spaces/tests.rs`
- `quinn-proto:src/connection/streams/recv.rs` -> `src/connection/streams/recv/tests.rs`
- `quinn-proto:src/connection/streams/send.rs` `byte_slice` -- not ported: the send stream's chunk sources are gone, a write taking a slice
- `quinn-proto:src/connection/streams/send.rs` `bytes_array` -- not ported: the send stream's chunk sources are gone, a write taking a slice
- `quinn-proto:src/connection/streams/state.rs` -> `src/connection/streams/state/tests.rs`
- `quinn-proto:src/frame.rs` -> `src/frame/tests.rs`
- `quinn-proto:src/packet.rs` -> `src/packet/tests.rs`
- `quinn-proto:src/range_set/btree_range_set.rs` -> `src/range_set/tests.rs`
- `quinn-proto:src/range_set/btree_range_set.rs` `replace_contained` -- not ported: the B-tree range set's `replace` is gone, nothing calling it
- `quinn-proto:src/range_set/btree_range_set.rs` `replace_contains` -- not ported: the B-tree range set's `replace` is gone, nothing calling it
- `quinn-proto:src/range_set/btree_range_set.rs` `replace_empty` -- not ported: the B-tree range set's `replace` is gone, nothing calling it
- `quinn-proto:src/range_set/btree_range_set.rs` `replace_exact_pred` -- not ported: the B-tree range set's `replace` is gone, nothing calling it
- `quinn-proto:src/range_set/btree_range_set.rs` `replace_exact_succ` -- not ported: the B-tree range set's `replace` is gone, nothing calling it
- `quinn-proto:src/range_set/btree_range_set.rs` `replace_pred` -- not ported: the B-tree range set's `replace` is gone, nothing calling it
- `quinn-proto:src/range_set/btree_range_set.rs` `replace_succ` -- not ported: the B-tree range set's `replace` is gone, nothing calling it
- `quinn-proto:src/range_set/tests.rs` -> `src/range_set/tests.rs` -- its 13 run for both sets
- `quinn-proto:src/tests/mod.rs` -> `src/tests.rs`, `src/endpoint/tests.rs` -- `draft_version_compat` runs on the project's keyed version, the draft versions being gone
- `quinn-proto:src/tests/mod.rs` `alpn_mismatch` -- not ported: ALPN is fixed by the provider's policy, no end can offer another protocol, and the provider's own tests hold the refusal
- `quinn-proto:src/tests/mod.rs` `client_alpn_unset` -- not ported: ALPN is fixed by the provider's policy, no end can offer another protocol, and the provider's own tests hold the refusal
- `quinn-proto:src/tests/mod.rs` `handshake_anti_deadlock_probe` -- not ported: its case is a server flight larger than three client Initials, which a handshake without a certificate cannot build
- `quinn-proto:src/tests/mod.rs` `min_mtu_does_not_pad_zero_rtt_batch_tail` -- not ported: 0-RTT and resumption are not taken: the link's provider has no early data
- `quinn-proto:src/tests/mod.rs` `reject_missing_client_cert` -- not ported: the link is PSK alone, with no certificate
- `quinn-proto:src/tests/mod.rs` `reject_self_signed_server_cert` -- not ported: the link is PSK alone, with no certificate
- `quinn-proto:src/tests/mod.rs` `server_alpn_unset` -- not ported: ALPN is fixed by the provider's policy, no end can offer another protocol, and the provider's own tests hold the refusal
- `quinn-proto:src/tests/mod.rs` `server_can_send_3_inital_packets` -- not ported: its case is a server flight larger than three client Initials, which a handshake without a certificate cannot build
- `quinn-proto:src/tests/mod.rs` `zero_length_cid` -- not ported: every connection ID is 16 bytes
- `quinn-proto:src/tests/mod.rs` `zero_rtt_happypath` -- not ported: 0-RTT and resumption are not taken: the link's provider has no early data
- `quinn-proto:src/tests/mod.rs` `zero_rtt_incoming_buffer_size_total` -- not ported: 0-RTT and resumption are not taken: the link's provider has no early data
- `quinn-proto:src/tests/mod.rs` `zero_rtt_incoming_buffer_size` -- not ported: 0-RTT and resumption are not taken: the link's provider has no early data
- `quinn-proto:src/tests/mod.rs` `zero_rtt_rejection` -- not ported: 0-RTT and resumption are not taken: the link's provider has no early data
- `quinn-proto:src/tests/token.rs` -> `src/tests.rs` -- `retry_token_expired`: an expired token validates nothing and the attempt is retried, not closed with `INVALID_TOKEN` (decision 0382)
- `quinn-proto:src/tests/token.rs` `oversized_cached_initial_token` -- not ported: NEW_TOKEN, the token store and the token cache are not taken: the link retries every attempt and resumes nothing
- `quinn-proto:src/tests/token.rs` `retry_then_use_token` -- not ported: NEW_TOKEN, the token store and the token cache are not taken: the link retries every attempt and resumes nothing
- `quinn-proto:src/tests/token.rs` `use_same_token_twice` -- not ported: NEW_TOKEN, the token store and the token cache are not taken: the link retries every attempt and resumes nothing
- `quinn-proto:src/tests/token.rs` `use_token_expired` -- not ported: NEW_TOKEN, the token store and the token cache are not taken: the link retries every attempt and resumes nothing
- `quinn-proto:src/tests/token.rs` `use_token_then_retry` -- not ported: NEW_TOKEN, the token store and the token cache are not taken: the link retries every attempt and resumes nothing
- `quinn-proto:src/tests/token.rs` `use_token` -- not ported: NEW_TOKEN, the token store and the token cache are not taken: the link retries every attempt and resumes nothing
- `quinn-proto:src/token.rs` -> `src/token/tests.rs`
- `quinn-proto:src/token.rs` `validation_token_sanity` -- not ported: NEW_TOKEN, the token store and the token cache are not taken: the link retries every attempt and resumes nothing
- `quinn-proto:src/token_memory_cache.rs` `cache_test` -- not ported: NEW_TOKEN, the token store and the token cache are not taken: the link retries every attempt and resumes nothing
- `quinn-proto:src/token_memory_cache.rs` `zero_max_server_names` -- not ported: NEW_TOKEN, the token store and the token cache are not taken: the link retries every attempt and resumes nothing
- `quinn-proto:src/token_memory_cache.rs` `zero_queue_length` -- not ported: NEW_TOKEN, the token store and the token cache are not taken: the link retries every attempt and resumes nothing
- `quinn-proto:src/transport_parameters.rs` -> `src/transport_parameters/tests.rs`
- `quinn-proto:src/transport_parameters.rs` `resumption_params_validation` -- not ported: 0-RTT and resumption are not taken: the link's provider has no early data
- `quinn-proto` documentation examples: 3 -- two kept as written in `src/config/transport.rs`, those of the idle timeout; the third went with `TransportConfig::congestion_controller_factory`

## Names

Each item of a file followed whose name differs here, as quinn-proto
0.11.19 declares it.

- `quinn-proto:src/coding.rs` `BufExt` -> `src/coding.rs` `ReadCoded`
- `quinn-proto:src/coding.rs` `BufMutExt` -> `src/coding.rs` `WriteCoded`
- `quinn-proto:src/cid_queue.rs` `InsertError` -> `src/cid_queue/mod.rs` `Unqueued`
- `quinn-proto:src/config/mod.rs` `ConfigError` -> `src/config/mod.rs` `Misconfigured`
- `quinn-proto:src/connection/datagrams.rs` `SendDatagramError` -> `src/connection/datagrams/mod.rs` `Unsent`
- `quinn-proto:src/connection/mod.rs` `ConnectionError` -> `src/connection/mod.rs` `Lost`
- `quinn-proto:src/connection/streams/recv.rs` `ReadError` -> `src/connection/streams/recv/mod.rs` `Unread`
- `quinn-proto:src/connection/streams/recv.rs` `ReadableError` -> `src/connection/streams/recv/mod.rs` `Unreadable`
- `quinn-proto:src/connection/streams/send.rs` `WriteError` -> `src/connection/streams/send/mod.rs` `Unwritten`
- `quinn-proto:src/connection/streams/send.rs` `FinishError` -> `src/connection/streams/send/mod.rs` `Unfinished`
- `quinn-proto:src/crypto.rs` `CryptoError` -> `src/crypto/mod.rs` `Unprotected`
- `quinn-proto:src/crypto.rs` `ExportKeyingMaterialError` -> `src/crypto/mod.rs` `Unexported`
- `quinn-proto:src/endpoint.rs` `ConnectError` -> `src/endpoint/mod.rs` `Unstarted`
- `quinn-proto:src/endpoint.rs` `AcceptError` -> `src/endpoint/mod.rs` `Unaccepted`
- `quinn-proto:src/endpoint.rs` `RetryError` -> `src/endpoint/mod.rs` `Unretried`
- `quinn-proto:src/frame.rs` `IterErr` -> `src/frame/mod.rs` `Refusal`
- `quinn-proto:src/packet.rs` `PacketDecodeError` -> `src/packet/mod.rs` `Undecoded`
- `quinn-proto:src/token.rs` `TokenPayload::Retry` -> `src/token/mod.rs` `RetryToken`
- `quinn-proto:src/connection/mod.rs` `Connection::set_peer_params` -> `src/connection/handshake.rs` `Connection::handle_peer_params` -- its body within the handling of the peer's parameters, after the check of their connection IDs
- `quinn-proto:src/connection/mtud.rs` `BlackHoleDetector::largest_non_probe_lost` -> `src/connection/mtud/tests.rs` `largest_non_probe_lost` -- a helper of the tests, which alone asked it
- `quinn-proto:src/connection/mtud.rs` `BlackHoleDetector::suspicious_loss_burst_count` -> `src/connection/mtud/tests.rs` `suspicious_loss_bursts` -- a helper of the tests, which alone asked it
- `quinn-proto:src/connection/streams/mod.rs` `SendStream::write_source` -> `src/connection/streams/mod.rs` `SendStream::write` -- its body in the one write, which takes a slice
- `quinn-proto:src/connection/streams/recv.rs` `Chunks::finalize` -> `src/connection/streams/recv/mod.rs` `Chunks::release`
- `quinn-proto:src/connection/streams/recv.rs` `Chunks::finalize_inner` -> `src/connection/streams/recv/mod.rs` `Chunks::return_credit`
- `quinn-proto:src/connection/streams/recv.rs` `ChunksState::Finalized` -> `src/connection/streams/recv/mod.rs` `ChunksState::Finalised`
- `quinn-proto:src/shared.rs` `ConnectionId::from_buf` -> `src/shared.rs` `ConnectionId::from_buffer`
- `quinn-proto:src/transport_parameters.rs` `ParamState` -> `src/transport_parameters/mod.rs` `TransportParameterId::bit` -- a parameter read is a bit of one integer in place of a field of a struct a macro builds
- `quinn-proto:src/transport_parameters.rs` `TransportParameterId::try_from` -> `src/transport_parameters/mod.rs` `TransportParameterId::of`
- `quinn-proto:src/transport_parameters.rs` `decode_cid` -> `src/transport_parameters/mod.rs` `read_cid` -- a duplicate refused by the reader's bits

## Not taken

What of its upstream's `src/` the crate did not take, a unit each, and why
(CONTRIBUTING §5d rule 47; the units are `ci/adopted/quinn-proto.units`).
Within the units it follows, what was left out is said in `## What atomos
changed`.

- `quinn-proto:src/bloom_token_log.rs` -- the Bloom token log of NEW_TOKEN tokens: the link issues none and resumes nothing
- `quinn-proto:src/congestion/bbr/` -- BBR version 1, measured sending without bound: CUBIC is the controller
- `quinn-proto:src/congestion/new_reno.rs` -- NewReno: CUBIC is the controller, and nothing selects another
- `quinn-proto:src/constant_time.rs` -- replaced by `atomos_cryptography::secret::equal`
- `quinn-proto:src/crypto/` -- rustls and the ring and aws-lc-rs glue: atomos's one cryptography is OpenSSL's, through `atomos-cryptography`
- `quinn-proto:src/token_memory_cache.rs` -- the token cache of NEW_TOKEN tokens: the link retries every attempt and resumes nothing

## Files

- `quinn-proto:src/cid_generator.rs` -> `src/cid_generator/mod.rs` -- one generator, eight random bytes and the first eight of their HMAC-SHA-256 under the endpoint's key, in place of the random one and the one keyed by a hash that is no MAC: an endpoint tells the IDs it issued from forged ones by atomos's one MAC
- `quinn-proto:src/cid_generator.rs` -> `src/cid_generator/tests.rs` -- its test written for the one generator, with atomos's own of the IDs it refuses: upstream's two generators are one
- `quinn-proto:src/cid_queue.rs` -> `src/cid_queue/mod.rs` -- the ring's slots and the sequence arithmetic checked and saturating, `InsertError` named `Unqueued`: no peer's sequence number overflows it, and an error is named for what did not happen
- `quinn-proto:src/cid_queue.rs` -> `src/cid_queue/tests.rs` -- each test renamed for what it verifies: CONTRIBUTING §7
- `quinn-proto:src/coding.rs` -> `src/coding.rs` -- `BufExt` and `BufMutExt` named `ReadCoded` and `WriteCoded`, the `Result` alias written out, and a variable-length integer out of bounds a panic that says so: the traits are named for what they do, and the bound is the writer's to hold
- `quinn-proto:src/config/mod.rs` -> `src/config/mod.rs` -- the keys drawn from `atomos-cryptography`, the provider's cryptography in place of rustls, no token store, no clock of the wall and none of the settings nothing sets, `ConfigError` named `Misconfigured`: atomos has one cryptography, and the link resumes nothing
- own -> `src/config/tests.rs`
- `quinn-proto:src/config/transport.rs` -> `src/config/transport.rs` -- no 0-RTT, qlog or BBR, path MTU discovery off on the link, and the settings nothing sets removed: the link has no early data, the transport returns what it sees to its caller, and CUBIC is the controller
- `quinn-proto:src/congestion/cubic.rs` -> `src/congestion/cubic/mod.rs` -- the window's arithmetic saturating, the recovery's start asked by one method, `into_any` and the metrics gone: no value overflows, and only qlog read the metrics
- `quinn-proto:src/connection/pacing.rs` -> `src/congestion/cubic/mod.rs` -- the bounds of a burst, which CUBIC sets as it sets its pacing: the controller paces its window (05-quicbbr)
- `quinn-proto:src/congestion/cubic.rs` -> `src/congestion/cubic/tests.rs` -- each test renamed for what it verifies: CONTRIBUTING §7
- `quinn-proto:src/connection/pacing.rs` -> `src/congestion/cubic/tests.rs` -- the pacer's tests of a burst derived from the window and the round trip, held where CUBIC sets it: the controller paces its window (05-quicbbr)
- own -> `src/congestion/delivery/mod.rs`
- own -> `src/congestion/delivery/tests.rs`
- `quinn-proto:src/congestion.rs` -> `src/congestion/mod.rs` -- BBR, NewReno, `metrics`, `ControllerMetrics` and `into_any` removed, each packet sent told, one congestion event per acknowledgement or loss timeout, and the pacing a controller sets: CUBIC is the controller, nothing selects another, only qlog read the metrics, and a model-based controller reads what a loss-based one does not (05-quicbbr)
- own -> `src/congestion/tests.rs`
- `quinn-proto:src/connection/ack_frequency.rs` -> `src/connection/ack_frequency/mod.rs` -- the sequence number saturating at `VarInt::MAX` in place of an assertion: no state of a connection reaches a panic
- `quinn-proto:src/connection/ack_frequency.rs` -> `src/connection/ack_frequency/tests.rs` -- each test renamed for what it verifies: CONTRIBUTING §7
- `quinn-proto:src/connection/assembler.rs` -> `src/connection/assembler/mod.rs` -- its storage written anew, blocks of 4,096 bytes with arrival bitmaps bounded by the receive window, in place of a heap of chunks bounded by their count: it holds any arrangement of a stream's data within the window granted (REQ-QUIC-4)
- `quinn-proto:src/connection/assembler.rs` -> `src/connection/assembler/tests.rs` -- the tests of defragmentation and of the count of chunks hold the same reads of the storage written anew, and atomos's own properties of any arrangement and of the memory bound join them: the assembler has no defragmentation, and its bound is the window (REQ-QUIC-4)
- `quinn-proto:src/connection/cid_state.rs` -> `src/connection/cid_state.rs` -- tracing gone, std's keyed hash set in place of `FxHashSet`: no log line is the caller's view, and no peer's IDs flood a keyed hash
- `quinn-proto:src/connection/datagrams.rs` -> `src/connection/datagrams/mod.rs` -- lengths converted checked and saturating, tracing gone, `SendDatagramError` named `Unsent`: no length overflows, and a dropped datagram is the caller's to see
- `quinn-proto:src/connection/datagrams.rs` -> `src/connection/datagrams/tests.rs` -- each test renamed for what it verifies: CONTRIBUTING §7
- `quinn-proto:src/connection/mod.rs` -> `src/connection/handshake.rs` -- the handshake and its keys split out, a key the provider could not make ending the connection with INTERNAL_ERROR: the file is cut along its seams, and no panic is reachable (REQ-QUIC-8)
- `quinn-proto:src/connection/mod.rs` -> `src/connection/migration.rs` -- migration and the connection IDs split out, a path challenge drawn from the system's random source: the file is cut along its seams, and randomness is `atomos-cryptography`'s
- `quinn-proto:src/connection/mod.rs` -> `src/connection/mod.rs` -- split along its seams into the transmission, reception, recovery, handshake and migration of its child modules, without 0-RTT, qlog, tracing or the deprecated `initiate_key_update`, `ConnectionError` named `Lost`: the file is cut by concern, and what the link never uses is gone
- `quinn-proto:src/connection/mtud.rs` -> `src/connection/mtud/mod.rs` -- the debug assertions on the peer's maximum replaced by a restart of the search below it, tracing gone: a peer's transport parameters reach no panic
- `quinn-proto:src/connection/mtud.rs` -> `src/connection/mtud/tests.rs` -- each test renamed for what it verifies, and the peer's maximum learnt during a search restarting the search where upstream's test held a panic of debug builds: CONTRIBUTING §7, and no peer's parameters reach a panic
- `quinn-proto:src/connection/pacing.rs` -> `src/connection/pacing/mod.rs` -- the rate and the burst the congestion controller's, no longer derived here from its window, and an earlier timestamp answered without an assertion or a log line: the controller paces its window (05-quicbbr), and no state of a connection reaches a panic
- `quinn-proto:src/connection/pacing.rs` -> `src/connection/pacing/tests.rs` -- each test renamed for what it verifies, the rate and the burst the controller's: CONTRIBUTING §7, and the controller paces its window (05-quicbbr)
- `quinn-proto:src/connection/packet_builder.rs` -> `src/connection/packet_builder.rs` -- without 0-RTT or tracing spans, a packet whose protection cannot be laid ending its connection: the link has no early data, and no panic is reachable
- `quinn-proto:src/connection/packet_crypto.rs` -> `src/connection/packet_crypto.rs` -- without 0-RTT or tracing: the link's provider has no early data
- `quinn-proto:src/connection/paths.rs` -> `src/connection/paths/mod.rs` -- the qlog recovery metrics and tracing gone: the transport returns what it sees to its caller (decision 0256)
- `quinn-proto:src/connection/paths.rs` -> `src/connection/paths/tests.rs` -- its test renamed for what it verifies: CONTRIBUTING §7
- `quinn-proto:src/connection/mod.rs` -> `src/connection/reception.rs` -- the reception of packets and frames split out, what a peer's bytes reach ending in a transport error or a drop, a Retry taken as no acknowledgement of the first Initial, the client's congestion control and loss recovery reset by it instead: the file is cut along its seams, no peer's bytes reach a panic, and RFC 9002 section 6.3 asks it
- `quinn-proto:src/connection/mod.rs` -> `src/connection/recovery.rs` -- loss detection split out: the file is cut along its seams
- `quinn-proto:src/connection/send_buffer.rs` -> `src/connection/send_buffer/mod.rs` -- the offsets clamped to the buffer's bounds and counted from `base_offset`, the write's chunk sources gone: no offset underflows, and a write takes a slice
- `quinn-proto:src/connection/send_buffer.rs` -> `src/connection/send_buffer/tests.rs` -- each test renamed for what it verifies: CONTRIBUTING §7
- `quinn-proto:src/connection/spaces.rs` -> `src/connection/spaces/mod.rs` -- randomness `atomos-cryptography`'s, ECN's regressions values of `EcnInconsistent` in place of strings, tracing and `FxHashSet` gone: atomos has one random source, and each refusal is a value its caller tells apart
- `quinn-proto:src/connection/spaces.rs` -> `src/connection/spaces/tests.rs` -- each test renamed for what it verifies, with atomos's own of the ECN validation's outcomes and the sent packets' bounded tail: CONTRIBUTING §7
- `quinn-proto:src/connection/stats.rs` -> `src/connection/stats.rs` -- `FrameStats`'s `Debug` derived in place of written by hand: nothing reads its form
- `quinn-proto:src/connection/streams/mod.rs` -> `src/connection/streams/mod.rs` -- tracing, the chunk sources and `Written` gone, the stream errors named for what did not happen: a write takes a slice
- `quinn-proto:src/connection/streams/recv.rs` -> `src/connection/streams/recv/mod.rs` -- a final size below the data received refused before the assembler, `received_reset` gone, `ReadError` and `ReadableError` named `Unread` and `Unreadable`: the assembler's bound is the window, and a reset comes through `Chunks::next`
- `quinn-proto:src/connection/streams/recv.rs` -> `src/connection/streams/recv/tests.rs` -- its test renamed for what it verifies: CONTRIBUTING §7
- `quinn-proto:src/connection/streams/send.rs` -> `src/connection/streams/send/mod.rs` -- a write taking a slice in place of chunk sources, `stopped` and `priority` gone, `WriteError` and `FinishError` named `Unwritten` and `Unfinished`: nothing writes chunks, and the stop's code comes in `StreamEvent::Stopped`
- `quinn-proto:src/connection/streams/send.rs` -> `src/connection/streams/send/tests.rs` -- the tests of the chunk sources replaced by tests of the write itself: the sources are gone
- `quinn-proto:src/connection/streams/state.rs` -> `src/connection/streams/state/mod.rs` -- the rejection of 0-RTT, tracing and `FxHashMap` gone, the arms upstream held unreachable answered: the link has no early data, and no state of a connection reaches a panic
- `quinn-proto:src/connection/streams/state.rs` -> `src/connection/streams/state/tests.rs` -- each test renamed for what it verifies, with atomos's own of the gaps a stream holds and of an ordered read refused: CONTRIBUTING §7
- `quinn-proto:src/connection/mod.rs` -> `src/connection/tests.rs` -- its tests renamed for what each verifies: CONTRIBUTING §7
- `quinn-proto:src/connection/timer.rs` -> `src/connection/timer.rs` -- the count of timers read from `Timer::VALUES` in place of the number 10: the count follows the list
- `quinn-proto:src/connection/mod.rs` -> `src/connection/transmission.rs` -- the transmission of packets split out: the file is cut along its seams
- `quinn-proto:src/crypto.rs` -> `src/crypto/mod.rs` -- the traits replaced by concrete types over `atomos-cryptography`'s QUIC provider, `CryptoError` and `ExportKeyingMaterialError` named `Unprotected` and `Unexported`: atomos has one cryptography (decisions 0074, 0261)
- own -> `src/crypto/tests.rs`
- `quinn-proto:src/endpoint.rs` -> `src/endpoint/mod.rs` -- the provider's cryptography, connection IDs of one length with their MAC, the Retry token alone, every key and draw refused out loud, without `ignore`, zero-length IDs or the draft versions, `ConnectError`, `AcceptError` and `RetryError` named `Unstarted`, `Unaccepted` and `Unretried`: an attempt is accepted, retried or refused, never dropped unanswered
- `quinn-proto:src/tests/mod.rs` -> `src/endpoint/tests.rs` -- the end-to-end tests of streams, datagrams, MTU and ACK frequency beside the endpoint, each renamed for what it verifies: CONTRIBUTING §7
- `quinn-proto:src/frame.rs` -> `src/frame/mod.rs` -- lengths and types converted checked, `arbitrary` and `FrameStruct` gone, `IterErr` named `Refusal`: no frame a peer sends reaches a panic
- `quinn-proto:src/frame.rs` -> `src/frame/tests.rs` -- its tests renamed for what each verifies, with atomos's own: CONTRIBUTING §7
- `quinn-proto:src/lib.rs` -> `src/lib.rs` -- unsafe code forbidden, the modules and their exports trimmed to what atomos calls: CONTRIBUTING §5d rule 47
- own -> `src/link/mod.rs`
- `quinn-proto:src/packet.rs` -> `src/packet/mod.rs` -- lengths computed checked, `ProtectedInitialHeader`'s `token_pos` gone, `PacketDecodeError` named `Undecoded`: no peer's header reaches a panic, and the header holds its token
- `quinn-proto:src/packet.rs` -> `src/packet/tests.rs` -- its tests renamed for what each verifies, with atomos's own: CONTRIBUTING §7
- own -> `src/payload/mod.rs`
- own -> `src/payload/tests.rs`
- own -> `src/prefilter/mod.rs`
- own -> `src/prefilter/tests.rs`
- `quinn-proto:src/range_set/array_range_set.rs` -> `src/range_set/array_range_set.rs` -- `subtract`, `contains`, `min` and `Clone` removed: nothing calls them
- `quinn-proto:src/range_set/btree_range_set.rs` -> `src/range_set/btree_range_set.rs` -- all but `insert`, `min`, `pop_min` and `is_empty` removed: nothing calls the rest
- `quinn-proto:src/range_set/mod.rs` -> `src/range_set/mod.rs` -- unchanged but for format
- `quinn-proto:src/range_set/tests.rs` -> `src/range_set/tests.rs` -- the tests both sets share as functions over a trait in place of a macro, each renamed for what it verifies: CONTRIBUTING §7
- `quinn-proto:src/range_set/btree_range_set.rs` -> `src/range_set/tests.rs` -- the B-tree set's own tests beside the shared ones, those of `replace` and of removal gone: nothing calls them
- `quinn-proto:src/shared.rs` -> `src/shared.rs` -- a connection ID's length bounded in place of a debug assertion, `is_drained` gone: no length reaches a panic, and nothing asks it
- `quinn-proto:src/tests/mod.rs` -> `src/tests.rs` -- the pair of endpoints and the connection-level tests on the link's pre-shared key in place of certificates, without tracing or a key log, each connection's events and timer kept apart: the link is PSK alone and logs nothing
- `quinn-proto:src/tests/token.rs` -> `src/tests.rs` -- the Retry tests beside the pair, an expired token retried in place of closed with `INVALID_TOKEN`: the link issues no NEW_TOKEN tokens (decision 0382)
- `quinn-proto:src/tests/util.rs` -> `src/tests.rs` -- the pair's simulated network beside its tests, without tracing or a key log: the link logs nothing
- `quinn-proto:src/token.rs` -> `src/token/mod.rs` -- the Retry token alone, sealed with AES-256-GCM-SIV, the stateless reset token an HMAC, `TokenPayload::Retry` a `RetryToken` of its own: the link issues no NEW_TOKEN tokens, and atomos has one seal and one MAC
- `quinn-proto:src/token.rs` -> `src/token/tests.rs` -- its tests of the Retry token, renamed for what each verifies: the NEW_TOKEN token is gone
- `quinn-proto:src/transport_error.rs` -> `src/transport_error.rs` -- the error's text from one function through `thiserror` in place of a `Display` written by hand, `TransportError` and `u64` from a `Code` gone: the crate's errors are written alike, and nothing converts a code
- `quinn-proto:src/transport_parameters.rs` -> `src/transport_parameters/mod.rs` -- the parameters declared plainly in place of the `apply_params` macro, randomness `atomos-cryptography`'s, `validate_resumption_from` gone: the link resumes nothing, and atomos has one random source
- `quinn-proto:src/transport_parameters.rs` -> `src/transport_parameters/tests.rs` -- its tests renamed for what each verifies, with atomos's own: CONTRIBUTING §7
- `quinn-proto:src/varint.rs` -> `src/varint/mod.rs` -- `from_u64_unchecked` and `arbitrary` gone, the encoded size a function of its own: no value is made unchecked
- own -> `src/varint/tests.rs`
