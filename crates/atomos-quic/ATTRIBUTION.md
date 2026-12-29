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
(decision 0125 §6).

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

## What was taken, file by file

Each file of quinn-proto 0.11.19's `src/` that atomos keeps, and where it
lies now; a directory module holds its tests beside it in `tests.rs`
(CONTRIBUTING §5d), where upstream kept them inside the file.

| quinn-proto 0.11.19 | atomos-quic |
|---|---|
| `src/lib.rs` | `crates/atomos-quic/src/lib.rs` |
| `src/cid_generator.rs` | `crates/atomos-quic/src/cid_generator/mod.rs` (one HMAC generator in place of upstream's two) |
| `src/cid_queue.rs` | `crates/atomos-quic/src/cid_queue/mod.rs` |
| `src/coding.rs` | `crates/atomos-quic/src/coding.rs` |
| `src/config/mod.rs` | `crates/atomos-quic/src/config/mod.rs` |
| `src/config/transport.rs` | `crates/atomos-quic/src/config/transport.rs` |
| `src/congestion.rs` | `crates/atomos-quic/src/congestion/mod.rs` |
| `src/congestion/cubic.rs` | `crates/atomos-quic/src/congestion/cubic/mod.rs` |
| `src/connection/mod.rs` | `crates/atomos-quic/src/connection/mod.rs`, split by concern into `crates/atomos-quic/src/connection/handshake.rs`, `crates/atomos-quic/src/connection/migration.rs`, `crates/atomos-quic/src/connection/reception.rs`, `crates/atomos-quic/src/connection/recovery.rs` and `crates/atomos-quic/src/connection/transmission.rs` |
| `src/connection/assembler.rs` | `crates/atomos-quic/src/connection/assembler/mod.rs` (rewritten: blocks of 4,096 bytes with arrival bitmaps) |
| `src/connection/cid_state.rs` | `crates/atomos-quic/src/connection/cid_state.rs` |
| `src/connection/mtud.rs` | `crates/atomos-quic/src/connection/mtud/mod.rs` |
| `src/connection/pacing.rs` | `crates/atomos-quic/src/connection/pacing/mod.rs` |
| `src/connection/packet_builder.rs` | `crates/atomos-quic/src/connection/packet_builder.rs` |
| `src/connection/packet_crypto.rs` | `crates/atomos-quic/src/connection/packet_crypto.rs` |
| `src/connection/paths.rs` | `crates/atomos-quic/src/connection/paths/mod.rs` |
| `src/connection/send_buffer.rs` | `crates/atomos-quic/src/connection/send_buffer/mod.rs` |
| `src/connection/spaces.rs` | `crates/atomos-quic/src/connection/spaces/mod.rs` |
| `src/connection/stats.rs` | `crates/atomos-quic/src/connection/stats.rs` |
| `src/connection/streams/mod.rs` | `crates/atomos-quic/src/connection/streams/mod.rs` |
| `src/connection/streams/recv.rs` | `crates/atomos-quic/src/connection/streams/recv/mod.rs` |
| `src/connection/streams/send.rs` | `crates/atomos-quic/src/connection/streams/send/mod.rs` |
| `src/connection/streams/state.rs` | `crates/atomos-quic/src/connection/streams/state/mod.rs` |
| `src/connection/timer.rs` | `crates/atomos-quic/src/connection/timer.rs` |
| `src/crypto.rs` | `crates/atomos-quic/src/crypto/mod.rs` (concrete types over the provider in place of traits) |
| `src/endpoint.rs` | `crates/atomos-quic/src/endpoint/mod.rs` |
| `src/frame.rs` | `crates/atomos-quic/src/frame/mod.rs` |
| `src/packet.rs` | `crates/atomos-quic/src/packet/mod.rs` |
| `src/range_set/mod.rs` | `crates/atomos-quic/src/range_set/mod.rs` |
| `src/range_set/array_range_set.rs` | `crates/atomos-quic/src/range_set/array_range_set.rs` |
| `src/range_set/btree_range_set.rs` | `crates/atomos-quic/src/range_set/btree_range_set.rs` |
| `src/shared.rs` | `crates/atomos-quic/src/shared.rs` |
| `src/token.rs` | `crates/atomos-quic/src/token/mod.rs` |
| `src/transport_error.rs` | `crates/atomos-quic/src/transport_error.rs` |
| `src/transport_parameters.rs` | `crates/atomos-quic/src/transport_parameters/mod.rs` |
| `src/varint.rs` | `crates/atomos-quic/src/varint/mod.rs` |
| `src/tests/mod.rs`, `src/tests/token.rs`, `src/tests/util.rs` | `crates/atomos-quic/src/tests.rs` (the pair of endpoints and the connection-level tests) and `crates/atomos-quic/src/endpoint/tests.rs` (streams, acknowledgements, MTU) |

`crates/atomos-quic/src/link/`, `crates/atomos-quic/src/payload/`,
`crates/atomos-quic/src/prefilter/` and `crates/atomos-quic/tests/` are
atomos's own and follow no upstream file.

`ci/adopted/quinn-proto.sha256` holds the SHA-256 of each upstream file
named in the left column, as the release carries it, so that
`cargo xtask adopted compare` says which of them a newer release changes;
`## Files` below lists them against the crate's files.

## What was left out, and why

What atomos never calls, removed (D-20261224-1450-4), each with its
reason; files are named by their path under upstream's `src/`:

- `crypto/rustls.rs` and `crypto/ring_like.rs`: rustls and the ring
  and aws-lc-rs glue. atomos's one cryptography is OpenSSL's, through
  `atomos-cryptography` (decisions 0074, 0261); the crate's `crypto` module
  is concrete types over its QUIC provider.
- `src/congestion/bbr/` (`mod.rs`, `bw_estimation.rs`, `min_max.rs`): BBR
  version 1, which 05-quicbbr measured sending without bound; a correct BBR
  is that block's.
- `connection/qlog.rs`, the qlog configuration and sink, and the
  controllers' `metrics()`, which only qlog read: the transport returns
  what it sees to its caller instead (decision 0256).
- `connection/ack_frequency.rs`, the `ACK_FREQUENCY` and `IMMEDIATE_ACK`
  frames and the `min_ack_delay` transport parameter of the ACK frequency
  draft (codepoint 0xff04de1b), with `TransportConfig::ack_frequency_config`
  and `Connection`'s immediate acknowledgement: a draft no product code and
  no queued brief calls (decision 0382 item 8, archreview-r72 item 6). A
  receiver acknowledges as RFC 9000 section 13.2 says alone -- every second
  ack-eliciting packet, at once one out of order, within its
  `max_ack_delay` -- and a probe with nothing else to send, an MTU probe
  and the answer to a path challenge carry a `PING`. A frame of these
  types is unknown, a `FRAME_ENCODING_ERROR` (section 12.4).
- `connection/datagrams.rs`, the `DATAGRAM` frames and the
  `max_datagram_frame_size` transport parameter of RFC 9221, with
  `Connection::datagrams`, its two events and the transport's
  `datagram_receive_buffer_size` and `datagram_send_buffer_size`: the link
  sends its attestation on a stream, and nothing sends an unreliable
  datagram (archreview-r72 item 6). A `DATAGRAM` frame is unknown, a
  `FRAME_ENCODING_ERROR`.
- The server's preferred address (RFC 9000 section 9.6): `ServerConfig`'s
  `preferred_address_v4` and `preferred_address_v6`, the transport
  parameter and the connection ID of sequence 1 it carries: a link's
  server listens on one address (archreview-r72 item 6). A client skips
  the parameter, as a client that never migrates may; a server refuses it
  from a client with `TRANSPORT_PARAMETER_ERROR` (section 18.2).
- `bloom_token_log.rs`, `token_memory_cache.rs`, the token store
  and log traits, and the issuing of NEW_TOKEN address-validation tokens:
  the link retries every attempt and resumes nothing; a received NEW_TOKEN
  is ignored.
- 0-RTT: its keys, its packets, the acceptance and rejection of early
  data, the retransmission of 0-RTT data after a Retry. The link's provider
  has no early data (D-20261224-1337: every attestation a fresh
  `psk_dhe_ke` handshake).
- The draft versions (`DEFAULT_SUPPORTED_VERSIONS`): an endpoint speaks the
  project's links' versions.
- Zero-length connection IDs and the index of connections by address they
  need, and `cids_exhausted`: every ID is 16 bytes.
- The time-source abstraction over the wall clock (`TimeSource`,
  `StdSystemTime`): a Retry token counts time from the server
  configuration's own `Instant`.
- `IncomingImproperDropWarner`: an attempt dropped unhandled is the
  caller's to see, not a log line's.
- The deprecated `Connection::initiate_key_update` and
  `TransportParameters::validate_resumption_from` (resumption is not
  taken).
- `constant_time.rs`: replaced by `atomos_cryptography::secret::equal`.
- `tracing` and every span and event, the `arbitrary`, `wasm` (`web-time`)
  and `fuzzing` configurations, and the `rustls`, `ring`, `aws-lc-rs`,
  `platform-verifier`, `log`, `qlog`, `bloom` and `lock_tracking`
  features.
- `congestion/new_reno.rs`: NewReno. CUBIC is the controller, and nothing
  selects another; with it `Controller::into_any`, the default
  `Controller::on_ack`, `CubicConfig::initial_window` and
  `TransportConfig::congestion_controller_factory`.
- Settings nothing sets: `EndpointConfig`'s `supported_versions` (`new`
  takes them), `grease_quic_bit`, `min_reset_interval` and `rng_seed`;
  `ServerConfig`'s `incoming_buffer_size` and
  `incoming_buffer_size_total` (their bounds stay); `TransportConfig`'s
  `send_fairness`, `packet_threshold`, `time_threshold`, `initial_rtt`,
  `persistent_congestion_threshold`, `crypto_buffer_size` and
  `allow_spin`; `MtuDiscoveryConfig`'s `interval`, `black_hole_cooldown`
  and `minimum_change`.
- Conversions and forms nothing uses: `Misconfigured` from
  `TryFromIntError` and `VarIntBoundsExceeded`; `Display` of `Dir` and
  `StreamId`; `StreamId` from and to integers; `TransportError` and `u64`
  from a `Code`; `VarInt` from `u8`; `DerefMut` of `ConnectionId`;
  `ConnectionHandle` into `usize` and the slab's `Index` by it; `io::Error`
  from `ClosedStream`; `Retransmits` from an iterator.
- The range sets' API beyond what the send buffer and acknowledgements
  call: the B-tree set keeps `insert`, `min`, `pop_min` and `is_empty`
  (`replace` and its seven tests are gone), the array set loses
  `subtract`, `contains`, `min` and `Clone`.
- Streams: `SendStream::write_chunks` with its `BytesArray`, `ByteSlice`
  and `BytesSource` sources and `Written` (a write takes a slice),
  `SendStream::stopped` and `priority` (the code comes in
  `StreamEvent::Stopped`), `RecvStream::received_reset` (a reset comes
  through `Chunks::next`), `Streams::remote_open_streams`.
- The endpoint's `ignore`, `incoming_buffer_bytes` and `Incoming`'s
  `local_ip`, `remote_address` and `orig_dst_cid`, and
  `EndpointEvent::is_drained`: an attempt is accepted, retried or
  refused, never dropped unanswered -- one dropped holds its slot and its
  route until the endpoint goes, which the link never does.
- `ProtectedInitialHeader`'s `token_pos`: the header holds its token.
- The dependencies `rand`, `rand_pcg`, `rustc-hash`, `lru-slab` and
  `fastbloom`: randomness is `atomos-cryptography`'s, hashing std's keyed
  one, which no peer's keys can flood.

## What is atomos's own

- `crypto`: the provider's handshake and keys as the transport's session
  and keys, one cryptography by construction.
- `cid_generator`: one generator, 8 random bytes and the first 8 of their
  HMAC-SHA-256 under the endpoint's key, in place of upstream's random and
  hash-keyed ones.
- `token`: the Retry token sealed with AES-256-GCM-SIV, and the reset token
  an HMAC.
- `prefilter` and `link`: the link attestation's pre-filter and its
  transport.
- The stream assembler's memory bound by the receive window, in place of
  upstream's bound of 1,024 chunks.
- Every `unwrap`, `expect` and panic a peer's bytes reach turned into the
  transport error RFC 9000 names, or a drop.
- Every text the crate says in the project's words: its errors, the
  transport codes and TLS alerts by name, value and meaning, and the
  reasons it closes a connection with, said once in
  `transport_error::reason` (archreview-r72 item 6 and its review).

## The tests quinn-proto brings

quinn-proto 0.11.19 brings 300 test functions in 26 files (313 cases:
`range_set/tests.rs`'s 13 run for both sets). Each was read and given a
verdict; 227 run here, and 73 test what was removed or what no end of
the link can build.
A ported test keeps upstream's oracle and is renamed for what it holds
(CONTRIBUTING §7); its doc comment says `Adapted:` and how wherever its
body had to change beyond what every test changed alike (tracing dropped,
the OpenSSL PSK configuration in place of rustls certificates, the
server-name argument gone, the seeded generator in place of `rand`).

| Upstream | Ported | Not taken | Where now |
|---|---|---|---|
| `tests/mod.rs` | 80 | 35 | `crates/atomos-quic/src/tests.rs`, `crates/atomos-quic/src/endpoint/tests.rs` |
| `tests/token.rs` | 3 | 6 | `crates/atomos-quic/src/tests.rs` (`retry`) |
| `bloom_token_log.rs` | 0 | 7 | -- |
| `cid_generator.rs` | 1 | 0 | `crates/atomos-quic/src/cid_generator/tests.rs` |
| `cid_queue.rs` | 11 | 0 | `crates/atomos-quic/src/cid_queue/tests.rs` |
| `congestion/bbr/min_max.rs` | 0 | 1 | -- |
| `congestion/cubic.rs` | 2 | 0 | `crates/atomos-quic/src/congestion/cubic/tests.rs` |
| `connection/ack_frequency.rs` | 0 | 2 | -- |
| `connection/assembler.rs` | 26 | 0 | `crates/atomos-quic/src/connection/assembler/tests.rs` |
| `connection/datagrams.rs` | 0 | 5 | -- |
| `connection/mod.rs` | 2 | 0 | `crates/atomos-quic/src/connection/tests.rs`, `crates/atomos-quic/src/tests.rs` |
| `connection/mtud.rs` | 28 | 0 | `crates/atomos-quic/src/connection/mtud/tests.rs` |
| `connection/pacing.rs` | 4 | 0 | `crates/atomos-quic/src/connection/pacing/tests.rs` |
| `connection/paths.rs` | 1 | 0 | `crates/atomos-quic/src/connection/paths/tests.rs` |
| `connection/send_buffer.rs` | 7 | 0 | `crates/atomos-quic/src/connection/send_buffer/tests.rs` |
| `connection/spaces.rs` | 10 | 0 | `crates/atomos-quic/src/connection/spaces/tests.rs` |
| `connection/streams/recv.rs` | 1 | 0 | `crates/atomos-quic/src/connection/streams/recv/tests.rs` |
| `connection/streams/send.rs` | 0 | 2 | -- |
| `connection/streams/state.rs` | 25 | 0 | `crates/atomos-quic/src/connection/streams/state/tests.rs` |
| `frame.rs` | 1 | 2 | `crates/atomos-quic/src/frame/tests.rs` |
| `packet.rs` | 4 | 0 | `crates/atomos-quic/src/packet/tests.rs` |
| `range_set/btree_range_set.rs`, `range_set/tests.rs` | 13 | 7 | `src/range_set/tests.rs` |
| `token.rs` | 2 | 1 | `crates/atomos-quic/src/token/tests.rs` |
| `token_memory_cache.rs` | 0 | 3 | -- |
| `transport_parameters.rs` | 6 | 2 | `crates/atomos-quic/src/transport_parameters/tests.rs` |

Not taken, each because what it tests is gone:

- 0-RTT and resumption: `zero_rtt_happypath`, `zero_rtt_rejection`,
  `zero_rtt_incoming_buffer_size`, `zero_rtt_incoming_buffer_size_total`,
  `min_mtu_does_not_pad_zero_rtt_batch_tail`, `resumption_params_validation`.
- Certificates (the link is PSK alone): `reject_self_signed_server_cert`,
  `reject_missing_client_cert`, and `handshake_anti_deadlock_probe` and
  `server_can_send_3_inital_packets`, whose case is a server flight larger
  than three client Initials, which a handshake without a certificate
  cannot build.
- ALPN, fixed by the provider's policy: `server_alpn_unset`,
  `client_alpn_unset`, and `alpn_mismatch`, since no end can offer another
  protocol; the provider's own tests hold the refusal.
- NEW_TOKEN, the token store and the token cache: `use_token`,
  `retry_then_use_token`, `use_token_then_retry`, `use_same_token_twice`,
  `use_token_expired`, `oversized_cached_initial_token`,
  `validation_token_sanity`, `cache_test`, `zero_max_server_names`,
  `zero_queue_length`.
- The Bloom token log: `identity_hash_test`, `optimal_k_num_test`,
  `bloom_token_log_conversion`, `turn_over`, `max_bytes_zero`,
  `expected_hits_zero`, `k_num_zero`.
- BBR version 1: `min_max.rs`'s `test`.
- Zero-length connection IDs: `zero_length_cid`.
- The send stream's chunk sources, a write taking a slice:
  `bytes_array`, `byte_slice`.
- The B-tree range set's `replace`, which nothing calls: `replace_contained`,
  `replace_contains`, `replace_pred`, `replace_succ`, `replace_exact_pred`,
  `replace_exact_succ`, `replace_empty`.
- RFC 9221's `DATAGRAM` frames: `datagram_send_recv`,
  `datagram_recv_buffer_overflow`, `datagram_send_buffer_overflow`,
  `datagram_send_buffer_space_preserves_queued_datagrams`,
  `datagram_larger_than_send_buffer_is_too_large`,
  `datagram_send_buffer_metadata_boundaries`,
  `datagram_send_buffer_blocks_until_drained`, `datagram_unsupported`,
  `large_datagram_with_acks`, `voluntary_ack_with_large_datagrams`,
  `path_changes_unblock_oversized_datagrams`,
  `oversized_datagrams_trigger_unblock`, and `datagram_gso` and
  `gso_truncation`, whose batches are built of datagrams of chosen sizes
  (`stream_gso` holds the batching); `datagrams.rs`'s
  `make_space_for_accounts_for_new_datagram`,
  `make_space_for_handles_overflowing_capacity_check`,
  `make_space_for_accounts_for_empty_datagram_metadata`,
  `send_buffer_space_handles_metadata_overflow` and
  `drop_oversized_keeps_datagrams_at_limit`.
- The ACK frequency draft: `ack_frequency_ack_delayed_from_first_of_flight`,
  `ack_frequency_ack_sent_after_max_ack_delay`,
  `ack_frequency_ack_sent_after_packets_above_threshold`,
  `ack_frequency_ack_sent_after_reordered_packets_below_threshold`,
  `ack_frequency_ack_sent_after_reordered_packets_above_threshold`,
  `ack_frequency_update_max_delay`, `immediate_ack_triggers_ack`;
  `frame.rs`'s `ack_frequency_coding` and `immediate_ack_coding`;
  `ack_frequency.rs`'s `peer_min_ack_delay_can_exceed_rtt` and
  `peer_min_ack_delay_can_exceed_rtt_with_large_max`.
- The preferred address: `preferred_address`,
  `read_preferred_address_length_mismatch`.

Ported again on what stays when those three went, each saying
`Adapted:`: `loss_probe_requests_immediate_ack` (a probe after a lost
`PING` is a `PING`), `mtud_probes_include_immediate_ack` (each probe
carries a `PING`), `tail_loss_respect_max_datagrams` and
`ack_bundled_with_datagrams` (on stream data), the migration test whose
client answered a challenge with an immediate acknowledgement (it sends
a `PING`), `read_length_mismatch` and `read_min_ack_delay_length_mismatch`
(on `max_idle_timeout`), and `read_semantic_validation` (without the
preferred address).

Ported with a changed verdict, because atomos-quic decides otherwise:

- `retry_token_expired`: an expired token validates nothing and the
  attempt is retried, not closed with `INVALID_TOKEN` (decision 0382).
- `draft_version_compat`: run on the project's keyed version, the draft
  versions being gone.
- The assembler's tests of defragmentation (`compact`,
  `defrag_with_missing_prefix`, `defrag_read_chunk`, the `*_compact`
  variants) hold the same reads of the rewritten assembler, which has no
  defragmentation; the tests of its chunk bound
  (`ordered_lossless_stream_is_not_rejected`,
  `defrag_respects_max_chunks_at_rounding_boundary`,
  `bounded_chunks_*`) hold the bound by the receive window that replaced
  it, and that more gaps than upstream held within the window read back
  whole.
- `mtu_discovery_with_peer_max_udp_payload_size_during_search_panics`: a
  peer's maximum learned during a search restarts the search below it,
  where upstream panicked in debug builds.

Besides the ports, atomos-quic's own tests hold what upstream did not:
each reader of a peer's bytes against its grammar and with any bytes
(property tests), the pre-filter's steps and budgets, the link's
transport end to end with loss, reordering and duplication, a
model-based property test of a connection's states, and the readers'
fuzz targets (`fuzz/README.md`).

## Fixes since 0.11.19

The crate follows quinn-proto 0.11.19 and takes, besides, the fixes
upstream made after it that reach what the crate keeps, each with
upstream's test as its oracle and its code's comment naming the commit
(archreview-r72 item 6):

- 815162be: a repeated `RESET_STREAM` gives no flow-control credit back
  a second time (`connection/streams/recv/mod.rs`; the test
  `a_repeated_reset_takes_no_credit_again_after_another_stream_used_the_window`).
- 6c69f9f4: stopping a stream already reset returns no credit a second
  time (`stopping_a_reset_stream_returns_no_credit_a_second_time`).
- 2a9f45e4: CUBIC's persistent congestion lowers its slow-start threshold
  by beta once, not twice (RFC 9438 section 4.6;
  `persistent_congestion_reduces_ssthresh_by_beta_cubic_once`).
- ecc0dcfd: a close's reason is cut by the bytes its code and the frame's
  type take, whatever their length
  (`an_application_close_s_reason_is_cut_to_the_bytes_given_whatever_its_code`
  and its transport twin).
- aea1e538: no MTU probe goes to an address not validated
  (`a_server_sends_no_mtu_probe_to_an_address_it_has_not_validated`).
- 6e62fda9: a close in a client's first Initial drains the server's
  connection (`a_close_in_a_client_s_first_initial_drains_the_server_s_connection`).
- 3d5ea8ee: a client keeps up to four packets that arrived before their
  keys and handles them once the keys come
  (`a_handshake_packet_ahead_of_its_keys_waits_for_them`,
  `a_client_keeps_at_most_four_packets_ahead_of_their_keys`). Measured on
  the link's handshake over an in-memory path of 10 ms each way, the
  server's first flight two datagrams, the key share being post-quantum,
  and delivered in reverse: the client connected after 90 ms without it
  and 30 ms with it, as in order.

2c575013, which ends a segmentation offload batch when the space a
`DATAGRAM` frame needs runs out after the first datagram, is not taken:
without `DATAGRAM` frames every frame the crate writes can be split, so a
datagram of a batch is short only when nothing is left to send, and the
case it fixes cannot arise.

## Not taken

What of its upstream's `src/` the crate did not take, a unit each, and why
(CONTRIBUTING §5d rule 47; the units are `ci/adopted/quinn-proto.units`).
Within the units it follows, what was left out is said above.

- `quinn-proto:src/bloom_token_log.rs` -- the Bloom token log of NEW_TOKEN tokens: the link issues none and resumes nothing
- `quinn-proto:src/congestion/bbr/` -- BBR version 1, which 05-quicbbr measured sending without bound
- `quinn-proto:src/congestion/new_reno.rs` -- NewReno: CUBIC is the controller, and nothing selects another
- `quinn-proto:src/connection/ack_frequency.rs` -- the ACK frequency draft (codepoint 0xff04de1b): no product code and no queued brief calls it; acknowledgements follow RFC 9000 section 13.2
- `quinn-proto:src/connection/datagrams.rs` -- RFC 9221's unreliable datagrams: the link sends its attestation on a stream, and nothing sends a datagram
- `quinn-proto:src/connection/qlog.rs` -- the qlog sink: the transport returns what it sees to its caller instead (decision 0256)
- `quinn-proto:src/constant_time.rs` -- replaced by `atomos_cryptography::secret::equal`
- `quinn-proto:src/crypto/` -- rustls and the ring and aws-lc-rs glue: atomos's one cryptography is OpenSSL's, through `atomos-cryptography`
- `quinn-proto:src/token_memory_cache.rs` -- the token cache of NEW_TOKEN tokens: the link retries every attempt and resumes nothing

## Files

- `quinn-proto:src/cid_generator.rs` -> `src/cid_generator/mod.rs` -- one HMAC generator in place of upstream's two
- `quinn-proto:src/cid_generator.rs` -> `src/cid_generator/tests.rs` -- its test
- `quinn-proto:src/cid_queue.rs` -> `src/cid_queue/mod.rs`
- `quinn-proto:src/cid_queue.rs` -> `src/cid_queue/tests.rs` -- its tests
- `quinn-proto:src/coding.rs` -> `src/coding.rs`
- `quinn-proto:src/config/mod.rs` -> `src/config/mod.rs`
- own -> `src/config/tests.rs`
- `quinn-proto:src/config/transport.rs` -> `src/config/transport.rs`
- `quinn-proto:src/congestion/cubic.rs` -> `src/congestion/cubic/mod.rs`
- `quinn-proto:src/congestion/cubic.rs` -> `src/congestion/cubic/tests.rs` -- its tests
- `quinn-proto:src/congestion.rs` -> `src/congestion/mod.rs`
- `quinn-proto:src/connection/assembler.rs` -> `src/connection/assembler/mod.rs` -- rewritten: blocks of 4,096 bytes with arrival bitmaps
- `quinn-proto:src/connection/assembler.rs` -> `src/connection/assembler/tests.rs` -- its tests
- `quinn-proto:src/connection/cid_state.rs` -> `src/connection/cid_state.rs`
- `quinn-proto:src/connection/mod.rs` -> `src/connection/handshake.rs` -- the handshake, split out by concern
- `quinn-proto:src/connection/mod.rs` -> `src/connection/migration.rs` -- migration and connection IDs, split out by concern
- `quinn-proto:src/connection/mod.rs` -> `src/connection/mod.rs`
- `quinn-proto:src/connection/mtud.rs` -> `src/connection/mtud/mod.rs`
- `quinn-proto:src/connection/mtud.rs` -> `src/connection/mtud/tests.rs` -- its tests
- `quinn-proto:src/connection/pacing.rs` -> `src/connection/pacing/mod.rs`
- `quinn-proto:src/connection/pacing.rs` -> `src/connection/pacing/tests.rs` -- its tests
- `quinn-proto:src/connection/packet_builder.rs` -> `src/connection/packet_builder.rs`
- `quinn-proto:src/connection/packet_crypto.rs` -> `src/connection/packet_crypto.rs`
- `quinn-proto:src/connection/paths.rs` -> `src/connection/paths/mod.rs`
- `quinn-proto:src/connection/paths.rs` -> `src/connection/paths/tests.rs` -- its test
- `quinn-proto:src/connection/mod.rs` -> `src/connection/reception.rs` -- the reception of packets and frames, split out by concern
- `quinn-proto:src/connection/mod.rs` -> `src/connection/recovery.rs` -- loss detection, split out by concern
- `quinn-proto:src/connection/send_buffer.rs` -> `src/connection/send_buffer/mod.rs`
- `quinn-proto:src/connection/send_buffer.rs` -> `src/connection/send_buffer/tests.rs` -- its tests
- `quinn-proto:src/connection/spaces.rs` -> `src/connection/spaces/mod.rs`
- `quinn-proto:src/connection/spaces.rs` -> `src/connection/spaces/tests.rs` -- its tests
- `quinn-proto:src/connection/stats.rs` -> `src/connection/stats.rs`
- `quinn-proto:src/connection/streams/mod.rs` -> `src/connection/streams/mod.rs`
- `quinn-proto:src/connection/streams/recv.rs` -> `src/connection/streams/recv/mod.rs`
- `quinn-proto:src/connection/streams/recv.rs` -> `src/connection/streams/recv/tests.rs` -- its test
- `quinn-proto:src/connection/streams/send.rs` -> `src/connection/streams/send/mod.rs`
- `quinn-proto:src/connection/streams/send.rs` -> `src/connection/streams/send/tests.rs` -- after its tests, none of which applies
- `quinn-proto:src/connection/streams/state.rs` -> `src/connection/streams/state/mod.rs`
- `quinn-proto:src/connection/streams/state.rs` -> `src/connection/streams/state/tests.rs` -- its tests
- `quinn-proto:src/connection/mod.rs` -> `src/connection/tests.rs` -- its tests
- `quinn-proto:src/connection/timer.rs` -> `src/connection/timer.rs`
- `quinn-proto:src/connection/mod.rs` -> `src/connection/transmission.rs` -- the transmission of packets, split out by concern
- `quinn-proto:src/crypto.rs` -> `src/crypto/mod.rs` -- concrete types over the provider in place of traits
- own -> `src/crypto/tests.rs`
- `quinn-proto:src/endpoint.rs` -> `src/endpoint/mod.rs`
- `quinn-proto:src/tests/mod.rs` -> `src/endpoint/tests.rs` -- the end-to-end tests of streams, acknowledgements and MTU
- `quinn-proto:src/frame.rs` -> `src/frame/mod.rs`
- `quinn-proto:src/frame.rs` -> `src/frame/tests.rs` -- its tests
- `quinn-proto:src/lib.rs` -> `src/lib.rs`
- own -> `src/link/mod.rs`
- `quinn-proto:src/packet.rs` -> `src/packet/mod.rs`
- `quinn-proto:src/packet.rs` -> `src/packet/tests.rs` -- its tests
- own -> `src/payload/mod.rs`
- own -> `src/payload/tests.rs`
- own -> `src/prefilter/mod.rs`
- own -> `src/prefilter/tests.rs`
- `quinn-proto:src/range_set/array_range_set.rs` -> `src/range_set/array_range_set.rs`
- `quinn-proto:src/range_set/btree_range_set.rs` -> `src/range_set/btree_range_set.rs`
- `quinn-proto:src/range_set/mod.rs` -> `src/range_set/mod.rs`
- `quinn-proto:src/range_set/tests.rs` -> `src/range_set/tests.rs`
- `quinn-proto:src/range_set/btree_range_set.rs` -> `src/range_set/tests.rs` -- the B-tree set's own tests
- `quinn-proto:src/shared.rs` -> `src/shared.rs`
- `quinn-proto:src/tests/mod.rs` -> `src/tests.rs` -- the pair of endpoints and the connection-level tests
- `quinn-proto:src/tests/token.rs` -> `src/tests.rs` -- the Retry tests
- `quinn-proto:src/tests/util.rs` -> `src/tests.rs` -- the pair's simulated network
- `quinn-proto:src/token.rs` -> `src/token/mod.rs` -- the Retry token alone
- `quinn-proto:src/token.rs` -> `src/token/tests.rs` -- its tests
- `quinn-proto:src/transport_error.rs` -> `src/transport_error.rs`
- `quinn-proto:src/transport_parameters.rs` -> `src/transport_parameters/mod.rs`
- `quinn-proto:src/transport_parameters.rs` -> `src/transport_parameters/tests.rs` -- its tests
- `quinn-proto:src/varint.rs` -> `src/varint/mod.rs`
- own -> `src/varint/tests.rs`
