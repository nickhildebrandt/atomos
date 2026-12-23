# Attribution

This crate, the Network Time Protocol as atomos keeps time by it, is
adopted from **ntp-proto 1.9.0**, the protocol crate of ntpd-rs by the
Trifecta Tech Foundation, Tweede Golf and contributors
(<https://github.com/pendulum-project/ntpd-rs>, the `.crate` of SHA-256
`f73f4f1d273d1cd34c8d821c2767c949d415b91935948f97166ba27cf6628ac0`),
trimmed to a client's half and restructured, as decision 0153 records. It
is atomos code: held to every rule of atomos's own, not offered back, and
not kept compatible with ntp-proto. Its upstream is watched all the same,
as decision 0125 watches adopted code (`ci/adopted.tsv`, `ci/adopted.py`):
the code follows ntp-proto 1.9.0, read on 2026-12-20, and a later release
that changes a file named below fails the `deps` stage until it is read.

## Licence

ntp-proto is licensed Apache-2.0 OR MIT, at the user's option. This crate
takes it under the Apache License 2.0, the licence of atomos's own code,
whose text is in `LICENSES/Apache-2.0.txt`. Its notice, word for word from
the crate's `COPYRIGHT` and `LICENSE-MIT` at 1.9.0:

    Copyright (c) 2022-2024 Trifecta Tech Foundation, Tweede Golf, and Contributors

    Except as otherwise noted (below and/or in individual files), ntpd-rs is
    licensed under the Apache License, Version 2.0 <LICENSE-APACHE> or
    <http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
    <LICENSE-MIT> or <http://opensource.org/licenses/MIT>, at your option.

Every file of the crate that follows an upstream file says which in a
comment under its licence line.

## What was taken, file by file

The types, the algorithms and their constants were taken and the code
rewritten to atomos's names and rules, each into the module named; where the behaviour differs, the
file's documentation says so, and decision 0153 says why.

- `src/lib.rs` -> the crate root: the crate's shape, of the modules kept.
- `src/time_types.rs` -> `time`: NTP's timestamps, durations and
  poll intervals, their fixed-point formats and arithmetic.
- `src/identifiers.rs` -> `identifiers`: the reference identifier
  and the kiss codes.
- `src/packet/mod.rs`, `src/packet/error.rs` -> `packet`: the
  header of NTP version 4, a request over NTS, the test that an answer
  answers it, and the reasons a packet is refused; a server's answer and
  negative acknowledgement to a request, written from the same types.
- `src/packet/extension_fields.rs` -> `packet::extension`: NTS's
  extension fields, their framing and padding, and the authenticator that
  seals them (RFC 8915 section 5.6) -- the cipher is
  `atomos_cryptography::nts`.
- `src/cookiestash.rs` -> `cookies`: the eight cookies a client
  keeps.
- `src/nts/record.rs` -> `key_exchange::record`: the records of the
  NTS key exchange (RFC 8915 section 4).
- `src/nts/mod.rs`, `src/nts/messages.rs` -> `key_exchange`: a
  client's request and its reading of the server's answer, without the
  TLS around them, which is the caller's.
- `src/config.rs` -> `configuration`: a source's poll limits; the
  operator and the quorum are atomos's.
- `src/algorithm/mod.rs`, `src/clock.rs` -> `algorithm`: what a
  source's filter knows, and the clock's operations, said as actions to
  carry out instead of a clock held.
- `src/algorithm/kalman/mod.rs` -> `algorithm::kalman`: the
  controller -- a step or a slew, the frequency, the error estimates.
- `src/algorithm/kalman/config.rs` -> `algorithm::kalman::configuration`: its constants.
- `src/algorithm/kalman/matrix.rs` -> `algorithm::kalman::matrix`:
  the small matrices of the filter.
- `src/algorithm/kalman/source.rs` -> `algorithm::kalman::source`:
  each source's Kalman filter, its noise estimate, poll and wander.
- `src/algorithm/kalman/select.rs` -> `algorithm::kalman::select`:
  the selection, counted by operator and by RFC 5905's clock select.
- `src/algorithm/kalman/combiner.rs` -> `algorithm::kalman::combiner`:
  the combination of the selected estimates and the vote on a leap second.
- `src/source.rs` -> `source`: a server's source over NTS and the
  hypervisor's clock as a source read directly.
- `src/system.rs` -> `system`: the sources together and the
  clock's control over them.

Not taken: NTP version 5 and version 3, the message authentication code
and MD5, the server and its key set, address filter and key exchange
server, pools, SRV records and the sources of PPS, GPSd and sockets,
periodic sources, TLS, tokio, serde and tracing (decision 0153).
