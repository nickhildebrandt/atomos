# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| ntp-proto | crates.io | 1.9.0 | 1.9.0 | Apache-2.0 OR MIT |

This crate, the Network Time Protocol as atomos keeps time by it, is
adopted from **ntp-proto 1.9.0**, the protocol crate of ntpd-rs by the
Trifecta Tech Foundation, Tweede Golf and contributors
(<https://github.com/pendulum-project/ntpd-rs>, the `.crate` of SHA-256
`f73f4f1d273d1cd34c8d821c2767c949d415b91935948f97166ba27cf6628ac0`),
trimmed to a client's half and restructured, as decision 0153 records. It
is atomos code: held to every rule of atomos's own, not offered back, and
not kept compatible with ntp-proto. Its upstream is watched all the same,
as decision 0125 watches adopted code: the crate's origin is declared in
its manifest's `[package.metadata.atomos.origin]`, the ntp-proto files it
follows are hashed in `ci/adopted/ntp-proto.sha256`, and stage 1's
conformance rule C-ORIGIN-1 holds the three equal. The code follows
ntp-proto 1.9.0, read on 2026-12-20, and a later release that changes a
file listed below fails the `deps` stage until it is read. Two of its rules
atomos corrected stand in 1.9.0 still -- an estimate older than another
source's left to wait, and a starting filter's frequency variance of 100
-- and are never taken back from upstream (decision 0153 item 6).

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

## What was taken

The types, the algorithms and their constants were taken and the code
rewritten to atomos's names and rules, each into the file listed; where the
behaviour differs, the file's documentation says so, and decision 0153 says
why. Not taken within the files followed: NTP version 5 and version 3, the
message authentication code and MD5, pools, SRV records and the sources of
PPS, GPSd and sockets, periodic sources, tokio, serde and tracing (decision
0153).

## Not taken

What of its upstream's `src/` the crate did not take, a unit each, and why
(CONTRIBUTING §5d rule 47; the units are `ci/adopted/ntp-proto.units`).

- `ntp-proto:src/io.rs` -- its trait of writes that do not block; the crate writes into the buffers it is handed, and `atomos-time` holds the sockets
- `ntp-proto:src/ipfilter.rs` -- the server's address filter; the server is atomos's own (`src/server/`)
- `ntp-proto:src/keyset.rs` -- the server's key set; the server is atomos's own (`src/server/`)
- `ntp-proto:src/server.rs` -- the server; written for atomos instead (`src/server/`, decision 0153)
- `ntp-proto:src/tls_utils.rs` -- its TLS over rustls; TLS is the caller's, on OpenSSL (CONTRIBUTING §4)

## Files

- `ntp-proto:src/lib.rs` -> `src/lib.rs` -- the crate's shape, of the modules kept
- `ntp-proto:src/time_types.rs` -> `src/time.rs` -- NTP's timestamps, durations and poll intervals, their fixed-point formats and arithmetic
- `ntp-proto:src/identifiers.rs` -> `src/identifiers.rs` -- the reference identifier and the kiss codes
- `ntp-proto:src/packet/mod.rs` -> `src/packet/mod.rs` -- the header of NTP version 4, a request over NTS, the test that an answer answers it; a server's answer and negative acknowledgement to a request, written from the same types
- `ntp-proto:src/packet/error.rs` -> `src/packet/mod.rs` -- the reasons a packet is refused
- `ntp-proto:src/packet/extension_fields.rs` -> `src/packet/extension.rs` -- NTS's extension fields, their framing and padding, and the authenticator that seals them (RFC 8915 section 5.6); the cipher is `atomos_cryptography::nts`
- `ntp-proto:src/cookiestash.rs` -> `src/cookies.rs` -- the eight cookies a client keeps
- `ntp-proto:src/nts/record.rs` -> `src/key_exchange/record.rs` -- the records of the NTS key exchange (RFC 8915 section 4)
- `ntp-proto:src/nts/mod.rs` -> `src/key_exchange/mod.rs` -- a client's request and its reading of the server's answer, without the TLS around them, which is the caller's
- `ntp-proto:src/nts/messages.rs` -> `src/key_exchange/mod.rs` -- the key exchange's messages
- `ntp-proto:src/config.rs` -> `src/configuration.rs` -- a source's poll limits; the operator and the quorum are atomos's
- `ntp-proto:src/algorithm/mod.rs` -> `src/algorithm/mod.rs` -- what a source's filter knows
- `ntp-proto:src/clock.rs` -> `src/algorithm/mod.rs` -- the clock's operations, said as actions to carry out instead of a clock held
- `ntp-proto:src/algorithm/kalman/mod.rs` -> `src/algorithm/kalman/mod.rs` -- the controller: a step or a slew, the frequency, the error estimates
- `ntp-proto:src/algorithm/kalman/config.rs` -> `src/algorithm/kalman/configuration.rs` -- its constants
- `ntp-proto:src/algorithm/kalman/matrix.rs` -> `src/algorithm/kalman/matrix.rs` -- the small matrices of the filter
- `ntp-proto:src/algorithm/kalman/source.rs` -> `src/algorithm/kalman/source.rs` -- each source's Kalman filter, its noise estimate, poll and wander
- `ntp-proto:src/algorithm/kalman/select.rs` -> `src/algorithm/kalman/select.rs` -- the selection, counted by operator and by RFC 5905's clock select
- `ntp-proto:src/algorithm/kalman/combiner.rs` -> `src/algorithm/kalman/combiner.rs` -- the combination of the selected estimates and the vote on a leap second
- `ntp-proto:src/source.rs` -> `src/source.rs` -- a server's source over NTS and the hypervisor's clock as a source read directly
- `ntp-proto:src/system.rs` -> `src/system.rs` -- the sources together and the clock's control over them
- own -> `src/server/mod.rs` -- the server's half of NTS and NTP, written for atomos
- own -> `src/server/cookie.rs` -- a server's cookies and the master keys they are sealed under
- own -> `src/server/key_exchange.rs` -- the key exchange as a server answers it
- own -> `src/server/request.rs` -- an NTP request as a server reads and answers it
