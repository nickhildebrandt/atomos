# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| statime-ntp | crates.io | 1.9.0 | 2.0.0 | Apache-2.0 OR MIT |

This crate, the Network Time Protocol as atomos keeps time by it, is
adopted from **ntp-proto 1.9.0**, the protocol crate of ntpd-rs by the
Trifecta Tech Foundation, Tweede Golf and contributors
(<https://github.com/pendulum-project/ntpd-rs>, the `.crate` of SHA-256
`f73f4f1d273d1cd34c8d821c2767c949d415b91935948f97166ba27cf6628ac0`):
its client's half taken and restructured, as decision 0153 records, with a
server of atomos's own beside it (`server`: the master keys and cookies,
the key exchange answered, a request answered over NTS or plain), which
follows no upstream file. It is atomos code: held to every rule of atomos's
own, not offered back, and not kept compatible with its upstream.

Its upstream is watched all the same, as decision 0125 watches adopted
code: the crate's origin is declared in its manifest's
`[package.metadata.atomos.origin]`, the upstream files it follows are
hashed in `ci/adopted/statime-ntp.sha256`, and stage 1's conformance rule
C-ORIGIN-1 holds the three equal. ntpd-rs was renamed Statime, and
publishes its protocol crate as **statime-ntp**, ntp-proto's successor;
the protocol half follows **statime-ntp 2.0.0** (2026-12-22, the `.crate`
of SHA-256
`78290d7066f10e040cb1527f6c75b23c48cba209b42a81f7e5b014ace6935150`,
<https://github.com/trifectatechfoundation/statime>), whose changes to the
files listed below were read entry by entry on 2026-12-25 against ntp-proto
1.9.0: none of its fixes applies to atomos's code -- its stratum 16 sent
as 0 is in `atomos-time serve` already; its padding field of NTP version 5,
its key set's file and its address filter are code atomos did not take --
and the rest is its rename, its new controller interface and its new
initial burst, which atomos's own burst already does more strictly
(decision 0153, item 10). A later release that changes a file listed below
fails the `deps` stage until it is read.

The algorithm half did not move with them: Statime replaced it by
`statime-algo`, a new filter for a network of clocks with no file that
follows ntp-proto 1.9.0's. So `algorithm` and the clock's actions follow no
upstream now, and are listed below as atomos's own; ntp-proto 1.9.0 is
their origin, kept here as history. Two of its rules atomos corrected stand
in ntp-proto 1.9.0 still -- an estimate older than another source's left to
wait, and a starting filter's frequency variance of 100 -- and are never
taken back from upstream (decision 0153 item 6).

## Licence

ntp-proto and statime-ntp are licensed Apache-2.0 OR MIT, at the user's
option. This crate takes them under the Apache License 2.0, the licence of
atomos's own code, whose text is in `LICENSES/Apache-2.0.txt`. Their
notice, word for word from ntp-proto's `COPYRIGHT` and `LICENSE-MIT` at
1.9.0:

    Copyright (c) 2022-2024 Trifecta Tech Foundation, Tweede Golf, and Contributors

    Except as otherwise noted (below and/or in individual files), ntpd-rs is
    licensed under the Apache License, Version 2.0 <LICENSE-APACHE> or
    <http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
    <LICENSE-MIT> or <http://opensource.org/licenses/MIT>, at your option.

Every file of the crate adopted from an upstream file says which in a
comment under its licence line.

## What was taken

The types, the algorithms and their constants were taken and the code
rewritten to atomos's names and rules, each into the file listed; where the
behaviour differs, the file's documentation says so, and decision 0153 says
why. Not taken within the files followed: NTP version 5, the message
authentication code and MD5, pools, SRV records and the sources of PPS,
GPSd and sockets, periodic sources, tokio, serde and tracing (decision
0153). NTP version 3 is read only as a plain request's header, which
`server` answers in its own version (Q-263).

## Not taken

What of its upstream's `src/` the crate did not take, a unit each, and why
(CONTRIBUTING §5d rule 47; the units are `ci/adopted/statime-ntp.units`).

- `statime-ntp:src/io.rs` -- its trait of writes that do not block; the crate writes into the buffers it is handed, and `atomos-time` holds the sockets
- `statime-ntp:src/ipfilter.rs` -- the server's address filter; the server is atomos's own (`src/server/`)
- `statime-ntp:src/keyset.rs` -- the server's key set; the server is atomos's own (`src/server/`)
- `statime-ntp:src/server.rs` -- the server; written for atomos instead (`src/server/`, decision 0153)
- `statime-ntp:src/tls_utils.rs` -- its TLS over rustls; TLS is the caller's, on OpenSSL (CONTRIBUTING §4)

## Files

- `statime-ntp:src/lib.rs` -> `src/lib.rs` -- the crate's shape, of the modules kept
- `statime-ntp:src/time_types.rs` -> `src/time.rs` -- NTP's timestamps, durations and poll intervals, their fixed-point formats and arithmetic
- `statime-ntp:src/identifiers.rs` -> `src/identifiers.rs` -- the reference identifier and the kiss codes
- `statime-ntp:src/packet/mod.rs` -> `src/packet/mod.rs` -- the header of NTP version 4, a request over NTS, the test that an answer answers it; a server's answer and negative acknowledgement to a request, written from the same types
- `statime-ntp:src/packet/error.rs` -> `src/packet/mod.rs` -- the reasons a packet is refused
- `statime-ntp:src/packet/extension_fields.rs` -> `src/packet/extension.rs` -- NTS's extension fields, their framing and padding, and the authenticator that seals them (RFC 8915 section 5.6); the cipher is `atomos_cryptography::nts`
- `statime-ntp:src/cookiestash.rs` -> `src/cookies.rs` -- the eight cookies a client keeps
- `statime-ntp:src/nts/record.rs` -> `src/key_exchange/record.rs` -- the records of the NTS key exchange (RFC 8915 section 4)
- `statime-ntp:src/nts/mod.rs` -> `src/key_exchange/mod.rs` -- a client's request and its reading of the server's answer, without the TLS around them, which is the caller's
- `statime-ntp:src/nts/messages.rs` -> `src/key_exchange/mod.rs` -- the key exchange's messages
- `statime-ntp:src/config.rs` -> `src/configuration.rs` -- a source's poll limits; the operator and the quorum are atomos's
- `statime-ntp:src/source.rs` -> `src/source.rs` -- a server's source over NTS and the hypervisor's clock as a source read directly
- `statime-ntp:src/system.rs` -> `src/system.rs` -- the sources together and the clock's control over them
- own -> `src/algorithm/mod.rs` -- what a source's filter knows, and the clock's operations, said as actions to carry out instead of a clock held: adopted from ntp-proto 1.9.0's `src/algorithm/mod.rs` and `src/clock.rs`, following no upstream
- own -> `src/algorithm/kalman/mod.rs` -- the controller: a step or a slew, the frequency, the error estimates: adopted from ntp-proto 1.9.0's `src/algorithm/kalman/mod.rs`, following no upstream
- own -> `src/algorithm/kalman/configuration.rs` -- its constants: adopted from ntp-proto 1.9.0's `src/algorithm/kalman/config.rs`, following no upstream
- own -> `src/algorithm/kalman/matrix.rs` -- the small matrices of the filter: adopted from ntp-proto 1.9.0's `src/algorithm/kalman/matrix.rs`, following no upstream
- own -> `src/algorithm/kalman/source.rs` -- each source's Kalman filter, its noise estimate, poll and wander: adopted from ntp-proto 1.9.0's `src/algorithm/kalman/source.rs`, following no upstream
- own -> `src/algorithm/kalman/select.rs` -- the selection, counted by operator and by RFC 5905's clock select: adopted from ntp-proto 1.9.0's `src/algorithm/kalman/select.rs`, following no upstream
- own -> `src/algorithm/kalman/combiner.rs` -- the combination of the selected estimates and the vote on a leap second: adopted from ntp-proto 1.9.0's `src/algorithm/kalman/combiner.rs`, following no upstream
- own -> `src/server/mod.rs` -- the server's half of NTS and NTP, written for atomos
- own -> `src/server/cookie.rs` -- a server's cookies and the master keys they are sealed under
- own -> `src/server/key_exchange.rs` -- the key exchange as a server answers it
- own -> `src/server/request.rs` -- an NTP request as a server reads and answers it
