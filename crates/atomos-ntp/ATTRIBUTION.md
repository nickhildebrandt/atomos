# Attribution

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
code (`ci/adopted.tsv`, `ci/adopted.py`). ntpd-rs was renamed Statime,
and publishes its protocol crate as **statime-ntp**; the protocol half
follows **statime-ntp 2.0.0** (2026-12-22, the `.crate` of SHA-256
`78290d7066f10e040cb1527f6c75b23c48cba209b42a81f7e5b014ace6935150`,
<https://github.com/trifectatechfoundation/statime>), whose changes to the
files named below were read entry by entry on 2026-12-25 against ntp-proto
1.9.0: none of its fixes applies to atomos's code -- its stratum 16 sent
as 0 is in `atomos-time serve` already; its padding field of NTP version 5,
its key set's file and its address filter are code atomos did not take --
and the rest is its rename, its new controller interface and its new
initial burst, which atomos's own burst already does more strictly
(decision 0153, item 10). A later release that changes a file named below
fails the `deps` stage until it is read.

The algorithm half did not move with them: Statime replaced it by
`statime-algo`, a new filter for a network of clocks with no file that
follows ntp-proto 1.9.0's. So `algorithm` and the clock's actions follow no
upstream now; ntp-proto 1.9.0 is their origin, kept here as history.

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

## What follows statime-ntp 2.0.0, file by file

The types, the algorithms and their constants were taken and the code
rewritten to atomos's names and rules, each into the module named; where
the behaviour differs, the file's documentation says so, and decision 0153
says why.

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
- `src/source.rs` -> `source`: a server's source over NTS and the
  hypervisor's clock as a source read directly.
- `src/system.rs` -> `system`: the sources together and the
  clock's control over them.

## Adopted from ntp-proto 1.9.0, following no upstream

- src/algorithm/mod.rs and src/clock.rs -> `algorithm`: what a
  source's filter knows, and the clock's operations, said as actions to
  carry out instead of a clock held.
- src/algorithm/kalman/mod.rs -> `algorithm::kalman`: the
  controller -- a step or a slew, the frequency, the error estimates.
- src/algorithm/kalman/config.rs -> `algorithm::kalman::configuration`:
  its constants.
- src/algorithm/kalman/matrix.rs -> `algorithm::kalman::matrix`:
  the small matrices of the filter.
- src/algorithm/kalman/source.rs -> `algorithm::kalman::source`:
  each source's Kalman filter, its noise estimate, poll and wander.
- src/algorithm/kalman/select.rs -> `algorithm::kalman::select`:
  the selection, counted by operator and by RFC 5905's clock select.
- src/algorithm/kalman/combiner.rs -> `algorithm::kalman::combiner`:
  the combination of the selected estimates and the vote on a leap second.

## Not taken

NTP version 5, the message authentication code and MD5, upstream's server
and its key set, address filter and key exchange server, pools, SRV
records and the sources of PPS, GPSd and sockets, periodic sources, TLS,
tokio, serde and tracing (decision 0153). NTP version 3 is read only as a
plain request's header, which `server` answers in its own version (Q-263).
