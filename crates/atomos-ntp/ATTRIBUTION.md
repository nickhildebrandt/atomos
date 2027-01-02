# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| statime-ntp | crates.io | 1.9.0 | 2.0.0 | Apache-2.0 OR MIT |

This crate, the Network Time Protocol as atomos keeps time by it, is
adopted from **ntp-proto 1.9.0**, the protocol crate of ntpd-rs by the
Trifecta Tech Foundation, Tweede Golf and contributors
(<https://github.com/pendulum-project/ntpd-rs>, the `.crate` of SHA-256
`f73f4f1d273d1cd34c8d821c2767c949d415b91935948f97166ba27cf6628ac0`),
trimmed to a client's half and restructured, as decision 0153 records; the
server beside it is atomos's own. It is atomos code: held to every rule of
atomos's own, not offered back, and not kept compatible with its upstream.

ntpd-rs was renamed Statime, and publishes its protocol crate as
**statime-ntp**, ntp-proto's successor: the table's `statime-ntp` at 1.9.0
stands for ntp-proto 1.9.0 under its new name. The protocol half follows
**statime-ntp 2.0.0** (2026-12-22, the `.crate` of SHA-256
`78290d7066f10e040cb1527f6c75b23c48cba209b42a81f7e5b014ace6935150`,
<https://github.com/trifectatechfoundation/statime>), whose changes to the
files listed below were read entry by entry on 2026-12-25 against ntp-proto
1.9.0: none of its fixes applies to atomos's code -- its stratum 16 sent
as 0 is in `atomos-time serve` already; its padding field of NTP version 5,
its key set's file and its address filter are code atomos did not take --
and the rest is its rename, its new controller interface and its new
initial burst, which is not taken (decision 0153, item 12). Its upstream is
watched all the same, as decision 0125 watches adopted code: the crate's
origin is declared in its manifest's `[package.metadata.atomos.origin]`,
the statime-ntp files it follows are hashed in
`ci/adopted/statime-ntp.sha256`, and stage 1's conformance rule C-ORIGIN-1
holds the three equal. A later release that changes a file listed below
fails the `deps` stage until it is read.

The algorithm half did not move with them: Statime replaced it by
`statime-algo`, a new filter for a network of clocks with no file that
follows ntp-proto 1.9.0's Kalman filter, its configuration, matrices,
selection or combiner, nor `clock.rs`. So `src/algorithm/` follows no
upstream now: atomos's own, listed `own` under `## Files`, with ntp-proto
1.9.0 its origin, kept here as history.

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

Every file of the crate's `src/` says in its first line of documentation
which upstream files it follows, as `## Files` lists them.

## What atomos changed

The types, the algorithms and their constants are upstream's, rewritten to
atomos's names and rules, each into the file listed under `## Files`;
where the behaviour differs, this section and the file's line say so, and
decision 0153 says why. Not taken within the files followed: NTP version 5
and version 3 as a client speaks them, the message authentication code and
MD5, pools and the key-exchange records that serve them, SRV records, the
sources of PPS, GPSd and sockets, periodic sources, tokio, serde, `rand`
and tracing (decision 0153). The crate has no socket, clock, file or
thread: `atomos-time` holds the TLS, the network and the clock, and its
cryptography is `atomos-cryptography`'s, on OpenSSL.

What the crate guarantees beyond or instead of upstream:

- **The clock is told, never held.** The controller says what to do to the
  clock as `ClockAction`s, which the process with `CAP_SYS_TIME` carries
  out; it has no panic threshold and never ends the process: it steps
  until it is told the clock is set and slews every offset after, and the
  steerer holds each step to its bounds (decision 0207). It has no step
  threshold, where upstream's is 10 ms: a clock not yet set is stepped by
  any offset past its uncertainty (decision 0207).
- **Agreement counts operators, not servers.** The selection is RFC 5905's
  clock select over operators, each the intersection of its servers'
  intervals, and the leap second is voted once per operator (decision
  0207); a source judged by a clock not yet set counts only inside its
  certificate's window, and a lapsed one only where a second operator
  agrees. Where two stretches tie, upstream's sweep for the point the most
  intervals overlap at takes the further left -- possibly a liar's whose
  interval only touches an honest one --, which RFC 5905's count of centres
  outside the span refuses.
- **A key exchange's answer is read to 65,536 bytes**, RFC 8915 section
  4's least, where upstream stops at 4,096: eight cookies of 520 bytes are
  4,192 bytes of records.
- **Four faults of upstream's corrected** (decision 0153 item 6): a
  filter passes over a long round trip once and not again after a good
  measurement; an unsynchronised leap indicator reaches the leap vote as
  unknown rather than panicking; a starting filter's offset is as
  uncertain as half its longest round trip; every estimate is taken at the
  latest moment any source was measured, with a starting frequency as
  uncertain as the Kalman filter's own start, 100 ppm. ntp-proto 1.9.0
  still has the last two rules -- an estimate older than another source's
  left to wait, and a starting filter's frequency variance of 100 -- and
  they are never taken back from upstream; its 2.0 line has no Kalman
  filter.
- **A negative acknowledgement counts:** two in a row start a new key
  exchange (decision 0153 item 7).
- **A root dispersion is a bound**, as statime-ntp 2.0.0 reads one
  (`NTP_ROOT_DISPERSION_SD`): a server says five of its estimate's
  standard deviations (`system::ROOT_DISPERSION_DEVIATIONS`), and a client
  reads a server's as that many of the server's (decision 0153 item 12).
- **RFC 8915's server rules by construction** (decision 0153 item 13): a
  packet is authentic only where its authenticator opened, none being no
  authentic packet; a client's nonce with less room than 16 octets is
  discarded; a placeholder's contents are ignored and its length must be
  the cookie's; any of NTS's fields makes a request NTS's; a key exchange
  naming port 0 or a cookie of no byte is refused. Recorded packets of
  independent servers and clients -- ntp-proto 1.9.0's captured exchanges,
  its record vectors and fuzz regressions -- are among the tests' inputs.
- **IPv6 reference identifiers** are the first four bytes of the
  address's SHA-256 digest, not MD5's, which atomos computes for CHAP's
  response alone.
- **A server of atomos's own** (`src/server/`) answers the key exchange
  and NTP requests over NTS, and plain ones of version 4 or 3 in their own
  version for the devices of a network that speak no NTS (Q-263); no
  answer is longer than its request.

## Changes taken

None.

## Upstream tests

statime-ntp at 2.0.0, the version followed, has no test directory of its
own: its tests are the `#[test]` and `#[tokio::test]` functions of its
`src/`, 196 in 19 files, 146 of them in 10 of the 13 files the crate
follows, each listed below with its fate, the other 50 by their files; its
`test-keys/` hold the certificates of its key-exchange tests. ntp-proto
1.9.0's tests of its algorithm, ported to `src/algorithm/` with it, are
atomos's own now, as the algorithm is; its four tests that statime-ntp
2.0.0 left out with the code they held -- of the poll interval's limits,
and of a measurement and the time data taken from an answer -- stay ported
to `src/time.rs`, `src/source.rs` and `src/system.rs` as tests of atomos's
own. The crate's own tests are written
for its interface, named for what they hold; where one holds an upstream
test's case it is named here.

- `statime-ntp:src/time_types.rs` `test_timestamp_sub` -> `src/time.rs` `timestamps_subtract_across_an_era_s_end_to_the_nearer_length`
- `statime-ntp:src/time_types.rs` `test_timestamp_era_change` -> `src/time.rs` `timestamps_subtract_across_an_era_s_end_to_the_nearer_length`
- `statime-ntp:src/time_types.rs` `test_timestamp_from_seconds_nanos` -> `src/time.rs` `seconds_and_nanoseconds_become_the_fixed_point_fraction`
- `statime-ntp:src/time_types.rs` `test_timestamp_truncate_seconds` -- not ported: tests `NtpTimestamp::truncated_second_bits`, NTP version 5's, which the crate does not keep (decision 0153)
- `statime-ntp:src/time_types.rs` `test_timestamp_duration_math` -> `src/time.rs` -- the property `adding_and_subtracting_a_length_returns_to_the_moment` holds it over any moment and length
- `statime-ntp:src/time_types.rs` `test_duration_as_seconds_nanos` -- not ported: tests `NtpDuration::as_seconds_nanos`, which the crate does not keep: no caller reads a length as seconds and nanoseconds
- `statime-ntp:src/time_types.rs` `test_duration_math` -> `src/time.rs` `durations_saturate_rather_than_wrap`
- `statime-ntp:src/time_types.rs` `duration_seconds_roundtrip` -> `src/time.rs` -- the property `seconds_survive_the_fixed_point_within_its_resolution` holds it over any length
- `statime-ntp:src/time_types.rs` `duration_from_exponent` -> `src/time.rs` `exponents_are_powers_of_two_seconds_within_the_format`
- `statime-ntp:src/time_types.rs` `duration_from_exponent_reasonable` -> `src/time.rs` `exponents_are_powers_of_two_seconds_within_the_format`
- `statime-ntp:src/time_types.rs` `duration_from_float_seconds_saturates` -- not ported: `NtpDuration::from_seconds` is one conversion by Rust's `as`, which saturates by the language's definition
- `statime-ntp:src/time_types.rs` `frequency_tolerance` -- not ported: tests `FrequencyTolerance`, which the crate does not keep: RFC 5905's tolerance is the one constant `PHI` of `src/system.rs`
- `statime-ntp:src/time_types.rs` `time32` -- not ported: tests NTP version 5's 32-bit time, which the crate does not keep (decision 0153)
- `statime-ntp:src/identifiers.rs` `referenceid_serialization_roundtrip` -> `src/identifiers.rs` `kiss_codes_are_their_four_ascii_letters` -- the four bytes of each identifier read back
- `statime-ntp:src/identifiers.rs` `referenceid_kiss_codes` -> `src/identifiers.rs` `kiss_codes_are_their_four_ascii_letters`
- `statime-ntp:src/identifiers.rs` `referenceid_from_ipv4` -> `src/identifiers.rs` `a_server_followed_is_named_by_its_ipv4_address_or_an_ipv6_address_s_digest`
- `statime-ntp:src/packet/mod.rs` `roundtrip_bitrep_leap` -> `src/packet/mod.rs` `every_mode_and_leap_reads_back_as_written`
- `statime-ntp:src/packet/mod.rs` `roundtrip_bitrep_mode` -> `src/packet/mod.rs` `every_mode_and_leap_reads_back_as_written`
- `statime-ntp:src/packet/mod.rs` `test_captured_client` -> `src/packet/mod.rs` `captured_plain_packets_read_field_by_field_as_rfc_5905_lays_them_out` -- its captured packet carried, each field read from its offset by hand
- `statime-ntp:src/packet/mod.rs` `test_captured_server` -> `src/packet/mod.rs` `captured_plain_packets_read_field_by_field_as_rfc_5905_lays_them_out` -- its captured packet carried, each field read from its offset by hand
- `statime-ntp:src/packet/mod.rs` `test_version` -> `src/packet/mod.rs` `short_packets_and_other_versions_are_refused`
- `statime-ntp:src/packet/mod.rs` `test_packed_flags` -> `src/packet/mod.rs` `every_mode_and_leap_reads_back_as_written`
- `statime-ntp:src/packet/mod.rs` `test_nts_roundtrip` -> `src/packet/mod.rs` `a_request_carries_its_identifier_cookie_and_placeholders_sealed`
- `statime-ntp:src/packet/mod.rs` `test_nts_captured_server` -> `src/packet/mod.rs` `a_captured_nts_answer_opens_under_its_session_s_key_and_answers_its_request` -- its captured answer and keys carried
- `statime-ntp:src/packet/mod.rs` `test_nts_captured_client` -> `src/packet/mod.rs` `a_captured_nts_request_opens_under_its_session_s_key_and_reads_as_a_server_s_request` -- its captured request and keys carried
- `statime-ntp:src/packet/mod.rs` `test_nts_poll_message` -> `src/packet/mod.rs` `a_request_carries_its_identifier_cookie_and_placeholders_sealed`
- `statime-ntp:src/packet/mod.rs` `test_nts_response_validation` -> `src/packet/mod.rs` `an_answer_with_the_request_s_identifier_and_origin_answers_it`
- `statime-ntp:src/packet/mod.rs` `v5_upgrade_packet` -- not ported: tests the upgrade to NTP version 5, which the crate does not take (decision 0153)
- `statime-ntp:src/packet/mod.rs` `test_timestamp_response` -> `src/server/request.rs` `a_plain_request_is_answered_plain_in_its_own_version`
- `statime-ntp:src/packet/mod.rs` `test_timestamp_cookies` -> `src/server/request.rs` `a_request_over_nts_is_answered_sealed_with_a_cookie_for_each_it_made_room_for`
- `statime-ntp:src/packet/mod.rs` `test_deny_response` -- not ported: tests the server's DENY answer, which atomos's server never sends: it filters no address (`## Not taken`: `statime-ntp:src/ipfilter.rs`)
- `statime-ntp:src/packet/mod.rs` `test_rate_response` -- not ported: tests the server's RATE answer, which atomos's server never sends: it limits no rate, and no answer of it is longer than its request (`src/server/request.rs`)
- `statime-ntp:src/packet/mod.rs` `test_new_cookies_only_from_encrypted` -> `src/source.rs` `cookies_injected_outside_the_authenticator_s_secret_fields_are_never_kept`
- `statime-ntp:src/packet/mod.rs` `test_undersized_ef_in_encrypted_data` -> `src/packet/mod.rs` `upstream_s_fuzz_regressions_are_refused_as_cut_short` -- its input carried
- `statime-ntp:src/packet/mod.rs` `test_undersized_ef` -> `src/packet/mod.rs` `upstream_s_fuzz_regressions_are_refused_as_cut_short` -- its input carried
- `statime-ntp:src/packet/mod.rs` `test_undersized_nonce` -> `src/packet/mod.rs` `upstream_s_fuzz_regressions_are_refused_as_cut_short` -- its input carried
- `statime-ntp:src/packet/mod.rs` `test_undersized_encryption_ef` -> `src/packet/mod.rs` `upstream_s_fuzz_regressions_are_refused_as_cut_short` -- its input carried
- `statime-ntp:src/packet/mod.rs` `round_trip_with_ef` -> `src/packet/extension.rs` `sealed_fields_read_back_authenticated_and_encrypted`
- `statime-ntp:src/packet/mod.rs` `ef_with_missing_padding_v5` -- not ported: tests NTP version 5's extension fields, which the crate does not take (decision 0153)
- `statime-ntp:src/packet/mod.rs` `padding_v5` -- not ported: tests NTP version 5's padding, which the crate does not take (decision 0153)
- `statime-ntp:src/packet/mod.rs` `padding_v5_desired_size_not_multiple_of_four` -- not ported: tests NTP version 5's padding, which the crate does not take (decision 0153)
- `statime-ntp:src/packet/extension_fields.rs` `roundtrip_ef_typeid` -- not ported: the four field types are constants here, with no conversion from any number to hold
- `statime-ntp:src/packet/extension_fields.rs` `test_unique_identifier` -> `src/packet/extension.rs` `fields_are_padded_to_four_bytes_and_their_shortest_length`
- `statime-ntp:src/packet/extension_fields.rs` `test_nts_cookie` -> `src/packet/extension.rs` `fields_are_padded_to_four_bytes_and_their_shortest_length`
- `statime-ntp:src/packet/extension_fields.rs` `test_nts_cookie_placeholder` -> `src/packet/extension.rs` `fields_are_padded_to_four_bytes_and_their_shortest_length`
- `statime-ntp:src/packet/extension_fields.rs` `test_unknown` -> `src/packet/extension.rs` `fields_are_padded_to_four_bytes_and_their_shortest_length`
- `statime-ntp:src/packet/extension_fields.rs` `draft_identification` -- not ported: tests NTP version 5's draft identification, which the crate does not take (decision 0153)
- `statime-ntp:src/packet/extension_fields.rs` `extension_field_length` -> `src/packet/extension.rs` `fields_are_padded_to_four_bytes_and_their_shortest_length`
- `statime-ntp:src/packet/extension_fields.rs` `extension_field_minimum_size` -> `src/packet/extension.rs` `fields_are_padded_to_four_bytes_and_their_shortest_length`
- `statime-ntp:src/packet/extension_fields.rs` `extension_field_padding` -> `src/packet/extension.rs` `fields_are_padded_to_four_bytes_and_their_shortest_length`
- `statime-ntp:src/packet/extension_fields.rs` `nonce_padding` -- not ported: tests a nonce of 11 bytes padded, while the crate writes RFC 8915's 16-byte nonce alone, which needs no padding
- `statime-ntp:src/packet/extension_fields.rs` `deserialize_extension_field_data_no_cipher` -> `src/packet/extension.rs` `fields_under_another_key_read_as_untrusted_and_not_authentic`
- `statime-ntp:src/packet/extension_fields.rs` `serialize_untrusted_fields` -> `src/packet/extension.rs` `the_length_counted_without_sealing_is_the_length_written`
- `statime-ntp:src/packet/extension_fields.rs` `serialize_untrusted_fields_smaller_than_minimum` -> `src/packet/extension.rs` `fields_are_padded_to_four_bytes_and_their_shortest_length`
- `statime-ntp:src/packet/extension_fields.rs` `deserialize_without_cipher` -> `src/packet/extension.rs` `fields_under_another_key_read_as_untrusted_and_not_authentic`
- `statime-ntp:src/packet/extension_fields.rs` `deserialize_different_cipher` -> `src/packet/extension.rs` `fields_under_another_key_read_as_untrusted_and_not_authentic`
- `statime-ntp:src/packet/extension_fields.rs` `deserialize_with_keyset` -> `src/server/request.rs` `a_request_over_nts_is_answered_sealed_with_a_cookie_for_each_it_made_room_for` -- the cookie opened under the server's keys
- `statime-ntp:src/packet/extension_fields.rs` `test_padding_field_too_short` -- not ported: tests the padding field of NTP version 5, which the crate does not take (decision 0153 item 12)
- `statime-ntp:src/cookiestash.rs` `test_empty_read` -> `src/cookies.rs` `cookies_come_out_oldest_first_and_once`
- `statime-ntp:src/cookiestash.rs` `test_overfill` -> `src/cookies.rs` `a_full_stash_keeps_the_newest`
- `statime-ntp:src/cookiestash.rs` `test_normal_op` -> `src/cookies.rs` `cookies_come_out_oldest_first_and_once`
- `statime-ntp:src/nts/record.rs` `test_end_of_message` -> `src/key_exchange/record.rs` `upstream_s_byte_vectors_read_as_rfc_8915_section_4_says` -- its byte vectors carried, where atomos is stricter the section that makes it so named beside them
- `statime-ntp:src/nts/record.rs` `test_next_protocol` -> `src/key_exchange/record.rs` `upstream_s_byte_vectors_read_as_rfc_8915_section_4_says` -- its byte vectors carried, where atomos is stricter the section that makes it so named beside them
- `statime-ntp:src/nts/record.rs` `test_error` -> `src/key_exchange/record.rs` `upstream_s_byte_vectors_read_as_rfc_8915_section_4_says` -- its byte vectors carried, where atomos is stricter the section that makes it so named beside them
- `statime-ntp:src/nts/record.rs` `test_warning` -> `src/key_exchange/record.rs` `upstream_s_byte_vectors_read_as_rfc_8915_section_4_says` -- its byte vectors carried, where atomos is stricter the section that makes it so named beside them
- `statime-ntp:src/nts/record.rs` `test_aead` -> `src/key_exchange/record.rs` `upstream_s_byte_vectors_read_as_rfc_8915_section_4_says` -- its byte vectors carried, where atomos is stricter the section that makes it so named beside them
- `statime-ntp:src/nts/record.rs` `test_new_cookie` -> `src/key_exchange/record.rs` `upstream_s_byte_vectors_read_as_rfc_8915_section_4_says` -- its byte vectors carried, where atomos is stricter the section that makes it so named beside them
- `statime-ntp:src/nts/record.rs` `test_server` -> `src/key_exchange/record.rs` `upstream_s_byte_vectors_read_as_rfc_8915_section_4_says` -- its byte vectors carried, where atomos is stricter the section that makes it so named beside them
- `statime-ntp:src/nts/record.rs` `test_port` -> `src/key_exchange/record.rs` `upstream_s_byte_vectors_read_as_rfc_8915_section_4_says` -- its byte vectors carried, where atomos is stricter the section that makes it so named beside them
- `statime-ntp:src/nts/record.rs` `test_keep_alive` -- not ported: tests ntpd-rs's keep-alive record, which serves its NTS pool, not taken (decision 0153)
- `statime-ntp:src/nts/record.rs` `test_supported_next_protocol_list` -- not ported: tests ntpd-rs's record of the protocols a pool's server supports, not taken (decision 0153)
- `statime-ntp:src/nts/record.rs` `test_supported_algorithm_list` -- not ported: tests ntpd-rs's record of the algorithms a pool's server supports, not taken (decision 0153)
- `statime-ntp:src/nts/record.rs` `test_fixed_key_request` -- not ported: tests ntpd-rs's fixed-key request, which serves its NTS pool, not taken (decision 0153)
- `statime-ntp:src/nts/record.rs` `test_server_deny` -- not ported: tests ntpd-rs's server-deny record, which serves its NTS pool, not taken (decision 0153)
- `statime-ntp:src/nts/record.rs` `test_unknown` -> `src/key_exchange/record.rs` `upstream_s_byte_vectors_read_as_rfc_8915_section_4_says` -- its byte vectors carried, where atomos is stricter the section that makes it so named beside them
- `statime-ntp:src/nts/mod.rs` `test_aead_algorithm_encoding` -> `src/key_exchange/mod.rs` `the_request_offers_ntpv4_and_both_siv_algorithms_critically` -- the algorithms' numbers as the request carries them
- `statime-ntp:src/nts/mod.rs` `test_next_protocol_encoding` -> `src/key_exchange/mod.rs` `the_request_offers_ntpv4_and_both_siv_algorithms_critically` -- the protocol's number as the request carries it
- `statime-ntp:src/nts/mod.rs` `test_error_code_encoding` -> `src/key_exchange/mod.rs` `answers_this_client_cannot_take_are_refused_for_their_reason` -- each error code's meaning as a refusal says it
- `statime-ntp:src/nts/mod.rs` `test_warning_code_encoding` -> `src/key_exchange/mod.rs` `answers_this_client_cannot_take_are_refused_for_their_reason` -- a warning's code as a refusal says it
- `statime-ntp:src/nts/mod.rs` `test_keyexchange_roundtrip_v4` -> `src/server/key_exchange.rs` `an_answer_is_read_back_by_the_client_as_the_session_agreed`
- `statime-ntp:src/nts/mod.rs` `test_keyexchange_roundtrip_v5` -- not ported: tests the key exchange for NTP version 5, which the crate does not take (decision 0153)
- `statime-ntp:src/nts/mod.rs` `test_keyexchange_roundtrip_upgrading` -- not ported: tests the upgrade to NTP version 5, which the crate does not take (decision 0153)
- `statime-ntp:src/nts/mod.rs` `test_keyexchange_roundtrip_no_upgrade_possible` -- not ported: tests the upgrade to NTP version 5, which the crate does not take (decision 0153)
- `statime-ntp:src/nts/mod.rs` `test_keyexchange_roundtrip_no_proto_overlap` -> `src/key_exchange/mod.rs` `answers_this_client_cannot_take_are_refused_for_their_reason` -- the answer agreeing no protocol refused
- `statime-ntp:src/nts/mod.rs` `test_key_exchange_roundtrip_no_cookies` -> `src/key_exchange/mod.rs` `answers_this_client_cannot_take_are_refused_for_their_reason` -- the answer with no cookie refused
- `statime-ntp:src/nts/mod.rs` `test_keyexchange_roundtrip_fixed_key` -- not ported: tests ntpd-rs's fixed-key exchange, which serves its NTS pool, not taken (decision 0153)
- `statime-ntp:src/nts/mod.rs` `test_keyexchange_roundtrip_fixed_key_keep_alive` -- not ported: tests ntpd-rs's fixed-key exchange, which serves its NTS pool, not taken (decision 0153)
- `statime-ntp:src/nts/mod.rs` `test_keyexchange_roundtrip_fixed_key_no_permit` -- not ported: tests ntpd-rs's fixed-key exchange, which serves its NTS pool, not taken (decision 0153)
- `statime-ntp:src/nts/mod.rs` `test_keyexchange_fixed_key_no_permission` -- not ported: tests ntpd-rs's fixed-key exchange, which serves its NTS pool, not taken (decision 0153)
- `statime-ntp:src/nts/mod.rs` `test_keyexchange_roundtrip_supports` -- not ported: tests ntpd-rs's support query, which serves its NTS pool, not taken (decision 0153)
- `statime-ntp:src/nts/mod.rs` `test_keyexchange_supports_no_permission` -- not ported: tests ntpd-rs's support query, which serves its NTS pool, not taken (decision 0153)
- `statime-ntp:src/nts/messages.rs` `test_error_response` -> `src/server/key_exchange.rs` `an_internal_server_error_is_refused_with_error_2`
- `statime-ntp:src/nts/messages.rs` `test_request_basic` -> `src/server/key_exchange.rs` `the_first_algorithm_of_the_client_s_this_server_has_is_agreed`
- `statime-ntp:src/nts/messages.rs` `test_request_basic_reject_incomplete` -> `src/server/key_exchange.rs` `a_request_without_or_with_twice_what_it_needs_is_refused_with_error_1`
- `statime-ntp:src/nts/messages.rs` `test_request_basic_reject_multiple` -> `src/server/key_exchange.rs` `a_request_without_or_with_twice_what_it_needs_is_refused_with_error_1`
- `statime-ntp:src/nts/messages.rs` `test_request_basic_reject_problematic` -> `src/server/key_exchange.rs` `a_request_without_or_with_twice_what_it_needs_is_refused_with_error_1` -- an error, a warning or a new cookie in a request refused
- `statime-ntp:src/nts/messages.rs` `test_request_basic_reject_unknown_critical` -> `src/server/key_exchange.rs` `a_critical_record_unknown_is_refused_with_error_0`
- `statime-ntp:src/nts/messages.rs` `test_request_basic_ignore` -> `src/server/key_exchange.rs` `the_first_algorithm_of_the_client_s_this_server_has_is_agreed` -- a server, a port and an unknown record that is not critical passed over
- `statime-ntp:src/nts/messages.rs` `test_request_basic_denied_servers` -- not ported: tests ntpd-rs's server-deny record, which serves its NTS pool, not taken (decision 0153)
- `statime-ntp:src/nts/messages.rs` `test_request_basic_serialize` -> `src/key_exchange/mod.rs` `the_request_offers_ntpv4_and_both_siv_algorithms_critically`
- `statime-ntp:src/nts/messages.rs` `test_request_basic_serialize_denied_servers` -- not ported: tests ntpd-rs's server-deny record, which serves its NTS pool, not taken (decision 0153)
- `statime-ntp:src/nts/messages.rs` `test_request_fixedkey` -- not ported: tests ntpd-rs's fixed-key request, which serves its NTS pool, not taken (decision 0153)
- `statime-ntp:src/nts/messages.rs` `test_request_fixedkey_reject_unauthenticated` -- not ported: tests ntpd-rs's fixed-key request, which serves its NTS pool, not taken (decision 0153)
- `statime-ntp:src/nts/messages.rs` `test_request_fixedkey_reject_incomplete` -- not ported: tests ntpd-rs's fixed-key request, which serves its NTS pool, not taken (decision 0153)
- `statime-ntp:src/nts/messages.rs` `test_request_fixedkey_reject_multiple` -- not ported: tests ntpd-rs's fixed-key request, which serves its NTS pool, not taken (decision 0153)
- `statime-ntp:src/nts/messages.rs` `test_request_fixedkey_reject_wrong_size_keys` -- not ported: tests ntpd-rs's fixed-key request, which serves its NTS pool, not taken (decision 0153)
- `statime-ntp:src/nts/messages.rs` `test_request_fixedkey_reject_unknown_algorithm` -- not ported: tests ntpd-rs's fixed-key request, which serves its NTS pool, not taken (decision 0153)
- `statime-ntp:src/nts/messages.rs` `test_request_fixedkey_reject_problematic` -- not ported: tests ntpd-rs's fixed-key request, which serves its NTS pool, not taken (decision 0153)
- `statime-ntp:src/nts/messages.rs` `test_request_fixedkey_reject_unknown_critical` -- not ported: tests ntpd-rs's fixed-key request, which serves its NTS pool, not taken (decision 0153)
- `statime-ntp:src/nts/messages.rs` `test_request_fixedkey_ignore` -- not ported: tests ntpd-rs's fixed-key request, which serves its NTS pool, not taken (decision 0153)
- `statime-ntp:src/nts/messages.rs` `test_request_fixedkey_serialize` -- not ported: tests ntpd-rs's fixed-key request, which serves its NTS pool, not taken (decision 0153)
- `statime-ntp:src/nts/messages.rs` `test_request_support` -- not ported: tests ntpd-rs's support query, which serves its NTS pool, not taken (decision 0153)
- `statime-ntp:src/nts/messages.rs` `test_request_support_reject_unauthenticated` -- not ported: tests ntpd-rs's support query, which serves its NTS pool, not taken (decision 0153)
- `statime-ntp:src/nts/messages.rs` `test_request_support_reject_multiple` -- not ported: tests ntpd-rs's support query, which serves its NTS pool, not taken (decision 0153)
- `statime-ntp:src/nts/messages.rs` `test_request_support_reject_problematic` -- not ported: tests ntpd-rs's support query, which serves its NTS pool, not taken (decision 0153)
- `statime-ntp:src/nts/messages.rs` `test_request_support_reject_unknown_critical` -- not ported: tests ntpd-rs's support query, which serves its NTS pool, not taken (decision 0153)
- `statime-ntp:src/nts/messages.rs` `test_request_support_ignore` -- not ported: tests ntpd-rs's support query, which serves its NTS pool, not taken (decision 0153)
- `statime-ntp:src/nts/messages.rs` `test_request_support_serialize` -- not ported: tests ntpd-rs's support query, which serves its NTS pool, not taken (decision 0153)
- `statime-ntp:src/nts/messages.rs` `test_key_exchange_response_parse_basic` -> `src/key_exchange/mod.rs` `an_answer_that_agrees_everything_is_read_whole`
- `statime-ntp:src/nts/messages.rs` `test_key_exchange_response_reject_incomplete` -> `src/key_exchange/mod.rs` `answers_this_client_cannot_take_are_refused_for_their_reason`
- `statime-ntp:src/nts/messages.rs` `test_key_exchange_response_reject_multiple` -> `src/key_exchange/mod.rs` `answers_this_client_cannot_take_are_refused_for_their_reason`
- `statime-ntp:src/nts/messages.rs` `test_key_exchange_response_reject_repeated` -> `src/key_exchange/mod.rs` `answers_this_client_cannot_take_are_refused_for_their_reason`
- `statime-ntp:src/nts/messages.rs` `test_key_exchange_response_reject_problematic` -> `src/key_exchange/mod.rs` `answers_this_client_cannot_take_are_refused_for_their_reason`
- `statime-ntp:src/nts/messages.rs` `test_key_exchange_response_reject_unknown_critical` -> `src/key_exchange/mod.rs` `answers_this_client_cannot_take_are_refused_for_their_reason`
- `statime-ntp:src/nts/messages.rs` `test_key_exchange_response_ignore` -> `src/key_exchange/mod.rs` `an_answer_that_agrees_everything_is_read_whole` -- an unknown record that is not critical passed over
- `statime-ntp:src/nts/messages.rs` `test_key_exchange_response_parse_error_warning` -> `src/key_exchange/mod.rs` `answers_this_client_cannot_take_are_refused_for_their_reason`
- `statime-ntp:src/nts/messages.rs` `test_key_exchange_response_no_overlap` -> `src/key_exchange/mod.rs` `answers_this_client_cannot_take_are_refused_for_their_reason`
- `statime-ntp:src/nts/messages.rs` `test_key_exchange_response_serialize` -> `src/server/key_exchange.rs` `an_answer_is_read_back_by_the_client_as_the_session_agreed`
- `statime-ntp:src/nts/messages.rs` `test_support_response` -- not ported: tests ntpd-rs's support answer, which serves its NTS pool, not taken (decision 0153)
- `statime-ntp:src/nts/messages.rs` `test_no_overlap_response` -> `src/server/key_exchange.rs` `an_answer_is_read_back_by_the_client_as_the_session_agreed` -- a request of no protocol this server speaks answered with an empty list; one of no algorithm it has is refused as a bad request
- `statime-ntp:src/source.rs` `reachability` -> `src/source.rs` `a_source_is_selectable_only_reached_and_keeping_time`
- `statime-ntp:src/source.rs` `test_accept_synchronization` -> `src/source.rs` `a_server_that_names_the_address_asked_from_as_its_reference_is_a_loop` -- the loop; the unreachable server and the stratum held by `a_source_is_selectable_only_reached_and_keeping_time`
- `statime-ntp:src/source.rs` `test_poll_interval` -> `src/source.rs` `kiss_codes_slow_stop_or_are_passed_over` -- a server's least poll interval kept to
- `statime-ntp:src/source.rs` `test_oversize_cookie_doesnt_crash` -> `src/source.rs` `a_source_with_no_cookie_or_no_answer_or_no_room_starts_again` -- a cookie too long for the request starts a new key exchange
- `statime-ntp:src/source.rs` `test_handle_incoming` -> `src/source.rs` `an_answer_is_measured_and_its_cookies_kept`
- `statime-ntp:src/source.rs` `test_startup_unreachable` -> `src/source.rs` `a_source_with_no_cookie_or_no_answer_or_no_room_starts_again`
- `statime-ntp:src/source.rs` `test_running_unreachable` -> `src/source.rs` `a_source_with_no_cookie_or_no_answer_or_no_room_starts_again`
- `statime-ntp:src/source.rs` `test_stratum_checks` -> `src/source.rs` `kiss_codes_slow_stop_or_are_passed_over` -- an answer of a server that keeps no time passed over
- `statime-ntp:src/source.rs` `test_handle_kod` -> `src/source.rs` `kiss_codes_slow_stop_or_are_passed_over`
- `statime-ntp:src/source.rs` `upgrade_state_machine_does_stop` -- not ported: tests the upgrade to NTP version 5, which the crate does not take (decision 0153)
- `statime-ntp:src/source.rs` `upgrade_state_machine_does_upgrade` -- not ported: tests the upgrade to NTP version 5, which the crate does not take (decision 0153)
- `statime-ntp:src/source.rs` `upgrade_state_machine_does_fallback_after_upgrade` -- not ported: tests the upgrade to NTP version 5, which the crate does not take (decision 0153)
- `statime-ntp:src/source.rs` `bloom_filters_will_synchronize_at_some_point` -- not ported: tests NTP version 5's reference-identifier Bloom filters, which the crate does not take (decision 0153)
- `statime-ntp:src/system.rs` `test_empty_source_update` -> `src/system.rs` `a_word_with_no_measurement_or_of_a_removed_source_changes_nothing` -- stratum 16 and no reference while no source is followed
- `statime-ntp:src/system.rs` `test_source_update` -> `src/system.rs` `two_operators_answering_two_seconds_ahead_step_the_clock` -- the stratum and reference of the source followed
- `statime-ntp:src/ipfilter.rs` -- not ported: tests the server's address filter, not taken (`## Not taken`)
- `statime-ntp:src/keyset.rs` -- not ported: tests the server's key set, not taken; the server's keys are atomos's own, held by `src/server/cookie.rs`'s tests
- `statime-ntp:src/server.rs` -- not ported: tests upstream's server, not taken; atomos's own server is held by the tests of `src/server/`
- `statime-ntp:src/packet/crypto.rs` -- not ported: tests the AES-SIV ciphers over RustCrypto and OpenSSL, which the crate does not keep: NTS's cipher is `atomos_cryptography::nts`, tested there
- `statime-ntp:src/packet/crypto/openssl_defs.rs` -- not ported: tests upstream's OpenSSL definitions for its ciphers, which the crate does not keep: NTS's cipher is `atomos_cryptography::nts`
- `statime-ntp:src/packet/mac.rs` -- not ported: tests the message authentication code, MD5's, which the crate does not take (decision 0153)
- `statime-ntp:src/packet/v5/mod.rs` -- not ported: tests NTP version 5, which the crate does not take (decision 0153)
- `statime-ntp:src/packet/v5/extension_fields.rs` -- not ported: tests NTP version 5's extension fields, which the crate does not take (decision 0153)
- `statime-ntp:src/packet/v5/server_reference_id.rs` -- not ported: tests NTP version 5's server reference identifier, which the crate does not take (decision 0153)
- `statime-ntp:test-keys/` -- not ported: the certificates and keys of upstream's key-exchange tests over rustls; the crate has no TLS of its own, the caller's is OpenSSL's
- `statime-ntp` documentation examples: 0 -- ntp-proto 1.9.0's documentation has no example, nor has statime-ntp 2.0.0's

## Names

- `statime-ntp:src/time_types.rs` `NtpTimestamp` -> `src/time.rs` `Timestamp`
- `statime-ntp:src/time_types.rs` `NtpDuration` -> `src/time.rs` `SignedDuration`
- `statime-ntp:src/time_types.rs` `NtpTimestamp::from_seconds_nanos_since_ntp_era` -> `src/time.rs` `Timestamp::from_seconds_nanoseconds`
- `statime-ntp:src/identifiers.rs` `ReferenceId::from_ip` -> `src/identifiers.rs` `ReferenceId::of_address`
- `statime-ntp:src/packet/mod.rs` `NtpLeapIndicator` -> `src/packet/mod.rs` `LeapIndicator`
- `statime-ntp:src/packet/mod.rs` `NtpAssociationMode` -> `src/packet/mod.rs` `AssociationMode`
- `statime-ntp:src/packet/mod.rs` `NtpPacket` -> `src/packet/mod.rs` `Packet`
- `statime-ntp:src/packet/mod.rs` `NtpHeaderV3V4` -> `src/packet/mod.rs` `Header`
- `statime-ntp:src/packet/mod.rs` `NtpLeapIndicator::Unsynchronized` -> `src/packet/mod.rs` `LeapIndicator::Unsynchronised`
- `statime-ntp:src/packet/mod.rs` `NtpLeapIndicator::is_synchronized` -> `src/packet/mod.rs` `LeapIndicator::is_synchronised`
- `statime-ntp:src/packet/mod.rs` `NtpPacket::nts_poll_message` -> `src/packet/mod.rs` `Packet::nts_request`
- `statime-ntp:src/packet/mod.rs` `NtpPacket::nts_nak_response` -> `src/packet/mod.rs` `Packet::negative_acknowledgement`
- `statime-ntp:src/packet/error.rs` `ParsingError` -> `src/packet/mod.rs` `Error`
- `statime-ntp:src/packet/error.rs` `ParsingError::InvalidVersion` -> `src/packet/mod.rs` `Error::Version`
- `statime-ntp:src/packet/error.rs` `ParsingError::IncorrectLength` -> `src/packet/mod.rs` `Error::Length`
- `statime-ntp:src/packet/error.rs` `ParsingError::DecryptError` -> `src/packet/mod.rs` `Error::Unauthenticated`
- `statime-ntp:src/packet/extension_fields.rs` `ExtensionField::NtsCookie` -> `src/packet/extension.rs` `ExtensionField::Cookie`
- `statime-ntp:src/packet/extension_fields.rs` `ExtensionField::NtsCookiePlaceholder` -> `src/packet/extension.rs` `ExtensionField::CookiePlaceholder`
- `statime-ntp:src/packet/extension_fields.rs` `ExtensionFieldData` -> `src/packet/extension.rs` `Fields`
- `statime-ntp:src/packet/extension_fields.rs` `RawExtensionField` -> `src/packet/extension.rs` `Raw`
- `statime-ntp:src/packet/extension_fields.rs` `ExtensionField::HEADER_LENGTH` -> `src/packet/extension.rs` `HEADER`
- `statime-ntp:src/cookiestash.rs` `MAX_COOKIES` -> `src/cookies.rs` `COOKIES`
- `statime-ntp:src/nts/record.rs` `NtsRecord` -> `src/key_exchange/record.rs` `Record`
- `statime-ntp:src/nts/mod.rs` `NtsError` -> `src/key_exchange/mod.rs` `Error`
- `statime-ntp:src/nts/mod.rs` `NtsError::NoCookie` -> `src/key_exchange/mod.rs` `Error::Cookieless`
- `statime-ntp:src/nts/mod.rs` `NtsError::UnrecognizedCriticalRecord` -> `src/key_exchange/mod.rs` `Error::Critical`
- `statime-ntp:src/nts/mod.rs` `NtsError::NoOverlappingProtocol` -> `src/key_exchange/mod.rs` `Error::Protocol`
- `statime-ntp:src/nts/mod.rs` `NtsError::NoOverlappingAlgorithm` -> `src/key_exchange/mod.rs` `Error::Algorithm`
- `statime-ntp:src/nts/mod.rs` `NtsError::UnknownWarning` -> `src/key_exchange/mod.rs` `Error::Warned`
- `statime-ntp:src/nts/mod.rs` `NtsError::Error` -> `src/key_exchange/mod.rs` `Error::Refused`
- `statime-ntp:src/nts/messages.rs` `KeyExchangeResponse` -> `src/key_exchange/mod.rs` `Response`
- `statime-ntp:src/source.rs` `NtpSource` -> `src/source.rs` `Source`
- `statime-ntp:src/source.rs` `NtpSourceSnapshot` -> `src/source.rs` `ServerSnapshot`
- `statime-ntp:src/source.rs` `NtpSourceAction` -> `src/source.rs` `SourceAction`
- `statime-ntp:src/source.rs` `NtpSourceAction::Demobilize` -> `src/source.rs` `SourceAction::Demobilise`
- `statime-ntp:src/source.rs` `AcceptSynchronizationError` -> `src/source.rs` `Unselectable`
- `statime-ntp:src/source.rs` `AcceptSynchronizationError::ServerUnreachable` -> `src/source.rs` `Unselectable::Unreachable`
- `statime-ntp:src/source.rs` `NtpSourceSnapshot::accept_synchronization` -> `src/source.rs` `ServerSnapshot::accept_synchronisation`
- `statime-ntp:src/source.rs` `SourceNtsData` -> `src/source.rs` `NtsSession`

## Not taken

What of its upstream's `src/` the crate did not take, a unit each, and why
(CONTRIBUTING §5d rule 47; the units are `ci/adopted/statime-ntp.units`).

- `statime-ntp:src/io.rs` -- its trait of writes that do not block; the crate writes into the buffers it is handed, and `atomos-time` holds the sockets
- `statime-ntp:src/ipfilter.rs` -- the server's address filter; the server is atomos's own (`src/server/`), and filters no address
- `statime-ntp:src/keyset.rs` -- the server's key set; the server is atomos's own (`src/server/`), its keys in `src/server/cookie.rs`
- `statime-ntp:src/server.rs` -- the server; written for atomos instead (`src/server/`, decision 0153)
- `statime-ntp:src/tls_utils.rs` -- its TLS over rustls; TLS is the caller's, on OpenSSL (CONTRIBUTING §4)

## Files

- `statime-ntp:src/lib.rs` -> `src/lib.rs` -- the module list cut to the modules kept, with no NTP version type and no re-exports of what is left out: the crate is a client's half of NTP version 4 over NTS and a server of atomos's own (decision 0153)
- `statime-ntp:src/time_types.rs` -> `src/time.rs` -- NTP version 5's 32-bit time, `FrequencyTolerance`, serde and `rand`'s distribution left out, a random timestamp drawn from `atomos-cryptography`, and moments said against 1970 and a month's last day added for the leap second: the crate speaks version 4 alone, reads no configuration file, and draws its randomness and tells its calendar the one way each (decisions 0153 and 0107)
- `statime-ntp:src/identifiers.rs` -> `src/identifiers.rs` -- an IPv6 address's reference identifier the first four bytes of its SHA-256 digest rather than MD5's, the `SOCK` and `PPS` identifiers left out and the tests of a kiss code moved to the packet: atomos computes MD5 for CHAP's response alone, and takes neither source (decision 0153)
- `statime-ntp:src/packet/mod.rs` -> `src/packet/mod.rs` -- NTP version 4's header alone, read by a client only as NTS protects it, with no message authentication code and no version 5 or upgrade; a server's answer, its negative acknowledgement and a plain answer in a request's own version 4 or 3 written from the same types: atomos's client speaks NTS over version 4 alone, and its server is its own (decision 0153, Q-263)
- `statime-ntp:src/packet/error.rs` -> `src/packet/mod.rs` -- merged into the packet's one `Error`, each variant naming what was wrong and version 5's gone: a module says its refusals in one type of its own (decision 0153)
- `statime-ntp:src/packet/extension_fields.rs` -> `src/packet/extension.rs` -- NTS's four fields of NTP version 4 alone, their types constants, the authenticator sealed with a 16-byte nonce through `atomos_cryptography::nts`; version 5's fields, padding fields and the draft identification left out: the crate speaks NTS over version 4 alone (decision 0153)
- `statime-ntp:src/cookiestash.rs` -> `src/cookies.rs` -- `is_empty` and a debug assertion left out, `gap` counted as a `usize` and the stash visible to the crate alone, its `Debug` saying nothing of the cookies: nothing outside the crate holds one, and a cookie opens the session's keys to whoever holds the server's
- `statime-ntp:src/nts/record.rs` -> `src/key_exchange/record.rs` -- RFC 8915's records alone, read and written from a buffer without `async`, a server's name taken only as a host name or an IP address; ntpd-rs's own records (keep-alive, supported lists, fixed key, server deny, authentication) left out: the caller holds the TLS stream, a name the server hands over is never trusted as text, and atomos serves no NTS pool (decision 0153)
- `statime-ntp:src/nts/mod.rs` -> `src/key_exchange/mod.rs` -- a client's request and its reading of the answer without TLS, DNS or I/O, every refusal typed; the server, the fixed-key and version 5 paths left out: the caller speaks TLS on OpenSSL (CONTRIBUTING §4), and the server is atomos's own (`src/server/key_exchange.rs`)
- `statime-ntp:src/nts/messages.rs` -> `src/key_exchange/mod.rs` -- the request written and the answer read into `Response`; the server's messages and the fixed-key and support messages left out: the server is atomos's own, and atomos serves no NTS pool (decision 0153)
- `statime-ntp:src/config.rs` -> `src/configuration.rs` -- a source's poll limits kept; each source's operator and origin and the quorum of operators added, and the panic thresholds, the reference identifier and the serde visitors left out: agreement counts operators (decision 0207), the controller never ends the process, and the caller reads its own file; statime-ntp 2.0.0 moved the poll limits and the synchronisation's settings out of the file, with the algorithm they set, so the module keeps ntp-proto 1.9.0's form of them as history
- own -> `src/algorithm/mod.rs` -- adopted from ntp-proto 1.9.0's `src/algorithm/mod.rs` and `src/clock.rs`, which it follows no longer: Statime replaced that algorithm by statime-algo's (decision 0153 item 12); changed from it: the traits a daemon plugged its controller into replaced by the controller's own types: atomos has one controller and one process that drives it; the clock's operations said as `ClockAction`s to carry out instead of an `NtpClock` held: the process with the network does not set the clock; the one with `CAP_SYS_TIME` carries the actions out (decision 0153)
- own -> `src/algorithm/kalman/mod.rs` -- adopted from ntp-proto 1.9.0's `src/algorithm/kalman/mod.rs`, which it follows no longer: Statime replaced that algorithm by statime-algo's (decision 0153 item 12); changed from it: the controller says what to do to the clock instead of setting it, has no panic or accumulated-step threshold, steps until told the clock is set and slews after, counts a source judged by a clock not yet set only inside its certificate's window, and takes every estimate at the latest moment any source was measured rather than leaving an earlier answer to wait a poll: the steerer holds each step to its bounds (decision 0207), and upstream's waiting kept two sources from being taken together in their first rounds (decision 0153 item 6)
- own -> `src/algorithm/kalman/configuration.rs` -- adopted from ntp-proto 1.9.0's `src/algorithm/kalman/config.rs`, which it follows no longer: Statime replaced that algorithm by statime-algo's (decision 0153 item 12); changed from it: upstream's constants, but for the step threshold, which is gone, and the share of an offset a slew leaves, half a deviation where upstream's leaves one, and no serde defaults: a clock not set since the boot is stepped by any offset past its uncertainty and a set one never, the steerer holding each step to its bounds (decision 0207); with each measurement weighed by its round trip's excess over its path's floor, the deviation left is the clock's error for as long as the estimate stands (decision 0153 item 15, measurement 0414); and the constants are no configuration a file sets
- own -> `src/algorithm/kalman/matrix.rs` -- adopted from ntp-proto 1.9.0's `src/algorithm/kalman/matrix.rs`, which it follows no longer: Statime replaced that algorithm by statime-algo's (decision 0153 item 12); changed from it: the `Display` of a matrix and a vector left out and `symmetrize` named `symmetrise`: it served upstream's tracing, which is not taken (decision 0153)
- own -> `src/algorithm/kalman/source.rs` -- adopted from ntp-proto 1.9.0's `src/algorithm/kalman/source.rs`, which it follows no longer: Statime replaced that algorithm by statime-algo's (decision 0153 item 12); changed from it: no periodic source; a snapshot carries whose clock the source reads; a long round trip passed over once and not again after a good measurement; a starting filter's offset as uncertain as half its longest round trip and its frequency as the Kalman filter's own start, 100 ppm; a step in doubt starts the filter again; a measurement weighed by the scatter of its path's floor, the four shortest round trips of the last hour, and by half its round trip's excess over the shortest, where upstream weighs it by the variance of the eight latest round trips: PPS is not taken, the selection counts operators (decision 0207), upstream's flag was never cleared and its starting variance took nearly every internet source out of the first selection (decision 0153 item 6), and its variance of the eight latest weighed a measurement of a 100 ms round trip as one of 2 ms, so that the clock followed a queue on one way, on QEMU's virtual clock up to 12 ms behind its servers within the hour (measurement 0414, roadmap M5.239)
- own -> `src/algorithm/kalman/select.rs` -- adopted from ntp-proto 1.9.0's `src/algorithm/kalman/select.rs`, which it follows no longer: Statime replaced that algorithm by statime-algo's (decision 0153 item 12); changed from it: RFC 5905's clock select over operators, each the intersection of its servers' intervals, in place of upstream's sweep over servers: two servers of one operator share their fate and agree as one (decision 0207); the time they give held within the span they agree in (decision 0207, amended 2026-12-31); an operator within one of whose standard deviations every centre in the span lies vouches for the time without giving it, and every agreeing operator votes the leap second (decision 0207, amended again 2026-12-31); the time set at the nearest point a majority of the operators' intervals covers (decision 0207, amended a third time 2026-12-31)
- own -> `src/algorithm/kalman/combiner.rs` -- adopted from ntp-proto 1.9.0's `src/algorithm/kalman/combiner.rs`, which it follows no longer: Statime replaced that algorithm by statime-algo's (decision 0153 item 12); changed from it: the leap second voted once per operator by majority, an unsynchronised leap indicator counted as unknown where upstream panicked: an operator is one voice (decision 0207), and a selection that let such a source through must not end the process (decision 0153 item 6)
- `statime-ntp:src/source.rs` -> `src/source.rs` -- a server's source over NTS alone and the hypervisor's clock as a source read directly; no version 5 upgrade, no socket or PPS source, two negative acknowledgements in a row a new key exchange: the crate speaks NTS over version 4, a virtual machine's clock is read from its hypervisor, and a server that lost its keys sends a negative acknowledgement to every request (decision 0153 item 7)
- `statime-ntp:src/system.rs` -> `src/system.rs` -- the sources together and the clock's control over them, with no address list, socket or PPS source, and a step refused or in doubt answered: the process that steers the clock may refuse or lose a step, which the system must not build on (decision 0207)
- own -> `src/server/mod.rs` -- the server's half of NTS and NTP, written for atomos
- own -> `src/server/cookie.rs` -- a server's cookies and the master keys they are sealed under
- own -> `src/server/key_exchange.rs` -- the key exchange as a server answers it
- own -> `src/server/request.rs` -- an NTP request as a server reads and answers it
