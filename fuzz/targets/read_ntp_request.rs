// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-TIME-134, REQ-TIME-62. Technique: fuzz. Oracle: invariant.
//!
//! An NTP client's request as `atomos-time serve` reads it (RFC 5905, RFC
//! 8915 section 5): a request read is answered with a packet a client
//! reads -- the time in the request's own version where plain, never
//! longer than the request where over NTS -- or refused with NTS's
//! negative acknowledgement, a packet as well. The cookie keys are drawn
//! for each run, so a cookie of the input never opens: what is fuzzed is
//! the reading, the plain answer and the refusal.

/// One run: the bytes as the input.
fn exercise(data: &[u8]) {
    use std::time::Instant;

    use atomos_ntp::identifiers::ReferenceId;
    use atomos_ntp::packet::{Answer, NtpLeapIndicator, read_unopened};
    use atomos_ntp::server::cookie::{KeySet, ROTATED_EVERY};
    use atomos_ntp::server::request::{Reply, Request, read};
    use atomos_ntp::time::{NtpDuration, NtpTimestamp};

    let Ok(request) = read(data) else {
        return;
    };
    let Ok(keys) = KeySet::new(Instant::now(), ROTATED_EVERY) else {
        return;
    };
    let said = Answer {
        leap: NtpLeapIndicator::NoWarning,
        stratum: 2,
        precision: -20,
        root_delay: NtpDuration::ZERO,
        root_dispersion: NtpDuration::ZERO,
        reference_id: ReferenceId::from_bytes([192, 0, 2, 1]),
        reference_timestamp: NtpTimestamp::default(),
        receive: NtpTimestamp::default(),
        transmit: NtpTimestamp::default(),
    };
    let plain = matches!(request, Request::Plain { .. });
    match request.answer(&keys, &said) {
        Ok(Reply::Time(answer)) => {
            assert!(plain, "a cookie of the input opened");
            assert_eq!(answer.len(), 48, "a plain answer is a header alone");
            assert!(read_unopened(&answer).is_ok(), "an answer reads");
        }
        Ok(Reply::Refused { bytes, why }) => {
            assert!(!plain, "a plain request refused: {why:?}");
            assert!(read_unopened(&bytes).is_ok(), "a refusal reads");
            assert!(
                bytes.len() <= data.len(),
                "a refusal longer than its request"
            );
        }
        Err(_) => assert!(!plain, "a plain request dropped after it read"),
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_ntp_request: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
