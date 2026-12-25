// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-TIME-134. Technique: fuzz. Oracle: invariant.
//!
//! An NTP packet with NTS's extension fields as `atomos-ntp` reads it
//! (decision 0153): opened under a fixed key, as a client reads an answer,
//! and unopened, as a server reads a request for its cookie. A packet read
//! is written again and must read back as itself the second time round,
//! and a server's answers to it must be packets again.

/// One run: the bytes as the input.
fn exercise(data: &[u8]) {
    use atomos_cryptography::nts::{Algorithm, Key};
    use atomos_ntp::identifiers::ReferenceId;
    use atomos_ntp::packet::{Answer, NtpLeapIndicator, read, read_unopened};
    use atomos_ntp::time::{NtpDuration, NtpTimestamp};

    let Ok(key) = Key::new(Algorithm::SivCmac256, atomos_secret::bytes(&[0x5A; 32])) else {
        return;
    };
    if let Ok(packet) = read(data, &key) {
        let _ = packet.new_cookies().count();
        if let Ok(written) = packet.write(Some(&key)) {
            let once = read(&written, &key).expect("a packet written reads");
            let twice = once.write(Some(&key)).expect("a packet read writes");
            assert_eq!(read(&twice, &key).expect("and reads again"), once);
        }
    }
    let Ok(request) = read_unopened(data) else {
        return;
    };
    let said = Answer {
        leap: NtpLeapIndicator::NoWarning,
        stratum: 1,
        precision: -20,
        root_delay: NtpDuration::ZERO,
        root_dispersion: NtpDuration::ZERO,
        reference_id: ReferenceId::from_bytes(*b"PTB\0"),
        reference_timestamp: NtpTimestamp::default(),
        receive: NtpTimestamp::default(),
        transmit: NtpTimestamp::default(),
    };
    if let Ok(answer) = request.answer(&said, &[vec![1; 16]], &key) {
        assert!(read(&answer, &key).is_ok(), "an answer reads");
    }
    if let Ok(refusal) = request.negative_acknowledgement() {
        assert!(read_unopened(&refusal).is_ok(), "a refusal reads");
    }
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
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
        eprintln!("read_ntp_packet: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
