// SPDX-License-Identifier: Apache-2.0

//! An NTP packet with NTS's extension fields as `atomos-ntp` reads it
//! (decision 0153), the input's first byte choosing how it arrives:
//!
//! - even: the rest of the input as the bytes come -- read under a fixed
//!   key, as a client reads an answer, and unopened, as a server reads a
//!   request for its cookie;
//! - odd: the rest sealed under that key before it is read, as a server
//!   seals its answer -- two bytes saying how many of the bytes after the
//!   48 of the header are fields before the authenticator, then the
//!   header, those fields, and the plaintext of the fields inside the
//!   authenticator -- so that what lies behind the seal is read too, which
//!   the fuzzer's own bytes never open.
//!
//! A packet read is written again and must read back as itself the second
//! time round, and a server's answers to it must be packets again.

use atomos_cryptography::nts::{Algorithm, Key};

/// The key every run seals and opens under.
fn key() -> Option<Key> {
    Key::new(Algorithm::SivCmac256, atomos_secret::bytes(&[0x5A; 32])).ok()
}

/// One run: the bytes as the input.
fn exercise(data: &[u8]) {
    let Some(key) = key() else {
        return;
    };
    match data.split_first() {
        Some((selector, rest)) if selector % 2 == 1 => {
            if let Some(packet) = sealed(rest, &key) {
                read(&packet, &key);
            }
        }
        Some((_, rest)) => read(rest, &key),
        None => {}
    }
}

/// `input` -- the length of the fields in the clear, big-endian, the
/// header, those fields and the plaintext to seal -- as the packet a server
/// seals: the header and the fields, then an authenticator of a 16-byte
/// nonce sealing them and carrying the plaintext (RFC 8915 section 5.6).
fn sealed(input: &[u8], key: &Key) -> Option<Vec<u8>> {
    let (length, rest) = input.split_first_chunk::<2>()?;
    let clear = 48 + usize::from(u16::from_be_bytes(*length));
    let (associated, plaintext) = rest.split_at_checked(clear)?;
    let nonce = [0x11_u8; 16];
    let ciphertext = key.seal(&nonce, associated, plaintext).ok()?;
    let mut value = Vec::with_capacity(4 + nonce.len() + ciphertext.len() + 3);
    value.extend_from_slice(&16_u16.to_be_bytes());
    value.extend_from_slice(&u16::try_from(ciphertext.len()).ok()?.to_be_bytes());
    value.extend_from_slice(&nonce);
    value.extend_from_slice(&ciphertext);
    value.resize(value.len().next_multiple_of(4), 0);
    let mut packet = associated.to_vec();
    packet.extend_from_slice(&[0x04, 0x04]);
    packet.extend_from_slice(&u16::try_from(4 + value.len()).ok()?.to_be_bytes());
    packet.extend_from_slice(&value);
    Some(packet)
}

/// `data` read as a client reads an answer and as a server reads a
/// request, and what is read written and answered again.
fn read(data: &[u8], key: &Key) {
    use atomos_ntp::identifiers::ReferenceId;
    use atomos_ntp::packet::{Answer, LeapIndicator, read, read_unopened};
    use atomos_ntp::time::{SignedDuration, Timestamp};

    if let Ok(packet) = read(data, key) {
        let _ = packet.new_cookies().count();
        if let Ok(written) = packet.write(Some(key)) {
            let once = read(&written, key).expect("a packet written reads");
            let twice = once.write(Some(key)).expect("a packet read writes");
            assert_eq!(read(&twice, key).expect("and reads again"), once);
        }
    }
    let Ok(request) = read_unopened(data) else {
        return;
    };
    // Unopened, every field is kept, the authenticator among them: written
    // again -- each field padded to the length RFC 7822 asks -- it reads and
    // writes back as those bytes.
    if let Ok(written) = request.write(None) {
        let again = read_unopened(&written).expect("a packet written unopened reads");
        assert_eq!(again.write(None).expect("and writes"), written);
    }
    let said = Answer {
        leap: LeapIndicator::NoWarning,
        stratum: 1,
        precision: -20,
        root_delay: SignedDuration::ZERO,
        root_dispersion: SignedDuration::ZERO,
        reference_id: ReferenceId::from_bytes(*b"PTB\0"),
        reference_timestamp: Timestamp::default(),
        receive: Timestamp::default(),
        transmit: Timestamp::default(),
    };
    if let Ok(answer) = request.answer(&said, &[vec![1; 16]], key) {
        assert!(read(&answer, key).is_ok(), "an answer reads");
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
