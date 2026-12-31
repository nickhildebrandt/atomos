// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-TIME-134, REQ-TIME-62. Technique: fuzz. Oracle: invariant.
//!
//! An NTS request as `atomos-time serve` reads it past its cookie (RFC
//! 8915 section 5): the branch `read_ntp_request` cannot reach, a cookie
//! of its input never opening. The harness makes the server's key set,
//! the session's keys and a cookie sealed under the set once, and seals
//! each input's request under the session's key from the client to the
//! server; the input chooses the rest: the
//! header, raw bytes before the extension fields, the unique identifier's
//! length or none, the placeholders, the nonce's length, a field after the
//! authenticator, and the authenticator's plaintext. Every answer is
//! never longer than its request (REQ-TIME-62); a sealed request's answer
//! opens under the session's key from the server and carries a new cookie
//! where the nonce leaves room for one (RFC 8915 section 5.7); a plain
//! request's answer, in the request's own version, reads as a packet; a
//! refusal, of a sealed request alone, reads as a packet and is never
//! longer than its request either.
//!
//! The input, byte by byte: the flags -- 1 keeps the header's first byte
//! as given rather than a client's of version 4, 2 leaves the unique
//! identifier out, 4 makes each placeholder as long as the placeholders'
//! byte rather than the cookie, 8 puts a field after the authenticator, 16
//! hands the bytes after the first five to the reader unchanged --; how
//! many bytes after the header are raw, before the fields; the unique
//! identifier's length; the placeholders, their count its low three bits;
//! the nonce's length, its low six bits; then the header's 48 bytes, the
//! raw bytes and the plaintext sealed in the authenticator.
//!
//! The keys are made once, in the process that runs the inputs (C-FUZZ-1):
//! each is kept in secret memory, which AFL's fork server, forking the
//! process, gives no child (archreview-r124 R124-6). The server's key set
//! is the fuzz targets' (`KeySet::seeded`, behind `atomos-ntp`'s feature
//! `harness`, which no build of the main workspace turns on, C-CRYPTO-3):
//! its master key, its id and every cookie's nonce fixed, so that the
//! cookie's bytes are the same in every process and a crash replays by
//! hand from its input alone (REQ-TIME-263). What is still drawn is the
//! nonce of each NTS answer's authenticator, which changes the answer's
//! sealed bytes alone -- not their length, their fields or what the
//! client opens --, and so no path either side takes.
//!
//! Checksums: NTS's authenticator, the AEAD tag over the packet before it
//! (RFC 8915 section 5.6), which the server checks under the cookie's key
//! before it reads the fields sealed in it, applied by `described` under
//! the target's own session key, whose cookie the target seals; the flag
//! 16 keeps the path that hands the input on unchanged.
//!
//! The input is the time a machine serves over NTS, and the key a client's
//! cookie carries. Its seeds are a sealed request with a unique
//! identifier, one with three placeholders, a field after the
//! authenticator and a cookie field sealed within it, a plain request
//! handed on unchanged, and a plain request of NTP version 3, answered in
//! its own version, which the first campaign found the target's oracle
//! opening as NTS's.

use std::time::Instant;

use atomos_cryptography::nts::{Algorithm, Key};
use atomos_ntp::identifiers::ReferenceId;
use atomos_ntp::packet::{Answer, NtpLeapIndicator, read, read_unopened};
use atomos_ntp::server::cookie::{KeySet, ROTATED_EVERY, SessionKeys};
use atomos_ntp::server::request::{self, Reply, Request};
use atomos_ntp::time::{NtpDuration, NtpTimestamp};

/// An NTP header's length, in bytes (RFC 5905 section 7.3).
const HEADER: usize = 48;

/// The unique identifier's extension field type (RFC 8915 section 5.3).
const UNIQUE_IDENTIFIER: u16 = 0x0104;

/// The cookie's extension field type (RFC 8915 section 5.4).
const COOKIE: u16 = 0x0204;

/// A cookie placeholder's extension field type (RFC 8915 section 5.5).
const PLACEHOLDER: u16 = 0x0304;

/// The authenticator and encrypted extension fields' type (RFC 8915
/// section 5.6).
const AUTHENTICATOR: u16 = 0x0404;

/// A field of a type no reader knows, put after the authenticator.
const UNKNOWN: u16 = 0x0904;

/// The shortest nonce that leaves room for a new cookie in the answer
/// (RFC 8915 section 5.7: `N_REQ` of 16 bytes).
const ROOM_FOR_A_COOKIE: usize = 16;

/// What every input is read with: the server's keys, a cookie sealed under
/// them, and the session's keys, the client's to the server and the
/// server's to the client.
struct Sealed {
    /// The server's cookie keys.
    keys: KeySet,
    /// A cookie of the session, sealed under `keys`.
    cookie: Vec<u8>,
    /// The session's key from the client to the server.
    request: Key,
    /// The session's key from the server to the client.
    answer: Key,
}

/// The keys made, the server's fixed, the session's of bytes that differ
/// from key to key.
fn sealed() -> Sealed {
    let keys = KeySet::seeded(Instant::now(), ROTATED_EVERY).expect("the server's keys");
    let mut which = 0_u8;
    let session = SessionKeys::drawn(Algorithm::SivCmac256, |_, place: &mut [u8]| {
        for (byte, index) in place.iter_mut().zip(0_u8..=u8::MAX) {
            *byte = index ^ which;
        }
        which = which.wrapping_add(0x55);
        Ok::<(), ()>(())
    })
    .expect("the session's keys");
    let cookie = keys.seal(&session).expect("a cookie sealed");
    Sealed {
        keys,
        cookie,
        request: session.client_to_server().expect("the client's key"),
        answer: session.server_to_client().expect("the server's key"),
    }
}

/// `value` appended to `out` as an extension field of `kind`, padded to a
/// multiple of four bytes, sixteen at least; none where it is too long for
/// a field.
fn field(out: &mut Vec<u8>, kind: u16, value: &[u8]) -> Option<()> {
    let length = (4 + value.len()).max(16).next_multiple_of(4);
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&u16::try_from(length).ok()?.to_be_bytes());
    out.extend_from_slice(value);
    out.resize(out.len() + length - 4 - value.len(), 0);
    Some(())
}

/// A request the input describes: its bytes, how many of them are raw
/// before its fields, and its nonce's length.
struct Described {
    /// The request.
    bytes: Vec<u8>,
    /// How many bytes after its header are raw, before its fields.
    raw: usize,
    /// How long its authenticator's nonce is.
    nonce: usize,
}

/// The request the input describes, its authenticator sealed by the
/// session's key -- or, with the flag 16, the input after its first five
/// bytes as it came: none where the input is too short, or a field too
/// long.
fn described(sealed: &Sealed, data: &[u8]) -> Option<Described> {
    let [flags, raw, unique, placeholders, nonce, rest @ ..] = data else {
        return None;
    };
    if flags & 16 != 0 {
        return Some(Described {
            bytes: rest.to_vec(),
            raw: rest.len(),
            nonce: 0,
        });
    }
    let mut bytes = vec![0; HEADER];
    let header = rest.len().min(HEADER);
    bytes[..header].copy_from_slice(&rest[..header]);
    if flags & 1 == 0 {
        // Version 4, a client.
        bytes[0] = (bytes[0] & 0b1100_0000) | (4 << 3) | 3;
    }
    let (raw, plaintext) = rest[header..].split_at(usize::from(*raw).min(rest.len() - header));
    bytes.extend_from_slice(raw);
    let raw = raw.len();
    if flags & 2 == 0 {
        field(
            &mut bytes,
            UNIQUE_IDENTIFIER,
            &vec![0xa5; usize::from(*unique)],
        )?;
    }
    field(&mut bytes, COOKIE, &sealed.cookie)?;
    let placeholder = if flags & 4 == 0 {
        sealed.cookie.len()
    } else {
        usize::from(*placeholders)
    };
    for _ in 0..(placeholders & 7) {
        field(&mut bytes, PLACEHOLDER, &vec![0; placeholder])?;
    }
    let nonce = vec![0x3c; usize::from(nonce & 0x3f)];
    let ciphertext = sealed.request.seal(&nonce, &bytes, plaintext).ok()?;
    let mut value = Vec::new();
    value.extend_from_slice(&u16::try_from(nonce.len()).ok()?.to_be_bytes());
    value.extend_from_slice(&u16::try_from(ciphertext.len()).ok()?.to_be_bytes());
    value.extend_from_slice(&nonce);
    value.resize(4 + nonce.len().next_multiple_of(4), 0);
    value.extend_from_slice(&ciphertext);
    value.resize(value.len().next_multiple_of(4), 0);
    bytes.extend_from_slice(&AUTHENTICATOR.to_be_bytes());
    bytes.extend_from_slice(&u16::try_from(4 + value.len()).ok()?.to_be_bytes());
    bytes.extend_from_slice(&value);
    if flags & 8 != 0 {
        field(&mut bytes, UNKNOWN, &[1, 2, 3])?;
    }
    Some(Described {
        bytes,
        raw,
        nonce: nonce.len(),
    })
}

/// One run: the request the input describes, read and answered.
fn exercise(sealed: &Sealed, data: &[u8]) {
    let Some(Described { bytes, raw, nonce }) = described(sealed, data) else {
        return;
    };
    let Ok(read_request) = request::read(&bytes) else {
        return;
    };
    let nts = matches!(read_request, Request::Nts { .. });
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
    match read_request.answer(&sealed.keys, &said) {
        Ok(Reply::Time(answer)) => {
            // Raw bytes before the fields may hide the cookie from the
            // reader, which then reads a plain request and answers it so.
            assert!(nts || raw > 0, "a sealed request answered as plain");
            assert!(
                answer.len() <= bytes.len(),
                "an answer of {} bytes to a request of {}",
                answer.len(),
                bytes.len()
            );
            if nts {
                let opened = read(&answer, &sealed.answer).expect("the client opens the answer");
                if nonce >= ROOM_FOR_A_COOKIE {
                    assert!(
                        opened.new_cookies().count() >= 1,
                        "an answer with no new cookie"
                    );
                }
            } else {
                // A plain answer is in the request's own version, which a
                // client of NTS never reads: it reads as a packet.
                assert!(read_unopened(&answer).is_ok(), "a plain answer reads");
            }
        }
        Ok(Reply::Refused {
            bytes: refusal,
            why,
        }) => {
            assert!(nts, "a plain request refused: {why:?}");
            assert!(read_unopened(&refusal).is_ok(), "a refusal reads");
            assert!(
                refusal.len() <= bytes.len(),
                "a refusal longer than its request"
            );
        }
        Err(_) => {}
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1), with the
/// keys made once.
fn main() {
    atomos_fuzz::run_with(sealed, exercise);
}
