// SPDX-License-Identifier: Apache-2.0

//! An NTP client's request as `atomos-time serve` reads it (RFC 5905, RFC
//! 8915 section 5): a request read is answered with a packet a client
//! reads -- the time in the request's own version where plain, never
//! longer than the request where over NTS -- or refused with NTS's
//! negative acknowledgement, a packet as well. The input's first byte,
//! taken modulo three, chooses what the server is handed:
//!
//! - 0: the rest as the bytes come. The run's master keys are its own, so
//!   a cookie of the input never opens: what is fuzzed is the reading, the
//!   plain answer and the refusal.
//! - 1: the rest made a request whose cookie opens and whose authenticator
//!   opens under the cookie's key -- a byte of the nonce's length (its low
//!   five bits) and of the words of additional padding (its high three),
//!   two bytes saying how many of the bytes after the 48 of the header are
//!   fields in the clear, then the header, those fields, and the plaintext
//!   sealed inside the authenticator: the server's view of a request of a
//!   client that ran the key exchange, the branch that answers with the
//!   time over NTS (RFC 8915 section 5.7).
//! - 2: the rest as a cookie's plaintext, behind the master key's seal
//!   (`SessionKeys::read`): what a server reads of a cookie it sealed.

use std::sync::OnceLock;
use std::time::Instant;

use atomos_cryptography::nts::{Algorithm, Key};
use atomos_ntp::identifiers::ReferenceId;
use atomos_ntp::packet::{self, Answer, LeapIndicator, read_unopened};
use atomos_ntp::server::cookie::{self, KeySet, ROTATED_EVERY, SessionKeys};
use atomos_ntp::server::request::{Reply, Request, read};
use atomos_ntp::time::{SignedDuration, Timestamp};

/// The server of every run: its master keys, a session a client agreed
/// with it, and the session's cookie.
struct Server {
    /// The master keys.
    keys: KeySet,
    /// The session's client-to-server key.
    client_to_server: Key,
    /// Its server-to-client key.
    server_to_client: Key,
    /// Its cookie, sealed under the master keys.
    cookie: Vec<u8>,
}

/// The server, made once: the same for every run of the process.
fn server() -> Option<&'static Server> {
    static SERVER: OnceLock<Option<Server>> = OnceLock::new();
    SERVER
        .get_or_init(|| {
            let keys = KeySet::new(Instant::now(), ROTATED_EVERY).ok()?;
            let Ok(session) = SessionKeys::drawn(Algorithm::SivCmac256, |direction, key| {
                key.fill(match direction {
                    atomos_ntp::key_exchange::Direction::ClientToServer => 0x21,
                    atomos_ntp::key_exchange::Direction::ServerToClient => 0x12,
                });
                Ok::<(), std::convert::Infallible>(())
            });
            let cookie = keys.seal(&session).ok()?;
            Some(Server {
                client_to_server: session.client_to_server().ok()?,
                server_to_client: session.server_to_client().ok()?,
                keys,
                cookie,
            })
        })
        .as_ref()
}

/// What the server says of its clock.
const SAID: Answer = Answer {
    leap: LeapIndicator::NoWarning,
    stratum: 2,
    precision: -20,
    root_delay: SignedDuration::ZERO,
    root_dispersion: SignedDuration::ZERO,
    reference_id: ReferenceId::from_bytes([192, 0, 2, 1]),
    reference_timestamp: Timestamp::from_seconds_nanoseconds(0, 0),
    receive: Timestamp::from_seconds_nanoseconds(0, 0),
    transmit: Timestamp::from_seconds_nanoseconds(0, 0),
};

/// One run: the bytes as the input.
fn exercise(data: &[u8]) {
    let Some(server) = server() else {
        return;
    };
    let Some((selector, rest)) = data.split_first() else {
        return;
    };
    match selector % 3 {
        0 => answered(rest, server),
        1 => {
            if let Some(request) = sealed(rest, server) {
                answered(&request, server);
            }
        }
        _ => {
            if let Ok(session) = SessionKeys::read(rest) {
                // A session read is one the server seals and opens again.
                let sealed = server.keys.seal(&session).expect("a session seals");
                assert_eq!(sealed.len(), cookie::length(session.algorithm()));
                let opened = server.keys.open(&sealed).expect("and opens");
                assert_eq!(opened.algorithm(), session.algorithm());
            }
        }
    }
}

/// `input` -- the nonce's length and the padding's words, the length of the
/// fields in the clear, big-endian, the header, those fields and the
/// plaintext -- as a request a client of `server`'s session sends: the
/// header, the session's cookie, the fields, and an authenticator sealing
/// them under the session's client-to-server key (RFC 8915 section 5.6).
fn sealed(input: &[u8], server: &Server) -> Option<Vec<u8>> {
    let (&shape, rest) = input.split_first()?;
    let (length, rest) = rest.split_first_chunk::<2>()?;
    let (header, rest) = rest.split_first_chunk::<48>()?;
    let (clear, plaintext) = rest.split_at_checked(usize::from(u16::from_be_bytes(*length)))?;
    let mut associated = header.to_vec();
    associated.extend_from_slice(&[0x02, 0x04]);
    associated.extend_from_slice(&u16::try_from(4 + server.cookie.len()).ok()?.to_be_bytes());
    associated.extend_from_slice(&server.cookie);
    associated.extend_from_slice(clear);
    let nonce = vec![0x33_u8; usize::from(shape & 0x1F)];
    let padding = 4 * usize::from(shape >> 5);
    let ciphertext = server
        .client_to_server
        .seal(&nonce, &associated, plaintext)
        .ok()?;
    let mut value = Vec::new();
    value.extend_from_slice(&u16::try_from(nonce.len()).ok()?.to_be_bytes());
    value.extend_from_slice(&u16::try_from(ciphertext.len()).ok()?.to_be_bytes());
    value.extend_from_slice(&nonce);
    value.resize(value.len().next_multiple_of(4), 0);
    value.extend_from_slice(&ciphertext);
    value.resize(value.len().next_multiple_of(4) + padding, 0);
    let mut request = associated;
    request.extend_from_slice(&[0x04, 0x04]);
    request.extend_from_slice(&u16::try_from(4 + value.len()).ok()?.to_be_bytes());
    request.extend_from_slice(&value);
    Some(request)
}

/// `data` read and answered as `atomos-time serve` does, and what it says
/// held to the protocol's rules.
fn answered(data: &[u8], server: &Server) {
    let Ok(request) = read(data) else {
        return;
    };
    let plain = matches!(request, Request::Plain { .. });
    match request.answer(&server.keys, &SAID) {
        Ok(Reply::Time(answer)) if plain => {
            assert_eq!(answer.len(), 48, "a plain answer is a header alone");
            assert!(read_unopened(&answer).is_ok(), "an answer reads");
        }
        Ok(Reply::Time(answer)) => {
            assert!(
                answer.len() <= data.len(),
                "an answer longer than its request"
            );
            let back = packet::read(&answer, &server.server_to_client)
                .expect("an answer over NTS is sealed under the session's key");
            assert!(
                back.new_cookies().count() >= 1,
                "an answer over NTS carries a cookie for the one spent"
            );
            for cookie in back.new_cookies() {
                assert!(server.keys.open(cookie).is_ok(), "a new cookie opens");
            }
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
