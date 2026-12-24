// SPDX-License-Identifier: Apache-2.0

//! What an HTTPS server answers `atomos-dyndns` (§7: every parser
//! boundary): a dyndns2 provider's answer to an update, and an address
//! service's body that names the machine's public address -- each a server
//! somebody else runs.
//!
//! The bytes are both bodies at once, as the HTTP client hands them over:
//! text, or no answer at all. A provider's answer always means one
//! outcome, chosen by its first word alone -- the same with words after it
//! or white space before it -- and every stop or wait says why, a wait
//! being the provider's thirty minutes. An address service's body is read
//! as an address or refused with the body trimmed; an address read is the
//! one its own dotted text reads as, white space around it or none.

use atomos_dyndns::dyndns2::{self, LATER, Outcome};
use atomos_dyndns::service::{self, Error};

/// Where the address service is said to be.
const URL: &str = "https://address.example.net/";

/// One run: the bytes as each body.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };

    let outcome = dyndns2::outcome(text);
    match &outcome {
        Outcome::Kept | Outcome::Unchanged => {}
        Outcome::Stop(why) => assert!(!why.is_empty(), "a stop says why"),
        Outcome::Later(wait, why) => {
            assert!(!why.is_empty(), "a wait says why");
            assert_eq!(*wait, LATER, "a wait is the provider's thirty minutes");
        }
    }
    let first = text.split_whitespace().next().unwrap_or_default();
    assert_eq!(dyndns2::outcome(first), outcome, "the first word alone");
    assert_eq!(
        dyndns2::outcome(&format!(" \n{text} 203.0.113.7")),
        outcome,
        "white space before it and words after it"
    );

    match service::read(URL, text) {
        Ok(read) => {
            assert_eq!(
                service::read(URL, &read.to_string()).ok(),
                Some(read),
                "an address read is its own text"
            );
            assert_eq!(
                service::read(URL, &format!("\t{text}\r\n")).ok(),
                Some(read),
                "white space around it"
            );
        }
        Err(Error::NotAddress { url, body }) => {
            assert_eq!((url.as_str(), body.as_str()), (URL, text.trim()));
        }
        Err(error) => panic!("a body refused as no body is: {error}"),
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
        eprintln!("read_dyndns_answer: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
