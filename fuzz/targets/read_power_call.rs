// SPDX-License-Identifier: Apache-2.0

//! What reaches the power service on its socket (§7: every parser
//! boundary; decision 0202): a connection's bytes, its messages apart by
//! NUL, each read by `atomos_power::interface::read` -- what any user of
//! the machine may send the process that writes its processor's knobs.
//!
//! What reads is a call within every bound the interface states, and the
//! call written again reads as the same request.
//!
//! Checksums: none.

use atomos_power::interface::{APPLICATION, Called, REASON, Request, read};
use atomos_varlink::message::{self, Message};

/// The bounds a request read holds to.
fn bounded(called: &Called) {
    if let Request::HoldProfile {
        application,
        reason,
        ..
    } = &called.request
    {
        assert!(!application.is_empty() && application.len() <= APPLICATION);
        assert!(
            application
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
        );
        assert!(!reason.is_empty() && reason.len() <= REASON);
        assert!(!reason.chars().any(char::is_control));
        assert!(called.more);
    }
    assert!(!(called.more && called.oneway));
}

/// One run: each message of the input read.
fn exercise(data: &[u8]) {
    for piece in data.split(|byte| *byte == 0) {
        let Ok(called) = read(piece) else {
            continue;
        };
        bounded(&called);
        let Ok(Message::Call(call)) = message::read(piece) else {
            panic!("a call read is a Varlink call");
        };
        assert_eq!(read(&call.json()).ok().as_ref(), Some(&called));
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
        eprintln!("read_power_call: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
