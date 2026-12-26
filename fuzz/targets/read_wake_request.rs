// SPDX-License-Identifier: Apache-2.0

//! What the broker that wakes the machine reads (§7: every parser boundary,
//! decision 0138), the first byte choosing:
//!
//! - `0`: the rest as a record on its socket, through `protocol::read`: a
//!   request reads from eight bytes and from nothing else, and is the
//!   record it reads from when written again;
//! - `1`: the rest as a control group's `cgroup.procs`, through
//!   `atomos_peer::members::read`: every process read is positive and one
//!   line of the text, in its order;
//! - `2`: the rest as a pidfd's `/proc/self/fdinfo/<fd>`, through
//!   `atomos_peer::fdinfo::read`: a process read is a positive number the
//!   text says;
//! - `3`: the rest as logind's record of a person, through
//!   `atomos_peer::logind::read`: a state read is one the text names;
//! - `4`: the rest as a line of a console, through
//!   `atomos_peer::peak::Peak::said_in`: a peak read ends the line, said
//!   again as it was.
//!
//! The records come from any process that connects, the files from the
//! kernel and logind, which any process names in part, and a console's
//! lines from any program that writes to it.

use atomos_peer::peak::Peak;
use atomos_peer::{fdinfo, logind, members};
use atomos_wake::protocol::{self, REQUEST_LENGTH};

/// The rest as a record on the socket.
fn request(rest: &[u8]) {
    match protocol::read(rest) {
        Ok(request) => {
            assert_eq!(
                rest.len(),
                REQUEST_LENGTH,
                "a request read from another length"
            );
            assert_eq!(
                request.encoded().as_slice(),
                rest,
                "a request written again differs"
            );
        }
        Err(error) => assert_eq!(error.length, rest.len()),
    }
}

/// The rest as the files the peer is judged by.
fn files(selector: u8, rest: &[u8]) {
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    match selector {
        1 => {
            if let Ok(pids) = members::read(text) {
                assert!(pids.iter().all(|pid| *pid > 0), "process nought read");
                let lines: Vec<&str> = text.lines().collect();
                assert_eq!(lines.len(), pids.len(), "a process read for each line");
                for (line, pid) in lines.iter().zip(&pids) {
                    assert_eq!(
                        *line,
                        pid.to_string(),
                        "a process read that its line does not say"
                    );
                }
            }
        }
        2 => {
            if let Ok(pid) = fdinfo::read(text) {
                assert!(pid > 0, "process nought read");
                assert!(
                    text.contains(&pid.to_string()),
                    "a process read that the text does not say"
                );
            }
        }
        3 => {
            if let Ok(state) = logind::read(text) {
                assert!(
                    text.lines()
                        .any(|line| line == format!("STATE={}", state.word())),
                    "a state read that no line says"
                );
            }
        }
        _ => {
            if let Some(peak) = Peak::said_in(text) {
                assert!(
                    text.trim_end().ends_with(&peak.to_string()),
                    "a peak read that the line does not end in"
                );
            }
        }
    }
}

/// One run.
fn exercise(data: &[u8]) {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    match selector % 5 {
        0 => request(rest),
        selector => files(selector, rest),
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
        eprintln!("read_wake_request: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
