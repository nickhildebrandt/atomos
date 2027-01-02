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
//!   again as it was;
//! - `5`: the rest as logind's record of a session, through
//!   `atomos_peer::session::read`: a seat read is one component of a path
//!   its line names, `REMOTE=` read only from `0` or `1`, and a session in
//!   front of its person is active, on a seat and opened at the machine
//!   (the power service's rule, `atomos_peer::Rule::ActiveLocalSession`);
//! - `6`: the rest as logind's record of a person, through
//!   `atomos_peer::logind::display`: a display session read is a line's
//!   whole value, never empty.
//!
//! The records come from any process that connects, the files from the
//! kernel and logind, which any process names in part, and a console's
//! lines from any program that writes to it.
//!
//! Checksums: none.

use atomos_peer::peak::Peak;
use atomos_peer::session;
use atomos_peer::{fdinfo, logind, members};
use atomos_wake_interface::protocol::{self, REQUEST_LENGTH};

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
        4 => {
            if let Some(peak) = Peak::said_in(text) {
                assert!(
                    text.trim_end().ends_with(&peak.to_string()),
                    "a peak read that the line does not end in"
                );
            }
        }
        5 => {
            if let Ok(record) = session::read(text) {
                if let Some(seat) = &record.seat {
                    assert!(
                        !seat.is_empty()
                            && !seat.contains(['/', '\0'])
                            && seat != "."
                            && seat != "..",
                        "a seat read that is no component: {seat:?}"
                    );
                    assert!(
                        text.lines().any(|line| line == format!("SEAT={seat}")),
                        "a seat read that no line says"
                    );
                }
                if let Some(remote) = record.remote {
                    let word = if remote { "REMOTE=1" } else { "REMOTE=0" };
                    assert!(
                        text.lines().any(|line| line.starts_with("REMOTE=")),
                        "a remote read that no line says"
                    );
                    assert_eq!(
                        text.lines().find(|line| line.starts_with("REMOTE=")),
                        Some(word),
                        "remote read from another word"
                    );
                }
                // In front only where the text's own first lines say so,
                // read here from the text, not from the record.
                let first = |name: &str| {
                    text.lines()
                        .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
                };
                let said_in_front = first("STATE") == Some("active")
                    && first("SEAT").is_some_and(|seat| !seat.is_empty())
                    && first("REMOTE") == Some("0");
                assert_eq!(
                    record.in_front(),
                    said_in_front,
                    "in front where the text does not say it, or not where it does"
                );
            }
        }
        _ => {
            if let Some(id) = logind::display(text) {
                assert!(!id.is_empty(), "an empty display session read");
                assert!(
                    text.lines().any(|line| line == format!("DISPLAY={id}")),
                    "a display session read that no line says"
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
    match selector % 7 {
        0 => request(rest),
        selector => files(selector, rest),
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
