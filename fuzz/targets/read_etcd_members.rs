// SPDX-License-Identifier: Apache-2.0

//! What the test daemon reads of a cluster's etcd before a claim or a
//! breaker takes this server's voter (§7: every parser boundary; decision
//! 0148, amended 2026-12-26): its member list as its JSON gateway answers
//! it, and the other members its metrics say its raft streams reach. The
//! answers are a member's, which anything that holds the cluster's
//! authority may stand for; the reading ends in the members, a refusal, or
//! the members reached, never a panic.

use atomos_testd::etcd;

/// One run: the bytes as an answer of etcd's, which its gateway writes as
/// UTF-8 -- read as a member list and as a member's metrics.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let _ = etcd::read(text);
    let _ = etcd::active(text);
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
        eprintln!("read_etcd_members: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
