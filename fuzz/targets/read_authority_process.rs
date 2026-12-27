// SPDX-License-Identifier: Apache-2.0

//! A process's `stat` and `status` files as the authority reads them
//! (decision 0297 point 4, `atomos_authority::resolve`): the start time,
//! the 22nd field of `stat` after the command's last parenthesis, and the
//! effective user and groups of `status`. Their writer is the kernel, but
//! the command a process names itself by -- `stat`'s second field, and
//! `status`'s `Name:` -- is any program's to choose. The input is split at
//! its first NUL: `stat` before it, `status` after.

use atomos_authority::resolve::{stat, status};

/// One run: read both halves; what reads is what the text says.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let (stat_text, status_text) = text.split_once('\0').unwrap_or((text, ""));
    if let Some(start) = stat::read(stat_text) {
        assert!(stat_text.contains(&start.to_string()));
    }
    if let Some(identity) = status::read(status_text)
        && let Some((uid, groups)) = identity.single()
    {
        assert_eq!(identity.users, [uid; 4]);
        assert!(groups.contains(&identity.groups[0]));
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
        eprintln!("read_authority_process: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
