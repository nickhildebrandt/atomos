// SPDX-License-Identifier: Apache-2.0

//! A helper's list of the system calls it may make, as atomos-confinement's
//! `AllowList::read` reads the file compiled into the helper (§7: every
//! parser boundary, decision 0139): a call by its name on each line, a
//! reason after a `#` for the margin. A list that reads names no call of
//! the project-wide refused set, is written back as the same list, and its filter holds one test and one answer per call
//! between its fixed head -- the checks of the architecture and
//! `restart_syscall` let run -- and the final end, but for `clone`, whose
//! place is a block of ten: `clone3` answered unsupported, and `clone`
//! let run only with a thread's flags (decision 0247).
//!
//! Checksums: none.

use atomos_confinement::system_calls::{AllowList, REFUSED};

/// One run: the bytes as a list's text, where they are UTF-8.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(list) = AllowList::read(text) else {
        return;
    };
    assert!(
        list.entries()
            .iter()
            .all(|entry| REFUSED.iter().all(|&(call, _)| call != entry.call.word())),
        "a call no helper may make was read: {list}"
    );
    let written = list.to_string();
    assert_eq!(AllowList::read(&written).as_ref(), Ok(&list), "{written}");
    // `clone`'s block of ten stands in the place of its test and answer.
    let threads = list
        .entries()
        .iter()
        .any(|entry| entry.call.word() == "clone");
    let block = if threads { 8 } else { 0 };
    assert_eq!(list.filter().len(), 9 + 2 * list.entries().len() + block);
    assert!(
        list.entries()
            .windows(2)
            .all(|pair| pair[0].call.word() < pair[1].call.word()),
        "each call once, in the order of their names"
    );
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
        eprintln!("read_system_calls: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
