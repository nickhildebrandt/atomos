// SPDX-License-Identifier: GPL-3.0-or-later

//! A process of a Console terminal's session, as the kernel describes it
//! in `/proc/<pid>/status` and `/proc/<pid>/cmdline`, read by
//! `atomos-console-model` in the host's service to tell the header's
//! colour and the close dialog's list: arguments any program in the
//! session chose (§7: every parser boundary). The input is the status, a
//! zero byte, and the command line. A process read has a user, and its
//! title is within upstream's bound and an ellipsis.
//!
//! Checksums: none.

use atomos_console_model::status::{self, Process, Status};

/// One run: the two files read, and the process held to its bounds.
fn exercise(data: &[u8]) {
    let (status_file, cmdline) = match data.iter().position(|byte| *byte == 0) {
        Some(at) => (&data[..at], &data[at + 1..]),
        None => (data, &[][..]),
    };
    let Ok(process) = Process::read(status_file, cmdline) else {
        return;
    };
    assert!(process.arguments.iter().map(String::len).sum::<usize>() <= status::MAX_ARGUMENTS);
    if let Some(title) = process.title() {
        assert!(
            title.len() <= status::MAX_TITLE + '\u{2026}'.len_utf8(),
            "{title:?}"
        );
    }
    let _ = process.program();
    let found = Status::of([&process]);
    assert_eq!(Status::from_bits(found.bits()), found);
    assert_eq!(found.remote, process.is_remote());
    assert_eq!(found.container, process.is_container());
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
        eprintln!("read_console_process: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
