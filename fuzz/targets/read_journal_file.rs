// SPDX-License-Identifier: Apache-2.0

//! A journal file's header as `atomos journal verify` reads it before it
//! reads anything else (decision 0095): its signature, flags, state and
//! sizes, every offset and count held to the file -- and what the header
//! says once read. The file is whatever whoever was root on the machine
//! wrote.

use atomos_vault::sealing::Journal;

/// One run: the bytes as a file of a journal.
fn exercise(data: &[u8]) {
    match Journal::read(data) {
        Ok(journal) => {
            let header = journal.header();
            let _ = header.state().word();
            let _ = (header.sealed(), header.sealed_continuously());
            let _ = (header.entries(), header.head_entry_realtime());
            let _ = (header.tail_entry_realtime(), header.tail_object_offset());
        }
        Err(unreadable) => {
            let _ = unreadable.to_string();
        }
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
        eprintln!("read_journal_file: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
