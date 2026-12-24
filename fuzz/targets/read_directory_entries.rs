// SPDX-License-Identifier: Apache-2.0

//! A directory's entries as getdents64(2) writes them, as atomos-syscall's
//! `fs::Dir` reads every batch the kernel hands it (§7: every parser
//! boundary, decision 0125): records of an inode number and an offset, the
//! record's length, the entry's type and its name ending with a NUL, each
//! padded to eight bytes. No record is read past the bytes, no name is
//! longer than the bytes it was read from, and bytes the records read do
//! not account for are refused.

use atomos_syscall::fs::DirEntry;

/// Where a record's name begins: after `d_ino`, `d_off`, `d_reclen` and
/// `d_type`.
const NAME_AT: usize = 19;

/// One run: the bytes as the kernel's batch of records.
fn exercise(data: &[u8]) {
    let Ok(read) = DirEntry::read(data) else {
        return;
    };
    // Each record holds its fixed part, its name and the name's NUL.
    assert!(
        read.len() * (NAME_AT + 1) <= data.len(),
        "{} entries read from {} bytes",
        read.len(),
        data.len()
    );
    let mut at = 0;
    for entry in &read {
        let name = entry.file_name().to_bytes();
        let length = usize::from(u16::from_ne_bytes([data[at + 16], data[at + 17]]));
        assert!(NAME_AT + name.len() < length, "a name past its record");
        assert_eq!(&data[at + NAME_AT..at + NAME_AT + name.len()], name);
        at += length;
    }
    assert_eq!(at, data.len(), "bytes no record accounts for");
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
        eprintln!("read_directory_entries: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
