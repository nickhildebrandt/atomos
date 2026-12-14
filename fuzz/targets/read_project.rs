// SPDX-License-Identifier: Apache-2.0

//! A project's file: its machines, sites and networks, and its
//! administrators -- each key, its days, the admission and every renewal,
//! verified link by link back to the first administrator -- and its
//! recovery key: vouched for, each replacement linked to the next by an
//! administrator's signature over the uses it covers, each use and each
//! acknowledgement signed. A project's file is anyone's who commits to the
//! repository, and the list of who is an administrator is in it.
//!
//! Pure, as `check_machine` is: no file, no clock, no network -- a crash is
//! reproducible from the input alone. Its seeds are a project of one machine,
//! one whose first administrator renewed her key, and one whose recovery key
//! admitted an administrator, was replaced, and its use acknowledged.

/// One run: the bytes as a project's file.
fn exercise(data: &[u8]) {
    let Ok(source) = std::str::from_utf8(data) else {
        return;
    };
    let _ = atomos_config::project::read("fuzz.yaml", source);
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
        eprintln!("read_project: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
