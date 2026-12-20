// SPDX-License-Identifier: Apache-2.0

//! A kernel module's `.modinfo`, which the kernel step reads from every
//! module of the image's kernel to prove that no module that stayed needs
//! one the blocklist kept out (§7: every parser boundary). Whatever the
//! object holds -- headers that point past its end, a count of sections
//! that lies, a `.modinfo` that is no text -- the reading ends in the
//! modules it names or in a message, never in a panic.

/// One run: the input read as a module's object.
fn exercise(data: &[u8]) {
    match atomos_modules::kernel::modinfo::read(data) {
        Ok(modinfo) => {
            assert!(modinfo.depends.iter().all(|name| !name.is_empty()));
        }
        Err(error) => {
            let _ = error.to_string();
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
        eprintln!("read_modinfo: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
