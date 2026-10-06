// SPDX-License-Identifier: Apache-2.0

//! The kernel command line, read by PID 1 at every boot (§7: every parser
//! boundary; Q-102). Whatever the bootloader or the person at it wrote there,
//! the reading ends in options or in a message -- never in a panic, which in
//! PID 1 is a machine that stops before it can say why.

/// One run: the options, and the rescue shell on its own, which is read even
/// when another parameter is wrong.
fn exercise(data: &[u8]) {
    if let Ok(cmdline) = std::str::from_utf8(data) {
        if let Ok(options) = atomos_init::boot::parse(cmdline) {
            let _ = options.upper_size.mount_option();
        }
        let _ = atomos_init::boot::asks_for_rescue(cmdline);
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
        eprintln!("read_cmdline: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
