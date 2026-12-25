// SPDX-License-Identifier: Apache-2.0

//! The kernel command line, read by PID 1 at every boot and held to the
//! image's own (§7: every parser boundary; Q-102, decision 0102). Whatever
//! the bootloader, the firmware or the person at it wrote there, the reading
//! ends in options or in a message -- never in a panic, which in PID 1 is a
//! machine that stops before it can say why.
//!
//! Checksums: none.

/// One run: the input split at its first nought into the image's line and
/// the kernel's -- where it has none, the same line both -- held to each
/// other and read, and the rescue shell on its own, which is read even when
/// another parameter is wrong.
fn exercise(data: &[u8]) {
    let (image, effective) = match data.iter().position(|byte| *byte == 0) {
        Some(at) => (&data[..at], &data[at + 1..]),
        None => (data, data),
    };
    let (image, effective) = (
        atomos_init::boot::text(image),
        atomos_init::boot::text(effective),
    );
    match atomos_init::boot::read(&image, &effective) {
        Ok(options) => {
            let _ = options.upper_size.mount_option();
        }
        Err(error) => {
            let _ = error.to_string();
        }
    }
    let _ = atomos_init::boot::asks_for_rescue(&effective);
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
