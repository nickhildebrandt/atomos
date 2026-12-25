// SPDX-License-Identifier: Apache-2.0

//! A Debian package, as the integrity check after a sandbox run and the
//! rescue shell read one (§7: every parser boundary): the `ar` archive, the
//! form its `data.tar` is in, and the tar under it, for what each file it
//! installs says of its kind, mode and owners.
//!
//! The reader answers or refuses, never panics, and stops. A seed is a
//! package `dpkg-deb` built in each form it writes, or one cut short.
//!
//! Checksums: the checksum of every tar header of `data.tar`; the CRC32s of
//! an xz stream's headers, index and footer and its integrity check; the
//! CRC32 and the length that end a gzip member.

fn exercise(data: &[u8]) {
    let _ = atomos_engine::deb::read(data);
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
        eprintln!("read_deb: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
