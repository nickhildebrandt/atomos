// SPDX-License-Identifier: Apache-2.0

//! A binary package's members, as deb(5) lays them out (§7: every parser
//! boundary): `debian-binary` first and its format, `control.tar` and then
//! `data.tar` in a form dpkg writes, members of dpkg's own after them. The
//! `ar` archive around them is `read_deb`'s. What reads, laid out again,
//! reads as the same package.
//!
//! The reader answers or refuses, never panics, and stops. The input is the
//! members' names and contents, each after a line feed and apart by one; a
//! seed is a package of each form, and one with a member missing.
//!
//! Checksums: none.

use atomos_debian::deb;

fn exercise(data: &[u8]) {
    let parts: Vec<&[u8]> = data.split(|&byte| byte == b'\n').collect();
    let members: Vec<(&[u8], &[u8])> = parts
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&[name, body]| (name, body))
        .collect();
    let Ok(package) = deb::read(&members) else {
        return;
    };
    let laid = deb::members(&package);
    let laid: Vec<(&[u8], &[u8])> = laid
        .iter()
        .map(|(name, contents)| (name.as_bytes(), *contents))
        .collect();
    match deb::read(&laid) {
        Ok(again) => assert_eq!(
            again, package,
            "members laid out that read as another package"
        ),
        Err(error) => panic!(
            "members laid out that do not read: {}",
            atomos_error::said(&error)
        ),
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
        eprintln!("read_deb_members: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
