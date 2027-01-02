// SPDX-License-Identifier: Apache-2.0

//! A binary package's members, as deb(5) lays them out (§7: every parser
//! boundary; decision 0273): `debian-binary` first and its format,
//! `control.tar` and then `data.tar` in a form dpkg writes, members of
//! dpkg's own after them. The `ar` archive around them is `read_deb`'s.
//! What reads, laid out again, reads as the same package.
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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
