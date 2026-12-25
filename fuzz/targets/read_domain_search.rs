// SPDX-License-Identifier: Apache-2.0

//! What a DHCPv4 client reads of a server's search list (§7: every parser
//! boundary; M21.8): option 119's names (RFC 3397), compressed as DNS
//! compresses them (RFC 1035, section 4.1.4), every pointer to an earlier
//! byte. Anybody on the segment may send one; the reading ends in names or
//! in an error, and never loops.
//!
//! The names read are written again and read back as themselves.
//!
//! Checksums: none.

use atomos_dhcp::search;

/// One run: the bytes as option 119's value, joined.
fn exercise(data: &[u8]) {
    let Ok(names) = search::read(data) else {
        return;
    };
    assert!(!names.is_empty() && names.len() <= search::MOST);
    assert_eq!(search::read(&search::bytes(&names)), Ok(names));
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
        eprintln!("read_domain_search: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
