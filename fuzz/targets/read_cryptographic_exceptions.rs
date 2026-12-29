// SPDX-License-Identifier: Apache-2.0

//! A machine's declared cryptographic exceptions,
//! `/etc/atomos/cryptographic-exceptions`, as every client of the machine's
//! reads them (`atomos_cryptography::tls::Exceptions::read`, decision 0066
//! as amended): one exception a line -- `server` or `site`, a host name in
//! lower case and an allowance's word -- beside comments and empty lines,
//! and every other line refused by its number (§7: every parser boundary).
//!
//! The reader answers or refuses, never panics, and stops. What it answers
//! is written again as the same exceptions, and every name it holds is one
//! an exception may name. A name twice, or one no exception may name, is
//! refused by its line's number too. A seed is a file the build writes.
//! The file is the build's, written from the project's acknowledged
//! exceptions.
//!
//! Checksums: none.

use atomos_cryptography::tls::Exceptions;

fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(exceptions) = Exceptions::read(text) else {
        return;
    };
    let written = exceptions.written();
    assert_eq!(
        Exceptions::read(&written).as_ref(),
        Ok(&exceptions),
        "the exceptions read, written again, read otherwise"
    );
    for line in written.lines() {
        let name = line.split(' ').nth(1).unwrap_or_default();
        assert!(
            Exceptions::nameable(name),
            "a name read that no exception may name: {name:?}"
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
