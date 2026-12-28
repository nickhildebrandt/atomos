// SPDX-License-Identifier: Apache-2.0

//! The name systemd gives its end of a connection to the keyring's socket
//! of credentials, as `atomos-keyring` reads it (Q-128, decision 0033;
//! systemd.exec(5), `LoadCredential=` with a socket):
//! `<random>/unit/<unit>/<credential>`, the unit systemd starts and the
//! credential it loads. An abstract socket's name, which any process that
//! connects may choose: what it names is believed only where the kernel
//! says the same of the asker.
//!
//! What reads names a unit and a credential, neither empty nor holding a
//! `/`, is written back as the very name, and reads back as itself.
//!
//! Checksums: none.

use atomos_keyring::give::Asked;

/// One run: the input read as the name of systemd's end.
fn exercise(data: &[u8]) {
    let Ok(asked) = Asked::read(data) else {
        return;
    };
    assert!(!asked.unit.is_empty() && !asked.unit.contains('/'));
    assert!(!asked.credential.is_empty() && !asked.credential.contains('/'));
    let written = asked.written();
    assert_eq!(written.as_bytes(), data);
    assert_eq!(Asked::read(written.as_bytes()), Ok(asked));
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
