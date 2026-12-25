// SPDX-License-Identifier: Apache-2.0

//! What `atomos-dyndns` is told, as it reads it (§7: every parser
//! boundary): the file the build writes beside it, `/etc/atomos/dyndns`, a
//! name and a value a line -- the protocol, the server, the account or the
//! key's name, the domain, the one provider it speaks TLS 1.2 with where the
//! project acknowledged one (D-20261222-2056-2), and where the address comes
//! from.
//!
//! What reads names each setting it was given once, says the domain it
//! keeps, and speaks TLS 1.2 only with the update URL's own host: the
//! `tls_1_2` line is a dyndns2 server's host, whatever its case, and never
//! beside rfc2136.
//!
//! Checksums: none.

use atomos_dyndns::settings::{Keeping, read};

/// One run: the bytes as the file's text, where they are UTF-8.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(settings) = read(text) else {
        return;
    };
    assert!(settings.said().contains(&settings.domain));
    if let Keeping::Dyndns2 {
        server,
        tls_1_2: Some(service),
        ..
    } = &settings.keeping
    {
        assert!(
            server
                .to_ascii_lowercase()
                .contains(&service.to_ascii_lowercase())
        );
        assert!(
            settings
                .said()
                .contains(&format!("TLS 1.2 is spoken with {service} alone"))
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
