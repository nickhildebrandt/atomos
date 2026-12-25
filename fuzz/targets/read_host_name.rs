// SPDX-License-Identifier: Apache-2.0

//! A host's name and the project domain's constraint, as atomos-pki reads
//! them (§7: every parser boundary; decision 0346): a leaf's names before
//! the CA signs them, and the project domain. The input is a name, or a
//! name, a NUL and a domain. What reads is in lower case and reads again as
//! itself; the domain permits itself and what is below it label by label,
//! and permits a name exactly where the name ends in its labels.

use atomos_pki::domain::{HostName, ProjectDomain};

/// One run: the bytes as a name, or as a name and a domain.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let (name, domain) = text.split_once('\0').unwrap_or((text, text));
    if let Ok(host) = HostName::read(name) {
        assert_eq!(host.as_str(), host.as_str().to_ascii_lowercase());
        assert_eq!(HostName::read(host.as_str()).as_ref(), Ok(&host));
    }
    if let Ok(domain) = ProjectDomain::read(domain) {
        assert!(domain.permits(domain.as_str()));
        // A label more below it, where the name stays within 253 bytes.
        if domain.as_str().len() <= 251 {
            assert!(domain.permits(&format!("a.{domain}")));
        }
        let label_wise = HostName::read(name).is_ok_and(|host| {
            host.as_str() == domain.as_str()
                || host.as_str().ends_with(&format!(".{}", domain.as_str()))
        });
        assert_eq!(domain.permits(name), label_wise, "{name:?} under {domain}");
    }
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
        eprintln!("read_host_name: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
