// SPDX-License-Identifier: Apache-2.0

//! A machine's SSH host certificate and host key, as the build reads them
//! back from beside the project before it decides whether to issue the
//! certificate again (CONTRIBUTING.md 7: every parser boundary; decision
//! 0268): each line read or refused, never a panic; a certificate read
//! written back as the same line, and read again as itself.

/// One run: the input as a line, read as a certificate and as a host key.
fn exercise(data: &[u8]) {
    let Ok(line) = std::str::from_utf8(data) else {
        return;
    };
    match atomos_vault::ssh::HostCertificate::read(line) {
        Ok(certificate) => {
            let written = certificate.to_string();
            let again = atomos_vault::ssh::HostCertificate::read(&written)
                .unwrap_or_else(|error| panic!("{written:?} does not read back: {error}"));
            assert_eq!(
                again, certificate,
                "{written:?} reads as another certificate"
            );
        }
        Err(refusal) => {
            let _ = refusal.to_string();
        }
    }
    if let Ok(key) = atomos_vault::ssh::host_key(line) {
        let written = key.to_string();
        assert_eq!(
            atomos_vault::ssh::host_key(&written).ok(),
            Some(key),
            "{written:?} reads as another key"
        );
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
        eprintln!("read_ssh_host_certificate: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
