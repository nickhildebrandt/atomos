// SPDX-License-Identifier: Apache-2.0

//! What the keyring answers once its vault is open, apart from the program that
//! opens it: NetworkManager's secrets (decision 0032) and the table that says
//! which they are; the machine's runtime vault, what it keeps there, and what
//! it gives the units systemd starts (decision 0033) and the table that says
//! which; the internal CA's intermediate it issues, and the watch over when it
//! and its root end (Q-201).
//!
//! A library beside the program so that a test can put the keyring on a bus of
//! its own, with a NetworkManager of its own, and ask it: the program's paths
//! are the image's, and only a file under `tests/` may start the bus (§3).
//! The program is `main.rs`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// Where the image carries the vault: the file beside the configuration, as
/// it was written, every entry sealed.
pub const VAULT: &str = "/usr/lib/atomos/vault";

/// The shared objects the program is linked against, beside the loader:
/// Debian's, by the names decision 0039 gives them. The program's own test
/// holds it to them, and the keyring module's oracle asks Debian which
/// package carries each.
pub const LINKED: [&str; 5] = [
    "libc.so.6",
    "libcrypto.so.3",
    "libdbus-1.so.3",
    "libgcc_s.so.1",
    "libssl.so.3",
];

pub mod credentials;
pub mod give;
pub mod issue;
pub mod keep;
pub mod networkmanager;
pub mod peer;
pub mod periods;
pub mod runtime;
pub mod secrets;
pub mod watch;

/// A failure and every cause under it, as one line: what the journal is told
/// when the keyring stops, and what a unit handing a secret over is answered.
/// An error says its cause once, and in `source()` when the cause is an error
/// (CONTRIBUTING.md 6), so its own message alone leaves out why.
#[must_use]
pub fn said(error: &dyn std::error::Error) -> String {
    let mut line = error.to_string();
    let mut cause = error.source();
    while let Some(next) = cause {
        line.push_str(": ");
        line.push_str(&next.to_string());
        cause = next.source();
    }
    line
}

#[cfg(test)]
mod tests {
    use super::said;

    #[derive(Debug, thiserror::Error)]
    #[error("the vault does not open")]
    struct Refused(#[source] std::io::Error);

    #[test]
    fn a_failure_is_said_with_each_cause_under_it_once() {
        let failure = Refused(std::io::Error::other("the disk is gone"));
        assert_eq!(said(&failure), "the vault does not open: the disk is gone");
    }
}
