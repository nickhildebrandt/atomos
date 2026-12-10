// SPDX-License-Identifier: Apache-2.0

//! The service that keeps the instance's domain pointing at the machine's
//! public address (Q-019, Q-135), as a library its program runs and its tests
//! hold to the protocols: dyndns2 and RFC 2136 signed with TSIG.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod address;
pub mod dyndns2;
pub mod settings;
pub mod tsig;
pub mod update;
pub mod wire;

/// The credential the keyring gives its unit, in the directory systemd
/// names in `$CREDENTIALS_DIRECTORY`: the password, or the key.
pub const CREDENTIAL: &str = "secret";

/// How it introduces itself to a provider, which Dyn asks to name the maker,
/// the client and its version.
pub const USER_AGENT: &str = concat!("atomos atomos-dyndns/", env!("CARGO_PKG_VERSION"));

/// What the program says once the provider took an address for the domain:
/// what a breaker of the claim that the record is kept waits for.
#[must_use]
pub fn kept(domain: &str, address: impl std::fmt::Display) -> String {
    format!("{domain} is {address}")
}

/// An error and every cause under it, as one line: what the journal is told
/// of an update that failed. An error says its cause once, and in `source()`
/// when the cause is an error (CONTRIBUTING.md 6), so its own message alone
/// leaves out why.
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
    use crate::update::Error;

    #[test]
    fn an_unreachable_server_is_said_with_what_the_system_said_once() {
        let error = Error::Unreachable {
            server: "192.0.2.53:53".to_owned(),
            source: std::io::Error::other("connection refused"),
        };
        assert_eq!(said(&error), "192.0.2.53:53: connection refused");
    }
}
