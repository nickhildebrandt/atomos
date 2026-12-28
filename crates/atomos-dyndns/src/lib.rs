// SPDX-License-Identifier: Apache-2.0

//! The service that keeps the instance's domain pointing at the machine's
//! public address (Q-019, Q-135), as a library its program runs and its tests
//! hold to the protocols: dyndns2 and RFC 2136 signed with TSIG. Its
//! command line's tree, by which the program reads its words first, is
//! [`command_line`].

#![forbid(unsafe_code)]

pub mod address;
pub mod command_line;
pub mod dyndns2;
pub mod service;
pub mod settings;
pub mod tsig;
pub mod update;

/// The credential the keyring gives its unit, in the directory systemd
/// names in `$CREDENTIALS_DIRECTORY`: the password, or the key -- the
/// interface's, which the build names too.
pub const CREDENTIAL: &str = atomos_dyndns_interface::CREDENTIAL;

/// How it introduces itself to a provider, which Dyn asks to name the maker,
/// the client and its version.
pub const USER_AGENT: &str = concat!("atomos atomos-dyndns/", env!("CARGO_PKG_VERSION"));

/// `url` as an error says it: without its query and fragment, which may
/// carry a token (§6) -- its scheme, host, port and path alone.
#[must_use]
pub fn without_query(url: &str) -> &str {
    url.split(['?', '#']).next().unwrap_or_default()
}

/// What the program says once the provider took an address for the domain:
/// what a breaker of the claim that the record is kept waits for.
#[must_use]
pub fn kept(domain: &str, address: impl std::fmt::Display) -> String {
    format!("{domain} is {address}")
}

#[cfg(test)]
mod tests {
    use atomos_error::said;

    use crate::update::Error;

    #[test]
    fn an_unreachable_server_is_said_with_what_the_system_said_once() {
        let error = Error::Unreachable {
            server: "ns1.example.net:853".to_owned(),
            source: std::io::Error::other("network unreachable"),
        };
        assert_eq!(said(&error), "ns1.example.net:853: network unreachable");
    }

    /// Partition of addresses: one with a query, one with a fragment, one
    /// with neither, kept to its scheme, host, port and path; the oracle is
    /// RFC 3986's syntax, section 3.
    #[test]
    fn an_address_is_said_without_its_query() {
        assert_eq!(
            crate::without_query("https://checkip.example.net:8443/ip?token=s3cr3t"),
            "https://checkip.example.net:8443/ip"
        );
        assert_eq!(
            crate::without_query("https://checkip.example.net/#s3cr3t"),
            "https://checkip.example.net/"
        );
        assert_eq!(
            crate::without_query("https://checkip.example.net"),
            "https://checkip.example.net"
        );
    }
}
