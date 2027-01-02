// SPDX-License-Identifier: Apache-2.0

//! A client's redirect URI: which a client may register, and how a
//! requested one is held to the registered ones.
//!
//! **Compared exactly** (RFC 9700 section 2.1; decision 0280 section 6):
//! a requested redirect URI matches a registered one where the two texts
//! are the same, character for character (RFC 3986 section 6.2.1's simple
//! string comparison) -- no case folded, no escape decoded, no trailing
//! slash taken away. The one exception the standards make part of exact
//! matching is a registered **loopback** redirect URI, its host
//! `127.0.0.1`, `[::1]` or `localhost`: it matches a requested one that
//! differs from it in its port alone, a port given or not, since a native
//! app listens on whichever port the system gave it (RFC 8252 section 7.3,
//! a MUST for the address literals; RFC 9700 section 2.1 words the same
//! for `localhost`). Every other comparison stays exact.
//!
//! **Registered** ([`RedirectUri::read`]), a redirect URI is an absolute
//! URI of RFC 3986 with no fragment (RFC 6749 section 3.1.2) and no user
//! information, and one of three kinds (RFC 8252 section 7):
//!
//! - `https`, with a host: a web client's, or a native app's claimed URI
//!   (section 7.2);
//! - `http` on a loopback host alone (RFC 9700 section 2.6; RFC 8252
//!   section 7.3);
//! - a private-use scheme of a native app, in reverse-domain form -- it
//!   holds a `.`, `com.example.app:/cb` (section 7.1); one without, which
//!   another app may take as well, is refused (section 8.4).

use std::fmt;

use atomos_uri::{Host, Reference};

/// Why a redirect URI is not one a client may register.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// It is no URI reference.
    #[error("the redirect URI is no URI")]
    Uri(#[source] atomos_uri::Error),
    /// It is relative: it names no scheme.
    #[error("the redirect URI is relative")]
    Relative,
    /// It holds a fragment (RFC 6749 section 3.1.2).
    #[error("the redirect URI holds a fragment")]
    Fragment,
    /// It holds user information.
    #[error("the redirect URI holds user information")]
    User,
    /// An `https` URI names no host.
    #[error("the https redirect URI names no host")]
    Host,
    /// An `http` URI names a host other than a loopback one (RFC 9700
    /// section 2.6).
    #[error("an http redirect URI names a host other than 127.0.0.1, [::1] or localhost")]
    Plain,
    /// A private-use scheme without a `.`, not in reverse-domain form (RFC
    /// 8252 section 8.4).
    #[error("the redirect URI's private-use scheme is not in reverse-domain form")]
    Scheme,
}

/// A redirect URI a client may register, as registered.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectUri {
    text: String,
    loopback: bool,
}

impl RedirectUri {
    /// The redirect URI `text` registers.
    ///
    /// # Errors
    ///
    /// [`Error`] where it is none a client may register.
    pub fn read(text: &str) -> Result<Self, Error> {
        let reference = Reference::read(text).map_err(Error::Uri)?;
        let scheme = reference.scheme().ok_or(Error::Relative)?;
        if reference.fragment().is_some() {
            return Err(Error::Fragment);
        }
        let authority = reference.authority();
        if authority.is_some_and(|authority| authority.userinfo().is_some()) {
            return Err(Error::User);
        }
        let host = authority.and_then(|authority| authority.host());
        let loopback = host.is_some_and(is_loopback);
        match scheme {
            "https" if host.is_none() => Err(Error::Host),
            "https" => Ok(()),
            "http" if loopback => Ok(()),
            "http" => Err(Error::Plain),
            private if private.contains('.') => Ok(()),
            _ => Err(Error::Scheme),
        }?;
        Ok(Self {
            text: text.to_owned(),
            loopback,
        })
    }

    /// Whether `requested`, a request's `redirect_uri`, is this one: the
    /// same text, or -- this one a loopback URI -- the same text but for
    /// the port.
    #[must_use]
    pub fn matches(&self, requested: &str) -> bool {
        self.text == requested
            || (self.loopback
                && portless(&self.text).is_some_and(|registered| {
                    portless(requested) == Some(registered) && Reference::read(requested).is_ok()
                }))
    }

    /// Whether its host is a loopback one, whose port a request may choose.
    #[must_use]
    pub const fn is_loopback(&self) -> bool {
        self.loopback
    }

    /// Its text, as registered.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }
}

impl fmt::Display for RedirectUri {
    /// Its text, as registered.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.text)
    }
}

impl serde::Serialize for RedirectUri {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.text)
    }
}

impl<'de> serde::Deserialize<'de> for RedirectUri {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::read(&text).map_err(serde::de::Error::custom)
    }
}

/// Whether `host` is one of the three loopback hosts, as written: the
/// address literals and the name.
fn is_loopback(host: &Host) -> bool {
    match host {
        Host::V4(address) => address.octets() == [127, 0, 0, 1],
        Host::V6(address) => address.is_loopback(),
        Host::Name(name) => name.as_str() == "localhost",
    }
}

/// `text`, an absolute URI with an authority, as the two texts around its
/// port: before the port's `:`, and from the authority's end on. `None`
/// for a text with no authority.
fn portless(text: &str) -> Option<(&str, &str)> {
    let start = text.find("://")? + 3;
    let length = text[start..]
        .find(['/', '?', '#'])
        .unwrap_or(text.len() - start);
    let authority = &text[start..start + length];
    let rest = &text[start + length..];
    // A port follows the last `:` after an IPv6 literal's `]`.
    let host_end = authority.rfind(']').map_or(0, |bracket| bracket + 1);
    let before = match authority[host_end..].rfind(':') {
        Some(colon) => {
            let port = &authority[host_end + colon + 1..];
            if !port.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            &text[..start + host_end + colon]
        }
        None => &text[..start + length],
    };
    Some((before, rest))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::proptest;

    use super::{Error, RedirectUri};

    /// Verifies: REQ-IDENTITY-173. Technique: partition. Oracle: specification.
    /// A requested URI differing by one character, by a trailing slash, by
    /// case, by an escape (RFC 9700 section 2.1; RFC 3986 section 6.2.1).
    #[test]
    fn a_redirect_uri_matches_its_own_text_alone() {
        let registered = RedirectUri::read("https://client.example.org/cb").expect("registered");
        assert!(registered.matches("https://client.example.org/cb"));
        for other in [
            "https://client.example.org/cc",
            "https://client.example.org/cb/",
            "https://client.example.org/c",
            "https://Client.example.org/cb",
            "https://client.example.org/%63b",
            "https://client.example.org:443/cb",
            "https://client.example.org:8443/cb",
            "https://client.example.org/cb?x=1",
            "http://client.example.org/cb",
        ] {
            assert!(!registered.matches(other), "{other}");
        }
        assert!(!registered.is_loopback());
        assert_eq!(registered.as_str(), "https://client.example.org/cb");
    }

    /// Verifies: REQ-IDENTITY-173. Technique: boundary. Oracle: specification.
    /// Ports 1, 51004 and 65535 and none, for each loopback host (RFC 8252
    /// section 7.3's examples; RFC 9700 section 2.1).
    #[test]
    fn a_loopback_redirect_uri_matches_on_any_port() {
        for host in ["127.0.0.1", "[::1]", "localhost"] {
            let registered =
                RedirectUri::read(&format!("http://{host}/oauth2redirect/example-provider"))
                    .expect("registered");
            assert!(registered.is_loopback());
            for port in ["", ":1", ":51004", ":65535"] {
                let requested = format!("http://{host}{port}/oauth2redirect/example-provider");
                assert!(registered.matches(&requested), "{requested}");
            }
            let on_a_port = RedirectUri::read(&format!("http://{host}:8080/cb")).expect("a port");
            assert!(on_a_port.matches(&format!("http://{host}/cb")));
            assert!(on_a_port.matches(&format!("http://{host}:51004/cb")));
            // Anything but the port stays exact.
            for other in [
                format!("http://{host}:51004/cb/"),
                format!("http://{host}:51004/cc"),
                format!("https://{host}:51004/cb"),
                format!("http://{host}:65536/cb"),
                format!("http://{host}:5x/cb"),
                format!("http://{host}:51004/cb?x"),
            ] {
                assert!(!on_a_port.matches(&other), "{other}");
            }
        }
        let address = RedirectUri::read("http://127.0.0.1/cb").expect("registered");
        assert!(!address.matches("http://localhost/cb"));
        assert!(!address.matches("http://127.0.0.2/cb"));
    }

    /// Verifies: REQ-IDENTITY-173. Technique: partition. Oracle: specification.
    /// A non-loopback host on another port (RFC 8252 section 7.3: the exception
    /// is the loopback's alone).
    #[test]
    fn another_host_on_another_port_is_refused() {
        let registered = RedirectUri::read("https://example.com:8443/cb").expect("registered");
        assert!(!registered.matches("https://example.com:8444/cb"));
        assert!(!registered.matches("https://example.com/cb"));
    }

    /// Verifies: REQ-IDENTITY-173. Technique: partition. Oracle: specification.
    /// By scheme and host (RFC 8252 sections 7.1, 7.2, 7.3 and 8.4; RFC 9700
    /// section 2.6; RFC 6749 section 3.1.2).
    #[test]
    fn a_client_registers_https_loopback_http_and_reverse_domain_schemes_alone() {
        for admitted in [
            "https://client.example.org/cb",
            "https://app.example.com/oauth2redirect/example-provider",
            "http://127.0.0.1:51004/cb",
            "http://[::1]/cb",
            "http://localhost/cb",
            "com.example.app:/cb",
            "com.example.app:/oauth2redirect/example-provider",
        ] {
            assert!(RedirectUri::read(admitted).is_ok(), "{admitted}");
        }
        for (refused, why) in [
            ("http://client.example.org/cb", Error::Plain),
            ("http://127.0.0.2/cb", Error::Plain),
            ("http://localhost.example/cb", Error::Plain),
            ("myapp:/cb", Error::Scheme),
            ("javascript:alert(1)", Error::Scheme),
            ("https://client.example.org/cb#x", Error::Fragment),
            ("https://user@client.example.org/cb", Error::User),
            ("https:/cb", Error::Host),
            ("/cb", Error::Relative),
        ] {
            assert_eq!(RedirectUri::read(refused), Err(why), "{refused}");
        }
        assert!(matches!(
            RedirectUri::read("https://a b/"),
            Err(Error::Uri(_))
        ));
        let read: RedirectUri = atomos_json::from_str("\"http://[::1]/cb\"").expect("JSON");
        assert_eq!(read.to_string(), "http://[::1]/cb");
        assert_eq!(
            atomos_json::to_string(&read).expect("written"),
            "\"http://[::1]/cb\""
        );
        assert!(atomos_json::from_str::<RedirectUri>("\"myapp:/cb\"").is_err());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-IDENTITY-173. Technique: property. Oracle: specification.
        /// RFC 8252 section 7.3: any port of a loopback URI, and none of
        /// another host.
        #[test]
        fn every_port_matches_a_loopback_uri_and_no_other_host(
            port in 1..=u16::MAX,
            path in "/[a-z]{0,6}",
        ) {
            let loopback = RedirectUri::read(&format!("http://127.0.0.1{path}")).expect("registered");
            assert!(loopback.matches(&format!("http://127.0.0.1:{port}{path}")));
            assert!(!loopback.matches(&format!("http://127.0.0.1:{port}{path}x")));
            let named = RedirectUri::read(&format!("https://c.example{path}")).expect("registered");
            assert!(!named.matches(&format!("https://c.example:{port}{path}")));
        }
    }
}
