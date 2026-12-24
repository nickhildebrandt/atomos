// SPDX-License-Identifier: Apache-2.0

//! An address a request is made to, read as the client reads one: its
//! scheme, its host and the port it names.

use std::fmt;

/// An address a request is made to: `scheme://host[:port]/path?query`, or
/// a part of one.
#[derive(Clone, PartialEq, Eq)]
pub struct Address {
    uri: ureq::http::Uri,
}

/// Why a text is no address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the text is no address a request is made to")]
pub struct Unaddressed;

impl Address {
    /// An address the HTTP library read.
    pub(crate) fn new(uri: ureq::http::Uri) -> Self {
        Self { uri }
    }

    /// `text` read as an address, as the client reads the one it is asked
    /// for.
    ///
    /// # Errors
    ///
    /// [`Unaddressed`] where it is none.
    pub fn read(text: &str) -> Result<Self, Unaddressed> {
        text.parse().map(Self::new).map_err(|_| Unaddressed)
    }

    /// Its scheme, `https` or `http`; none where it names none.
    #[must_use]
    pub fn scheme(&self) -> Option<&str> {
        self.uri.scheme_str()
    }

    /// Its host: a name, an IPv4 address, or an IPv6 address in its
    /// brackets; none where it names none.
    #[must_use]
    pub fn host(&self) -> Option<&str> {
        self.uri.host()
    }

    /// The port it names; none where it names none, and its scheme's is
    /// meant.
    #[must_use]
    pub fn port(&self) -> Option<u16> {
        self.uri.port_u16()
    }
}

/// Its scheme, host and port alone: neither its path nor its query, either
/// of which may carry a key (§6), as a [`crate::Request`] shows no address
/// and a [`crate::Response`] its status alone.
impl fmt::Debug for Address {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Address")
            .field("scheme", &self.scheme())
            .field("host", &self.host())
            .field("port", &self.port())
            .finish_non_exhaustive()
    }
}

/// The address as it is written.
impl fmt::Display for Address {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.uri, formatter)
    }
}

#[cfg(test)]
mod tests {
    use super::{Address, Unaddressed};

    #[test]
    fn an_address_is_read_by_its_scheme_host_and_port() {
        let secure = Address::read("https://192.0.2.7/eSCL").expect("an address");
        assert_eq!(
            (secure.scheme(), secure.host(), secure.port()),
            (Some("https"), Some("192.0.2.7"), None)
        );
        assert_eq!(secure.to_string(), "https://192.0.2.7/eSCL");
        let ported = Address::read("http://[2001:db8::7]:8080/eSCL").expect("an address");
        assert_eq!(
            (ported.scheme(), ported.host(), ported.port()),
            (Some("http"), Some("[2001:db8::7]"), Some(8080))
        );
        let path = Address::read("/eSCL").expect("a path");
        assert_eq!((path.scheme(), path.host()), (None, None));
        assert_eq!(Address::read("no address"), Err(Unaddressed));
        assert_eq!(
            Unaddressed.to_string(),
            "the text is no address a request is made to"
        );
    }

    #[test]
    fn an_address_is_debugged_by_its_scheme_host_and_port_and_never_its_path_or_query() {
        let keyed =
            Address::read("https://user:secret-word@feeds.test:8443/v1/secret-path?key=a-key_1")
                .expect("an address");
        let shown = format!("{keyed:?}");
        assert_eq!(
            shown,
            r#"Address { scheme: Some("https"), host: Some("feeds.test"), port: Some(8443), .. }"#
        );
        for secret in ["a-key_1", "key=", "secret-path", "secret-word", "user"] {
            assert!(!shown.contains(secret), "{secret} in {shown}");
        }
        assert_eq!(
            format!("{:?}", Address::read("/eSCL?key=a-key_1").expect("a path")),
            "Address { scheme: None, host: None, port: None, .. }"
        );
    }
}
