// SPDX-License-Identifier: Apache-2.0

//! The Proxy Resolver portal, `org.freedesktop.portal.ProxyResolver`
//! version 1: which proxy a program is to reach a URI through.
//!
//! **Why it is served.** Under `GIO_USE_PORTALS=1` (decision 0298) GLib
//! takes this portal for its `GProxyResolver` wherever the portal's name
//! has an owner, and every connection a `GSocketClient` makes -- libsoup's
//! among them -- asks it first. Measured on Debian 13's GLib 2.84.4 (the
//! block envportals, 2026-12-30): with a portal that does not serve this
//! interface, the lookup fails, and with it every such connection.
//!
//! **What it answers.** `direct://` -- no proxy -- for every URI: no image
//! declares a proxy for its machines yet. The customer's proxy a machine is
//! given in its configuration (Q-568, roadmap M5.63's machine side) is
//! answered here once the configuration carries it; until then there is
//! none to answer. A URI that is none -- no scheme, or not one at all --
//! is refused as the specification's invalid argument, as GLib's own
//! resolver refuses it.

use atomos_namespace::{ReverseDomainName, Standard};

/// The interface.
pub const INTERFACE: ReverseDomainName = ReverseDomainName::standard(
    Standard::FreeDesktop,
    "org.freedesktop.portal.ProxyResolver",
);

/// The version served.
pub const VERSION: u32 = 1;

/// The proxy that is none: the specification's word for a connection made
/// directly.
pub const DIRECT: &str = "direct://";

/// The proxies to reach `uri` through, in the order to try them: none but
/// a direct connection. `None` where `uri` is no absolute URI (RFC 3986,
/// section 4.3).
#[must_use]
pub fn proxies(uri: &str) -> Option<Vec<String>> {
    atomos_uri::Reference::read(uri).ok()?.scheme()?;
    Some(vec![DIRECT.to_owned()])
}

#[cfg(test)]
mod tests {
    use super::{DIRECT, proxies};

    /// Verifies: REQ-ENV-39. Technique: partition -- URIs of each kind a
    /// program connects to, and texts that are no absolute URI. Oracle:
    /// specification -- the Proxy Resolver portal: `direct://` where no
    /// proxy is needed; RFC 3986 section 4.3 (an absolute URI has its
    /// scheme).
    #[test]
    fn every_uri_is_reached_directly_and_what_is_no_uri_is_refused() {
        for uri in [
            "https://example.org/",
            "http://192.0.2.1:8080/path?query",
            "ftp://[2001:db8::1]/",
            "socks://host",
        ] {
            assert_eq!(proxies(uri), Some(vec![DIRECT.to_owned()]), "{uri}");
        }
        for none in ["", "example.org", "/path", "://x"] {
            assert_eq!(proxies(none), None, "{none:?}");
        }
    }
}
