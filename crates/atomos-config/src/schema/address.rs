// SPDX-License-Identifier: Apache-2.0

//! The addresses a project writes -- a site, `host[:port]`, and a page's
//! URL -- read once, by atomos-uri's one reader of an authority and of a URI
//! reference (decision 0366, amended 2026-12-29): by the check, and by every
//! claim built from what the check let through, so that an IPv6 literal's
//! colons are never taken for a port's and a host is read alike everywhere.
//!
//! A field that holds a URL holds it read, as [`Url`]: read when the
//! document is read, by atomos-uri's one reader, into the reference as a
//! person wrote it ([`Written`]), whose `Display` and `Debug` are the form a
//! refusal shows -- no user, password, query or fragment, and no text at
//! all where it holds an `@` -- and whose text as written is handed only to
//! what sends to it (decision 0366, amended 2026-12-29; the coordinator's
//! ruling of 2026-12-28 00:32).
//!
//! A field that names an address and no URL is a [`Read`]: its text is
//! read once, as the file is read, and every later check takes what was
//! read.

use std::fmt;
use std::ops::Deref;

use atomos_uri::{Authority, Host, Reference, Written};
use atomos_yaml::Spanned;
use serde::{Deserialize, Deserializer};

/// A URL a field holds, read as written ([`Written`]): the schema's value
/// `url`, its `Display` and `Debug` the form a refusal shows.
#[derive(Clone, PartialEq, Eq)]
pub struct Url(Written);

impl Url {
    /// `text` read as a URL a field holds.
    #[must_use]
    pub fn read(text: impl Into<String>) -> Self {
        Self(Written::read(text))
    }
}

impl Deref for Url {
    type Target = Written;

    /// The reference as written, read.
    fn deref(&self) -> &Written {
        &self.0
    }
}

impl<'de> Deserialize<'de> for Url {
    /// Any text, read by the one reader: what it refuses is the field's
    /// check to say, at the field's place, in the field's words.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(Self::read)
    }
}

impl fmt::Display for Url {
    /// As a refusal shows it ([`Written`]).
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, formatter)
    }
}

impl fmt::Debug for Url {
    /// As a refusal shows it: a derived `Debug` of the block that holds
    /// it prints no more ([`Written`]).
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, formatter)
    }
}

/// What a field's text is read as, once, as the file is read: atomos-uri's
/// reference or authority, or a reading of one.
pub trait Reading: Sized {
    /// What `text` reads as: none where it does not, which the field's
    /// check says, from the text, as it says every refusal.
    fn of(text: &str) -> Option<Self>;
}

impl Reading for Reference {
    fn of(text: &str) -> Option<Self> {
        Self::read(text).ok()
    }
}

impl Reading for Authority {
    fn of(text: &str) -> Option<Self> {
        Self::read(text).ok()
    }
}

impl Reading for atomos_feeds::collection::Collection {
    fn of(text: &str) -> Option<Self> {
        atomos_feeds::collection::read(text).ok()
    }
}

/// A field that names an address: its text as the file writes it, where
/// every refusal of it points, and what it reads as, read once as the file
/// is read -- so that the checks and claims that ask of it many times read
/// it no second time. The text is the field's, by [`Deref`], for what says
/// it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Read<T> {
    /// The text, where it is written.
    written: Spanned<String>,
    /// What it reads as.
    read: Option<T>,
}

impl<T: Reading> Read<T> {
    /// `written`, read.
    #[must_use]
    pub fn new(written: Spanned<String>) -> Self {
        let read = T::of(&written.value);
        Self { written, read }
    }
}

impl<T> Read<T> {
    /// What the text reads as: none where it does not.
    #[must_use]
    pub fn read(&self) -> Option<&T> {
        self.read.as_ref()
    }

    /// The text, where it is written.
    #[must_use]
    pub fn written(&self) -> &Spanned<String> {
        &self.written
    }
}

/// A field that names an address is written as text.
impl<T> super::registry::Shaped for Read<T> {
    const SHAPE: super::registry::Shape = <String as super::registry::Shaped>::SHAPE;
}

impl<T> Deref for Read<T> {
    type Target = Spanned<String>;

    fn deref(&self) -> &Spanned<String> {
        &self.written
    }
}

impl<'de, T: Reading> Deserialize<'de> for Read<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Spanned::<String>::deserialize(deserializer).map(Self::new)
    }
}

/// A host and the port it is reached on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Site {
    /// The host, canonical: a name in lower case, an IPv4 address, an IPv6
    /// address.
    pub(crate) host: Host,
    /// The port, the one written or the default.
    pub(crate) port: u16,
}

impl Site {
    /// The site `written`, `host [ ":" port ]`, names, `default` its port
    /// where it names none: none for no host, user information or port 0.
    pub(crate) fn read(written: &str, default: u16) -> Option<Self> {
        Self::of(&Authority::read(written).ok()?, default)
    }

    /// The site `authority` names, `default` its port where it names none.
    pub(crate) fn of(authority: &Authority, default: u16) -> Option<Self> {
        match (authority.userinfo(), authority.host(), authority.port()) {
            (None, Some(host), port) if port != Some(0) => Some(Self {
                host: host.clone(),
                port: port.unwrap_or(default),
            }),
            _ => None,
        }
    }

    /// The host as a claim names it: a name, or an address, an IPv6 one
    /// without its brackets.
    pub(crate) fn name(&self) -> String {
        self.host.bare()
    }

    /// Whether the host is one a project may name: a host name (RFC 1123,
    /// DNS's one reader of its text) or an IPv4 address. An IPv6 literal,
    /// read as one, is not (IPv4 only, Q-570).
    pub(crate) fn is_named_or_ipv4(&self) -> bool {
        match &self.host {
            Host::Name(name) => atomos_dns::name::is_host_name(name.as_str()),
            Host::V4(_) => true,
            Host::V6(_) => false,
        }
    }
}

/// A page's address: `http` or `https`, its site, and what a request to it
/// asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Page {
    /// Whether it is asked over TLS, `https`.
    pub(crate) secure: bool,
    /// Its host and port, the scheme's port where it names none.
    pub(crate) site: Site,
    /// Its path and query, `/` where it names neither; its fragment, which
    /// is never sent, left out.
    pub(crate) target: String,
}

impl Page {
    /// The page `url` names: none for anything but an `http` or `https`
    /// URI with a host, no user information and no port 0.
    pub(crate) fn read(url: &str) -> Option<Self> {
        Self::of(&Reference::read(url).ok()?)
    }

    /// The page `reference` names: none for anything but an `http` or
    /// `https` URI with a host, no user information and no port 0.
    pub(crate) fn of(reference: &Reference) -> Option<Self> {
        let secure = match reference.scheme()? {
            "https" => true,
            "http" => false,
            _ => return None,
        };
        let site = Site::of(reference.authority()?, if secure { 443 } else { 80 })?;
        Some(Self {
            secure,
            site,
            target: reference.origin_form(),
        })
    }
}

/// The host and port of the site the field `site` names as a claim takes
/// them, from what was read of it, or -- where it names none, which the
/// check refuses before a claim is built -- its text whole at `default`.
pub(crate) fn read_site_or_written(site: &Read<Authority>, default: u16) -> (String, u16) {
    site.read()
        .and_then(|read| Site::of(read, default))
        .map_or_else(
            || (site.value.clone(), default),
            |site| (site.name(), site.port),
        )
}

/// The host of the URI `reference`, without its port and an IPv6 address
/// without its brackets: none for a reference with no host.
pub(crate) fn host_of(reference: &Reference) -> Option<String> {
    reference
        .authority()
        .and_then(Authority::host)
        .map(Host::bare)
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use atomos_text_location::Location;
    use atomos_uri::Host;
    use atomos_yaml::Spanned;

    use super::{Page, Read, Site, Url, read_site_or_written};

    /// The site `written` names as a claim takes it, read as a field is.
    fn site_or_written(written: &str, default: u16) -> (String, u16) {
        read_site_or_written(
            &Read::new(Spanned::new(written.to_owned(), Location::UNKNOWN)),
            default,
        )
    }

    /// Verifies: REQ-FORMAT-279. Technique: partition, each kind of host
    /// with and without a port, and the refusals. Oracle: specification,
    /// RFC 3986 section 3.2.
    #[test]
    fn a_site_is_a_host_and_its_port() {
        let site = Site::read("Wiki.Example.org:8443", 443).expect("a site");
        assert_eq!(
            (site.name(), site.port),
            ("wiki.example.org".to_owned(), 8443)
        );
        assert!(site.is_named_or_ipv4());
        let site = Site::read("192.0.2.1", 443).expect("a site");
        assert_eq!(site.host, Host::V4(Ipv4Addr::new(192, 0, 2, 1)));
        assert_eq!(site.port, 443);
        assert!(site.is_named_or_ipv4());
        // An IPv6 literal is read as one, never split at its colons, and is
        // no host a project names (Q-570).
        let site = Site::read("[2001:db8::1]:8443", 443).expect("a site");
        assert_eq!(
            (site.host.clone(), site.port),
            (
                Host::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
                8443
            )
        );
        assert_eq!(site.name(), "2001:db8::1");
        assert!(!site.is_named_or_ipv4());
        assert!(
            !Site::read("a_b.example", 443)
                .expect("a site")
                .is_named_or_ipv4()
        );
        for refused in [
            "",
            ":443",
            "u@host",
            "host:0",
            "host:x",
            "2001:db8::1",
            "::1:443",
        ] {
            assert_eq!(Site::read(refused, 443), None, "{refused:?}");
        }
    }

    /// Verifies: REQ-FORMAT-279. Technique: partition, each scheme, a port
    /// and none, a target and none. Oracle: specification, RFC 3986 and RFC
    /// 9112 section 3.2.1.
    #[test]
    fn a_page_is_its_scheme_site_and_target() {
        let page = Page::read("https://Wiki.example.org/a?b#c").expect("a page");
        assert!(page.secure);
        assert_eq!(
            (page.site.name(), page.site.port),
            ("wiki.example.org".to_owned(), 443)
        );
        assert_eq!(page.target, "/a?b");
        let page = Page::read("http://[::1]:8080").expect("a page");
        assert!(!page.secure);
        assert_eq!(
            (page.site.name(), page.site.port, page.target),
            ("::1".to_owned(), 8080, "/".to_owned())
        );
        assert_eq!(Page::read("http://h").map(|page| page.site.port), Some(80));
        for refused in [
            "ftp://h/",
            "h/a",
            "https:/a",
            "https://u@h/",
            "https://h:0/",
            "https:///a",
            "https://h/a b",
        ] {
            assert_eq!(Page::read(refused), None, "{refused:?}");
        }
    }

    /// Verifies: REQ-FORMAT-279. Technique: partition, a site and a text
    /// that is none. Oracle: the check's refusal comes first.
    #[test]
    fn a_claim_takes_the_site_or_the_text_whole() {
        assert_eq!(
            site_or_written("h.example:8443", 443),
            ("h.example".to_owned(), 8443)
        );
        assert_eq!(site_or_written("[::1]", 443), ("::1".to_owned(), 443));
        assert_eq!(site_or_written("h:x", 443), ("h:x".to_owned(), 443));
    }

    /// Verifies: REQ-CONFIG-727. Technique: partition, an address with a
    /// user and a password, with a query, and one the reader refuses.
    /// Oracle: atomos-uri's shown form, which a derived `Debug` of a block
    /// that holds the field prints as well.
    #[test]
    fn a_url_is_debugged_as_it_is_shown() {
        for text in [
            "https://ship:s3cret@example.com/",
            "https://example.com/?token=s3cret",
            "https://ship:s3cret#PW@example.com/",
        ] {
            let url = Url::read(text);
            assert_eq!(format!("{url:?}"), url.to_string(), "{text}");
            assert!(!format!("{url:?}").contains("s3cret"), "{text}");
        }
    }
}
