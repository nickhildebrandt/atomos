// SPDX-License-Identifier: Apache-2.0

//! A page's address, its origin and its site, as the engine names them.
//!
//! **The engine parses, the model keeps.** A URL is parsed once in the
//! browser, by the engine's WHATWG parser (`GURL`; browserdesign §10, "URLs
//! parsed only by the engine"), and the model is handed what it found: the
//! address's canonical text and its origin -- scheme, host and port -- or
//! none, for an opaque origin (`data:`, `about:blank`). So the model holds
//! no second URL parser whose idea of a host could differ from the one the
//! engine navigates by. It checks only what it relies on: an address is
//! text of no control character and no space, as a canonical URL is, and a
//! host is ASCII in lower case, as the engine writes one (an
//! internationalised name in its `xn--` form).
//!
//! **A site** is the registrable domain an origin's host lies in, by the
//! Public Suffix List (`atomos-publicsuffix`): `news.example.co.uk` and
//! `www.example.co.uk` are one site, `example.co.uk`. A host that lies in
//! no registrable domain -- an address, `localhost`, a name of the home
//! network such as `router.lan` -- is its own site. The ad blocker's switch
//! and "clear this site's data" act on sites.

use std::fmt;

use atomos_publicsuffix::SuffixList;

/// The longest address kept, in bytes: Chromium's own bound on a URL
/// (`url::kMaxURLChars`, 2 MiB), beyond which the engine refuses to
/// navigate.
pub const LONGEST_ADDRESS: usize = 2 * 1024 * 1024;

/// The longest host kept, in bytes: a DNS name's 253 and room for an IPv6
/// address in brackets, with a margin.
pub const LONGEST_HOST: usize = 255;

atomos_error::error! {
    /// Why text is no address, origin or host the model keeps.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// Nothing at all.
        #[error("the {0} is empty")]
        Empty(&'static str),
        /// Longer than the model keeps.
        #[error("the {what} is {length} bytes long, more than the {most} kept")]
        TooLong {
            /// What was too long.
            what: &'static str,
            /// Its length.
            length: usize,
            /// The most kept.
            most: usize,
        },
        /// A character the engine's canonical form never holds there.
        #[error("the {what} holds {character:?}, which the engine's canonical form never holds there")]
        Character {
            /// Where it stood.
            what: &'static str,
            /// The character.
            character: char,
        },
    }
}

/// A scheme as the engine writes it: a lower-case letter, then lower-case
/// letters, digits, `+`, `-` and `.` (RFC 3986 section 3.1, canonical).
fn scheme_holds(scheme: &str) -> Result<(), Error> {
    let mut characters = scheme.chars();
    let first = characters.next().ok_or(Error::Empty("scheme"))?;
    if !first.is_ascii_lowercase() {
        return Err(Error::Character {
            what: "scheme",
            character: first,
        });
    }
    match characters.find(|character| {
        !(character.is_ascii_lowercase()
            || character.is_ascii_digit()
            || matches!(character, '+' | '-' | '.'))
    }) {
        Some(character) => Err(Error::Character {
            what: "scheme",
            character,
        }),
        None => Ok(()),
    }
}

/// A host as the engine writes it: ASCII, no upper case, no space, and none
/// of the characters that end a host in a URL.
pub(crate) fn host_holds(host: &str) -> Result<(), Error> {
    if host.is_empty() {
        return Err(Error::Empty("host"));
    }
    if host.len() > LONGEST_HOST {
        return Err(Error::TooLong {
            what: "host",
            length: host.len(),
            most: LONGEST_HOST,
        });
    }
    match host.chars().find(|character| {
        !character.is_ascii_graphic()
            || character.is_ascii_uppercase()
            || matches!(character, '/' | '?' | '#' | '@' | '\\' | '%')
    }) {
        Some(character) => Err(Error::Character {
            what: "host",
            character,
        }),
        None => Ok(()),
    }
}

/// An origin as the engine names it: a scheme, a host and a port (RFC 6454,
/// a tuple origin). The port is the one the engine connects to, the
/// scheme's default where the address names none.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Origin {
    /// The scheme, `https`.
    scheme: String,
    /// The host, `www.example.org`.
    host: String,
    /// The port, 443.
    port: u16,
}

impl Origin {
    /// The origin of `scheme`, `host` and `port`, as the engine named them.
    ///
    /// # Errors
    ///
    /// Where the scheme or the host is not in the engine's canonical form.
    pub fn new(scheme: &str, host: &str, port: u16) -> Result<Self, Error> {
        scheme_holds(scheme)?;
        host_holds(host)?;
        Ok(Self {
            scheme: scheme.to_owned(),
            host: host.to_owned(),
            port,
        })
    }

    /// Its scheme.
    #[must_use]
    pub fn scheme(&self) -> &str {
        &self.scheme
    }

    /// Its host.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Its port.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// The site its host lies in.
    #[must_use]
    pub fn site(&self, suffixes: &SuffixList) -> Site {
        Site::of(&self.host, suffixes)
    }
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}://{}:{}", self.scheme, self.host, self.port)
    }
}

/// A site: the registrable domain a host lies in, or the host itself where
/// it lies in none.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Site(String);

impl Site {
    /// The site `host` lies in, by the Public Suffix List.
    #[must_use]
    pub fn of(host: &str, suffixes: &SuffixList) -> Self {
        Self(
            suffixes
                .registrable(host)
                .unwrap_or_else(|| host.to_owned()),
        )
    }

    /// The site named by its text, as [`Site::text`] gave it.
    ///
    /// # Errors
    ///
    /// Where it is no host in the engine's canonical form.
    pub fn named(text: &str) -> Result<Self, Error> {
        host_holds(text)?;
        Ok(Self(text.to_owned()))
    }

    /// Its text: the registrable domain, or the host.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.0
    }

    /// Whether `host` lies in it: is it, or a name below it.
    #[must_use]
    pub fn holds(&self, host: &str) -> bool {
        host == self.0
            || host
                .strip_suffix(self.0.as_str())
                .is_some_and(|before| before.ends_with('.'))
    }
}

impl fmt::Display for Site {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A page's address: its canonical text and its origin, as the engine
/// named them.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Address {
    /// The canonical text, `https://www.example.org/news?page=2`.
    text: String,
    /// Its origin, none where it is opaque.
    origin: Option<Origin>,
}

impl Address {
    /// The address of canonical `text` whose origin the engine found to be
    /// `origin`, none where it is opaque.
    ///
    /// # Errors
    ///
    /// Where the text is empty, longer than [`LONGEST_ADDRESS`], or holds a
    /// control character or a space, which a canonical URL never holds.
    pub fn new(text: &str, origin: Option<Origin>) -> Result<Self, Error> {
        if text.is_empty() {
            return Err(Error::Empty("address"));
        }
        if text.len() > LONGEST_ADDRESS {
            return Err(Error::TooLong {
                what: "address",
                length: text.len(),
                most: LONGEST_ADDRESS,
            });
        }
        if let Some(character) = text
            .chars()
            .find(|character| character.is_control() || character.is_whitespace())
        {
            return Err(Error::Character {
                what: "address",
                character,
            });
        }
        Ok(Self {
            text: text.to_owned(),
            origin,
        })
    }

    /// Its canonical text.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Its origin, none where it is opaque.
    #[must_use]
    pub const fn origin(&self) -> Option<&Origin> {
        self.origin.as_ref()
    }

    /// Its host, none where its origin is opaque.
    #[must_use]
    pub fn host(&self) -> Option<&str> {
        self.origin.as_ref().map(Origin::host)
    }

    /// Whether it lies in `site`.
    #[must_use]
    pub fn lies_in(&self, site: &Site) -> bool {
        self.host().is_some_and(|host| site.holds(host))
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

#[cfg(test)]
mod tests {
    use atomos_publicsuffix::read;

    use super::{Address, Error, LONGEST_ADDRESS, LONGEST_HOST, Origin, Site};

    fn suffixes() -> atomos_publicsuffix::SuffixList {
        read("com\nuk\nco.uk\n*.ck\n!www.ck\n").unwrap()
    }

    #[test]
    fn an_origin_holds_what_the_engine_named() {
        let origin = Origin::new("https", "www.example.com", 443).unwrap();
        assert_eq!(origin.scheme(), "https");
        assert_eq!(origin.host(), "www.example.com");
        assert_eq!(origin.port(), 443);
        assert_eq!(origin.to_string(), "https://www.example.com:443");
        assert!(Origin::new("chrome-extension+x.1", "[::1]", 8080).is_ok());
        assert!(Origin::new("http", "xn--bcher-kva.example", 80).is_ok());
    }

    #[test]
    fn a_scheme_out_of_canonical_form_is_refused() {
        assert_eq!(Origin::new("", "a", 1), Err(Error::Empty("scheme")));
        assert_eq!(
            Origin::new("Https", "a", 1),
            Err(Error::Character {
                what: "scheme",
                character: 'H'
            })
        );
        assert_eq!(
            Origin::new("ht_tp", "a", 1),
            Err(Error::Character {
                what: "scheme",
                character: '_'
            })
        );
    }

    #[test]
    fn a_host_out_of_canonical_form_is_refused() {
        assert_eq!(Origin::new("https", "", 1), Err(Error::Empty("host")));
        assert_eq!(
            Origin::new("https", "Example.com", 1),
            Err(Error::Character {
                what: "host",
                character: 'E'
            })
        );
        for character in ['/', '?', '#', '@', '\\', '%', ' ', '\u{fc}'] {
            let host = format!("a{character}b");
            assert_eq!(
                Origin::new("https", &host, 1),
                Err(Error::Character {
                    what: "host",
                    character
                })
            );
        }
        let long = "a".repeat(LONGEST_HOST + 1);
        assert_eq!(
            Origin::new("https", &long, 1),
            Err(Error::TooLong {
                what: "host",
                length: LONGEST_HOST + 1,
                most: LONGEST_HOST
            })
        );
    }

    #[test]
    fn a_site_is_the_registrable_domain_or_the_host_itself() {
        let suffixes = suffixes();
        let origin = Origin::new("https", "news.example.co.uk", 443).unwrap();
        assert_eq!(origin.site(&suffixes).text(), "example.co.uk");
        assert_eq!(Site::of("192.168.1.1", &suffixes).text(), "192.168.1.1");
        assert_eq!(Site::of("router.lan", &suffixes).text(), "router.lan");
        assert_eq!(Site::of("co.uk", &suffixes).to_string(), "co.uk");
    }

    #[test]
    fn a_site_holds_itself_and_the_names_below_it_and_no_other() {
        let site = Site::named("example.com").unwrap();
        assert!(site.holds("example.com"));
        assert!(site.holds("www.example.com"));
        assert!(!site.holds("badexample.com"));
        assert!(!site.holds("example.com.evil"));
        assert_eq!(
            Site::named("Example.com"),
            Err(Error::Character {
                what: "host",
                character: 'E'
            })
        );
    }

    #[test]
    fn an_address_keeps_its_text_and_origin() {
        let origin = Origin::new("https", "www.example.com", 443).unwrap();
        let address = Address::new("https://www.example.com/a", Some(origin.clone())).unwrap();
        assert_eq!(address.text(), "https://www.example.com/a");
        assert_eq!(address.origin(), Some(&origin));
        assert_eq!(address.host(), Some("www.example.com"));
        assert_eq!(address.to_string(), "https://www.example.com/a");
        assert!(address.lies_in(&Site::named("example.com").unwrap()));
        let opaque = Address::new("about:blank", None).unwrap();
        assert_eq!(opaque.host(), None);
        assert!(!opaque.lies_in(&Site::named("blank").unwrap()));
    }

    #[test]
    fn an_address_out_of_canonical_form_is_refused() {
        assert_eq!(Address::new("", None), Err(Error::Empty("address")));
        assert_eq!(
            Address::new("https://a b", None),
            Err(Error::Character {
                what: "address",
                character: ' '
            })
        );
        assert_eq!(
            Address::new("https://a\u{7}", None),
            Err(Error::Character {
                what: "address",
                character: '\u{7}'
            })
        );
        let long = "a".repeat(LONGEST_ADDRESS + 1);
        assert_eq!(
            Address::new(&long, None),
            Err(Error::TooLong {
                what: "address",
                length: LONGEST_ADDRESS + 1,
                most: LONGEST_ADDRESS
            })
        );
    }
}
