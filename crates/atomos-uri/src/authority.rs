// SPDX-License-Identifier: MIT OR Apache-2.0

//! An authority (RFC 3986 section 3.2), `[ userinfo "@" ] host [ ":" port
//! ]`, read once for every reader of an address: a reference's, an HTTP
//! request's target and `Host` field, a `host:port` a configuration names.
//!
//! Its host is read strictly and made canonical, so that a list of hosts
//! judged by it cannot be passed by another spelling of one: an IPv6
//! address in its brackets, written back as RFC 5952 writes it; an IPv4
//! address only as four decimal numbers without leading zeros; any other
//! host a name of labels of ASCII's letters, digits, `-` and `_`, in lower
//! case, its one trailing dot dropped. RFC 3986 lets a registered name hold
//! escapes and the sub-delimiters too, and an IP literal be an address of
//! a version to come; no resolver looks such a name up and nothing reaches
//! such an address, so they are refused here, as an IPv4 address written
//! otherwise (`127.1`, `2130706433`, `0x7f.0.0.1`, `0177.0.0.1`) is, which a
//! resolver reads as another address than the text shows. Whether a name
//! is a host name (RFC 1123: no `_`, at most 63 bytes a label) is the
//! caller's rule on top, atomos-dns's.
//!
//! Its user information is handed back as written, for the caller to
//! judge: HTTP refuses it (RFC 9110 section 4.2.4), a proxy's address
//! carries its credentials in it. Its port is a number up to 65535; an
//! empty one is none (section 3.2.3).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::error::{Component, Error, Fault};
use crate::grammar;

/// An authority, read strictly: its user information as written, its host
/// and port canonical.
///
/// ```
/// use atomos_uri::{Authority, Host};
///
/// let read = Authority::read("Example.TEST.:8443")?;
/// assert_eq!(read.host().map(ToString::to_string).as_deref(), Some("example.test"));
/// assert_eq!(read.port(), Some(8443));
/// let literal = Authority::read("[2001:DB8:0::1]")?;
/// assert_eq!(literal.to_string(), "[2001:db8::1]");
/// assert!(matches!(literal.host(), Some(Host::V6(_))));
/// assert_eq!(
///     Authority::read("::1:80").map_err(|error| error.to_string()),
///     Err("the host \"::1:80\" is an IPv6 address without its brackets, at byte 0".to_owned()),
/// );
/// # Ok::<(), atomos_uri::Error>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Authority {
    pub(crate) userinfo: Option<String>,
    pub(crate) host: Option<Host>,
    pub(crate) port: Option<u16>,
}

/// An authority's host, canonical.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Host {
    /// A name: labels of ASCII's letters, digits, `-` and `_`, in lower
    /// case, without a trailing dot.
    Name(Name),
    /// An IPv4 address, written as four decimal numbers.
    V4(Ipv4Addr),
    /// An IPv6 address, written in brackets.
    V6(Ipv6Addr),
}

/// A host's name, canonical: labels of ASCII's letters, digits, `-` and
/// `_`, none empty, apart by single dots, in lower case, without a
/// trailing dot; its last label no number.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Name(String);

impl Name {
    /// The name as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Name {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Host {
    /// The address it is, where it is one.
    #[must_use]
    pub fn address(&self) -> Option<IpAddr> {
        match self {
            Self::Name(_) => None,
            Self::V4(address) => Some(IpAddr::V4(*address)),
            Self::V6(address) => Some(IpAddr::V6(*address)),
        }
    }

    /// The host as a resolver or a socket is handed it: a name, or an
    /// address, an IPv6 address without its brackets.
    #[must_use]
    pub fn bare(&self) -> String {
        match self {
            Self::Name(name) => name.0.clone(),
            Self::V4(address) => address.to_string(),
            Self::V6(address) => address.to_string(),
        }
    }
}

impl fmt::Display for Host {
    /// The host as an authority writes it, an IPv6 address in brackets.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Name(name) => formatter.write_str(&name.0),
            Self::V4(address) => write!(formatter, "{address}"),
            Self::V6(address) => write!(formatter, "[{address}]"),
        }
    }
}

impl Authority {
    /// The bytes its user information and its host's name take beside it.
    #[must_use]
    pub fn held_bytes(&self) -> usize {
        let name = match &self.host {
            Some(Host::Name(name)) => name.0.capacity(),
            Some(Host::V4(_) | Host::V6(_)) | None => 0,
        };
        self.userinfo
            .as_ref()
            .map_or(0, String::capacity)
            .saturating_add(name)
    }

    /// `text` read as an authority, `[ userinfo "@" ] host [ ":" port ]`:
    /// a `host:port` a configuration or a `Host` field names.
    ///
    /// # Errors
    ///
    /// [`Error`], naming the first fault and the byte it stands at.
    pub fn read(text: &str) -> Result<Self, Error> {
        let (read, userinfo) = Self::read_apart_at(text, 0)?;
        Ok(Self {
            userinfo: userinfo.map(str::to_owned),
            ..read
        })
    }

    /// `text` read as an authority, its user information handed back
    /// apart, as the part of `text` it is, and kept nowhere else:
    /// credentials, a secret, are copied by no reader.
    ///
    /// # Errors
    ///
    /// [`Error`], naming the first fault and the byte it stands at.
    pub fn read_apart(text: &str) -> Result<(Self, Option<&str>), Error> {
        Self::read_apart_at(text, 0)
    }

    /// `text`, which stands at `at` in what is read, read as an authority,
    /// its user information handed back apart. The user information ends
    /// at the last `@`, where a browser ends it (the WHATWG URL Standard's
    /// authority state): RFC 3986 lets no `@` stand in it or in the host,
    /// so the place only decides which part a stray `@` is blamed on -- the
    /// user information, which is said without a byte of it, never the
    /// host, which is quoted.
    pub(crate) fn read_apart_at(text: &str, at: usize) -> Result<(Self, Option<&str>), Error> {
        let (userinfo, rest, at) = match text.rsplit_once('@') {
            Some((userinfo, rest)) => (
                Some(grammar::checked(
                    userinfo,
                    at,
                    Component::Userinfo,
                    grammar::userinfo_byte,
                )?),
                rest,
                at + userinfo.len() + 1,
            ),
            None => (None, text, at),
        };
        let (host, port, port_at) = if let Some(literal) = rest.strip_prefix('[') {
            let close = literal
                .find(']')
                .ok_or(Error::new(Fault::Unclosed, at + rest.len()))?;
            let inner = &literal[..close];
            let address = inner
                .parse::<Ipv6Addr>()
                .map_err(|_| Error::new(Fault::Literal(format!("[{inner}]")), at + 1))?;
            let after = &literal[close + 1..];
            let port = match after.as_bytes() {
                [] => None,
                [b':', ..] => Some(&after[1..]),
                [byte, ..] => {
                    return Err(Error::new(Fault::AfterLiteral(*byte), at + close + 2));
                }
            };
            (Some(Host::V6(address)), port, at + close + 3)
        } else if rest.parse::<Ipv6Addr>().is_ok() {
            return Err(Error::new(Fault::Unbracketed(rest.to_owned()), at));
        } else {
            let (host, port) = rest
                .split_once(':')
                .map_or((rest, None), |(host, port)| (host, Some(port)));
            (named(host, at)?, port, at + host.len() + 1)
        };
        let port = match port {
            None | Some("") => None,
            Some(digits) => Some(number(digits, port_at)?),
        };
        Ok((
            Self {
                userinfo: None,
                host,
                port,
            },
            userinfo,
        ))
    }

    /// Its user information, without its `@` and escapes kept, where it
    /// has any.
    #[must_use]
    pub fn userinfo(&self) -> Option<&str> {
        self.userinfo.as_deref()
    }

    /// Its host: none where it is empty, which a scheme may give a meaning
    /// (RFC 3986 section 3.2.2; `file`'s this machine).
    #[must_use]
    pub fn host(&self) -> Option<&Host> {
        self.host.as_ref()
    }

    /// Its port, where it names one.
    #[must_use]
    pub fn port(&self) -> Option<u16> {
        self.port
    }

    /// The same, without its user information.
    #[must_use]
    pub fn without_userinfo(&self) -> Self {
        Self {
            userinfo: None,
            ..self.clone()
        }
    }
}

impl fmt::Display for Authority {
    /// `[ userinfo "@" ] host [ ":" port ]`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(userinfo) = &self.userinfo {
            write!(formatter, "{userinfo}@")?;
        }
        if let Some(host) = &self.host {
            write!(formatter, "{host}")?;
        }
        if let Some(port) = self.port {
            write!(formatter, ":{port}")?;
        }
        Ok(())
    }
}

/// Whether `label` is a label of a host's name as atomos reads one: one or
/// more of ASCII's letters, digits, `-` and `_`. The `_` is there because
/// names of services and of machines hold it (`_dmarc`, a machine named
/// `build_7`) and resolvers look them up; RFC 1123's host name, which
/// holds none, is atomos-dns's rule on top.
#[must_use]
pub fn is_name_label(label: &[u8]) -> bool {
    !label.is_empty() && label.iter().all(|&byte| label_byte(byte))
}

/// A byte of a label.
fn label_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'
}

/// The host `text`, which stands at `at`, writes: none for an empty one,
/// an IPv4 address, or a name ([`Name`]).
fn named(text: &str, at: usize) -> Result<Option<Host>, Error> {
    if text.is_empty() {
        return Ok(None);
    }
    let name = text.strip_suffix('.').unwrap_or(text);
    let mut label_at = at;
    for label in name.split('.') {
        if let Some(wrong) = label.bytes().position(|byte| !label_byte(byte)) {
            let byte = label.as_bytes()[wrong];
            return Err(Error::new(Fault::LabelByte(byte), label_at + wrong));
        }
        if label.is_empty() {
            return Err(Error::new(Fault::EmptyLabel, label_at));
        }
        label_at += label.len() + 1;
    }
    let name = name.to_ascii_lowercase();
    // A name whose last label is a number, decimal or hexadecimal, is an
    // address to a resolver (the URL Standard's "ends in a number").
    let last = name.rsplit('.').next().unwrap_or_default();
    let numeric = last.bytes().all(|byte| byte.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .is_some_and(|digits| digits.bytes().all(|byte| byte.is_ascii_hexdigit()));
    if !numeric {
        return Ok(Some(Host::Name(Name(name))));
    }
    match name.parse::<Ipv4Addr>() {
        Ok(address) if address.to_string() == name => Ok(Some(Host::V4(address))),
        _ => Err(Error::new(Fault::Numeric(text.to_owned()), at)),
    }
}

/// The port `digits`, which stand at `at`, write, up to 65535.
fn number(digits: &str, at: usize) -> Result<u16, Error> {
    if digits.len() <= 5
        && digits.bytes().all(|byte| byte.is_ascii_digit())
        && let Ok(port) = digits.parse()
    {
        return Ok(port);
    }
    Err(Error::new(Fault::Port(digits.to_owned()), at))
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::{Authority, Host, is_name_label};
    use crate::error::{Component, Error, Fault};

    /// Verifies: REQ-FORMAT-279. Technique: partition, the equivalence
    /// classes of RFC 3986 section 6.2.2 and RFC 9110 section 4.2.3: case,
    /// a trailing dot, an empty port, an IPv6 literal written two ways.
    /// Oracle: specification, RFC 3986 section 3.2 and RFC 5952.
    #[test]
    fn an_authority_is_made_canonical_once() {
        for (written, canonical) in [
            ("Example.TEST", "example.test"),
            ("example.test.", "example.test"),
            ("example.test:", "example.test"),
            ("example.test:8443", "example.test:8443"),
            ("example.test:08443", "example.test:8443"),
            ("192.0.2.1:80", "192.0.2.1:80"),
            ("[2001:DB8:0:0::1]", "[2001:db8::1]"),
            ("[2001:db8::1]:443", "[2001:db8::1]:443"),
            ("[::ffff:192.0.2.1]", "[::ffff:192.0.2.1]"),
            ("[::1]:", "[::1]"),
            ("A_b-1.Test", "a_b-1.test"),
            ("10.0.0.255", "10.0.0.255"),
            ("1.2.3.4.", "1.2.3.4"),
            ("1.test", "1.test"),
            ("0xg.test", "0xg.test"),
            ("u%40:p@h:1", "u%40:p@h:1"),
            ("@h", "@h"),
            ("", ""),
            (":80", ":80"),
        ] {
            let authority = Authority::read(written).expect(written);
            assert_eq!(authority.to_string(), canonical, "{written}");
            assert_eq!(Authority::read(canonical), Ok(authority), "{canonical}");
        }
    }

    /// Verifies: REQ-FORMAT-279. Technique: partition, each kind of host.
    /// Oracle: specification, RFC 3986 section 3.2.2.
    #[test]
    fn an_authority_hands_back_its_parts() {
        let read = Authority::read("u:p@Name.test:80").expect("it reads");
        assert_eq!(read.userinfo(), Some("u:p"));
        let Some(Host::Name(name)) = read.host() else {
            panic!("a name");
        };
        assert_eq!(
            (name.as_str(), name.to_string()),
            ("name.test", "name.test".to_owned())
        );
        assert_eq!(read.port(), Some(80));
        assert_eq!(read.host().and_then(Host::address), None);
        assert_eq!(read.without_userinfo().to_string(), "name.test:80");
        let v4 = Authority::read("192.0.2.1").expect("it reads");
        assert_eq!(v4.host(), Some(&Host::V4(Ipv4Addr::new(192, 0, 2, 1))));
        assert_eq!(v4.host().map(Host::bare).as_deref(), Some("192.0.2.1"));
        assert_eq!(
            v4.host().and_then(Host::address),
            Some(Ipv4Addr::new(192, 0, 2, 1).into())
        );
        let v6 = Authority::read("[::1]").expect("it reads");
        assert_eq!(v6.host(), Some(&Host::V6(Ipv6Addr::LOCALHOST)));
        assert_eq!(v6.host().map(Host::bare).as_deref(), Some("::1"));
        assert_eq!(v6.host().map(ToString::to_string).as_deref(), Some("[::1]"));
        assert_eq!(
            v6.host().and_then(Host::address),
            Some(Ipv6Addr::LOCALHOST.into())
        );
        let name = Authority::read("h").expect("it reads");
        assert_eq!(name.host().map(Host::bare).as_deref(), Some("h"));
        let (apart, userinfo) = Authority::read_apart("u%40:p@h:1").expect("it reads");
        assert_eq!(
            (apart.to_string(), userinfo),
            ("h:1".to_owned(), Some("u%40:p"))
        );
        let empty = Authority::read("").expect("it reads");
        assert_eq!(
            (empty.userinfo(), empty.host(), empty.port()),
            (None, None, None)
        );
    }

    /// Verifies: REQ-FORMAT-279. Technique: error guessing, one fault of
    /// each kind, the IPv6 literal unbracketed and an IPv4 address written
    /// as resolvers read others among them. Oracle: specification, RFC
    /// 3986 section 3.2 and the URL Standard's "ends in a number".
    #[test]
    fn an_authority_that_is_no_host_and_port_is_refused_at_its_fault() {
        for (written, fault, offset) in [
            ("::1:80", Fault::Unbracketed("::1:80".to_owned()), 0),
            (
                "2001:db8::1",
                Fault::Unbracketed("2001:db8::1".to_owned()),
                0,
            ),
            ("u@::1", Fault::Unbracketed("::1".to_owned()), 2),
            ("h:8:9", Fault::Port("8:9".to_owned()), 2),
            ("h:65536", Fault::Port("65536".to_owned()), 2),
            ("h:123456", Fault::Port("123456".to_owned()), 2),
            ("h:44x", Fault::Port("44x".to_owned()), 2),
            ("h:port", Fault::Port("port".to_owned()), 2),
            ("h:+1", Fault::Port("+1".to_owned()), 2),
            ("[::1]:x", Fault::Port("x".to_owned()), 6),
            ("[::1", Fault::Unclosed, 4),
            ("[::1]x", Fault::AfterLiteral(b'x'), 5),
            ("[::g]", Fault::Literal("[::g]".to_owned()), 1),
            ("[1.2.3.4]", Fault::Literal("[1.2.3.4]".to_owned()), 1),
            (
                "[v1.fe80::a+en1]",
                Fault::Literal("[v1.fe80::a+en1]".to_owned()),
                1,
            ),
            (
                "[fe80::1%25en1]",
                Fault::Literal("[fe80::1%25en1]".to_owned()),
                1,
            ),
            (".", Fault::EmptyLabel, 0),
            ("a..test", Fault::EmptyLabel, 2),
            ("example.test..", Fault::EmptyLabel, 13),
            ("exa mple.test", Fault::LabelByte(b' '), 3),
            ("a%2Db.test", Fault::LabelByte(b'%'), 1),
            ("a!b.test", Fault::LabelByte(b'!'), 1),
            ("x.a~b", Fault::LabelByte(b'~'), 3),
            ("127.1", Fault::Numeric("127.1".to_owned()), 0),
            ("2130706433", Fault::Numeric("2130706433".to_owned()), 0),
            ("0x7f.0.0.1", Fault::Numeric("0x7f.0.0.1".to_owned()), 0),
            ("0177.0.0.1", Fault::Numeric("0177.0.0.1".to_owned()), 0),
            ("127.0.0.0x1", Fault::Numeric("127.0.0.0x1".to_owned()), 0),
            ("1.2.3.4.5", Fault::Numeric("1.2.3.4.5".to_owned()), 0),
            ("256.0.0.1", Fault::Numeric("256.0.0.1".to_owned()), 0),
            ("a.0x", Fault::Numeric("a.0x".to_owned()), 0),
            ("u^@h", Fault::Credential, 1),
            ("u%4@h", Fault::Escape(Component::Userinfo), 1),
            ("u@h@i", Fault::Credential, 1),
            ("u@p@h", Fault::Credential, 1),
        ] {
            assert_eq!(
                Authority::read(written),
                Err(Error { fault, offset }),
                "{written:?}"
            );
        }
    }

    /// Verifies: REQ-FORMAT-279. Technique: error guessing, a password
    /// holding an unescaped `@`, read alone and in a reference. Oracle: the
    /// WHATWG URL Standard's authority state, which ends the user
    /// information at the last `@`: the fault is the user information's,
    /// and the refusal quotes no part of the address.
    #[test]
    fn a_stray_at_sign_is_the_user_information_s_and_said_without_it() {
        let alone = Authority::read("kiosk:p@ss@intranet").map(|_| ());
        let within = crate::Reference::read("https://kiosk:p@ss@intranet/lobby").map(|_| ());
        let credential = |offset| -> Result<(), Error> {
            Err(Error {
                fault: Fault::Credential,
                offset,
            })
        };
        assert_eq!((&alone, &within), (&credential(7), &credential(15)));
        for read in [alone, within] {
            let said = atomos_error::said(&read.expect_err("refused"));
            for part in ["kiosk", "p@ss", "ss@", "intranet", "lobby"] {
                assert!(!said.contains(part), "{said}");
            }
        }
    }

    /// Verifies: REQ-FORMAT-279. Technique: one refusal of each kind, said.
    /// Oracle: the sentences, each naming the component, what it expected
    /// and the byte.
    #[test]
    fn a_refusal_says_what_was_expected_and_where() {
        let said = |text: &str| Authority::read(text).map_err(|error| atomos_error::said(&error));
        assert_eq!(
            said("host:port"),
            Err("the port \"port\" is no number from 0 to 65535, at byte 5".to_owned())
        );
        assert_eq!(
            said("[::1"),
            Err("the IPv6 literal has no closing `]`, at byte 4".to_owned())
        );
        assert_eq!(
            said("[::1]x"),
            Err(
                "the IPv6 literal's `]` is followed by `x`, where only `:` and the port \
                 stand, at byte 5"
                    .to_owned()
            )
        );
        assert_eq!(
            said("[x]"),
            Err("the IP literal \"[x]\" is no IPv6 address, at byte 1".to_owned())
        );
        assert_eq!(
            said("a b"),
            Err(
                "the host's name holds the byte 0x20, where only letters, digits, `-` and \
                 `_` stand, at byte 1"
                    .to_owned()
            )
        );
        assert_eq!(
            said("a..b"),
            Err("the host's name has an empty label, at byte 2".to_owned())
        );
        assert_eq!(
            said("127.1"),
            Err(
                "the host \"127.1\" ends in a number and is no IPv4 address written as four \
                 decimal numbers without leading zeros, at byte 0"
                    .to_owned()
            )
        );
        assert_eq!(
            Authority::read("::1:80").map_err(|error| error.component()),
            Err(Component::Host)
        );
        assert_eq!(
            Authority::read("h:x").map_err(|error| error.component()),
            Err(Component::Port)
        );
    }

    /// Verifies: REQ-FORMAT-279. Technique: exhaustive, every byte in a
    /// label of one. Oracle: specification, the label rule.
    #[test]
    fn a_label_is_letters_digits_hyphens_and_underscores() {
        for byte in 0..=u8::MAX {
            let expected = byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_';
            assert_eq!(is_name_label(&[byte]), expected, "{byte:#04x}");
        }
        assert!(is_name_label(b"_dmarc"));
        assert!(!is_name_label(b""));
        assert!(!is_name_label(b"a.b"));
    }
}
