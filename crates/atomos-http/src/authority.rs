// SPDX-License-Identifier: Apache-2.0

//! Whom a request asks: its target's form (RFC 9112 section 3.2) and the
//! one canonical authority a server and a proxy judge it by -- the
//! target's where it names one, `Host`'s otherwise (section 3.2.2), read
//! once, its name in lower case, a trailing dot and the scheme's own port
//! dropped -- but a tunnel's, whose port is kept as written. Routing, a
//! certificate's name, a cache's key and a forwarded request all take this
//! one value, so that none of them sees another request than the others
//! (the study httpcore, section 8: one canonical request).

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

/// The scheme a connection speaks: `http` over TCP, `https` over TLS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scheme {
    /// `http`, its port 80.
    Http,
    /// `https`, its port 443.
    Https,
}

impl Scheme {
    /// The scheme's name as a URI writes it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }

    /// The port the scheme names when an authority names none (RFC 9110
    /// sections 4.2.1 and 4.2.2).
    #[must_use]
    pub fn port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
        }
    }
}

/// Why a request names no authority a server may take.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Hostless {
    /// No `Host` field: every request of HTTP/1.1 carries one (RFC 9112
    /// section 3.2).
    #[error(
        "the request has no Host field, which every request of HTTP/1.1 carries (RFC 9112 section 3.2)"
    )]
    Missing,
    /// More than one `Host` field.
    #[error("the request has more than one Host field (RFC 9112 section 3.2)")]
    Repeated,
    /// An authority with user information, `user@host`: deprecated by RFC
    /// 9110 section 4.2.4 and how a reader is shown one host while another
    /// is asked.
    #[error("the authority holds user information, which RFC 9110 section 4.2.4 refuses")]
    Userinfo,
    /// An authority that is no `host [ ":" port ]`: an empty host or label,
    /// a byte a host's name does not hold, an IPv4 address not written as
    /// four decimal numbers, an IP literal that is no IPv6 address, or a
    /// port that is no number up to 65535.
    #[error("the authority is no host and port (RFC 3986 section 3.2)")]
    Malformed,
    /// A request target that is none of the four forms, or one its method
    /// does not take: the authority form for `CONNECT` alone, the asterisk
    /// for `OPTIONS` alone, a scheme other than `http` and `https`, a
    /// fragment.
    #[error("the request target is not of a form its method takes (RFC 9112 section 3.2)")]
    Form,
}

/// An authority as a server and a proxy judge it: its host in lower case,
/// without a trailing dot, an IPv6 literal in its brackets as RFC 5952
/// writes it, and its port where it is not the scheme's own.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Authority {
    host: String,
    port: Option<u16>,
}

impl Authority {
    /// The authority `bytes` writes, `host [ ":" port ]` (RFC 3986 section
    /// 3.2), made canonical for `scheme`.
    ///
    /// # Errors
    ///
    /// [`Hostless::Userinfo`] for user information, [`Hostless::Malformed`]
    /// for anything else that is no host and port.
    pub fn read(bytes: &[u8], scheme: Scheme) -> Result<Self, Hostless> {
        let written = Self::written(bytes)?;
        Ok(Self {
            port: written.port.filter(|&port| port != scheme.port()),
            ..written
        })
    }

    /// The authority `bytes` writes, its host made canonical and its port
    /// kept as written: a tunnel's target, which no scheme's port is
    /// implied in (RFC 9110 section 9.3.6).
    fn written(bytes: &[u8]) -> Result<Self, Hostless> {
        if bytes.contains(&b'@') {
            return Err(Hostless::Userinfo);
        }
        let (host, port) = if let Some(literal) = bytes.strip_prefix(b"[") {
            let close = literal
                .iter()
                .position(|&byte| byte == b']')
                .ok_or(Hostless::Malformed)?;
            let address = std::str::from_utf8(&literal[..close])
                .ok()
                .and_then(|text| text.parse::<Ipv6Addr>().ok())
                .ok_or(Hostless::Malformed)?;
            let port = match &literal[close + 1..] {
                [] => None,
                [b':', digits @ ..] => Some(digits),
                _ => return Err(Hostless::Malformed),
            };
            (format!("[{address}]"), port)
        } else {
            let (name, port) = match bytes.iter().rposition(|&byte| byte == b':') {
                Some(colon) => (&bytes[..colon], Some(&bytes[colon + 1..])),
                None => (bytes, None),
            };
            (named(name)?, port)
        };
        let port = match port {
            None | Some([]) => None,
            Some(digits) => Some(number(digits)?),
        };
        Ok(Self { host, port })
    }

    /// The host: a name in lower case without its trailing dot, an IPv4
    /// address, or an IPv6 literal in its brackets.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The port, where it is not the scheme's own -- and a `CONNECT`
    /// target's always, which names its port whatever the connection's
    /// scheme ([`Target::Authority`]).
    #[must_use]
    pub fn port(&self) -> Option<u16> {
        self.port
    }
}

impl fmt::Display for Authority {
    /// The authority as `Host` writes it.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.port {
            Some(port) => write!(formatter, "{}:{port}", self.host),
            None => formatter.write_str(&self.host),
        }
    }
}

/// The registered name or IPv4 address `name` writes (RFC 3986 section
/// 3.2.2), in lower case, its one trailing dot dropped: a name of labels
/// of letters, digits, `-` and `_` -- no percent-encoding, no other
/// character RFC 3986 lets a name hold and no resolver looks up, no empty
/// label -- and an address only as four decimal numbers without leading
/// zeros. What a resolver reads as an address written otherwise (`127.1`,
/// `2130706433`, `0x7f.0.0.1`, `0177.0.0.1`) is refused, so that a list of
/// hosts judged by this value cannot be passed by another spelling of one.
fn named(name: &[u8]) -> Result<String, Hostless> {
    let name = name.strip_suffix(b".").unwrap_or(name);
    let labelled = name.split(|&byte| byte == b'.').all(|label| {
        !label.is_empty()
            && label
                .iter()
                .all(|&byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    });
    if !labelled {
        return Err(Hostless::Malformed);
    }
    // Every byte is ASCII now.
    let name = String::from_utf8_lossy(name).to_ascii_lowercase();
    // A name whose last label is a number, decimal or hexadecimal, is an
    // address to a resolver (the URL Standard's "ends in a number").
    let last = name.rsplit('.').next().unwrap_or_default();
    let numeric = last.bytes().all(|byte| byte.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .is_some_and(|digits| digits.bytes().all(|byte| byte.is_ascii_hexdigit()));
    if numeric
        && !name
            .parse::<Ipv4Addr>()
            .is_ok_and(|address| address.to_string() == name)
    {
        return Err(Hostless::Malformed);
    }
    Ok(name)
}

/// The port `digits` writes, up to 65535.
fn number(digits: &[u8]) -> Result<u16, Hostless> {
    if digits.len() > 5 || !digits.iter().all(u8::is_ascii_digit) {
        return Err(Hostless::Malformed);
    }
    std::str::from_utf8(digits)
        .ok()
        .and_then(|text| text.parse().ok())
        .ok_or(Hostless::Malformed)
}

/// A request target's form (RFC 9112 section 3.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// `/path?query`: the origin form, the authority `Host`'s.
    Origin,
    /// `scheme://authority/path?query`: the absolute form, a request to a
    /// proxy; its authority wins over `Host` (section 3.2.2).
    Absolute {
        /// Its scheme.
        scheme: Scheme,
        /// Its authority.
        authority: Authority,
        /// Where its path begins in the target, so that its origin form is
        /// `&target[path..]` (`/` where it has none).
        path: usize,
    },
    /// `host:port`: the authority form, `CONNECT`'s alone, its port kept
    /// as written: a tunnel's target has no scheme, so no port of the
    /// connection's scheme is implied in it (RFC 9110 section 9.3.6).
    Authority(Authority),
    /// `*`: the asterisk form, `OPTIONS`'s alone, the server as a whole.
    Asterisk,
}

impl Target {
    /// The form `target` takes asked by `method`: whatever the
    /// connection's scheme, which an absolute form names for itself and a
    /// tunnel's target has none of.
    ///
    /// # Errors
    ///
    /// [`Hostless::Form`] for a target of none of the forms, or of one
    /// its method does not take; [`Hostless`]'s others for an authority
    /// the target names that does not read.
    pub fn read(method: &str, target: &str) -> Result<Self, Hostless> {
        if target.contains('#') {
            return Err(Hostless::Form);
        }
        if method == "CONNECT" {
            // host:port, the port required (RFC 9110 section 9.3.6).
            // The port's colon is after an IPv6 literal's bracket, never
            // one of the literal's own.
            let colon = target.rfind(':').ok_or(Hostless::Form)?;
            if target.starts_with('/')
                || colon + 1 == target.len()
                || target.rfind(']').is_some_and(|close| close > colon)
            {
                return Err(Hostless::Form);
            }
            return Authority::written(target.as_bytes()).map(Self::Authority);
        }
        if target == "*" {
            return if method == "OPTIONS" {
                Ok(Self::Asterisk)
            } else {
                Err(Hostless::Form)
            };
        }
        if target.starts_with('/') {
            return Ok(Self::Origin);
        }
        let (scheme, rest) = target.split_once("://").ok_or(Hostless::Form)?;
        let scheme = if scheme.eq_ignore_ascii_case("http") {
            Scheme::Http
        } else if scheme.eq_ignore_ascii_case("https") {
            Scheme::Https
        } else {
            return Err(Hostless::Form);
        };
        let end = rest.find(['/', '?']).unwrap_or(rest.len());
        let authority = Authority::read(&rest.as_bytes()[..end], scheme)?;
        Ok(Self::Absolute {
            scheme,
            authority,
            path: target.len() - rest.len() + end,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Authority, Hostless, Scheme, Target};

    fn read(text: &str) -> Result<Authority, Hostless> {
        Authority::read(text.as_bytes(), Scheme::Https)
    }

    /// Verifies: REQ-HTTP-15. Technique: partition. Oracle: specification.
    #[test]
    fn an_authority_is_made_canonical_once() {
        // Equivalence classes of RFC 3986 section 6.2.2 and RFC 9110
        // section 4.2.3: case, a trailing dot, the scheme's own port, an
        // empty port, an IPv6 literal written two ways.
        for (written, canonical) in [
            ("Example.TEST", "example.test"),
            ("example.test.", "example.test"),
            ("example.test:443", "example.test"),
            ("example.test:", "example.test"),
            ("example.test:8443", "example.test:8443"),
            ("192.0.2.1:80", "192.0.2.1:80"),
            ("[2001:DB8:0:0::1]", "[2001:db8::1]"),
            ("[2001:db8::1]:443", "[2001:db8::1]"),
            ("[::1]:8080", "[::1]:8080"),
            ("A_b-1.Test", "a_b-1.test"),
            ("10.0.0.255", "10.0.0.255"),
            ("1.test", "1.test"),
            ("0xg.test", "0xg.test"),
        ] {
            let authority = read(written).expect(written);
            assert_eq!(authority.to_string(), canonical, "{written}");
        }
        let plain = Authority::read(b"example.test:80", Scheme::Http).expect("an authority");
        assert_eq!((plain.host(), plain.port()), ("example.test", None));
        let other = read("example.test:80").expect("an authority");
        assert_eq!(other.port(), Some(80));
        assert_eq!(Scheme::Https.word(), "https");
        assert_eq!(Scheme::Http.word(), "http");
    }

    /// Verifies: REQ-HTTP-15. Technique: syntax, partition, boundary. Oracle: specification.
    #[test]
    fn an_authority_that_is_no_host_and_port_is_refused() {
        for (written, why) in [
            ("user@example.test", Hostless::Userinfo),
            ("example.test@evil.test", Hostless::Userinfo),
            ("", Hostless::Malformed),
            (".", Hostless::Malformed),
            (":443", Hostless::Malformed),
            ("exa mple.test", Hostless::Malformed),
            ("exa/mple.test", Hostless::Malformed),
            ("example.test:65536", Hostless::Malformed),
            ("example.test:123456", Hostless::Malformed),
            ("example.test:44x", Hostless::Malformed),
            ("a%2Db.test", Hostless::Malformed),
            ("a%2.test", Hostless::Malformed),
            ("a!b.test", Hostless::Malformed),
            ("a..test", Hostless::Malformed),
            ("example.test..", Hostless::Malformed),
            ("127.1", Hostless::Malformed),
            ("2130706433", Hostless::Malformed),
            ("0x7f.0.0.1", Hostless::Malformed),
            ("0177.0.0.1", Hostless::Malformed),
            ("127.0.0.0x1", Hostless::Malformed),
            ("1.2.3.4.5", Hostless::Malformed),
            ("256.0.0.1", Hostless::Malformed),
            ("a.0x", Hostless::Malformed),
            ("[2001:db8::1", Hostless::Malformed),
            ("[not-an-address]", Hostless::Malformed),
            ("[::1]x", Hostless::Malformed),
            ("[v1.fe80::a+en1]", Hostless::Malformed),
        ] {
            assert_eq!(read(written), Err(why), "{written:?}");
        }
    }

    /// Verifies: REQ-HTTP-5, REQ-HTTP-15. Technique: partition. Oracle: specification.
    #[test]
    fn every_form_is_read_by_the_methods_that_take_it() {
        // Partition of RFC 9112 section 3.2's four forms and the methods
        // each belongs to.
        assert_eq!(Target::read("GET", "/a?b"), Ok(Target::Origin));
        assert_eq!(Target::read("OPTIONS", "*"), Ok(Target::Asterisk));
        assert_eq!(Target::read("GET", "*"), Err(Hostless::Form));
        // A tunnel's target keeps its port, a scheme's own too: a proxy
        // opens the tunnel to the port asked, never to one its listener's
        // scheme implies.
        for (target, written, port) in [
            ("Example.TEST:443", "example.test:443", 443),
            ("example.test:80", "example.test:80", 80),
            ("[2001:DB8::1]:80", "[2001:db8::1]:80", 80),
        ] {
            let Ok(Target::Authority(authority)) = Target::read("CONNECT", target) else {
                panic!("{target} is no tunnel's target");
            };
            assert_eq!(
                (authority.to_string(), authority.port()),
                (written.to_owned(), Some(port)),
                "{target}"
            );
        }
        for refused in [
            "example.test",
            "example.test:",
            "/a:443",
            "[2001:db8::1]",
            "[2001:db8::1]:",
        ] {
            assert_eq!(
                Target::read("CONNECT", refused),
                Err(Hostless::Form),
                "{refused}"
            );
        }
        let absolute = Target::read("GET", "HTTP://Example.TEST:80/a?b");
        assert_eq!(
            absolute,
            Ok(Target::Absolute {
                scheme: Scheme::Http,
                authority: Authority::read(b"example.test", Scheme::Http).expect("an authority"),
                path: 22,
            })
        );
        assert_eq!(
            Target::read("GET", "https://example.test?q"),
            Ok(Target::Absolute {
                scheme: Scheme::Https,
                authority: read("example.test").expect("an authority"),
                path: 20,
            })
        );
        for refused in ["ftp://example.test/", "example.test/a", "/a#b", "http:/x"] {
            assert_eq!(
                Target::read("GET", refused),
                Err(Hostless::Form),
                "{refused}"
            );
        }
        assert_eq!(
            Target::read("GET", "http://u@example.test/"),
            Err(Hostless::Userinfo)
        );
    }

    /// Verifies: REQ-HTTP-31. Technique: partition. Oracle: specification.
    #[test]
    fn every_refusal_names_its_rule() {
        for why in [
            Hostless::Missing,
            Hostless::Repeated,
            Hostless::Userinfo,
            Hostless::Malformed,
            Hostless::Form,
        ] {
            let said = why.to_string();
            assert!(said.starts_with("the "), "{said}");
            assert!(said.contains("RFC"), "{said}");
        }
    }
}
