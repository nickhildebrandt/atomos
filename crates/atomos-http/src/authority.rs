// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! Whom a request asks: its target's form (RFC 9112 section 3.2) and the
//! one canonical authority a server and a proxy judge it by -- the
//! target's where it names one, `Host`'s otherwise (section 3.2.2), read
//! once, its name in lower case, a trailing dot and the scheme's own port
//! dropped -- but a tunnel's, whose port is kept as written. Routing, a
//! certificate's name, a cache's key and a forwarded request all take this
//! one value, so that none of them sees another request than the others
//! (the study httpcore, section 8: one canonical request).

use std::fmt;

use atomos_uri::{Component, Fault, Host, Reference};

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

atomos_error::error! {
    /// Why a request names no authority a server may take.
    #[derive(Debug, Clone, PartialEq, Eq)]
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
        /// An authority with an empty host, which RFC 9110 section 4.2.1 has a
        /// recipient refuse.
        #[error("the authority names no host, which RFC 9110 section 4.2.1 refuses")]
        Empty,
        /// An authority that is no `host [ ":" port ]` as atomos-uri's one
        /// reader reads it ([`atomos_uri::Authority`]): a byte a host's name
        /// does not hold, an IPv4 address not written as four decimal numbers,
        /// an IP literal that is no IPv6 address, a port that is no number up
        /// to 65535.
        #[error("the authority is no host and port (RFC 3986 section 3.2)")]
        Malformed(#[source] atomos_uri::Error),
        /// A request target that is none of the four forms, or one its method
        /// does not take: the authority form for `CONNECT` alone, the asterisk
        /// for `OPTIONS` alone, a scheme other than `http` and `https`, a
        /// fragment.
        #[error("the request target is not of a form its method takes (RFC 9112 section 3.2)")]
        Form,
    }
}

/// An authority as a server and a proxy judge it: atomos-uri's one
/// reading of `host [ ":" port ]` ([`atomos_uri::Authority`]) -- its host
/// in lower case, without a trailing dot, an IPv6 literal in its brackets
/// as RFC 5952 writes it -- with HTTP's rules on top: no user information,
/// a host, and its port where it is not the scheme's own.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Authority {
    host: Host,
    port: Option<u16>,
}

impl Authority {
    /// The authority `bytes` writes, `host [ ":" port ]` (RFC 3986 section
    /// 3.2), made canonical for `scheme`.
    ///
    /// # Errors
    ///
    /// [`Hostless::Userinfo`] for user information, [`Hostless::Empty`] for
    /// no host, [`Hostless::Malformed`] with atomos-uri's refusal for
    /// anything else that is no host and port.
    pub fn read(bytes: &[u8], scheme: Scheme) -> Result<Self, Hostless> {
        let written = Self::written(bytes)?;
        Ok(Self {
            port: written.port.filter(|&port| port != scheme.port()),
            ..written
        })
    }

    /// The authority `bytes` writes, its host made canonical and its port
    /// kept as written: a tunnel's target, which no scheme's port is
    /// implied in (RFC 9110 section 9.3.6). A byte outside ASCII, which no
    /// authority holds, is refused where it stands.
    fn written(bytes: &[u8]) -> Result<Self, Hostless> {
        // A byte outside ASCII is refused before anything is read, where it
        // stands, by the fault of the component it stands in; no byte is
        // read in its place.
        if let Some((at, &byte)) = bytes.iter().enumerate().find(|(_, byte)| !byte.is_ascii()) {
            return Err(Hostless::Malformed(outside_ascii(bytes, at, byte)));
        }
        let text: String = bytes.iter().map(|&byte| char::from(byte)).collect();
        let read = atomos_uri::Authority::read(&text).map_err(Hostless::Malformed)?;
        Self::judged(&read)
    }

    /// `read` held to HTTP's rules: no user information, a host.
    fn judged(read: &atomos_uri::Authority) -> Result<Self, Hostless> {
        if read.userinfo().is_some() {
            return Err(Hostless::Userinfo);
        }
        Ok(Self {
            host: read.host().cloned().ok_or(Hostless::Empty)?,
            port: read.port(),
        })
    }

    /// The host: a name in lower case without its trailing dot, an IPv4
    /// address, or an IPv6 address.
    #[must_use]
    pub fn host(&self) -> &Host {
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
            None => write!(formatter, "{}", self.host),
        }
    }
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
    /// tunnel's target has none of. The absolute form is read as a URI
    /// reference and the authority form as an authority by atomos-uri's
    /// one reader ([`atomos_uri::Reference`], [`atomos_uri::Authority`]);
    /// which forms there are and which method takes which is HTTP's.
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
            if target.starts_with('/') {
                return Err(Hostless::Form);
            }
            let authority = Authority::written(target.as_bytes())?;
            return match authority.port {
                Some(_) => Ok(Self::Authority(authority)),
                None => Err(Hostless::Form),
            };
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
        let reference = Reference::read(target).map_err(|error| match error.component() {
            Component::Userinfo | Component::Host | Component::Port => Hostless::Malformed(error),
            _ => Hostless::Form,
        })?;
        let scheme = match reference.scheme() {
            Some("http") => Scheme::Http,
            Some("https") => Scheme::Https,
            _ => return Err(Hostless::Form),
        };
        let read = reference.authority().ok_or(Hostless::Form)?;
        let judged = Authority::judged(read)?;
        let authority = Authority {
            port: judged.port.filter(|&port| port != scheme.port()),
            ..judged
        };
        // The path and query are kept as written, so they end the target.
        let path = target.len()
            - reference.path().len()
            - reference.query().map_or(0, |query| query.len() + 1);
        Ok(Self::Absolute {
            scheme,
            authority,
            path,
        })
    }
}

/// The refusal of the byte `byte` outside ASCII at `at` in the authority
/// `bytes`, by atomos-uri's fault for its component: the user information
/// before the last `@`, where atomos-uri ends it, which names no byte of
/// it; an IP literal's brackets and what follows its `]`; a name; the port
/// after a name's `:`.
fn outside_ascii(bytes: &[u8], at: usize, byte: u8) -> atomos_uri::Error {
    let userinfo_end = bytes.iter().rposition(|&each| each == b'@');
    let host = userinfo_end.map_or(0, |end| end + 1);
    let rest = bytes.get(host..).unwrap_or_default();
    let place = |of: u8| {
        rest.iter()
            .position(|&each| each == of)
            .map(|place| host + place)
    };
    let fault = if userinfo_end.is_some_and(|end| at < end) {
        Fault::Credential
    } else if rest.first() == Some(&b'[') {
        match place(b']') {
            Some(close) if at == close + 1 => Fault::AfterLiteral(byte),
            Some(close) if at > close => Fault::Byte {
                component: Component::Port,
                byte,
            },
            _ => Fault::Byte {
                component: Component::Host,
                byte,
            },
        }
    } else if place(b':').is_some_and(|colon| at > colon) {
        Fault::Byte {
            component: Component::Port,
            byte,
        }
    } else {
        Fault::LabelByte(byte)
    };
    atomos_uri::Error { fault, offset: at }
}

#[cfg(test)]
mod tests {
    use super::{Authority, Component, Fault, Hostless, Scheme, Target};

    fn read(text: &str) -> Result<Authority, Hostless> {
        Authority::read(text.as_bytes(), Scheme::Https)
    }

    // The reading of a host and a port is atomos-uri's, its tables there
    // (crates/atomos-uri/src/authority.rs); here HTTP's rules on top.
    /// Verifies: REQ-HTTP-15. Technique: partition. Oracle: specification.
    #[test]
    fn an_authority_drops_its_scheme_s_port_alone() {
        for (written, canonical) in [
            ("Example.TEST", "example.test"),
            ("example.test:443", "example.test"),
            ("example.test:", "example.test"),
            ("example.test:8443", "example.test:8443"),
            ("[2001:DB8:0:0::1]:443", "[2001:db8::1]"),
            ("[::1]:8080", "[::1]:8080"),
        ] {
            let authority = read(written).expect(written);
            assert_eq!(authority.to_string(), canonical, "{written}");
        }
        let plain = Authority::read(b"example.test:80", Scheme::Http).expect("an authority");
        assert_eq!(
            (plain.host().to_string(), plain.port()),
            ("example.test".to_owned(), None)
        );
        let other = read("example.test:80").expect("an authority");
        assert_eq!(other.port(), Some(80));
        assert_eq!(Scheme::Https.word(), "https");
        assert_eq!(Scheme::Http.word(), "http");
    }

    /// Verifies: REQ-HTTP-15. Technique: syntax, partition, boundary. Oracle: specification.
    #[test]
    fn an_authority_that_is_no_host_and_port_is_refused_with_its_cause() {
        for (written, why) in [
            ("user@example.test", Hostless::Userinfo),
            ("example.test@evil.test", Hostless::Userinfo),
            ("", Hostless::Empty),
            (":443", Hostless::Empty),
        ] {
            assert_eq!(read(written), Err(why), "{written:?}");
        }
        for (written, fault) in [
            ("exa mple.test", Fault::LabelByte(b' ')),
            ("example.test:65536", Fault::Port("65536".to_owned())),
            ("127.1", Fault::Numeric("127.1".to_owned())),
            ("::1:443", Fault::Unbracketed("::1:443".to_owned())),
            (
                "[v1.fe80::a+en1]",
                Fault::Literal("[v1.fe80::a+en1]".to_owned()),
            ),
            ("a\u{e9}", Fault::LabelByte(0xc3)),
        ] {
            let Err(Hostless::Malformed(error)) = read(written) else {
                panic!("{written:?} reads");
            };
            assert_eq!(error.fault, fault, "{written:?}");
        }
        // A byte outside ASCII is refused before anything is read, where it
        // stands, by its component's fault, and never read as another.
        let port = |byte| Fault::Byte {
            component: Component::Port,
            byte,
        };
        let host = |byte| Fault::Byte {
            component: Component::Host,
            byte,
        };
        for (written, fault, offset) in [
            (&b"a\xffb"[..], Fault::LabelByte(0xff), 1),
            (b"u@h\xc3\xa9", Fault::LabelByte(0xc3), 3),
            (b"[::1]\xff", Fault::AfterLiteral(0xff), 5),
            (b"\xff@h", Fault::Credential, 0),
            (b"u@v\xc3\xa9@h", Fault::Credential, 3),
            (b"h:4\xff", port(0xff), 3),
            (b"[::1]:8\xff", port(0xff), 7),
            (b"[::\xff]", host(0xff), 3),
            (b"[::1\xff", host(0xff), 4),
        ] {
            let Err(Hostless::Malformed(error)) = Authority::read(written, Scheme::Https) else {
                panic!("{written:?} reads");
            };
            assert_eq!((error.fault, error.offset), (fault, offset), "{written:?}");
        }
        let Err(why) = read("h:x") else {
            panic!("a port that is no number reads");
        };
        assert_eq!(
            atomos_error::said(&why),
            "the authority is no host and port (RFC 3986 section 3.2): the port \"x\" is no \
             number from 0 to 65535, at byte 2"
        );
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
        assert_eq!(
            Target::read("CONNECT", "u@example.test:443"),
            Err(Hostless::Userinfo)
        );
        assert!(matches!(
            Target::read("CONNECT", "::1:443"),
            Err(Hostless::Malformed(_))
        ));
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
        for refused in [
            "ftp://example.test/",
            "example.test/a",
            "/a#b",
            "http:/x",
            "http://h/a b",
        ] {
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
        assert_eq!(Target::read("GET", "http:///a"), Err(Hostless::Empty));
        assert!(matches!(
            Target::read("GET", "http://[::1/a"),
            Err(Hostless::Malformed(_))
        ));
    }

    /// Verifies: REQ-HTTP-31. Technique: partition. Oracle: specification.
    #[test]
    fn every_refusal_names_its_rule() {
        let malformed = Target::read("GET", "http://127.1/")
            .err()
            .unwrap_or(Hostless::Missing);
        for why in [
            Hostless::Missing,
            Hostless::Repeated,
            Hostless::Userinfo,
            Hostless::Empty,
            malformed,
            Hostless::Form,
        ] {
            let said = why.to_string();
            assert!(said.starts_with("the "), "{said}");
            assert!(said.contains("RFC"), "{said}");
        }
    }
}
