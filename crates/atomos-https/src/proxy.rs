// SPDX-License-Identifier: Apache-2.0

//! A proxy the machine's operator gives, as the address it is at and the
//! hosts it is not asked for (the owner's decision: atomos uses a proxy it
//! is given and hosts none). Never one an agent finds for itself: an agent
//! is handed its proxies ([`crate::Client::through`], [`Proxies`]) by whoever
//! read them from where the operator says them -- `atomos` on the build
//! machine, from the environment's `http_proxy`, `https_proxy` and
//! `no_proxy`, as apt, curl and cargo take them. `ALL_PROXY` is not read:
//! apt does not read it either, and it names a SOCKS proxy as often as not,
//! which atomos does not speak.
//!
//! Which proxy a request goes through is decided for each request, by the
//! scheme of the address it is made to -- a redirect from `http://` to
//! `https://` goes through the `https` proxy, or through none where only
//! the other is given -- and no name a proxy takes is looked up on the
//! machine: the proxy resolves it, as a network whose machines know their
//! own names alone needs.
//!
//! A plain-HTTP address -- what Debian's archive is asked over -- is asked
//! of the proxy itself, each request in absolute form, `GET
//! http://host[:port]/path HTTP/1.1` (RFC 9112 section 3.2.2), as apt and
//! curl ask one: Squid's default configuration, and apt-cacher-ng's, refuse
//! `CONNECT` to any port but 443, so that a tunnel to port 80 fails where
//! an operator's `http_proxy` works for every other tool. The proxy reads
//! such a request whole, as everything between the machine and the archive
//! can; what is fetched so is checked against the archive's signed index,
//! never trusted for the way it came. An `https` address is a tunnel,
//! `CONNECT host:port` (RFC 9110 section 9.3.6), the request and its TLS
//! end to end inside it, the origin's certificate verified: the proxy sees
//! the host asked for and nothing of what is said.
//!
//! The credentials `user:password@` names are percent-decoded (RFC 3986
//! section 2.1) and sent as `Proxy-Authorization: Basic` (RFC 7617) -- on
//! the `CONNECT`, and on every request a plain-HTTP address is asked with
//! -- and are never said: not by `Display`, `Debug` or any error. They are
//! held in atomos-cryptography's box, once for every clone, and every
//! buffer they are written into for a proxy is one too: wiped when it goes.
//!
//! `no_proxy` is read as curl reads it, its networks as curl reads them
//! from 7.86: entries between commas, white space around each and an empty
//! one passed over; `*` for every host; a name standing for itself and
//! every name under it, with `.` or `*.` before it or not -- `example.com`,
//! `.example.com` and `*.example.com` alike, where Go's `httpproxy` spares
//! the name itself only where it is written bare; an address; either with
//! `:port`, spared on that port alone; an IPv6 address in brackets, with
//! one or not (`[::1]:8080`); and a network in CIDR form (`10.0.0.0/8`,
//! `fd00::/8`). An entry of no such form -- a network with more leading
//! bits than its address has, a bracket not closed, a scheme -- is refused,
//! never taken for a name no host has (CONTRIBUTING.md §6a). Nothing is
//! spared that no entry names: neither `localhost` nor a loopback address
//! goes around the proxy unless it is listed, where Go's spares both always.

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use atomos_http::{Limits, RequestLine, Response};
use atomos_http_agent::{Failure, Forward};
use atomos_ip_address::Prefix;
use atomos_secret::Buffer;
use atomos_uri::{Authority, Component, Fault, Host, Reference};

/// A proxy: where it is, who it takes a request from, and what is not
/// asked through it.
#[derive(Clone)]
pub struct Proxy {
    host: String,
    port: u16,
    /// `user:password`, percent-decoded, in base64 as `Proxy-Authorization:
    /// Basic` sends it: a secret, never said, wiped when the last clone of
    /// the proxy goes.
    credentials: Option<Arc<Buffer>>,
    exempt: Vec<Exempt>,
}

impl PartialEq for Proxy {
    /// The same place, the same hosts spared, and the same credentials,
    /// compared in a time that tells nothing of them.
    fn eq(&self, other: &Self) -> bool {
        let credentials = match (&self.credentials, &other.credentials) {
            (None, None) => true,
            (Some(one), Some(another)) => {
                atomos_cryptography::secret::equal(one.expose_secret(), another.expose_secret())
            }
            (Some(_), None) | (None, Some(_)) => false,
        };
        credentials
            && self.host == other.host
            && self.port == other.port
            && self.exempt == other.exempt
    }
}

impl Eq for Proxy {}

/// The proxies a client is handed ([`crate::Client::through`]): one for
/// plain-HTTP addresses and one for `https` ones, each taken for a request
/// by the scheme of the address it is made to.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Proxies {
    /// For `http://` addresses: `http_proxy`'s.
    pub http: Option<Proxy>,
    /// For `https://` addresses: `https_proxy`'s.
    pub https: Option<Proxy>,
}

impl Proxies {
    /// The proxy a request to `uri` goes through, where it goes through
    /// one: its scheme's, where that takes its host on its port -- the
    /// address's own, or its scheme's where it names none.
    #[must_use]
    pub fn taking(&self, address: &atomos_http_agent::Address) -> Option<&Proxy> {
        let proxy = match address.scheme() {
            "https" => &self.https,
            _ => &self.http,
        };
        proxy
            .as_ref()
            .filter(|proxy| proxy.takes(address.host(), address.port()))
    }
}

/// An entry of `no_proxy`: what it spares.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Exempt {
    /// `*`: every host.
    Every,
    /// A network, `10.0.0.0/8`: every address in it, on every port.
    Network(Prefix),
    /// An address, on `port` alone where one is given.
    Address {
        /// The address.
        address: IpAddr,
        /// The one port it is spared on.
        port: Option<u16>,
    },
    /// A name and every name under it, on `port` alone where one is given.
    Name {
        /// The name, its leading `.` or `*.` taken off.
        name: String,
        /// The one port it is spared on.
        port: Option<u16>,
    },
}

impl Exempt {
    /// What `entry`, one of `no_proxy`'s, trimmed and not empty, spares: a
    /// network, an address, a name, each with a port or not, or every
    /// host.
    ///
    /// # Errors
    ///
    /// [`Unreadable`], naming the entry as it is written, where it reads
    /// as none of these.
    fn of(entry: &str) -> Result<Self, Unreadable> {
        let lowered = entry.to_ascii_lowercase();
        let written = || entry.to_owned();
        if lowered == "*" {
            return Ok(Self::Every);
        }
        if lowered.contains("://") {
            return Err(Unreadable::Scheme { entry: written() });
        }
        if let Some((address, prefix)) = lowered.split_once('/') {
            return network(address, prefix)
                .ok_or_else(|| Unreadable::Network { entry: written() });
        }
        // An IPv6 address alone, which no_proxy's form takes without its
        // brackets; any other entry is an authority, read by atomos-uri's
        // one reader, a name with `.` or `*.` before it or not.
        if let Ok(address) = lowered.parse() {
            return Ok(Self::Address {
                address,
                port: None,
            });
        }
        let authority = lowered
            .strip_prefix("*.")
            .or_else(|| lowered.strip_prefix('.'))
            .unwrap_or(&lowered);
        let read = Authority::read(authority).map_err(|error| match error.component() {
            Component::Port => Unreadable::Port { entry: written() },
            _ if authority.starts_with('[') => Unreadable::Bracketed { entry: written() },
            _ => Unreadable::Name { entry: written() },
        })?;
        let port = match read.port() {
            Some(0) => return Err(Unreadable::Port { entry: written() }),
            port => port,
        };
        match (read.userinfo(), read.host()) {
            (None, Some(Host::Name(name))) => Ok(Self::Name {
                name: name.to_string(),
                port,
            }),
            (None, Some(Host::V4(address))) => Ok(Self::Address {
                address: IpAddr::V4(*address),
                port,
            }),
            (None, Some(Host::V6(address))) => Ok(Self::Address {
                address: IpAddr::V6(*address),
                port,
            }),
            _ => Err(Unreadable::Name { entry: written() }),
        }
    }

    /// Whether it spares `host` -- `address`, where the host is one -- on
    /// `port`.
    fn spares(&self, host: &str, address: Option<IpAddr>, port: u16) -> bool {
        match self {
            Self::Every => true,
            Self::Network(network) => address.is_some_and(|address| network.contains(address)),
            Self::Address {
                address: exempt,
                port: only,
            } => address == Some(*exempt) && only.is_none_or(|only| only == port),
            Self::Name { name, port: only } => {
                only.is_none_or(|only| only == port)
                    && (host == name
                        || host
                            .strip_suffix(name.as_str())
                            .is_some_and(|above| above.ends_with('.')))
            }
        }
    }
}

/// The number `text` writes in decimal digits and nothing else; none for
/// any other text -- a sign included, which Rust's own reading takes.
fn decimal(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// The network `address/prefix` names in CIDR form: an address, and no
/// more leading bits than it has.
fn network(address: &str, prefix: &str) -> Option<Exempt> {
    let address: IpAddr = address.parse().ok()?;
    let prefix = decimal(prefix).and_then(|prefix| u8::try_from(prefix).ok())?;
    Prefix::new(address, prefix).ok().map(Exempt::Network)
}

atomos_error::error! {
    /// Why a proxy's address does not read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Malformed {
        /// Not `http://host:port`: empty, white space or a control character
        /// in it, no host, empty credentials, or a path after `http:` without
        /// an authority.
        #[error("not `http://[user:password@]host[:port]`")]
        Form,
        /// Its authority does not read by atomos-uri's one reader of an
        /// address: a host, a port or credentials outside RFC 3986's grammar.
        #[error("not `http://[user:password@]host[:port]`")]
        Address(#[source] atomos_uri::Error),
        /// A scheme other than `http`: a proxy asked over TLS is one atomos
        /// does not speak.
        #[error("a proxy is asked over plain HTTP, `http://`; another scheme is not spoken")]
        Scheme,
        /// Port 0, which no proxy listens on.
        #[error("a port that is not a number from 1 to 65535")]
        Port,
    }
}

atomos_error::error! {
    /// An entry of `no_proxy` that reads as none of its forms, named as it is
    /// written: never taken for a name, which no host would have and which
    /// would send the host the operator meant to spare through the proxy.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unreadable {
        /// `scheme://`: an entry names a host, never an address of a scheme.
        #[error("`{entry}` names a scheme, and an entry is a host, an address or a network alone")]
        Scheme {
            /// The entry.
            entry: String,
        },
        /// A `/` after something that is no network in CIDR form.
        #[error(
            "`{entry}` is no network in CIDR form: an address, `/`, and no more leading bits than the address has"
        )]
        Network {
            /// The entry.
            entry: String,
        },
        /// A `[` that opens no IPv6 address, or one followed by more than
        /// `:port`.
        #[error("`{entry}` is no IPv6 address in brackets, with `:port` after it or not")]
        Bracketed {
            /// The entry.
            entry: String,
        },
        /// A `:port` that is no port.
        #[error("`{entry}` names a port that is not a number from 1 to 65535")]
        Port {
            /// The entry.
            entry: String,
        },
        /// Something that is no host's name.
        #[error(
            "`{entry}` is no host name: labels of letters, digits, `-` and `_` between dots, with `.` or `*.` before them or not"
        )]
        Name {
            /// The entry.
            entry: String,
        },
    }
}

/// The refusal of the proxy `text`, atomos-uri's `error` its cause. A text
/// that names credentials -- an `@` in it -- may have its password read as
/// a port or a host where the password holds a `/`, `?`, `#` or `@`
/// unescaped: then the refusal names no text and no byte of it (the
/// coordinator's ruling of 2026-12-28 00:32), but for faults that hold
/// none.
fn refused(text: &str, error: atomos_uri::Error) -> Malformed {
    if !matches!(
        error.component(),
        Component::Userinfo | Component::Host | Component::Port
    ) {
        Malformed::Form
    } else if !text.contains('@')
        || matches!(
            error.fault,
            Fault::Credential | Fault::Escape(_) | Fault::Unclosed | Fault::EmptyLabel
        )
    {
        Malformed::Address(error)
    } else if matches!(error.fault, Fault::Port(_)) {
        Malformed::Port
    } else {
        Malformed::Form
    }
}

/// `text` percent-decoded by atomos's one decoder (RFC 3986 section 2.1,
/// decision 0366), in secret memory: made as long as the text at once, so
/// that nothing is copied as it is written.
///
/// # Errors
///
/// [`Malformed::Form`] where a `%` is not followed by two hexadecimal
/// digits, which a user information atomos-uri has read holds none of.
fn decoded(text: &str) -> Result<Buffer, Malformed> {
    let mut bytes = Buffer::with_capacity(text.len());
    atomos_uri::percent::read_each(text.as_bytes(), |byte| bytes.push(byte))
        .map_err(|_| Malformed::Form)?;
    Ok(bytes)
}

/// The parts of `parts` one after the other, in secret memory: made as
/// long as they are at once, so that nothing is copied.
fn joined(parts: &[&[u8]]) -> Buffer {
    let mut bytes = Buffer::with_capacity(parts.iter().map(|part| part.len()).sum());
    for part in parts {
        bytes.extend_from_slice(part);
    }
    bytes
}

/// The name a `Proxy-Authorization` line begins with, and what ends it.
const AUTHORISATION: &[u8] = b"Proxy-Authorization: Basic ";
const LINE_END: &[u8] = b"\r\n";

impl Proxy {
    /// What a proxy's answer may hold before its tunnel or the origin's
    /// answer: the reader's own limits, the head within 16 KiB.
    pub const ANSWER: Limits = Limits {
        head: 16 << 10,
        ..Limits::STANDARD
    };

    /// The proxy a variable such as `https_proxy` names: `http://host:port`,
    /// `host:port` -- curl's and apt's form without a scheme -- and either
    /// with `user:password@` before the host, percent-encoded where it
    /// holds a reserved character (`p%40ss` for `p@ss`). The port is 80
    /// where none is given, HTTP's own, as apt and Go take it -- curl takes
    /// 1080, SOCKS's, which atomos does not speak.
    ///
    /// # Errors
    ///
    /// [`Malformed`]: no host, a scheme other than `http`, a port that is
    /// no port, a `%` in the credentials without two hexadecimal digits
    /// after it, white space or a control character anywhere.
    pub fn read(text: &str) -> Result<Self, Malformed> {
        let text = text.trim();
        if text.is_empty()
            || text
                .chars()
                .any(|character| character.is_whitespace() || character.is_control())
        {
            return Err(Malformed::Form);
        }
        // `http://host:port` reads as a URI with an authority; curl's and
        // apt's `host:port`, which names no scheme, as an authority alone --
        // never as a reference, whose path would hold a copy of a password
        // written wrongly. The credentials are handed back apart from
        // either, the part of `text` they are, copied by no reader.
        let (authority, credentials) = if text.contains("://") {
            let (reference, credentials) =
                Reference::read_apart(text).map_err(|error| refused(text, error))?;
            if reference.scheme().is_some_and(|scheme| scheme != "http") {
                return Err(Malformed::Scheme);
            }
            (reference.authority().cloned(), credentials)
        } else {
            let (authority, credentials) =
                Authority::read_apart(text).map_err(|error| refused(text, error))?;
            (Some(authority), credentials)
        };
        let authority = authority.ok_or(Malformed::Form)?;
        let host = authority.host().ok_or(Malformed::Form)?;
        let port = match authority.port() {
            Some(0) => return Err(Malformed::Port),
            port => port.unwrap_or(80),
        };
        let credentials = match credentials {
            Some("") => return Err(Malformed::Form),
            Some(credentials) => {
                let decoded = decoded(credentials)?;
                let encoded = atomos_cryptography::base64::encode(decoded.expose_secret());
                // Copied into secret memory, and the text's buffer wiped.
                let encoded = Buffer::from(encoded.into_bytes());
                Some(Arc::new(encoded))
            }
            None => None,
        };
        Ok(Self {
            host: host.to_string(),
            port,
            credentials,
            exempt: Vec::new(),
        })
    }

    /// The same, not asked for the hosts `list` names -- `no_proxy`'s form,
    /// entries between commas, an empty one passed over: a name standing
    /// for itself and every name under it (`example.com`, `.example.com`,
    /// `*.example.com`), an address, either with a port after it that it
    /// is spared on alone (`example.com:8080`, `10.0.0.1:3142`,
    /// `[::1]:8080`), a network in CIDR form standing for every address in
    /// it (`10.0.0.0/8`, `fd00::/8`), `*` for every host.
    ///
    /// # Errors
    ///
    /// [`Unreadable`]: the first entry that reads as none of these.
    pub fn sparing(self, list: &str) -> Result<Self, Unreadable> {
        let exempt = list
            .split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .map(Exempt::of)
            .collect::<Result<_, _>>()?;
        Ok(Self { exempt, ..self })
    }

    /// Whether `host` on `port` -- the address's own, or its scheme's where
    /// it names none -- is asked through it: not where an exempt entry
    /// names it, a name above it or a network it is in, on that port or on
    /// any.
    #[must_use]
    pub fn takes(&self, host: &str, port: u16) -> bool {
        let host = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        let address = host.parse::<IpAddr>().ok();
        !self
            .exempt
            .iter()
            .any(|exempt| exempt.spares(&host, address, port))
    }

    /// Its host and port, as a connection is made to it.
    pub(crate) fn address(&self) -> (&str, u16) {
        (&self.host, self.port)
    }

    /// `before`, the proxy's credentials in their `Proxy-Authorization`
    /// line where it has any, and `after`, in a box that wipes them.
    fn written(&self, before: &[&[u8]], after: &[u8]) -> Buffer {
        let mut parts = before.to_vec();
        if let Some(credentials) = &self.credentials {
            parts.extend([AUTHORISATION, credentials.expose_secret(), LINE_END]);
        }
        parts.push(after);
        joined(&parts)
    }

    /// `head`, a request's head as the client's machine wrote it -- a
    /// `CONNECT` -- with the proxy's credentials in their
    /// `Proxy-Authorization` line before its end, where it has any.
    pub(crate) fn credited(&self, head: &[u8]) -> Buffer {
        self.written(&[head.strip_suffix(LINE_END).unwrap_or(head)], LINE_END)
    }

    /// `request`, the start of one as the client's machine writes it -- its request line
    /// whole, in origin form, `GET /path?query HTTP/1.1` -- as it is sent
    /// to the proxy for `origin`, `http://host[:port]`: the line in
    /// absolute form, `GET http://host[:port]/path?query HTTP/1.1` (RFC
    /// 9112 section 3.2.2), and the proxy's credentials after it.
    ///
    /// GET and HEAD alone are forwarded. The line is rewritten where a
    /// request begins, and a request with a body -- above all one that
    /// says `Expect: 100-continue`, which awaits the proxy's answer before
    /// its body -- leaves no sure mark of where the next begins; atomos
    /// asks nothing else through a proxy.
    ///
    /// # Errors
    ///
    /// [`Unforwarded`]: a method other than GET or HEAD, or a start that
    /// is no request line.
    pub fn forwarded(&self, request: &[u8], origin: &str) -> Result<Buffer, Unforwarded> {
        // The request is atomos's own, as long as its address is: bounded
        // by nothing but itself, where a peer's head is.
        let own = Limits {
            line: request.len(),
            head: request.len(),
            ..Limits::STANDARD
        };
        let lineless = || Unforwarded::Lineless {
            proxy: self.to_string(),
        };
        let Ok(Some(whole)) = RequestLine::read(request, &own) else {
            return Err(lineless());
        };
        let line = whole.head;
        if !line.target().starts_with('/') {
            return Err(lineless());
        }
        if !matches!(line.method(), "GET" | "HEAD") {
            return Err(Unforwarded::Method {
                proxy: self.to_string(),
                method: line.method().to_owned(),
            });
        }
        let target = format!("{origin}{}", line.target());
        let line = line.targeting(&target).map_err(|_| lineless())?;
        Ok(self.written(&[&line.written()], &request[whole.length..]))
    }

    /// What this proxy answered a `CONNECT` with, its head read whole:
    /// whether the tunnel is open -- a `2xx` that frames no content -- or
    /// why not.
    ///
    /// # Errors
    ///
    /// [`Untunnelled`]: a status that is not `2xx`, or a `2xx` that frames
    /// content ([`Untunnelled::Framed`]).
    pub fn opened(&self, answer: &Response) -> Result<(), Untunnelled> {
        let proxy = self.to_string();
        let line = answer.line().to_string();
        match answer.status() {
            200..=299
                if ["Content-Length", "Transfer-Encoding"]
                    .iter()
                    .any(|name| answer.fields().get(name).is_some()) =>
            {
                Err(Untunnelled::Framed { proxy, line })
            }
            200..=299 => Ok(()),
            407 => Err(Untunnelled::Unauthorised { proxy, line }),
            status => Err(Untunnelled::Refused {
                proxy,
                status,
                line,
            }),
        }
    }
}

impl Forward for Proxy {
    fn forwarded(&self, head: &[u8], origin: &str) -> Result<Buffer, Failure> {
        Self::forwarded(self, head, origin).map_err(|refused| {
            Failure::Proxy(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                refused,
            ))
        })
    }

    fn unheard(&self, why: atomos_http::Error) -> Failure {
        Failure::Proxy(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            Unforwarded::Statusless {
                proxy: self.to_string(),
                why,
            },
        ))
    }

    fn unauthorised(&self, line: String) -> Failure {
        Failure::Proxy(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            Unforwarded::Unauthorised {
                proxy: self.to_string(),
                line,
            },
        ))
    }
}

impl fmt::Display for Proxy {
    /// Where it is, never who it takes a request from.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "http://{}:{}", self.host, self.port)
    }
}

impl fmt::Debug for Proxy {
    /// As it is said: the credentials left out.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Proxy")
            .field("at", &format_args!("{self}"))
            .field("exempt", &self.exempt)
            .finish_non_exhaustive()
    }
}

atomos_error::error! {
    /// Why a request was not sent to a forward proxy, or its answer not taken:
    /// never its target, which may hold what is not the log's, and never the
    /// proxy's credentials.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unforwarded {
        /// A method other than GET or HEAD.
        #[error(
            "a plain-HTTP address is asked through the proxy {proxy} with GET or HEAD alone, and this request is {method}"
        )]
        Method {
            /// The proxy.
            proxy: String,
            /// The method.
            method: String,
        },
        /// Its start is no request line, `METHOD /target HTTP/1.1`.
        #[error(
            "the request to forward through the proxy {proxy} does not begin with a request line, `METHOD /target HTTP/1.1`"
        )]
        Lineless {
            /// The proxy.
            proxy: String,
        },
        /// The proxy answered `407`: it asks for credentials, or refused those
        /// it was given.
        #[error(
            "the proxy {proxy} asks for credentials, or refused those it was given: {line}; they are written into its address, `http://user:password@host:port`"
        )]
        Unauthorised {
            /// The proxy.
            proxy: String,
            /// Its status line.
            line: String,
        },
        /// An answer whose status line is none of HTTP/1.1's.
        ///
        /// Said in the message rather than as a source: the answer reaches its
        /// caller as a connection's failure, whose error says no source after
        /// its own.
        #[error("the proxy {proxy} answered no HTTP head: {why}")]
        Statusless {
            /// The proxy.
            proxy: String,
            /// Why its status line does not read.
            why: atomos_http::Error,
        },
    }
}

atomos_error::error! {
    /// Why a proxy opened no tunnel, said with the proxy -- never its
    /// credentials -- and, where it answered, its status line, escaped as a
    /// person reads it.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Untunnelled {
        /// `407`: it asks for credentials, or refused those it was given.
        #[error(
            "the proxy {proxy} asks for credentials, or refused those it was given: {line}; they are written into its address, `http://user:password@host:port`"
        )]
        Unauthorised {
            /// The proxy.
            proxy: String,
            /// Its status line.
            line: String,
        },
        /// Any other status that is not `2xx`.
        #[error("the proxy {proxy} refused the tunnel: {line}")]
        Refused {
            /// The proxy.
            proxy: String,
            /// The status.
            status: u16,
            /// Its status line.
            line: String,
        },
        /// An answer that is no head of HTTP/1.1's, or one past its limits.
        ///
        /// Said in the message rather than as a source: the answer reaches its
        /// caller as a connection's failure, whose error says no source after
        /// its own.
        #[error("the proxy {proxy} answered no HTTP head: {why}")]
        Statusless {
            /// The proxy.
            proxy: String,
            /// Why what it sent does not read.
            why: atomos_http::Error,
        },
        /// A `2xx` that frames content -- `Content-Length` or
        /// `Transfer-Encoding` -- which an answer that opens a tunnel has none
        /// of (RFC 9110 section 9.3.6): the bytes after its head would be read
        /// as the tunnel's, or the tunnel's as its content.
        #[error("the proxy {proxy} answered its tunnel with content: {line}")]
        Framed {
            /// The proxy.
            proxy: String,
            /// Its status line.
            line: String,
        },
        /// An answer whose head reads but which is no HTTP/1.1 answer the
        /// client's machine takes: two framings, a switch, too many interim
        /// answers.
        #[error("the proxy {proxy} answered no HTTP/1.1: {why}")]
        Unanswered {
            /// The proxy.
            proxy: String,
            /// Why the machine refused it.
            why: atomos_http::client::Failed,
        },
        /// The connection closed before the tunnel opened.
        #[error("the proxy {proxy} closed the connection before its tunnel")]
        Closed {
            /// The proxy.
            proxy: String,
        },
        /// Its name found no address, or no address took a connection: the
        /// proxy named, so that a mistyped `http_proxy` does not read as the
        /// origin's failure.
        #[error("the proxy {proxy} cannot be reached: {why}")]
        Unreached {
            /// The proxy.
            proxy: String,
            /// Why, as the lookup or the connection said.
            why: String,
        },
    }
}

impl Untunnelled {
    /// Whether the proxy would say the same to a tunnel asked for again: a
    /// refusal of its own -- a status of `4xx`,
    /// an answer that is no HTTP -- and not a status of `5xx`, the proxy
    /// failing to reach the target, or a connection it closed.
    #[must_use]
    pub fn lasting(&self) -> bool {
        match self {
            Self::Unauthorised { .. }
            | Self::Statusless { .. }
            | Self::Unanswered { .. }
            | Self::Framed { .. } => true,
            Self::Refused { status, .. } => (400..=499).contains(status),
            Self::Closed { .. } | Self::Unreached { .. } => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_http::{Head as _, Response};
    use atomos_uri::{Component, Fault};
    use proptest::prelude::*;

    use super::{Malformed, Proxies, Proxy, Unforwarded, Unreadable, Untunnelled};

    /// The answer `head` holds, as the one reader of heads reads it.
    fn answer(head: &[u8]) -> Response {
        Response::read(head, &Proxy::ANSWER)
            .expect("it reads")
            .expect("it is whole")
            .head
    }

    /// What `proxy` sends to open a tunnel to `target`, as text: the
    /// client's machine's `CONNECT`, credited.
    fn connecting(proxy: &Proxy, target: &str) -> String {
        let head = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
        String::from_utf8(proxy.credited(head.as_bytes()).expose_secret().to_vec()).expect("text")
    }

    #[test]
    fn a_proxy_reads_as_the_environment_writes_one() {
        let proxy = Proxy::read("http://proxy.example:3128/").expect("reads");
        assert_eq!(proxy.address(), ("proxy.example", 3128));
        assert_eq!(proxy.to_string(), "http://proxy.example:3128");
        assert_eq!(
            Proxy::read("proxy.example:8080").expect("reads").address(),
            ("proxy.example", 8080)
        );
        // No port: HTTP's own, as apt and Go take it.
        assert_eq!(
            Proxy::read("HTTP://proxy").expect("reads").address(),
            ("proxy", 80)
        );
        assert_eq!(
            Proxy::read("http://[::1]:3128").expect("reads").address(),
            ("[::1]", 3128)
        );
        assert_eq!(
            Proxy::read("http://[::1]").expect("reads").address(),
            ("[::1]", 80)
        );
        let with = Proxy::read("http://alice:s3cret@proxy:3128").expect("reads");
        assert_eq!(with.address(), ("proxy", 3128));
        // The credentials go to the proxy, and nowhere a person reads.
        assert!(
            connecting(&with, "deb.debian.org:443")
                .contains("Proxy-Authorization: Basic YWxpY2U6czNjcmV0\r\n")
        );
        assert!(!with.to_string().contains("s3cret") && !format!("{with:?}").contains("s3cret"));
        assert_eq!(
            connecting(
                &Proxy::read("proxy:1").expect("reads"),
                "deb.debian.org:443"
            ),
            "CONNECT deb.debian.org:443 HTTP/1.1\r\nHost: deb.debian.org:443\r\n\r\n"
        );
        for (text, why) in [
            ("", Malformed::Form),
            ("http://", Malformed::Form),
            // A reference that does not read for a fault outside its
            // authority: a scheme, a path.
            ("1ttp://proxy:1", Malformed::Form),
            ("http://proxy:1/%zz", Malformed::Form),
            ("http://@proxy:1", Malformed::Form),
            ("http://pro xy:1", Malformed::Form),
            ("https://proxy:443", Malformed::Scheme),
            ("socks5://proxy:1080", Malformed::Scheme),
            ("proxy:0", Malformed::Port),
        ] {
            assert_eq!(Proxy::read(text), Err(why), "{text:?}");
        }
        // What atomos-uri's reader refuses is refused with its cause.
        for (text, fault) in [
            ("proxy:65536", Fault::Port("65536".to_owned())),
            ("proxy:port", Fault::Port("port".to_owned())),
            ("proxy:+3128", Fault::Port("+3128".to_owned())),
            ("http://[::1", Fault::Unclosed),
            ("http://[::1]3128", Fault::AfterLiteral(b'3')),
            ("http://::1:3128", Fault::Unbracketed("::1:3128".to_owned())),
            ("::1:3128", Fault::Unbracketed("::1:3128".to_owned())),
            ("http://127.1:3128", Fault::Numeric("127.1".to_owned())),
            ("http://proxy{test:3128", Fault::LabelByte(b'{')),
            // A text without `://` names no scheme: `http:/proxy` is the
            // host `http` at a port that is none.
            ("http:/proxy", Fault::Port("/proxy".to_owned())),
            // A byte the credentials do not take is refused, never shown.
            ("http://us^er:pw@proxy", Fault::Credential),
            ("us^er:pw@proxy:3128", Fault::Credential),
        ] {
            let Err(Malformed::Address(error)) = Proxy::read(text) else {
                panic!("{text:?} is not refused by the reader");
            };
            assert_eq!(error.fault, fault, "{text:?}");
        }
        // A password holding a `/`, `?` or `#` unescaped is read as a port
        // or a host, one holding an `@` as credentials the reader refuses,
        // their user information ending at the last `@`: the refusal names
        // no text of it (the coordinator's ruling of 2026-12-28 00:32).
        let credential = |offset| {
            Malformed::Address(atomos_uri::Error {
                fault: Fault::Credential,
                offset,
            })
        };
        for (text, why) in [
            ("http://user:zq9#x@proxy:3128", Malformed::Port),
            ("http://user:zq9/x@proxy:3128", Malformed::Port),
            ("http://user:zq9?x@proxy:3128", Malformed::Port),
            ("user:zq9/x@proxy:3128", credential(8)),
            ("http://zq9{x@proxy:3128", credential(10)),
            ("http://user@zq9(x@proxy:3128", credential(11)),
            // A host the reader refuses after credentials: its text not
            // shown either.
            ("http://user:zq9@pro(xy:3128", Malformed::Form),
        ] {
            let refused = Proxy::read(text).expect_err("refused");
            let said = atomos_error::said(&refused);
            assert!(!said.contains("zq9"), "{said}");
            assert_eq!(refused, why, "{text:?}");
        }
        // An empty port is none (RFC 3986 section 3.2.3): HTTP's own.
        assert_eq!(
            Proxy::read("http://[::1]:").expect("reads").address(),
            ("[::1]", 80)
        );
        assert!(Malformed::Scheme.to_string().contains("plain HTTP"));
    }

    #[test]
    fn two_proxies_are_the_same_only_with_the_same_credentials() {
        let read = |text: &str| Proxy::read(text).expect("reads");
        assert_eq!(read("http://a:b@proxy:1"), read("http://a:b@proxy:1"));
        assert_ne!(read("http://a:b@proxy:1"), read("http://a:c@proxy:1"));
        assert_ne!(read("http://a:b@proxy:1"), read("http://proxy:1"));
        assert_ne!(read("http://proxy:1"), read("http://a:b@proxy:1"));
        assert_eq!(read("http://proxy:1"), read("proxy:1"));
        assert_ne!(read("http://proxy:1"), read("http://proxy:2"));
        assert_ne!(read("http://proxy:1"), read("http://other:1"));
        let spared = read("proxy:1").sparing("inside.example").expect("reads");
        assert_ne!(read("proxy:1"), spared);
        // A clone holds the same credentials, not a copy of them.
        let with = read("http://a:b@proxy:1");
        let clone = with.clone();
        assert!(std::sync::Arc::ptr_eq(
            with.credentials.as_ref().expect("credentials"),
            clone.credentials.as_ref().expect("credentials")
        ));
    }

    #[test]
    fn percent_encoded_credentials_are_sent_as_they_decode_and_never_said() {
        // `user:p@ss`, its `@` escaped so that it is not the end of the
        // credentials, in base64 as RFC 7617 sends it.
        let proxy = Proxy::read("http://user:p%40ss@proxy:3128").expect("reads");
        assert_eq!(proxy.address(), ("proxy", 3128));
        assert!(
            connecting(&proxy, "deb.debian.org:443")
                .contains("\r\nProxy-Authorization: Basic dXNlcjpwQHNz\r\n")
        );
        // Escapes in either case, a colon escaped in the password, and the
        // percent sign itself.
        let proxy = Proxy::read("http://user:p%40ss%3aword@proxy").expect("reads");
        assert!(
            connecting(&proxy, "deb.debian.org:443").contains("Basic dXNlcjpwQHNzOndvcmQ=\r\n")
        );
        let percent = Proxy::read("http://user:%25@proxy").expect("reads");
        assert!(connecting(&percent, "a:443").contains("Basic dXNlcjol\r\n"));
        for said in [proxy.to_string(), format!("{proxy:?}")] {
            assert!(!said.contains("p@ss") && !said.contains("%40"), "{said}");
            assert!(!said.contains("dXNlcjpwQHNz"), "{said}");
        }
        for text in [
            "http://user:p%4@proxy",
            "http://user:p%@proxy",
            "http://user:p%zz@proxy",
            "http://user:p%+1@proxy",
            "http://user:p%%40@proxy",
        ] {
            let Err(Malformed::Address(error)) = Proxy::read(text) else {
                panic!("{text:?} reads");
            };
            assert_eq!(error.fault, Fault::Escape(Component::Userinfo), "{text:?}");
        }
    }

    /// A proxy sparing what `list` names.
    fn sparing(list: &str) -> Proxy {
        Proxy::read("proxy:3128")
            .expect("reads")
            .sparing(list)
            .expect("every entry reads")
    }

    #[test]
    fn no_proxy_spares_a_host_its_names_and_every_name_under_them() {
        let proxy =
            sparing(" localhost, .internal.example,10.0.0.1 ,,*.wild.example, Upper_Case.example,");
        assert!(!proxy.takes("localhost", 80));
        assert!(!proxy.takes("internal.example", 443));
        assert!(!proxy.takes("mirror.INTERNAL.example", 8080));
        assert!(!proxy.takes("10.0.0.1", 80));
        assert!(proxy.takes("10.0.0.2", 80));
        assert!(proxy.takes("notinternal.example", 80));
        assert!(proxy.takes("deb.debian.org", 80));
        // `*.` as `.`: the name and every name under it.
        assert!(!proxy.takes("wild.example", 80));
        assert!(!proxy.takes("a.b.wild.example", 80));
        assert!(!proxy.takes("upper_case.example", 80));
        // No loopback is spared that no entry names.
        assert!(proxy.takes("127.0.0.1", 80));
        assert!(proxy.takes("[::1]", 80));
        assert!(!sparing("*").takes("deb.debian.org", 443));
        for entry in ["::1", "[::1]"] {
            assert!(!sparing(entry).takes("[::1]", 80), "{entry}");
        }
        // Nothing at all: every host taken.
        assert!(sparing(" , ,").takes("localhost", 80));
    }

    #[test]
    fn no_proxy_spares_a_host_with_a_port_on_that_port_alone() {
        let proxy = sparing("archive.example:8080, 10.0.0.1:3142, [fd00::1]:8080, [::1]");
        assert!(!proxy.takes("archive.example", 8080));
        assert!(!proxy.takes("mirror.archive.example", 8080));
        assert!(proxy.takes("archive.example", 80));
        assert!(!proxy.takes("10.0.0.1", 3142));
        assert!(proxy.takes("10.0.0.1", 80));
        assert!(!proxy.takes("[fd00::1]", 8080));
        assert!(proxy.takes("[fd00::1]", 80));
        assert!(!proxy.takes("[::1]", 1));
        assert!(proxy.takes("[::2]", 1));
    }

    #[test]
    fn no_proxy_spares_every_address_of_a_network_in_cidr_form() {
        let proxy = sparing("10.0.0.0/8, fd00::/8, 192.168.1.7/32");
        for spared in [
            "10.0.0.1",
            "10.255.255.255",
            "[fd00::1]",
            "[fdff::]",
            "192.168.1.7",
        ] {
            assert!(!proxy.takes(spared, 443), "{spared}");
        }
        for taken in [
            "11.0.0.1",
            "9.255.255.255",
            "[fe80::1]",
            "192.168.1.8",
            "10.example",
        ] {
            assert!(proxy.takes(taken, 443), "{taken}");
        }
        // A network of no leading bits holds every address of its family,
        // and none of the other.
        let every_ipv4 = sparing("0.0.0.0/0");
        assert!(!every_ipv4.takes("203.0.113.9", 80));
        assert!(every_ipv4.takes("[2001:db8::1]", 80));
        let every_ipv6 = sparing("::/0");
        assert!(!every_ipv6.takes("[2001:db8::1]", 80));
        assert!(every_ipv6.takes("10.0.0.1", 80));
    }

    #[test]
    fn a_no_proxy_entry_of_no_form_is_refused_with_the_entry_and_what_it_is_not() {
        let refusal = |form: &str, entry: String| match form {
            "Scheme" => Unreadable::Scheme { entry },
            "Network" => Unreadable::Network { entry },
            "Bracketed" => Unreadable::Bracketed { entry },
            "Port" => Unreadable::Port { entry },
            _ => Unreadable::Name { entry },
        };
        for (entry, why) in [
            ("10.0.0.0/33", "Network"),
            ("::/129", "Network"),
            ("[fd00::]/8", "Network"),
            ("x/8", "Network"),
            ("10.0.0.0/+8", "Network"),
            ("10.0.0.0/", "Network"),
            ("[::1", "Bracketed"),
            ("[::1]x", "Bracketed"),
            ("[10.0.0.1]", "Bracketed"),
            ("[::1]:port", "Port"),
            ("[::1]:0", "Port"),
            ("archive.example:port", "Port"),
            ("archive.example:65536", "Port"),
            ("a:b:c", "Port"),
            ("http://mirror.local", "Scheme"),
            ("HTTPS://Mirror.local", "Scheme"),
            (".", "Name"),
            ("*.", "Name"),
            ("..example", "Name"),
            ("example..com", "Name"),
            ("*example.com", "Name"),
            ("mirror.local:8080:", "Port"),
            ("mir ror", "Name"),
            ("m\u{fc}nchen.example", "Name"),
        ] {
            let refused = Proxy::read("proxy")
                .expect("reads")
                .sparing(&format!("inside.example, {entry} ,"))
                .expect_err("refused");
            assert_eq!(refused, refusal(why, entry.to_owned()), "{entry:?}");
        }
        // A name's one trailing dot is dropped, as atomos-uri reads a host.
        assert!(!sparing("example.com.").takes("example.com", 443));
        let said = Proxy::read("proxy")
            .expect("reads")
            .sparing("10.0.0.0/33")
            .expect_err("refused")
            .to_string();
        assert_eq!(
            said,
            "`10.0.0.0/33` is no network in CIDR form: an address, `/`, and no more \
             leading bits than the address has"
        );
        for (form, said) in [
            (
                "Scheme",
                "`x` names a scheme, and an entry is a host, an address or a network alone",
            ),
            (
                "Bracketed",
                "`x` is no IPv6 address in brackets, with `:port` after it or not",
            ),
            (
                "Port",
                "`x` names a port that is not a number from 1 to 65535",
            ),
            (
                "Name",
                "`x` is no host name: labels of letters, digits, `-` and `_` between dots, \
                 with `.` or `*.` before them or not",
            ),
        ] {
            assert_eq!(refusal(form, "x".to_owned()).to_string(), said);
        }
    }

    #[test]
    fn each_request_is_given_the_proxy_of_its_own_scheme() {
        let http = Proxy::read("plain:3128").expect("reads");
        let https = Proxy::read("secure:3129")
            .expect("reads")
            .sparing("inside.example")
            .expect("reads");
        let both = Proxies {
            http: Some(http.clone()),
            https: Some(https.clone()),
        };
        let uri = |text: &str| atomos_http_agent::Address::read(text).expect("an address");
        assert_eq!(both.taking(&uri("http://archive.test/")), Some(&http));
        assert_eq!(both.taking(&uri("https://archive.test/")), Some(&https));
        assert_eq!(both.taking(&uri("https://inside.example/")), None);
        // The port the address names, or its scheme's.
        let spared = Proxies {
            https: Some(
                https
                    .clone()
                    .sparing("archive.test:443, archive.test:8080")
                    .expect("reads"),
            ),
            ..Proxies::default()
        };
        assert_eq!(spared.taking(&uri("https://archive.test/")), None);
        assert_eq!(spared.taking(&uri("https://archive.test:8080/")), None);
        assert!(spared.taking(&uri("https://archive.test:8443/")).is_some());
        // Only the other scheme's given: none.
        assert_eq!(spared.taking(&uri("http://archive.test/")), None);
        assert_eq!(Proxies::default().taking(&uri("https://a.test/")), None);
    }

    #[test]
    fn a_request_is_forwarded_in_absolute_form_with_the_proxys_credentials() {
        let plain = Proxy::read("proxy:3128").expect("reads");
        let forwarded = |proxy: &Proxy, request: &[u8], origin: &str| {
            String::from_utf8(
                proxy
                    .forwarded(request, origin)
                    .expect("forwarded")
                    .expose_secret()
                    .to_vec(),
            )
            .expect("text")
        };
        assert_eq!(
            forwarded(
                &plain,
                b"GET / HTTP/1.1\r\nHost: archive.test\r\n",
                "http://archive.test"
            ),
            "GET http://archive.test/ HTTP/1.1\r\nHost: archive.test\r\n"
        );
        assert_eq!(
            forwarded(
                &plain,
                b"HEAD /dists/trixie/InRelease?by-hash=1 HTTP/1.1\r\n",
                "http://archive.test:8080"
            ),
            "HEAD http://archive.test:8080/dists/trixie/InRelease?by-hash=1 HTTP/1.1\r\n"
        );
        let with = Proxy::read("http://user:p%40ss@proxy:3128").expect("reads");
        assert_eq!(
            forwarded(
                &with,
                b"GET /pool/a.deb HTTP/1.1\r\nHost: [::1]:8080\r\n\r\n",
                "http://[::1]:8080"
            ),
            "GET http://[::1]:8080/pool/a.deb HTTP/1.1\r\n\
             Proxy-Authorization: Basic dXNlcjpwQHNz\r\nHost: [::1]:8080\r\n\r\n"
        );
        // An address past a peer's 8 KiB line is atomos's own request, and
        // forwarded as any other: no limit of a peer's binds it.
        let long = format!("/{}", "a".repeat(16 << 10));
        assert_eq!(
            forwarded(
                &plain,
                format!("GET {long} HTTP/1.1\r\n").as_bytes(),
                "http://archive.test"
            ),
            format!("GET http://archive.test{long} HTTP/1.1\r\n")
        );
    }

    #[test]
    fn a_request_other_than_get_or_head_or_no_request_line_is_not_forwarded() {
        let proxy = Proxy::read("http://user:secret@proxy:3128").expect("reads");
        // A method's name is told by its case (RFC 9110 section 9.1): `get`
        // is no GET.
        for method in ["POST", "PUT", "CONNECT", "OPTIONS", "get"] {
            let request = format!("{method} /upload HTTP/1.1\r\n");
            let refused = proxy
                .forwarded(request.as_bytes(), "http://archive.test")
                .map(|_| ())
                .expect_err("refused");
            assert_eq!(
                refused,
                Unforwarded::Method {
                    proxy: "http://proxy:3128".to_owned(),
                    method: method.to_owned()
                }
            );
            assert_eq!(
                refused.to_string(),
                format!(
                    "a plain-HTTP address is asked through the proxy http://proxy:3128 with GET \
                     or HEAD alone, and this request is {method}"
                )
            );
        }
        for request in [
            &b""[..],
            b"GET / HTTP/1.1",
            b"\r\n",
            b"GET  / HTTP/1.1\r\n",
            b"GET / HTTP/1.1 x\r\n",
            b"GET http://archive.test/ HTTP/1.1\r\n",
            b"GET / HTTP/2\r\n",
            b"GET / HTTP/1.10\r\n",
            b"GET / HTTP/1.x\r\n",
            b"GET /\xff HTTP/1.1\r\n",
            b"Host: archive.test\r\n",
        ] {
            let refused = proxy
                .forwarded(request, "http://archive.test")
                .map(|_| ())
                .expect_err("no request line");
            assert_eq!(
                refused.to_string(),
                "the request to forward through the proxy http://proxy:3128 does not begin with \
                 a request line, `METHOD /target HTTP/1.1`",
                "{request:?}"
            );
        }
    }

    #[test]
    fn a_tunnel_is_open_on_a_success_and_refused_with_the_proxys_words() {
        let proxy = Proxy::read("http://user:secret@proxy:3128").expect("reads");
        for head in [
            &b"HTTP/1.1 200 Connection established\r\n\r\n"[..],
            b"HTTP/1.1 204\r\n\r\n",
            b"HTTP/1.1 299 \r\n\r\n",
        ] {
            assert_eq!(proxy.opened(&answer(head)), Ok(()), "{head:?}");
        }
        // The breaker of a proxy's answer with a body: a `2xx` that frames
        // content opens no tunnel, whichever field frames it, and is the
        // proxy's own refusal.
        for head in [
            &b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n"[..],
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n",
        ] {
            let framed = proxy.opened(&answer(head)).expect_err("framed");
            assert!(matches!(framed, Untunnelled::Framed { .. }), "{head:?}");
            assert!(framed.lasting());
            let said = atomos_error::said(&framed);
            assert!(!said.contains("secret"), "{said}");
        }
        let refused = proxy
            .opened(&answer(b"HTTP/1.1 403 Forbidden\r\n\r\n"))
            .expect_err("refused");
        assert_eq!(
            refused.to_string(),
            "the proxy http://proxy:3128 refused the tunnel: HTTP/1.1 403 Forbidden"
        );
        assert!(matches!(refused, Untunnelled::Refused { status: 403, .. }));
        let unauthorised = proxy
            .opened(&answer(
                b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n",
            ))
            .expect_err("refused");
        assert_eq!(
            unauthorised.to_string(),
            "the proxy http://proxy:3128 asks for credentials, or refused those it was given: \
             HTTP/1.1 407 Proxy Authentication Required; they are written into its address, \
             `http://user:password@host:port`"
        );
        // A reason phrase is said as a person reads it: beyond ASCII, escaped.
        let escaped = proxy
            .opened(&answer(b"HTTP/1.1 502 Bad Gateway \xff\r\n\r\n"))
            .expect_err("refused");
        assert_eq!(
            escaped.to_string(),
            "the proxy http://proxy:3128 refused the tunnel: HTTP/1.1 502 Bad Gateway \\u{fffd}"
        );
        // An answer of any other form is no head and opens nothing: four
        // digits, no space after the version, a version HTTP/1 has not, a
        // status no class has, a line feed alone.
        for head in [
            &b"HTTP/1.1 2000 OK\r\n\r\n"[..],
            b"HTTP/1.1X200 OK\r\n\r\n",
            b"HTTP/1.9 200 OK\r\n\r\n",
            b"HTTP/1.1 20 OK\r\n\r\n",
            b"HTTP/1.1 2x0 OK\r\n\r\n",
            b"HTTP/1.1 +20 OK\r\n\r\n",
            b"HTTP/1.1 099 Low\r\n\r\n",
            b"HTTP/1.1 600 High\r\n\r\n",
            b"HTTP/2 200\r\n\r\n",
            b" HTTP/1.1 200 OK\r\n\r\n",
            b"HTTP/1.1 299 \n\n",
            b"\x1b[2Jhello\r\n",
        ] {
            assert!(Response::read(head, &Proxy::ANSWER).is_err(), "{head:?}");
        }
        for said in [
            Untunnelled::Statusless {
                proxy: "http://p:1".to_owned(),
                why: atomos_http::Error::Large { most: 16 },
            }
            .to_string(),
            Untunnelled::Closed {
                proxy: "http://p:1".to_owned(),
            }
            .to_string(),
            Untunnelled::Unreached {
                proxy: "http://p:1".to_owned(),
                why: "Connection refused".to_owned(),
            }
            .to_string(),
        ] {
            assert!(said.starts_with("the proxy http://p:1 "), "{said}");
        }
    }

    #[test]
    fn a_refusal_of_the_proxy_s_own_lasts_and_a_failure_to_reach_the_target_does_not() {
        let proxy = || "http://p:1".to_owned();
        let line = || "HTTP/1.1".to_owned();
        for lasting in [
            Untunnelled::Unauthorised {
                proxy: proxy(),
                line: line(),
            },
            Untunnelled::Statusless {
                proxy: proxy(),
                why: atomos_http::Error::StatusLine,
            },
            Untunnelled::Unanswered {
                proxy: proxy(),
                why: atomos_http::client::Failed::Unoffered,
            },
            Untunnelled::Refused {
                proxy: proxy(),
                status: 403,
                line: line(),
            },
        ] {
            assert!(lasting.lasting(), "{lasting:?}");
        }
        for passing in [
            Untunnelled::Refused {
                proxy: proxy(),
                status: 502,
                line: line(),
            },
            Untunnelled::Refused {
                proxy: proxy(),
                status: 101,
                line: line(),
            },
            Untunnelled::Closed { proxy: proxy() },
            Untunnelled::Unreached {
                proxy: proxy(),
                why: line(),
            },
        ] {
            assert!(!passing.lasting(), "{passing:?}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Whatever a variable holds, it reads or is refused, and what
        /// reads has a host and a port.
        #[test]
        fn a_refused_proxy_never_says_its_password(
            password in "[BCDFGJKLMNPQRSVWXZ]{4}[/?#@\\[\\]:{}%^|!$&'()*+,;=]{0,2}[BCDFGJKLMNPQRSVWXZ]{4}",
            scheme in "(http://)?",
            port in "(:[0-9a-z]{0,6})?",
        ) {
            let text = format!("{scheme}user:{password}@proxy{port}");
            if let Err(refused) = Proxy::read(&text) {
                let said = atomos_error::said(&refused);
                prop_assert!(!said.contains(&password[..4]) && !said.contains(&password[password.len() - 4..]), "{said}");
            }
        }

        #[test]
        fn anything_reads_or_is_refused(text in ".{0,60}") {
            if let Ok(proxy) = Proxy::read(&text) {
                let (host, port) = proxy.address();
                prop_assert!(!host.is_empty() && port > 0);
                prop_assert!(connecting(&proxy, "deb.debian.org:443").starts_with("CONNECT deb.debian.org:443 HTTP/1.1\r\n"));
            }
        }

        /// Whatever `no_proxy` holds and whatever host and port are asked
        /// for, it is refused or the answer is a yes or a no; `*` spares
        /// every one.
        #[test]
        fn any_host_on_any_port_is_taken_or_spared(
            list in "[a-z0-9.:/\\[\\]*, ]{0,40}",
            host in ".{0,30}",
            port in any::<u16>(),
        ) {
            let proxy = Proxy::read("proxy:3128").expect("reads");
            if let Ok(spared) = proxy.clone().sparing(&list) {
                let _ = spared.takes(&host, port);
            }
            prop_assert!(!proxy.sparing("*").expect("reads").takes(&host, port));
        }

        /// A status line of `HTTP/1.1` and three digits opens a tunnel
        /// for a `2xx` alone, and is refused with its status otherwise.
        #[test]
        fn a_status_line_opens_a_tunnel_for_a_success_alone(
            code in 100_u16..=599,
            reason in "[ -~]{0,20}",
        ) {
            let head = format!("HTTP/1.1 {code} {reason}\r\n\r\n");
            let answer = answer(head.as_bytes());
            prop_assert_eq!(answer.status(), code);
            let proxy = Proxy::read("proxy:3128").expect("reads");
            let opened = proxy.opened(&answer);
            match code {
                200..=299 => prop_assert_eq!(opened, Ok(())),
                407 => prop_assert!(
                    matches!(opened, Err(Untunnelled::Unauthorised { .. })),
                    "{:?}",
                    opened
                ),
                _ => prop_assert!(
                    matches!(opened, Err(Untunnelled::Refused { status, .. }) if status == code),
                    "{:?}",
                    opened
                ),
            }
        }

        /// Whatever a proxy answers, the answer is judged and nothing
        /// panics; a tunnel opens only where the line says `2xx`.
        #[test]
        fn any_answer_is_judged(head in proptest::collection::vec(any::<u8>(), 0..64)) {
            let proxy = Proxy::read("proxy:3128").expect("reads");
            if let Ok(Some(whole)) = Response::read(&head, &Proxy::ANSWER)
                && proxy.opened(&whole.head).is_ok()
            {
                prop_assert!(head.starts_with(b"HTTP/1.1 2"));
            }
        }

        /// A GET or HEAD whose target is a path of a URI's characters is
        /// forwarded in absolute form, the rest of it as it was; anything
        /// else is refused.
        #[test]
        fn a_request_line_is_forwarded_or_refused(
            method in "GET|HEAD|POST|get",
            target in "/[!$-;=?-\\[\\]_a-z~]{0,20}",
            rest in "[ -~\r\n]{0,30}",
        ) {
            let proxy = Proxy::read("proxy:3128").expect("reads");
            let request = format!("{method} {target} HTTP/1.1\r\n{rest}");
            match proxy.forwarded(request.as_bytes(), "http://a.test") {
                Ok(forwarded) => {
                    prop_assert!(matches!(method.as_str(), "GET" | "HEAD"));
                    let expected = format!("{method} http://a.test{target} HTTP/1.1\r\n{rest}");
                    prop_assert_eq!(forwarded.expose_secret(), expected.as_bytes());
                }
                Err(refused) => {
                    prop_assert!(matches!(method.as_str(), "POST" | "get"));
                    prop_assert_eq!(
                        refused,
                        Unforwarded::Method { proxy: "http://proxy:3128".to_owned(), method }
                    );
                }
            }
        }
    }
}
