// SPDX-License-Identifier: Apache-2.0

//! What this crate adds to the one client's driver ([`atomos_http_agent`]):
//! its connections over the network. A connection is made over TCP
//! ([`crate::tcp`]) to the address the machine's resolver gives -- through
//! a proxy where the client was handed one that takes the host, a tunnel
//! for an `https` address -- and wrapped in TLS for an `https` address,
//! `http/1.1` offered by ALPN ([`OFFERED`]) and the protocol agreed read
//! here alone: none, or `http/1.1`, is the one this driver speaks, any
//! other refused.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use atomos_cryptography::tls::{self, Uninterrupted};
use atomos_http_agent::policy::{Family, Policy};
use atomos_http_agent::{
    Address, Bounded, Connect, Connection, Failure, Forward, Servers, Step, Stream, Times,
};

use crate::proxy::{Proxies, Proxy, Untunnelled};
use crate::resolver::{Addressing, Unresolved};
use crate::tcp::{self, Liveness};

/// The application protocols a TLS connection offers by ALPN, the one
/// preferred first: HTTP/1.1, the one this driver speaks. HTTP/2 joins it
/// once atomos-http drives HTTP/2 (03-http2): the connection is then
/// handed to the driver of whichever the server agreed.
pub(crate) const OFFERED: &[&[u8]] = &[b"http/1.1"];

/// What a client's TLS connections trust.
#[derive(Debug)]
pub(crate) enum Trust {
    /// The machine's store, the client made at its first connection.
    Machine(OnceLock<tls::Client>),
    /// The roots it was given, and nothing else: atomos's own servers.
    Roots(tls::Client),
    /// One device, by the key confirmed for it ([`tls::Device`]), the
    /// client made at its first connection.
    Device(OnceLock<tls::Device>, Option<tls::Fingerprint>),
}

impl Trust {
    /// Whose servers it reaches.
    fn servers(&self) -> Servers {
        match self {
            Self::Roots(_) => Servers::Own,
            Self::Machine(_) | Self::Device(..) => Servers::Others,
        }
    }

    /// A connection over TLS to `host` over `stream`, `http/1.1` offered,
    /// and taken where the server agreed it or nothing: its failures said
    /// of `at`, the host and port.
    fn secured(&self, host: &str, at: &str, stream: Box<dyn Stream>) -> Result<Secured, Failure> {
        let refused = |error| refused(error, at);
        let secured = match self {
            Self::Machine(made) => {
                let client = if let Some(client) = made.get() {
                    client
                } else {
                    let client = tls::Client::machine()
                        .and_then(|client| client.offering(OFFERED))
                        .map_err(refused)?;
                    made.get_or_init(|| client)
                };
                client.connect(host, stream).map_err(refused)
            }
            Self::Roots(client) => client.connect(host, stream).map_err(refused),
            Self::Device(made, confirmed) => {
                let device = if let Some(device) = made.get() {
                    device
                } else {
                    let device = tls::Device::new()
                        .and_then(|device| device.offering(OFFERED))
                        .map_err(refused)?;
                    made.get_or_init(|| device)
                };
                device.connect(host, stream, *confirmed).map_err(refused)
            }
        }?;
        agreed(secured.protocol(), at)?;
        Ok(Secured(secured))
    }
}

/// What TLS's `error` is to a request to `at`, a host and port: a refusal
/// of the server -- a root not trusted, a key not confirmed or changed --
/// or the connection's failure.
fn refused(error: tls::Error, at: &str) -> Failure {
    match error {
        tls::Error::Untrusted(_) | tls::Error::Unconfirmed { .. } | tls::Error::Changed { .. } => {
            Failure::Refused {
                at: at.to_owned(),
                cause: std::io::Error::other(error),
            }
        }
        other => Failure::Connection {
            at: at.to_owned(),
            cause: std::io::Error::other(other.to_string()),
        },
    }
}

/// Whether the protocol a TLS connection to `at`, a host and port, agreed
/// by ALPN, `protocol`, is one this driver speaks: none -- a server without
/// ALPN speaks HTTP/1.1 -- or `http/1.1` (RFC 7301 section 3.2, decision
/// 0405 point 5).
///
/// # Errors
///
/// [`Failure::Refused`] naming the protocol, for any other: a server that
/// agreed what was never offered.
fn agreed(protocol: Option<&[u8]>, at: &str) -> Result<(), Failure> {
    match protocol {
        None | Some(b"http/1.1") => Ok(()),
        Some(other) => Err(Failure::Refused {
            at: at.to_owned(),
            cause: std::io::Error::other(format!(
                "the server agreed the application protocol {:?}, which was not offered",
                String::from_utf8_lossy(other)
            )),
        }),
    }
}

/// A plain TCP connection, read and written through atomos-cryptography's
/// [`Uninterrupted`], which a signal never ends.
pub(crate) struct Plain(pub(crate) Uninterrupted<TcpStream>);

impl Read for Plain {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buffer)
    }
}

impl Write for Plain {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

impl Stream for Plain {
    fn until(&mut self, deadline: Instant) {
        self.0.set_deadline(Some(deadline));
    }

    fn reusable(&mut self) -> bool {
        tcp::open(self.0.get_ref())
    }

    fn secured(&self) -> bool {
        false
    }
}

/// TLS over a connection: its end, without TLS's closure, cuts what came
/// before short.
pub(crate) struct Secured(tls::Stream<Box<dyn Stream>>);

impl Read for Secured {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buffer)
    }
}

impl Write for Secured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

impl Stream for Secured {
    fn until(&mut self, deadline: Instant) {
        self.0.get_mut().until(deadline);
    }

    fn reusable(&mut self) -> bool {
        self.0.get_mut().reusable()
    }

    fn secured(&self) -> bool {
        true
    }
}

/// How a client's connections over the network are made.
#[derive(Debug)]
pub(crate) struct Network {
    pub(crate) lookup: Addressing,
    pub(crate) family: Family,
    pub(crate) trust: Trust,
    pub(crate) proxies: Proxies,
    pub(crate) liveness: Option<Liveness>,
    pub(crate) still: Option<Duration>,
    /// Whether `https` addresses alone are asked: a device's.
    pub(crate) secure_only: bool,
}

impl Network {
    /// How `policy`'s client connects where nothing else says: the
    /// machine's resolver as its policy asks it, for the family it asks,
    /// the machine's trust store, no proxy, no watch for a network gone.
    pub(crate) fn of(policy: &Policy) -> Self {
        Self {
            lookup: Addressing::of(policy),
            family: policy.family(),
            trust: Trust::Machine(OnceLock::new()),
            proxies: Proxies::default(),
            liveness: None,
            still: None,
            secure_only: false,
        }
    }
}

impl Network {
    /// The failure a lookup of `host` within `resolving` is: late, of
    /// `host`; the proxy's, where `host` is a proxy's, which names it; or
    /// the resolver's, of `host`.
    fn unresolved(
        &self,
        unresolved: Unresolved,
        (host, proxy): (&str, Option<&Proxy>),
        resolving: &Bounded,
    ) -> Failure {
        let host = host.to_owned();
        match (unresolved, proxy) {
            (Unresolved::Late, _) => resolving.late(&host),
            (Unresolved::Unknown(error) | Unresolved::Failed(error), Some(proxy)) => {
                unreached(proxy, &error)
            }
            (Unresolved::Empty, Some(proxy)) => unreached(
                proxy,
                &std::io::Error::new(std::io::ErrorKind::NotFound, "its name has no address"),
            ),
            (Unresolved::Unknown(cause), None) => Failure::Unfound {
                host,
                cause: Some(cause),
            },
            (Unresolved::Empty, None) if self.family == Family::V4 => Failure::Unfamiliar { host },
            (Unresolved::Empty, None) => Failure::Unfound { host, cause: None },
            (Unresolved::Failed(cause), None) => Failure::Unresolved { host, cause },
        }
    }
}

/// The failure `cause` is of a connection to `at`, a host and port, once
/// it is made: setting it up as its policy asks.
fn broken(at: &str, cause: std::io::Error) -> Failure {
    Failure::Connection {
        at: at.to_owned(),
        cause,
    }
}

/// A failure to reach `proxy`, of `error`: the proxy's, said by its
/// refusal, which names it.
fn unreached(proxy: &Proxy, error: &std::io::Error) -> Failure {
    Failure::Proxy(std::io::Error::new(
        error.kind(),
        Untunnelled::Unreached {
            proxy: proxy.to_string(),
            why: error.to_string(),
        },
    ))
}

impl Connect for Network {
    /// A new connection to `address`: directly, or through the proxy that
    /// takes it; over TLS for `https`. Its failures name the host and port
    /// they concern: the address's, or -- for a lookup, a connection or a
    /// tunnel through a proxy -- the proxy's refusal, which names it.
    fn connect(&self, address: &Address, times: &Times) -> Result<Connection, Failure> {
        let secure = address.scheme() == "https";
        let proxy = self.proxies.taking(address);
        if let Some(proxy) = proxy {
            let (host, port) = proxy.address();
            if atomos_http::Authority::read(
                format!("{host}:{port}").as_bytes(),
                atomos_http::Scheme::Http,
            )
            .is_err()
            {
                return Err(Failure::Proxy(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    Untunnelled::Unaddressed {
                        proxy: proxy.to_string(),
                    },
                )));
            }
        }
        let (host, port) = match proxy {
            Some(proxy) => proxy.address(),
            None => (address.host(), address.port()),
        };
        let at = address.authority();
        // Where the connection goes: the proxy's host and port, where it
        // goes through one -- an IPv6 proxy's host held in its brackets.
        let place = match proxy {
            Some(_) => format!("{host}:{port}"),
            None => at.clone(),
        };
        let resolving = times.of(Step::Resolve);
        let addresses = self
            .lookup
            .addresses(host, port, self.family, Some(resolving.at()))
            .map_err(|unresolved| self.unresolved(unresolved, (host, proxy), &resolving))?;
        // One deadline for the connection, a tunnel through a proxy and
        // TLS's handshake.
        let connecting = times.of(Step::Connect);
        let stream = tcp::opened(&addresses, Some(connecting.at())).map_err(|error| {
            match (atomos_http_agent::passed(&error), proxy) {
                (true, _) => connecting.late(&place),
                (false, Some(proxy)) => unreached(proxy, &error),
                (false, None) => Failure::Unconnected {
                    at: at.clone(),
                    cause: error,
                },
            }
        })?;
        let undelayed = stream.set_nodelay(true);
        undelayed.map_err(|cause| broken(&at, cause))?;
        if let Some(liveness) = self.liveness {
            tcp::watched(&stream, liveness).map_err(|cause| broken(&at, cause))?;
        }
        let mut plain: Box<dyn Stream> = Box::new(Plain(Uninterrupted::unbounded(stream)));
        if let (Some(proxy), true) = (proxy, secure) {
            tcp::tunnelled(plain.as_mut(), proxy, &address.authority(), &connecting)?;
        }
        let stream: Box<dyn Stream> = if secure {
            // A handshake that failed once its time had passed failed for
            // that: OpenSSL says a read's timeout in its own words.
            plain.until(connecting.at());
            let secured = self
                .trust
                .secured(address.host(), &at, plain)
                .map_err(|failure| match failure {
                    Failure::Connection { .. } if Instant::now() >= connecting.at() => {
                        connecting.late(&at)
                    }
                    other => other,
                })?;
            Box::new(secured)
        } else {
            plain
        };
        let connection = Connection::new(stream, self.trust.servers(), address);
        // Forwarded, a plain request's peer is the proxy, which its
        // failures name; tunnelled, TLS's is the origin.
        Ok(match (proxy, secure) {
            (Some(_), false) => connection.through(place),
            _ => connection,
        })
    }

    fn forward(&self, address: &Address) -> Option<&dyn Forward> {
        self.proxies
            .taking(address)
            .map(|proxy| proxy as &dyn Forward)
    }

    fn still(&self) -> Option<Duration> {
        self.still
    }

    fn secure_only(&self) -> bool {
        self.secure_only
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::time::Duration;

    use atomos_cryptography::tls::Uninterrupted;
    use atomos_testkit::timeout::Timeout;

    use super::{agreed, broken};
    use crate::Client;
    use crate::tests::{bound, head_of, policy};

    /// A server on the loopback that answers each of `asked` connections
    /// with `answer` -- then holds it open until the client lets it go,
    /// where `holding` --; its port.
    fn serving(answer: &'static [u8], asked: usize, holding: bool) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        std::thread::spawn(move || {
            for _ in 0..asked {
                let (client, _) = listener.accept().expect("a connection");
                let mut client = Uninterrupted::new(client, Timeout::Answer.duration());
                let _ = head_of(&mut client);
                let _ = std::io::Write::write_all(&mut client, answer);
                if holding {
                    let _ = std::io::Read::read(&mut client, &mut [0_u8; 16]);
                }
            }
        });
        port
    }

    // Requirement: the brief ownwords (clarity round 33, N33-1; round 34,
    // A34-3) -- every failure of the one client names the host and port or
    // the address it concerns, the condition by its one variant, a bound in
    // time by its value and how far the answer came, and another program's
    // words as the cause beneath alone. Technique: one real run per
    // condition, every server on 127.0.0.1 in the test's process, as strand
    // N's probe ran them. Oracle: the sentences, written out; RFC 6761
    // section 6.4 for `.invalid`, which no resolver knows.
    #[test]
    fn every_failure_names_what_it_concerns_and_why_in_atomos_s_words() {
        let client = Client::new(policy());
        let failed = |address: &str| {
            let failure = client.get(address).call(bound()).expect_err("failed");
            atomos_error::said(&failure)
        };
        let (_held, refusing) = atomos_testkit::listening::refusing();
        assert_eq!(
            failed(&format!("http://{refusing}/x")),
            format!("no connection to {refusing} could be made: Connection refused (os error 111)")
        );
        // A name no resolver knows, or -- where the machine reaches no
        // name server -- one it could not ask about: each by its words.
        let unknown = failed("http://no-such-host.invalid/x");
        assert!(
            [
                "the machine's resolver knows no address of no-such-host.invalid: Name or \
                 service not known",
                "the machine's resolver could not look no-such-host.invalid up: Temporary \
                 failure in name resolution",
            ]
            .contains(&unknown.as_str()),
            "{unknown}"
        );
        // A server that takes the connection and never answers: its
        // listener's backlog takes it.
        let silent = TcpListener::bind("127.0.0.1:0").expect("a port");
        let at = silent.local_addr().expect("its address");
        let late = client
            .get(&format!("http://{at}/x"))
            .within(Duration::from_millis(300))
            .call(bound())
            .expect_err("never answered");
        assert_eq!(
            atomos_error::said(&late),
            format!(
                "{at} had not begun its answer within 300 ms, the time the whole request is given"
            )
        );
        drop(silent);
        // A body that stops coming, and one cut off: how much of it came.
        let head: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nfirst";
        let port = serving(head, 1, true);
        let answer = client
            .get(&format!("http://127.0.0.1:{port}/x"))
            .call(atomos_http_agent::Bound::new(
                1 << 20,
                Duration::from_millis(300),
            ))
            .expect("a head");
        assert_eq!(
            atomos_error::said(&answer.read().expect_err("late")),
            format!(
                "the answer of 127.0.0.1:{port} had not arrived whole within 300 ms: 5 bytes of \
                 100 came"
            )
        );
        let port = serving(head, 1, false);
        let answer = client
            .get(&format!("http://127.0.0.1:{port}/x"))
            .call(bound())
            .expect("a head");
        assert_eq!(
            atomos_error::said(&answer.read().expect_err("cut short")),
            format!("the answer of 127.0.0.1:{port} was cut short: 5 bytes of 100 came")
        );
    }

    // Requirement: the brief ownwords (clarity round 33, N33-1) -- a
    // redirect loop and a redirect to an address that does not read are
    // two conditions, each naming the server that redirected, the most
    // followed, or the refusal of the address beneath; an address that
    // does not read is refused by its byte. Technique: one real run per
    // condition, every server on 127.0.0.1 in the test's process. Oracle:
    // the sentences, written out.
    #[test]
    fn a_redirect_or_an_address_no_request_is_made_to_is_said_by_why() {
        let client = Client::new(policy());
        let failed = |address: &str| {
            let failure = client.get(address).call(bound()).expect_err("failed");
            atomos_error::said(&failure)
        };
        // A redirect to itself, followed as often as the policy says.
        let most = policy().redirects();
        let port = serving(
            b"HTTP/1.1 302 Found\r\nLocation: /x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            most as usize + 1,
            false,
        );
        assert_eq!(
            failed(&format!("http://127.0.0.1:{port}/x")),
            format!(
                "127.0.0.1:{port} redirected the request once more after {most} redirects, the \
                 most its program follows"
            )
        );
        // A redirect to an address that does not read: atomos-uri's
        // refusal, by its byte; and one whose authority is no host and
        // port, atomos-http's.
        let port = serving(
            b"HTTP/1.1 302 Found\r\nLocation: http://example.invalid/%zz\r\nContent-Length: 0\r\n\r\n",
            1,
            false,
        );
        assert_eq!(
            failed(&format!("http://127.0.0.1:{port}/x")),
            format!(
                "127.0.0.1:{port} redirected the request to an address no request is made to: \
                 the URI reference's path is malformed at byte 23"
            )
        );
        let port = serving(
            b"HTTP/1.1 302 Found\r\nLocation: http://example.invalid:99999/\r\nContent-Length: 0\r\n\r\n",
            1,
            false,
        );
        assert_eq!(
            failed(&format!("http://127.0.0.1:{port}/x")),
            format!(
                "127.0.0.1:{port} redirected the request to an address no request is made to: \
                 its authority is none a request is made to: the authority is no host and port \
                 (RFC 3986 section 3.2)"
            )
        );
        // An address that does not read: atomos-uri's refusal, by its byte.
        assert_eq!(
            failed("http://[::1/x"),
            "the address is none a request is made to: the URI reference's authority is \
             malformed at byte 11"
        );
    }

    // Requirement: the brief ownwords (clarity round 33, N33-1) -- a
    // connection made that its policy's options cannot be set on is said
    // as a connection to its host and port that failed, the system's
    // reason beneath. Technique: the sentence of one refusal, as a socket
    // option on the loopback is never refused. Oracle: the sentence.
    #[test]
    fn a_connection_its_options_cannot_be_set_on_is_said_by_its_place() {
        let failed = broken("registry.test:443", std::io::Error::from_raw_os_error(9));
        assert_eq!(
            atomos_error::said(&failed),
            "the connection to registry.test:443 failed: Bad file descriptor (os error 9)"
        );
    }

    // Requirement: decision 0405 point 5 -- the protocol a TLS connection
    // agreed is read in one place, and only what this driver speaks is
    // taken: none (a server without ALPN), or `http/1.1`; any other -- a
    // server that agreed what was never offered -- refused, naming it.
    // Technique: partition of the protocols. Oracle: RFC 7301 section 3.2.
    #[test]
    fn the_protocol_agreed_is_taken_where_this_driver_speaks_it_and_any_other_refused() {
        let at = "registry.test:443";
        assert!(agreed(None, at).is_ok());
        assert!(agreed(Some(b"http/1.1"), at).is_ok());
        for (other, named) in [
            (&b"h2"[..], "\"h2\""),
            (b"http/1.0", "\"http/1.0\""),
            (b"spdy/3", "\"spdy/3\""),
        ] {
            let refused = agreed(Some(other), at).expect_err("not offered");
            assert_eq!(
                atomos_error::said(&refused),
                format!(
                    "TLS refused the server registry.test:443: the server agreed the \
                     application protocol {named}, which was not offered"
                )
            );
        }
    }
}
