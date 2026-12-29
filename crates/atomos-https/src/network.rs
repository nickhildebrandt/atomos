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
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use atomos_cryptography::approved::Need;
use atomos_cryptography::tls::{self, Uninterrupted};
use atomos_http_agent::policy::{self, Family, Policy};
use atomos_http_agent::{
    Address, Connect, Connection, Failure, Forward, Servers, Step, Stream, Times,
};

use crate::proxy::{Proxies, Untunnelled};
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
    /// The machine's store, the client made at its first connection: for
    /// what atomos itself fetches where it names that need, each server
    /// approved for it asked as approved ([`tls::Client::machine_for`]).
    Machine(OnceLock<tls::Client>, Option<Need>),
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
            Self::Machine(..) | Self::Device(..) => Servers::Others,
        }
    }

    /// A connection over TLS to `host` over `stream`, `http/1.1` offered,
    /// and taken where the server agreed it or nothing.
    fn secured(&self, host: &str, stream: Box<dyn Stream>) -> Result<Secured, Failure> {
        let secured = match self {
            Self::Machine(made, need) => {
                let client = if let Some(client) = made.get() {
                    client
                } else {
                    let client = need
                        .map_or_else(tls::Client::machine, tls::Client::machine_for)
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
        agreed(secured.protocol())?;
        Ok(Secured(secured))
    }
}

/// What TLS's `error` is to a request: a refusal of the server -- a root
/// not trusted, a key not confirmed or changed -- or the connection's
/// failure: the stream that failed inside the handshake with its own kind
/// -- a reset, a bound passed -- and the host it was asked of, its cause
/// kept beneath it; any other in its words.
fn refused(error: tls::Error) -> Failure {
    match error {
        tls::Error::Untrusted(_) | tls::Error::Unconfirmed { .. } | tls::Error::Changed { .. } => {
            Failure::Refused(std::io::Error::other(error))
        }
        tls::Error::Transport { host, source } => Failure::Connection(std::io::Error::new(
            source.kind(),
            tls::Error::Transport { host, source },
        )),
        other => Failure::Connection(std::io::Error::other(other.to_string())),
    }
}

/// Whether the protocol a TLS connection agreed by ALPN, `protocol`, is
/// one this driver speaks: none -- a server without ALPN speaks HTTP/1.1 --
/// or `http/1.1` (RFC 7301 section 3.2, decision 0405 point 5).
///
/// # Errors
///
/// [`Failure::Refused`] naming the protocol, for any other: a server that
/// agreed what was never offered.
fn agreed(protocol: Option<&[u8]>) -> Result<(), Failure> {
    match protocol {
        None | Some(b"http/1.1") => Ok(()),
        Some(other) => Err(Failure::Refused(std::io::Error::other(format!(
            "the server agreed the application protocol {:?}, which was not offered",
            String::from_utf8_lossy(other)
        )))),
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

    fn heeding(&mut self, stop: Option<Arc<AtomicBool>>) {
        self.0.set_stop(stop);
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

    fn heeding(&mut self, stop: Option<Arc<AtomicBool>>) {
        self.0.get_mut().heeding(stop);
    }

    fn reusable(&mut self) -> bool {
        self.0.get_mut().reusable()
    }

    fn secured(&self) -> bool {
        true
    }
}

/// The need of the registry of servers atomos approves that a policy's
/// need is: one each, the policy's word taken to the registry's.
const fn approved(need: policy::Need) -> Need {
    match need {
        policy::Need::Build => Need::Build,
        policy::Need::Feeds => Need::Feeds,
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
            trust: Trust::Machine(OnceLock::new(), policy.need().map(approved)),
            proxies: Proxies::default(),
            liveness: None,
            still: None,
            secure_only: false,
        }
    }
}

impl Connect for Network {
    /// A new connection to `address`: directly, or through the proxy that
    /// takes it; over TLS for `https`.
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
                return Err(Failure::Connection(std::io::Error::new(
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
        let unreached = |error: std::io::Error| match proxy {
            Some(proxy) => std::io::Error::new(
                error.kind(),
                Untunnelled::Unreached {
                    proxy: proxy.to_string(),
                    why: error.to_string(),
                },
            ),
            None => error,
        };
        let resolving = times.of(Step::Resolve);
        let addresses = self
            .lookup
            .addresses(host, port, self.family, Some(resolving.at()))
            .map_err(|unresolved| match unresolved {
                Unresolved::Late => Failure::Late(resolving.step()),
                Unresolved::Failed(error) => Failure::Connection(unreached(error)),
                Unresolved::Empty if proxy.is_some() => Failure::Connection(unreached(
                    std::io::Error::new(std::io::ErrorKind::NotFound, "its name has no address"),
                )),
                Unresolved::Empty => Failure::Unfound,
            })?;
        // One deadline for the connection, a tunnel through a proxy and
        // TLS's handshake.
        let connecting = times.of(Step::Connect);
        let stop = times.stop();
        let stream =
            tcp::opened(&addresses, Some(connecting.at()), stop.as_deref()).map_err(|error| {
                if atomos_http_agent::passed(&error) {
                    Failure::Late(connecting.step())
                } else {
                    Failure::Connection(unreached(error))
                }
            })?;
        stream.set_nodelay(true).map_err(Failure::Connection)?;
        if let Some(liveness) = self.liveness {
            tcp::watched(&stream, liveness).map_err(Failure::Connection)?;
        }
        let mut plain: Box<dyn Stream> = Box::new(Plain(Uninterrupted::unbounded(stream)));
        // The tunnel and TLS's handshake heed the request's stop as every
        // wait of the connection does.
        plain.heeding(stop);
        if let (Some(proxy), true) = (proxy, secure) {
            tcp::tunnelled(plain.as_mut(), proxy, &address.authority(), &connecting)?;
        }
        let stream: Box<dyn Stream> = if secure {
            // A handshake that failed once its time had passed failed for
            // that: OpenSSL says a read's timeout in its own words.
            plain.until(connecting.at());
            let secured =
                self.trust
                    .secured(address.host(), plain)
                    .map_err(|failure| match failure {
                        Failure::Connection(_) if Instant::now() >= connecting.at() => {
                            Failure::Late(connecting.step())
                        }
                        other => other,
                    })?;
            Box::new(secured)
        } else {
            plain
        };
        Ok(Connection::new(stream, self.trust.servers(), address))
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
    use atomos_cryptography::tls;
    use atomos_http_agent::Failure;

    use super::{agreed, refused};

    // Requirement: decision 0405 point 5 -- the protocol a TLS connection
    // agreed is read in one place, and only what this driver speaks is
    // taken: none (a server without ALPN), or `http/1.1`; any other -- a
    // server that agreed what was never offered -- refused, naming it.
    // Technique: partition of the protocols. Oracle: RFC 7301 section 3.2.
    #[test]
    fn the_protocol_agreed_is_taken_where_this_driver_speaks_it_and_any_other_refused() {
        assert!(agreed(None).is_ok());
        assert!(agreed(Some(b"http/1.1")).is_ok());
        for other in [&b"h2"[..], b"http/1.0", b"spdy/3"] {
            let refused = agreed(Some(other)).expect_err("not offered");
            let said = atomos_error::said(&refused);
            assert!(said.starts_with("TLS refused the server: "), "{said}");
            assert!(
                said.contains(&format!("{:?}", String::from_utf8_lossy(other))),
                "{said}"
            );
        }
    }

    // Requirement: the stream that fails inside the handshake is said as
    // the connection's failure, with its own kind and the host it was
    // asked of -- a reset is a reset, never a refusal of the server, and
    // never only words (the dyndns block, D-20261224-0120-2). Technique:
    // equivalence classes of the stream's failure (a reset, a bound
    // passed). Oracle: the kind and the words of tls::Error::Transport.
    #[test]
    fn a_handshake_whose_stream_fails_is_said_as_the_stream_s_failure() {
        for kind in [
            std::io::ErrorKind::ConnectionReset,
            std::io::ErrorKind::TimedOut,
        ] {
            let failed = refused(tls::Error::Transport {
                host: "127.0.0.1".to_owned(),
                source: std::io::Error::from(kind),
            });
            let Failure::Connection(error) = &failed else {
                panic!("{failed:?}");
            };
            assert_eq!(error.kind(), kind);
            let said = atomos_error::said(&failed);
            assert!(
                said.contains("TLS with 127.0.0.1: the connection failed inside the handshake"),
                "{said}"
            );
        }
    }
}
