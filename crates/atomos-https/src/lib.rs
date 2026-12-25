// SPDX-License-Identifier: Apache-2.0

//! One HTTPS client (Q-237): `ureq` for HTTP, and a TLS step of this crate's
//! own in its chain of connectors over the one TLS client atomos has,
//! [`atomos_cryptography::tls::Client`] -- the machine's own trust store
//! wherever its distribution keeps it, the host name checked, TLS 1.3 alone
//! (D-20261222-2056-2: TLS 1.2 only as an acknowledged exception for a
//! named service, of which none is granted), the key agreed in the hybrid
//! X25519MLKEM768 wherever the server has it (decision 0066). No list of
//! roots is compiled in: a second trust store ages on its own schedule, and
//! the operator's is the one every other tool on the machine honours.
//!
//! Both sides use it -- `atomos-oci` asking registries and the archive on the
//! build machine, `atomos-dyndns` asking its provider on the machine built --
//! so it depends on `atomos-cryptography`, `atomos-secret`, `ureq`,
//! `atomos-syscall` and `jiff` alone (section 5) -- `atomos-syscall` for the
//! socket options that watch a device's connection for its network gone,
//! `jiff` for the calendar an HTTP date is counted in (decision 0107).
//!
//! **Its callers name none of `ureq`'s types.** A program asks through a
//! [`Client`] made for its [`policy::Policy`] -- one constant a program,
//! every one in [`policy::ALL`], none made elsewhere: the time a request is
//! given, HTTPS unless a reason for plain HTTP is stated, the redirects it
//! follows and the hosts it reaches -- by [`Request`]s of its own, answered
//! as an [`Answer`] or failed as a [`Failure`]. `ureq` is this crate's
//! alone (the owners table's row for it, CONTRIBUTING.md §5d rule 38), the
//! HTTP library under the client, which no other crate depends on.
//!
//! Every client names itself as the system does, `atomos/<version>`
//! ([`USER_AGENT`]): the one identity `os-release` says, never a library's.
//!
//! A request that fails is said as a [`Failure`]: never the address, which
//! the library under the client says in some of its words and which may
//! carry a key in its path or its query, so that a crate a secret passes
//! through holds a cause of atomos's own (CONTRIBUTING.md §6).
//!
//! The machine's resolver is asked again, a few times, where it says its
//! failure is temporary (`Patient`): a router that loses a question now and
//! then is not a registry that is gone. The connection under it is this
//! crate's own `TcpConnector`'s, whose reads and writes a signal never ends
//! (CONTRIBUTING.md §5d rule 38).
//!
//! Every timeout holds to the end of what it bounds, TLS's included: a
//! handshake, and each read or write over TLS, ends by one deadline however
//! many reads of the socket it takes, so that a server sending a byte just
//! inside each read's bound cannot hold a connection past it. `ureq`'s own
//! adapter gave each read of a handshake the whole timeout afresh.
//!
//! No proxy is taken that the client was not handed -- not the
//! environment's `HTTPS_PROXY`, `HTTP_PROXY` or `ALL_PROXY`, which `ureq`
//! reads by default: a variable a unit happens to inherit must not send its
//! fetches elsewhere. The proxies the operator gives are handed in by
//! whoever read them where the operator says them ([`Client::through`],
//! [`Proxies`]), and each request goes through its own scheme's, a
//! redirect's included, no name it takes looked up on the machine: an
//! `https` address is asked through a tunnel, its TLS end to end and the
//! origin's certificate verified; a plain-HTTP one of the proxy itself,
//! each request in absolute form.
//!
//! An answer's body is read by one bounded read alone ([`Request::call`],
//! [`Request::send`], [`Answer`]): its caller states the most bytes it
//! takes and the time the body is given ([`Bound`]), and a body past either
//! is refused as an [`Unread`] that says which.
//!
//! A server that answers 429 or 503 may ask, in its `Retry-After`, to be
//! left alone for a while; [`retry_after`] reads it for the clients that
//! honour one -- the threat feeds' fetcher and the build's fetch scheduler.
//! An HTTP date read anywhere else -- an `Expires`, a `Date`, a
//! `Last-Modified` -- is read by the same reader, [`http_date`], or by
//! [`imf_fixdate`] where the one form a sender must write is the only one
//! taken.
//! The clients themselves wait for nothing: a request is made when it is
//! asked for.
//!
//! A device that carries HTTP over links of its own, one exchange at a
//! time -- a scanner's interfaces of IPP over USB (decision 0305) -- is
//! asked by a client over them ([`Client::over`], [`Links`]): one more
//! connector of the one client, each request over a free link, and a
//! response abandoned half-read read to its end ([`framing`]) or its link
//! reset before the link carries another.
//!
//! A service that admits its clients by a certificate -- mutual TLS -- is
//! asked by a client presenting one ([`Client::trusting_only_presenting`]): a
//! [`tls::Certified`] certificate and key an authority of the operator's
//! issued, shown to every server that asks for it.

#![forbid(unsafe_code)]

mod body;
mod client;
mod closure;
mod failure;
pub mod framing;
mod link;
pub mod policy;
mod proxy;
mod retry;
mod tcp;

use std::fmt;
use std::io::{Read as _, Write as _};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use atomos_cryptography::tls::{self, Clock, Monotonic};
use ureq::unversioned::resolver::{DefaultResolver, Resolver};
use ureq::unversioned::transport::{
    Buffers, ConnectionDetails, Connector, Either, LazyBuffers, NextTimeout, Transport, time,
};

use client::{Confined, Reached};
use closure::Closure;
use link::agent_over;
use tcp::{TcpConnector, Through, deadline};

pub use body::{Answer, Bound, Incoming, Reading, Unread};
pub use client::{Address, Bodied, Bodiless, Client, Request, socket_addresses};
pub use closure::Incomplete;
pub use failure::{Failure, Step};
pub use link::{DRAINED_WITHIN, Link, Links, MADE_READY_WITHIN};
pub use proxy::{Malformed, Proxies, Proxy, Unforwarded, Unreadable, Untunnelled};
pub use retry::{http_date, imf_fixdate, retry_after};
pub use tcp::{StoodStill, stood_still};

/// What an agent is configured with: `ureq`'s builder, which this crate
/// begins from a [`policy::Policy`] and finishes.
pub(crate) type Configuration = ureq::config::ConfigBuilder<ureq::typestate::AgentScope>;

/// An agent with `config`, asking the machine's resolver -- again where it
/// says its failure is temporary -- its connections over TLS where the
/// address is `https`, and through no proxy.
#[cfg(test)]
fn agent(config: Configuration) -> ureq::Agent {
    agent_resolving(config, Patient::default(), Reached::any())
}

/// How an HTTP client of atomos's names itself (RFC 9110, 10.1.5): one
/// product, the system's name and its release, as its `os-release` says them
/// (M24.56) -- nothing of the machine or of a person. The release is the
/// workspace's version, the one every program says (decision 0068), as Cargo
/// states it to this crate: `atomos-version`'s build script runs again on
/// every commit, and this library, below every client, would with it.
pub const USER_AGENT: &str = concat!("atomos/", env!("CARGO_PKG_VERSION"));

/// `config` finished: no proxy, the environment's least of all, and the
/// system's own name for a user agent, [`USER_AGENT`]
/// (`atomos/<version>`, M24.56) -- not `ureq`'s, which names a library, and
/// not one of each client's making. A request whose service asks, in its
/// terms, to be told the program says its own in its header, which `ureq`
/// sends in place of this one.
#[expect(
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
)]
fn finished(config: Configuration) -> ureq::config::Config {
    config.proxy(None).user_agent(USER_AGENT).build()
}

/// How many times a name is asked where the answer is that the failure is
/// temporary, and how long is waited before the second time; twice that
/// before the third.
const ASKED: u32 = 3;
const FIRST_PAUSE: Duration = Duration::from_secs(1);

/// What the C library's resolver says where it could not ask now
/// (`EAI_AGAIN`), as `getaddrinfo` puts it in words, which is all the
/// standard library hands on.
const TEMPORARY: &str = "Temporary failure in name resolution";

/// A resolver -- the machine's, where nothing says -- asked again where it
/// says its failure is temporary: three times at most, a second and then two
/// between. Seen on a build machine whose router loses
/// a question now and then: four of one night's gate runs failed on a name
/// that answered when it was asked again. A name that is not there, or any
/// other failure, is said at once.
#[derive(Debug)]
pub(crate) struct Patient<R = DefaultResolver> {
    asked: R,
    pause: Duration,
}

impl Default for Patient {
    fn default() -> Self {
        Self {
            asked: DefaultResolver::default(),
            pause: FIRST_PAUSE,
        }
    }
}

impl<R: Resolver> Resolver for Patient<R> {
    #[expect(
        clippy::disallowed_types,
        reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
    )]
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: NextTimeout,
    ) -> Result<ureq::unversioned::resolver::ResolvedSocketAddrs, ureq::Error> {
        let mut pause = self.pause;
        let mut asked = 1;
        loop {
            match self.asked.resolve(uri, config, timeout) {
                Err(error) if asked < ASKED && temporary(&error) => {
                    #[expect(
                        clippy::disallowed_methods,
                        reason = "a retry's backoff: the resolver said its failure is temporary, \
                                  and nothing says when a question to it is answered again"
                    )]
                    std::thread::sleep(pause);
                    pause *= 2;
                    asked += 1;
                }
                answered => return answered,
            }
        }
    }
}

/// Whether `error` is the resolver saying it could not ask now.
fn temporary(error: &ureq::Error) -> bool {
    matches!(error, ureq::Error::Io(error) if error.to_string().contains(TEMPORARY))
}

/// An agent with `config`, asking `resolver` for addresses of the hosts
/// `reached` holds alone ([`Confined`]), its connections over TLS where the
/// address is `https`, and through no proxy.
fn agent_resolving(
    config: Configuration,
    resolver: impl Resolver,
    reached: Reached,
) -> ureq::Agent {
    agent_through(config, resolver, Proxies::default(), reached)
}

/// [`agent_resolving`], connecting through the proxy of `proxies` for the
/// scheme of each address asked for, where it takes the host on the port
/// asked for ([`Proxies::taking`]) -- `resolver` never asked for that
/// host, only for the proxy's own address: a tunnel to an `https` target
/// opened through it first, TLS made with the target inside it; a
/// plain-HTTP target asked of the proxy itself, each request in absolute
/// form with the proxy's credentials (RFC 9112 section 3.2.2) -- GET and
/// HEAD alone, any other method refused. Every hop of a request, a
/// proxied one's included, is held to `reached` before anything else
/// ([`Confined`]).
fn agent_through(
    config: Configuration,
    resolver: impl Resolver,
    proxies: Proxies,
    reached: Reached,
) -> ureq::Agent {
    let through = Through {
        proxies,
        resolver: Arc::new(resolver),
    };
    agent_over_tcp(config, through, reached, None)
}

/// [`agent_through`], each wait for input given up -- before an answer
/// begins and within its body alike -- once nothing has arrived for
/// `still`: a peer alive but silent, whose kernel answers every probe, is
/// said as [`StoodStill`] ([`stood_still`]) rather than waited out for the
/// whole of a body's time.
fn agent_standing_still(
    config: Configuration,
    resolver: impl Resolver,
    (proxies, reached): (Proxies, Reached),
    still: Duration,
) -> ureq::Agent {
    let through = Through {
        proxies,
        resolver: Arc::new(resolver),
    };
    agent_over_tcp(config, through, reached, Some(still))
}

/// The agent of `config` over the TCP step `through` makes, every hop held
/// to `reached` ([`Confined`]), standing a silent peer for `still` where it
/// gives a bound, and TLS.
#[expect(
    clippy::disallowed_methods,
    reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
)]
fn agent_over_tcp(
    config: Configuration,
    through: Through,
    reached: Reached,
    still: Option<Duration>,
) -> ureq::Agent {
    ureq::Agent::with_parts(
        finished(config),
        TcpConnector {
            through: Some(through.clone()),
            liveness: None,
            still,
        }
        .chain(TlsConnector::default()),
        Confined {
            reached,
            asked: through,
        },
    )
}

/// An agent that trusts the roots `pem` holds, and only them -- not the
/// machine's store: for a world a test stands up itself, whose servers are
/// certified by an authority of its own and by nothing else. Its servers
/// are atomos's own, so a connection ends only with TLS's closure: any
/// other end it reads fails the request as [`Incomplete`], even after a
/// response whole by its framing (decision 0261, amended 2026-12-23).
///
/// # Errors
///
/// [`tls::Error`] where `pem` holds no certificate OpenSSL reads.
fn agent_trusting_only(
    config: Configuration,
    pem: &str,
    resolver: impl Resolver,
    reached: Reached,
) -> Result<ureq::Agent, tls::Error> {
    Ok(agent_connecting(
        config,
        tls::Client::trusting_only(pem.as_bytes())?,
        Confined {
            reached,
            asked: resolver,
        },
        Servers::Own,
    ))
}

/// [`agent_trusting_only`], presenting `certified` to every server that
/// asks for a certificate: for a server whose own authority is the only one
/// that may certify it, and which admits a client by a certificate that
/// authority issued -- the project's telemetry receiver, taken by the
/// project's root alone (decision 0122, item 7), and a world a test stands
/// up itself. Its servers are atomos's own: a connection ends only with
/// TLS's closure, as for [`agent_trusting_only`].
///
/// # Errors
///
/// [`tls::Error`] where `pem` holds no certificate OpenSSL reads.
fn agent_trusting_only_presenting(
    config: Configuration,
    pem: &str,
    certified: &tls::Certified,
    resolver: impl Resolver,
    reached: Reached,
) -> Result<ureq::Agent, tls::Error> {
    Ok(agent_connecting(
        config,
        tls::Client::trusting_only_presenting(pem.as_bytes(), certified)?,
        Confined {
            reached,
            asked: resolver,
        },
        Servers::Own,
    ))
}

/// An agent with `config`, asking `resolver` for addresses of the hosts
/// `reached` holds alone ([`Confined`]), its connections over TLS where the
/// address is `https` -- on the machine's own trust store -- that speaks
/// TLS 1.2 too, with `service` and with no other host: the one outside
/// service a project acknowledged as speaking nothing newer
/// ([`tls::Client::machine_speaking_tls_1_2_with`], D-20261222-2056-2). Any
/// other host it is asked for, a redirect's included, is refused before a
/// handshake with it begins: a client of [`Client::new`]'s asks the rest.
///
/// # Errors
///
/// [`tls::Error::Untrusted`] where the machine has no trust store, or it
/// yields no root; [`tls::Error::Unmade`] where OpenSSL would not make the
/// client.
fn agent_speaking_tls_1_2_with(
    config: Configuration,
    service: &str,
    resolver: impl Resolver,
    reached: Reached,
) -> Result<ureq::Agent, tls::Error> {
    Ok(agent_connecting(
        config,
        tls::Client::machine_speaking_tls_1_2_with(service)?,
        Confined {
            reached,
            asked: resolver,
        },
        Servers::Others,
    ))
}

/// An agent with `config`, asking `resolver`, its connections over TLS
/// made by `client` where the address is `https`, to `servers`.
#[expect(
    clippy::disallowed_methods,
    reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
)]
fn agent_connecting(
    config: Configuration,
    client: tls::Client,
    resolver: impl Resolver,
    servers: Servers,
) -> ureq::Agent {
    ureq::Agent::with_parts(
        finished(config),
        TcpConnector::default().chain(TlsConnector {
            client: OnceLock::from(client),
            device: None,
            servers,
        }),
        resolver,
    )
}

/// An agent for one device of the local network that certifies itself --
/// a scanner (decision 0224) -- its connections taking the device by the
/// key `confirmed` names and by nothing else: no authority, no name
/// ([`tls::Device`]). With nothing confirmed, no request is made: the
/// handshake ends at the device's certificate, and the error says what it
/// showed ([`Failure::device_refusal`]). It asks `https` addresses alone: a plain
/// `http` one is refused before anything is sent, so that no caller
/// reaches a device past its key by the scheme it writes. Each connection
/// is watched for the device's network gone, and ended within ten seconds
/// of its last word where it is (desktop-quality SC-7), however long the
/// request's own timeouts are: a device that is only slow answers the
/// kernel's probes. No connection is kept idle for the next request: each
/// is closed once its answer is read, so that no connection lies in a pool
/// to be probed while nothing is asked of the device (decision 0224,
/// amended 2026-12-23) -- a handshake on the local network is the price of
/// each request, which an eSCL job's few requests pay. Every hop of a
/// request is held to `reached` ([`Confined`]).
#[expect(
    clippy::disallowed_methods,
    reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
)]
fn agent_for_device(
    config: Configuration,
    confirmed: Option<tls::Fingerprint>,
    reached: Reached,
) -> ureq::Agent {
    ureq::Agent::with_parts(
        finished(
            config
                .https_only(true)
                .max_idle_connections(0)
                .max_idle_connections_per_host(0),
        ),
        device_connector().chain(TlsConnector {
            client: OnceLock::new(),
            device: Some((OnceLock::new(), confirmed)),
            servers: Servers::Others,
        }),
        Confined {
            reached,
            asked: Patient::default(),
        },
    )
}

/// The TCP step of a device's agent: no proxy, each connection watched for
/// the device's network gone ([`tcp::NEARBY`]).
fn device_connector() -> TcpConnector {
    TcpConnector {
        through: None,
        liveness: Some(tcp::NEARBY),
        still: None,
    }
}

/// The TLS step: a connection to an `https` address, wrapped in TLS as
/// atomos's clients speak it ([`tls::Client`]) once it is open; any other
/// passed on as it is.
#[derive(Debug, Default)]
pub(crate) struct TlsConnector {
    /// Made once, at the first connection that needs it, trusting the
    /// machine's store -- or given, trusting the roots given.
    client: OnceLock<tls::Client>,
    /// For an agent of one device: the client that takes a device by its
    /// key, made at its first connection, and the key confirmed for it --
    /// in place of `client`.
    device: Option<(OnceLock<tls::Device>, Option<tls::Fingerprint>)>,
    /// Whose servers the connections reach, as the agent's constructor
    /// says by the trust it gives them: how a connection's end is read.
    servers: Servers,
}

/// Whose servers an agent's TLS connections reach, which its constructor
/// decides by the kind of trust it gives -- no caller chooses -- and which
/// says how the end of a connection is read (decision 0261, amended
/// 2026-12-23; the coordinator's ruling of 22:42).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Servers {
    /// The world's, trusted by the machine's store, or a device's, taken by
    /// its key: an end without TLS's closure is taken where the response
    /// came whole by its framing (RFC 9112 section 9.8).
    #[default]
    Others,
    /// atomos's own, trusted by roots atomos holds -- its own authority's,
    /// a test world's: the closure alone ends a response.
    Own,
}

impl TlsConnector {
    /// The client this step connects with, made at its first use.
    fn client(&self) -> Result<&tls::Client, ureq::Error> {
        if let Some(made) = self.client.get() {
            return Ok(made);
        }
        let made = tls::Client::machine().map_err(said)?;
        Ok(self.client.get_or_init(|| made))
    }

    /// The client of a device's agent, made at its first use.
    fn device(made: &OnceLock<tls::Device>) -> Result<&tls::Device, ureq::Error> {
        if let Some(made) = made.get() {
            return Ok(made);
        }
        let device = tls::Device::new().map_err(said)?;
        Ok(made.get_or_init(|| device))
    }
}

impl<In: Transport> Connector<In> for TlsConnector {
    type Out = Either<In, Tls>;

    fn connect(
        &self,
        details: &ConnectionDetails,
        chained: Option<In>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        let Some(transport) = chained else {
            return Err(ureq::Error::Tls("TLS needs a connection to be made over"));
        };
        if !details.needs_tls() || transport.is_tls() {
            return Ok(Some(Either::A(transport)));
        }
        let host = details
            .uri
            .host()
            .ok_or(ureq::Error::Tls("an https address with no host"))?;
        // The handshake ends by the time to connect, reckoned from when
        // `ureq` named it, before the TCP step took its part.
        let socket = Deadlined::new(
            transport.boxed(),
            deadline(reckoned(details.now), details.timeout),
            details.timeout.reason,
            Monotonic,
        );
        let stream = match &self.device {
            Some((device, confirmed)) => Self::device(device)?.connect(host, socket, *confirmed),
            None => self.client()?.connect(host, socket),
        }
        .map_err(said)?;
        Ok(Some(Either::B(Tls {
            buffers: LazyBuffers::new(
                details.config.input_buffer_size(),
                details.config.output_buffer_size(),
            ),
            stream,
            response: match self.servers {
                Servers::Others => Closure::lenient(),
                Servers::Own => Closure::strict(),
            },
        })))
    }
}

/// `now`, as `ureq` gives it, on the standard library's clock: the moment
/// itself, or this one where it names none.
fn reckoned(now: time::Instant) -> Instant {
    match now {
        time::Instant::Exact(now) => now,
        time::Instant::AlreadyHappened | time::Instant::NotHappening => Instant::now(),
    }
}

/// The transport under TLS, read and written as a stream by OpenSSL: each
/// read and write of one TLS operation -- a handshake, one read, one write
/// -- given what is left of one deadline, set when the operation begins,
/// and failed as `ureq`'s timeout once none is. `ureq`'s own adapter gave
/// each of them the operation's whole timeout afresh. The deadline is
/// reckoned on `C`: the machine's monotonic clock, or a test's.
struct Deadlined<C = Monotonic> {
    transport: Box<dyn Transport>,
    deadline: Option<Instant>,
    reason: ureq::Timeout,
    clock: C,
}

impl<C: Clock> Deadlined<C> {
    fn new(
        transport: Box<dyn Transport>,
        deadline: Option<Instant>,
        reason: ureq::Timeout,
        clock: C,
    ) -> Self {
        Self {
            transport,
            deadline,
            reason,
            clock,
        }
    }

    /// The next operation ending by `timeout`, from now.
    fn until(&mut self, timeout: NextTimeout) {
        self.deadline = deadline(self.clock.now(), timeout);
        self.reason = timeout.reason;
    }

    /// What is left of the deadline, as `ureq` names a timeout.
    fn left(&self) -> Result<NextTimeout, std::io::Error> {
        tcp::left(self.deadline, self.clock.now(), self.reason).map_err(ureq::Error::into_io)
    }
}

impl<C: Clock> std::io::Read for Deadlined<C> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let left = self.left()?;
        self.transport
            .maybe_await_input(left)
            .map_err(ureq::Error::into_io)?;
        let input = self.transport.buffers().input();
        let amount = buffer.len().min(input.len());
        buffer[..amount].copy_from_slice(&input[..amount]);
        self.transport.buffers().input_consume(amount);
        Ok(amount)
    }
}

impl<C: Clock> std::io::Write for Deadlined<C> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let left = self.left()?;
        let output = self.transport.buffers().output();
        let amount = bytes.len().min(output.len());
        output[..amount].copy_from_slice(&bytes[..amount]);
        self.transport
            .transmit_output(amount, left)
            .map_err(ureq::Error::into_io)?;
        Ok(amount)
    }

    /// Nothing is held back: each write is sent as it is made.
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A connection over TLS, its responses followed to where an end of it
/// without TLS's closure may end one, and else is [`Incomplete`].
pub(crate) struct Tls {
    buffers: LazyBuffers,
    stream: tls::Stream<Deadlined>,
    response: Closure,
}

impl fmt::Debug for Tls {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Tls").finish_non_exhaustive()
    }
}

impl Transport for Tls {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        self.stream.get_mut().until(timeout);
        let output = &self.buffers.output()[..amount];
        self.response.sent(output);
        self.stream.write_all(output)?;
        Ok(())
    }

    /// What came, or the end of the connection: its closure, or -- from
    /// the world's and devices' servers alone -- an end without it where
    /// the response came whole by its framing (RFC 9112 section 9.8);
    /// otherwise [`Incomplete`].
    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        self.stream.get_mut().until(timeout);
        let input = self.buffers.input_append_buf();
        let amount = self
            .stream
            .read(input)
            .map_err(|error| self.response.failed(error))?;
        self.response.received(&input[..amount]);
        self.buffers.input_appended(amount);
        Ok(amount > 0)
    }

    fn is_open(&mut self) -> bool {
        self.stream.get_mut().transport.is_open()
    }

    fn is_tls(&self) -> bool {
        true
    }
}

/// What TLS said, as `ureq` says an error: a trust store that is not there,
/// or yields no root, and a device's key refused, as the error itself --
/// which [`Failure::device_refusal`] finds again; the stream failed inside
/// the handshake as `ureq` says a failed stream -- its own timeout, which
/// the deadline of the handshake set, as that timeout, any other with its
/// kind and the host it was asked of; any other in its words.
fn said(error: tls::Error) -> ureq::Error {
    match error {
        tls::Error::Untrusted(_) | tls::Error::Unconfirmed { .. } | tls::Error::Changed { .. } => {
            ureq::Error::Other(Box::new(error))
        }
        tls::Error::Transport { host, source } => {
            if matches!(source.get_ref(), Some(inner) if inner.is::<ureq::Error>()) {
                ureq::Error::from(source)
            } else {
                let kind = source.kind();
                ureq::Error::Io(std::io::Error::new(
                    kind,
                    tls::Error::Transport { host, source },
                ))
            }
        }
        other => ureq::Error::Io(std::io::Error::other(other.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use std::io::BufRead as _;
    use std::path::Path;
    use std::process::{Child, Stdio};
    use std::sync::{Arc, OnceLock, mpsc};
    use std::time::Duration;

    use atomos_cryptography::tls::{self, Uninterrupted};
    use atomos_http::{Head as _, Limits, Request};
    use atomos_testkit::http::{self, Answer, Asked, Greeting, Origin, Settings};
    use atomos_testkit::port::Port;
    use atomos_testkit::timeout::Timeout;
    use ureq::unversioned::transport::{
        Buffers, Connector as _, LazyBuffers, NextTimeout, Transport, time,
    };

    use super::TlsConnector;

    /// `openssl` with `arguments`, in `at`, which has to succeed.
    fn openssl(at: &Path, arguments: &[&str]) {
        let done = atomos_testkit::run::command("openssl")
            .args(arguments)
            .current_dir(at)
            .output()
            .expect("openssl runs");
        assert!(
            done.status.success(),
            "openssl {arguments:?}: {}",
            String::from_utf8_lossy(&done.stderr)
        );
    }

    /// A root, and a server certificate it signs for `name`, in `at`, by
    /// OpenSSL's own command: the reference the agent is held to, as
    /// atomos-cryptography's tests hold its client.
    fn certificates(at: &Path, name: &str) {
        let key = [
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
        ];
        let root = ["-keyout", "root.key", "-out", "root.crt", "-days", "2"];
        openssl(
            at,
            &[
                &["req", "-x509"][..],
                &key,
                &root,
                &["-subj", "/CN=a test's root"],
            ]
            .concat(),
        );
        let subject = format!("/CN={name}");
        let request = [
            "-keyout",
            "server.key",
            "-out",
            "server.csr",
            "-subj",
            &subject,
        ];
        openssl(at, &[&["req"][..], &key, &request].concat());
        std::fs::write(at.join("names.ext"), format!("subjectAltName=DNS:{name}\n"))
            .expect("written");
        openssl(
            at,
            &[
                "x509",
                "-req",
                "-in",
                "server.csr",
                "-CA",
                "root.crt",
                "-CAkey",
                "root.key",
                "-CAcreateserial",
                "-out",
                "server.crt",
                "-days",
                "2",
                "-extfile",
                "names.ext",
            ],
        );
    }

    /// `openssl s_server` with `server.crt`, answering a page, on the port it
    /// says it listens on -- killed when it goes.
    struct Server {
        child: Child,
        port: u16,
    }

    impl Server {
        fn start(at: &Path) -> Self {
            Self::started(at, &[])
        }

        /// The same, with `more` arguments.
        fn started(at: &Path, more: &[&str]) -> Self {
            let mut child = atomos_testkit::run::command("openssl")
                .args(["s_server", "-accept", "127.0.0.1:0", "-cert", "server.crt"])
                .args(["-key", "server.key", "-www"])
                .args(more)
                .current_dir(at)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .expect("openssl s_server");
            let output = child.stdout.take().expect("its output");
            let (said, heard) = mpsc::channel();
            // What it says after its port is read on, so that it never waits
            // on a pipe nobody empties.
            std::thread::spawn(move || {
                for line in std::io::BufReader::new(output)
                    .lines()
                    .map_while(Result::ok)
                {
                    if let Some(address) = line.strip_prefix("ACCEPT ") {
                        let _ = said.send(address.to_owned());
                    }
                }
            });
            let address = atomos_testkit::waited::received(&heard, Timeout::Start)
                .expect("s_server says where it listens");
            let port = address
                .rsplit_once(':')
                .and_then(|(_, port)| port.parse().ok())
                .expect("a port");
            Self { child, port }
        }
    }

    impl Drop for Server {
        fn drop(&mut self) {
            atomos_testkit::run::stopped(&mut self.child);
        }
    }

    /// What the tests' agents are configured with: an answer's patience.
    fn config() -> super::Configuration {
        ureq::Agent::config_builder().timeout_global(Some(Timeout::Answer.duration()))
    }

    /// A directory of the test's own, gone when the test is.
    fn directory(name: &str) -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix(&format!("atomos-https-{name}-"))
            .tempdir()
            .expect("a directory of the test's own")
    }

    /// An agent that trusts `root` in place of the machine's store, or the
    /// store where it is given none, asking for `name` at the loopback: the
    /// answer's status.
    fn asked(root: Option<&Path>, name: &str, port: u16) -> Result<u16, String> {
        let client = OnceLock::new();
        if let Some(root) = root {
            let given = tls::Client::trusting_only(&std::fs::read(root).expect("the root"))
                .expect("a client");
            let _ = client.set(given);
        }
        asked_over(client, name, port)
    }

    /// An agent whose TLS is `client`'s, or the machine's store's where it
    /// holds none, asking for `name` at the loopback: the answer's status.
    #[expect(
        clippy::disallowed_methods,
        reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
    )]
    fn asked_over(client: OnceLock<tls::Client>, name: &str, port: u16) -> Result<u16, String> {
        let config = super::finished(config().http_status_as_error(false));
        let connector = ureq::unversioned::transport::Connector::chain(
            super::TcpConnector::default(),
            TlsConnector {
                client,
                device: None,
                ..TlsConnector::default()
            },
        );
        let agent = ureq::Agent::with_parts(config, connector, Loopback);
        let answer = agent
            .get(&format!("https://{name}:{port}/"))
            .call()
            .map_err(|error| atomos_error::said(&error))?;
        Ok(answer.status().as_u16())
    }

    /// Every name at the loopback.
    #[derive(Debug)]
    struct Loopback;

    impl ureq::unversioned::resolver::Resolver for Loopback {
        #[expect(
            clippy::disallowed_types,
            reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
        )]
        fn resolve(
            &self,
            uri: &ureq::http::Uri,
            _config: &ureq::config::Config,
            _timeout: NextTimeout,
        ) -> Result<ureq::unversioned::resolver::ResolvedSocketAddrs, ureq::Error> {
            let port = uri.port_u16().unwrap_or(443);
            let mut addresses = self.empty();
            addresses.push(std::net::SocketAddr::from(([127, 0, 0, 1], port)));
            Ok(addresses)
        }
    }

    #[test]
    fn a_server_whose_root_is_trusted_is_asked_and_any_other_refused() {
        let temporary = directory("trusted");
        let at = temporary.path();
        certificates(at, "registry.test");
        let server = Server::start(at);
        let port = server.port;
        assert_eq!(
            asked(Some(&at.join("root.crt")), "registry.test", port),
            Ok(200)
        );
        // Its root not trusted: the machine's store holds no root of a
        // test's.
        let why = asked(None, "registry.test", port).expect_err("refused");
        assert!(
            why.contains("TLS with registry.test: certificate verify failed"),
            "{why}"
        );
        // Another name than the certificate's.
        let why = asked(Some(&at.join("root.crt")), "elsewhere.test", port).expect_err("refused");
        assert!(why.contains("certificate verify failed"), "{why}");
        // And the agent a test's world is asked with, its roots given.
        let pem = std::fs::read_to_string(at.join("root.crt")).expect("the root");
        let why = super::agent_trusting_only(
            config(),
            "",
            super::Patient::default(),
            super::Reached::any(),
        )
        .map(|_| ())
        .expect_err("no root");
        assert_eq!(why.to_string(), "the roots given hold no certificate");
        let answer = super::agent_trusting_only(
            config(),
            &pem,
            super::Patient::default(),
            super::Reached::any(),
        )
        .expect("an agent")
        .get(&format!("https://127.0.0.1:{port}/"))
        .call()
        .expect_err("its certificate is for another name")
        .to_string();
        assert!(answer.contains("certificate verify failed"), "{answer}");
    }

    /// Requirement: D-20261222-2056-2 -- an agent speaks TLS 1.2 with the
    /// one outside service a project acknowledged, and with no other host,
    /// while every other agent speaks TLS 1.3 alone. Technique: a server
    /// of TLS 1.2 alone, named both as the acknowledged service and as
    /// another, asked by the agent made for the service and by one of TLS
    /// 1.3 alone. Oracle: RFC 8446 appendix D -- a client whose oldest
    /// version is newer than the server's ends with `protocol_version`.
    #[test]
    fn tls_1_2_is_spoken_with_the_acknowledged_service_and_with_no_other_host() {
        let temporary = directory("acknowledged");
        let at = temporary.path();
        certificates(at, "provider.test");
        let server = Server::started(at, &["-tls1_2"]);
        let root = std::fs::read(at.join("root.crt")).expect("the root");
        let speaking = || {
            OnceLock::from(
                tls::Client::trusting_only_speaking_tls_1_2_with(&root, "provider.test")
                    .expect("a client"),
            )
        };
        assert_eq!(
            asked_over(speaking(), "provider.test", server.port),
            Ok(200)
        );
        let why = asked_over(speaking(), "other.test", server.port).expect_err("refused");
        assert!(
            why.contains(
                "TLS with other.test: this client speaks TLS 1.2 with provider.test alone"
            ),
            "{why}"
        );
        let why =
            asked(Some(&at.join("root.crt")), "provider.test", server.port).expect_err("refused");
        assert!(why.contains("protocol version"), "{why}");
        // The agent the program makes, on the machine's store: any other
        // host -- an address among them -- refused before a handshake.
        let why = super::agent_speaking_tls_1_2_with(
            config(),
            "provider.test",
            Loopback,
            super::Reached::any(),
        )
        .expect("an agent")
        .get(&format!("https://127.0.0.1:{}/", server.port))
        .call()
        .expect_err("another host")
        .to_string();
        assert!(
            why.contains("TLS with 127.0.0.1: this client speaks TLS 1.2 with provider.test alone"),
            "{why}"
        );
    }

    /// A resolver that says the same failure each time, and counts how
    /// often it was asked.
    #[derive(Debug)]
    struct Failing {
        said: &'static str,
        asked: std::sync::atomic::AtomicU32,
    }

    impl ureq::unversioned::resolver::Resolver for Failing {
        #[expect(
            clippy::disallowed_types,
            reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
        )]
        fn resolve(
            &self,
            _: &ureq::http::Uri,
            _: &ureq::config::Config,
            _: NextTimeout,
        ) -> Result<ureq::unversioned::resolver::ResolvedSocketAddrs, ureq::Error> {
            // Ordering: Relaxed -- a count whose own value is all that is read; no other data
            // is published through it.
            self.asked
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Err(ureq::Error::Io(std::io::Error::other(format!(
                "failed to lookup address information: {}",
                self.said
            ))))
        }
    }

    #[test]
    #[expect(
        clippy::disallowed_types,
        reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
    )]
    fn a_name_is_asked_again_only_where_its_failure_is_temporary() {
        use ureq::unversioned::resolver::Resolver as _;

        for (said, times) in [
            ("Temporary failure in name resolution", super::ASKED),
            ("Name or service not known", 1),
        ] {
            let patient = super::Patient {
                asked: Failing {
                    said,
                    asked: std::sync::atomic::AtomicU32::new(0),
                },
                pause: Duration::ZERO,
            };
            let answered = patient.resolve(
                &"https://registry.example/".parse().expect("a URI"),
                &ureq::config::Config::default(),
                NextTimeout {
                    after: time::Duration::NotHappening,
                    reason: ureq::Timeout::Global,
                },
            );
            assert!(
                answered.is_err_and(|error| error.to_string().contains(said)),
                "{said}"
            );
            // Ordering: Relaxed -- the count is read once `resolve`, which made it, has
            // returned; no other data is published through it.
            assert_eq!(
                patient
                    .asked
                    .asked
                    .load(std::sync::atomic::Ordering::Relaxed),
                times,
                "{said}"
            );
        }
    }

    /// A step that makes no connection.
    #[derive(Debug)]
    struct Nothing;

    impl ureq::unversioned::transport::Connector for Nothing {
        type Out = super::tcp::TcpTransport;

        fn connect(
            &self,
            _: &ureq::unversioned::transport::ConnectionDetails,
            _: Option<()>,
        ) -> Result<Option<Self::Out>, ureq::Error> {
            Ok(None)
        }
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
    )]
    fn the_tls_step_with_no_connection_under_it_says_so() {
        let connector =
            ureq::unversioned::transport::Connector::chain(Nothing, TlsConnector::default());
        let failed = ureq::Agent::with_parts(super::finished(config()), connector, Loopback)
            .get("https://registry.test/")
            .call()
            .expect_err("no connection");
        assert!(
            matches!(
                failed,
                ureq::Error::Tls("TLS needs a connection to be made over")
            ),
            "{failed:?}"
        );
    }

    /// A step after the TLS step that notes what it was handed -- as it
    /// says itself, and whether it is open -- and passes it on.
    #[derive(Debug, Default)]
    struct Noting {
        noted: std::sync::Arc<std::sync::Mutex<Vec<(String, bool)>>>,
    }

    impl<In: Transport> ureq::unversioned::transport::Connector<In> for Noting {
        type Out = In;

        fn connect(
            &self,
            _: &ureq::unversioned::transport::ConnectionDetails,
            chained: Option<In>,
        ) -> Result<Option<In>, ureq::Error> {
            let mut chained = chained;
            if let Some(transport) = &mut chained {
                let open = transport.is_open();
                self.noted
                    .lock()
                    .expect("the notes")
                    .push((format!("{transport:?}"), open));
            }
            Ok(chained)
        }
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
    )]
    fn a_connection_over_tls_says_nothing_of_itself_and_is_open_while_its_socket_is() {
        let temporary = directory("noted");
        let at = temporary.path();
        certificates(at, "registry.test");
        // No session tickets: nothing waits on the connection once its
        // handshake is made, until the request is sent.
        let server = Server::started(at, &["-num_tickets", "0"]);
        let root = std::fs::read(at.join("root.crt")).expect("the root");
        let noting = Noting::default();
        let noted = std::sync::Arc::clone(&noting.noted);
        let connector = ureq::unversioned::transport::Connector::chain(
            ureq::unversioned::transport::Connector::chain(
                super::TcpConnector::default(),
                TlsConnector {
                    client: OnceLock::from(tls::Client::trusting_only(&root).expect("a client")),
                    device: None,
                    ..TlsConnector::default()
                },
            ),
            noting,
        );
        let answer = ureq::Agent::with_parts(super::finished(config()), connector, Loopback)
            .get(&format!("https://registry.test:{}/", server.port))
            .call()
            .expect("answered");
        assert_eq!(answer.status().as_u16(), 200);
        let noted = noted.lock().expect("the notes");
        assert_eq!(noted.len(), 1, "{noted:?}");
        assert_eq!(noted[0].0, "B(Tls { .. })");
        assert!(noted[0].1, "a connection nothing waits on is open");
    }

    #[test]
    fn the_step_says_nothing_of_itself_and_tls_s_refusal_is_said_as_its() {
        assert_eq!(
            format!("{:?}", TlsConnector::default()),
            "TlsConnector { client: OnceLock(<uninit>), device: None, servers: Others }"
        );
        // A trust store that is not there is the error itself; any other is
        // said in its words.
        let untrusted = super::said(tls::Error::Untrusted(tls::trust::Error::Nowhere {
            read: "neither is set, ",
        }));
        assert!(matches!(untrusted, ureq::Error::Other(_)), "{untrusted:?}");
        assert!(
            untrusted
                .to_string()
                .contains("no trust store on this machine: neither is set, "),
            "{untrusted}"
        );
        let unmet = super::said(tls::Error::Unmet {
            host: "registry.test".to_owned(),
            why: "refused".to_owned(),
        });
        assert!(matches!(unmet, ureq::Error::Io(_)), "{unmet:?}");
        assert!(
            unmet
                .to_string()
                .contains("TLS with registry.test: refused"),
            "{unmet}"
        );
    }

    /// A device of the local network that certifies itself: TLS as its
    /// `tls::Server` speaks it, and every request answered with `ok`.
    struct Device(Arc<tls::Server>);

    impl Origin for Device {
        fn greeting(&self) -> Greeting {
            Greeting::Tls(Arc::clone(&self.0))
        }

        fn answer(&self, _: &Asked<'_>) -> Answer {
            Answer::new(200).with_body(b"ok".to_vec())
        }
    }

    /// `server` as a device on a port of its own.
    fn device(server: tls::Server) -> http::Server<Device> {
        http::Server::start(Device(Arc::new(server)), Settings::closing("the device"))
    }

    /// How a test's server ends its one connection after its response.
    #[derive(Debug, Clone, Copy)]
    enum Ending {
        /// With TLS's closure, `close_notify`.
        Closed,
        /// Without it: the connection dropped.
        Cut,
    }

    /// What an agent read over one connection to a server over TLS that
    /// answers each request it reads with the next of `responses`, written
    /// whole, and then ends the connection as `ending` says: for each
    /// request of `methods` in turn, the body, or the error its reading
    /// ended with.
    fn exchanged(
        methods: &[&str],
        responses: Vec<&'static [u8]>,
        ending: Ending,
    ) -> Vec<Result<String, std::io::Error>> {
        exchanged_with(Asking::Device, methods, responses, ending)
    }

    /// Who asks in [`exchanged_with`]: an agent of a device, which takes it
    /// by its key and keeps no connection for the next request; one of the
    /// world's servers, which reads an end as a device's agent does but
    /// keeps its connections for the next request -- the server taken here
    /// by its key, as a test cannot write the machine's store; or one of
    /// atomos's own servers, which trusts its root.
    #[derive(Debug, Clone, Copy)]
    enum Asking {
        Device,
        World,
        Own,
    }

    /// [`exchanged`], asked by `asking`'s agent.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test of the transport under ureq's own read of a body, beneath the one bounded read (CONTRIBUTING.md §5d rule 38)"
    )]
    fn exchanged_with(
        asking: Asking,
        methods: &[&str],
        responses: Vec<&'static [u8]>,
        ending: Ending,
    ) -> Vec<Result<String, std::io::Error>> {
        let server = tls::Server::self_certified("localhost").expect("a server");
        let confirmed = server.fingerprint();
        let pem = server.certificate().to_owned();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = Port::of_listener(&listener).expect("its port").number();
        let thread = std::thread::spawn(move || {
            let (socket, _) = listener.accept().expect("a connection");
            let socket = Uninterrupted::new(socket, Timeout::Answer.duration());
            let stream = server.accept(socket).expect("the handshake");
            let mut reader = std::io::BufReader::new(stream);
            for response in responses {
                let mut line = String::new();
                while reader.read_line(&mut line).is_ok_and(|read| read > 2) {
                    line.clear();
                }
                std::io::Write::write_all(reader.get_mut(), response).expect("the response");
            }
            let stream = reader.into_inner();
            match ending {
                Ending::Closed => stream.close(),
                Ending::Cut => drop(stream),
            }
        });
        let (agent, address) = match asking {
            Asking::Device => (
                super::agent_for_device(config(), Some(confirmed), super::Reached::any()),
                format!("https://127.0.0.1:{port}/eSCL/ScannerStatus"),
            ),
            Asking::World => (
                world_keeping_connections(confirmed),
                format!("https://127.0.0.1:{port}/"),
            ),
            Asking::Own => (
                super::agent_trusting_only(
                    config(),
                    &pem,
                    super::Patient::default(),
                    super::Reached::any(),
                )
                .expect("an agent"),
                format!("https://localhost:{port}/"),
            ),
        };
        let read = methods
            .iter()
            .map(|method| {
                let asked = match *method {
                    "HEAD" => agent.head(&address).call(),
                    _ => agent.get(&address).call(),
                };
                asked.map_err(ureq::Error::into_io).and_then(|mut answer| {
                    answer
                        .body_mut()
                        .read_to_string()
                        .map_err(ureq::Error::into_io)
                })
            })
            .collect();
        thread.join().expect("the server ended");
        read
    }

    /// What an agent read of `response`, written whole by a server over TLS
    /// that then ends its connection as `ending` says.
    fn read_through(response: &'static [u8], ending: Ending) -> Result<String, std::io::Error> {
        exchanged(&["GET"], vec![response], ending)
            .pop()
            .expect("one answer")
    }

    /// Whether `error` is the incomplete close of RFC 9112 section 9.8.
    fn incomplete(error: &std::io::Error) -> bool {
        error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<super::Incomplete>())
            .is_some()
    }

    /// RFC 9112 section 9.8, the oracle, at its boundaries: a response
    /// whose connection ends without TLS's closure is complete where it
    /// brought as much as its `Content-Length` said, or its terminal chunk;
    /// one byte short of either, or a body without a length, is not. A
    /// boundary-value table over a server of this crate's TLS.
    #[test]
    fn a_response_cut_without_the_closure_is_complete_only_where_its_framing_says_so() {
        let rows: [(&'static [u8], Option<&str>, &str); 7] = [
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
                Some("hello"),
                "the body exactly at its Content-Length",
            ),
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nhello",
                None,
                "one byte short of its Content-Length",
            ),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
                Some("hello"),
                "chunked, with its last chunk and the trailer's end",
            ),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n",
                Some("hello"),
                "chunked, with its last chunk, the trailer cut",
            ),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nExpires: ne",
                Some("hello"),
                "chunked, with its last chunk, the trailer cut inside a line",
            ),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n",
                None,
                "chunked, without its last chunk",
            ),
            (
                b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nhello",
                None,
                "without a length or chunks",
            ),
        ];
        for (response, whole, row) in rows {
            let read = read_through(response, Ending::Cut);
            if let Some(body) = whole {
                assert_eq!(read.expect(row), body, "{row}");
            } else {
                let error = read.expect_err(row);
                assert!(incomplete(&error), "{row}: {}", atomos_error::said(&error));
                assert_eq!(
                    error.to_string(),
                    "the server ended the connection before its response was whole, \
                     without TLS's close_notify (RFC 9112 section 9.8)",
                    "{row}"
                );
            }
        }
    }

    /// An agent of the world's servers as [`super::agent`] makes it -- the
    /// TCP step without a proxy, the end read by the framing, connections
    /// kept for the next request -- but taking the server by `confirmed`.
    #[expect(
        clippy::disallowed_methods,
        reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
    )]
    fn world_keeping_connections(confirmed: tls::Fingerprint) -> ureq::Agent {
        ureq::Agent::with_parts(
            super::finished(config()),
            super::TcpConnector::default().chain(TlsConnector {
                client: OnceLock::new(),
                device: Some((OnceLock::new(), Some(confirmed))),
                servers: super::Servers::Others,
            }),
            super::Patient::default(),
        )
    }

    /// State transition over one connection: each request's response is
    /// followed from its own first byte -- after a response read whole,
    /// and after a `HEAD`'s, which has no body whatever its length says --
    /// so that a body without a length that a cut ends is incomplete (RFC
    /// 9112 section 9.8) however the connection was used before. Asked by
    /// an agent that keeps its connections, the world's: a device's opens
    /// one for each request (decision 0224, amended 2026-12-23).
    #[test]
    fn each_response_on_a_connection_is_followed_from_its_own_beginning() {
        let cut = |read: &Result<String, std::io::Error>| read.as_ref().is_err_and(incomplete);
        let unframed: &[u8] = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nhello";
        let read = exchanged_with(
            Asking::World,
            &["GET", "GET"],
            vec![
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello".as_slice(),
                unframed,
            ],
            Ending::Cut,
        );
        assert_eq!(read[0].as_deref().ok(), Some("hello"), "{read:?}");
        assert!(cut(&read[1]), "{read:?}");
        let read = exchanged_with(
            Asking::World,
            &["HEAD", "GET"],
            vec![
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n".as_slice(),
                unframed,
            ],
            Ending::Cut,
        );
        assert_eq!(read[0].as_deref().ok(), Some(""), "{read:?}");
        assert!(cut(&read[1]), "{read:?}");
    }

    /// The coordinator's ruling of 2026-12-23 22:42 (decision 0261 as
    /// amended): an agent of atomos's own servers takes no end without
    /// TLS's closure -- a response whose framing a device's agent takes as
    /// whole at such an end is incomplete to it -- and with the closure
    /// takes what the framing allows. A pairwise table over the two kinds
    /// of trust and the two ends, oracle the ruling and RFC 9112 section
    /// 9.8.
    #[test]
    fn an_agent_of_atomos_s_own_servers_takes_no_end_without_the_closure() {
        let trailer_cut: &'static [u8] =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n";
        let unframed: &'static [u8] = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nhello";
        let once = |asking, response, ending| {
            exchanged_with(asking, &["GET"], vec![response], ending)
                .pop()
                .expect("one answer")
        };
        // Cut: the device's agent takes the chunked response whole by its
        // framing; the own agent does not.
        assert_eq!(
            once(Asking::Device, trailer_cut, Ending::Cut).expect("whole by its framing"),
            "hello"
        );
        for response in [trailer_cut, unframed] {
            let error = once(Asking::Own, response, Ending::Cut).expect_err("cut");
            assert!(incomplete(&error), "{}", atomos_error::said(&error));
        }
        // Closed: both take the response, the unframed one at the closure.
        for response in [trailer_cut, unframed] {
            assert_eq!(
                once(Asking::Own, response, Ending::Closed).expect("closed"),
                "hello"
            );
        }
    }

    /// With TLS's closure, a body without a length is complete at it (RFC
    /// 9112 section 9.8), and one short of its `Content-Length` is still
    /// cut short, by HTTP's own framing.
    #[test]
    fn a_response_ended_by_the_closure_is_complete_where_its_framing_allows() {
        let read = read_through(
            b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nhello",
            Ending::Closed,
        );
        assert_eq!(read.expect("the closure ends it"), "hello");
        let short = read_through(
            b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nhello",
            Ending::Closed,
        );
        let error = short.expect_err("one byte short");
        assert_eq!(
            error.kind(),
            std::io::ErrorKind::UnexpectedEof,
            "{}",
            atomos_error::said(&error)
        );
    }

    #[test]
    fn a_device_agent_asks_a_device_by_the_key_confirmed_for_it() {
        let server = tls::Server::self_certified("scanner").expect("a device");
        let confirmed = server.fingerprint();
        let device = device(server);
        let port = device.address().port();
        let agent = super::agent_for_device(config(), Some(confirmed), super::Reached::any());
        // Twice, each answer closing its connection: the second made by
        // the client the first made.
        for _ in 0..2 {
            let answer = agent
                .get(&format!("https://127.0.0.1:{port}/eSCL/ScannerStatus"))
                .call()
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            assert_eq!(answer.status().as_u16(), 200);
        }
        assert_eq!(
            device.record(|record| (record.accepted, record.exchanges.len())),
            (2, 2)
        );
        // A plain address is refused before anything is sent.
        let plain = agent
            .get(&format!("http://127.0.0.1:{port}/eSCL/ScannerStatus"))
            .call()
            .expect_err("no plain HTTP");
        assert!(
            matches!(plain, ureq::Error::RequireHttpsOnly(_)),
            "{plain:?}"
        );
    }

    #[test]
    fn a_device_s_agent_watches_its_connections_for_a_network_gone_and_no_other_does() {
        // Oracle: SC-7 asks it of a scanner's connections alone; every
        // other agent keeps the kernel's own (`tcp.rs` holds what each
        // option is to the kernel's).
        assert_eq!(super::device_connector().liveness, Some(super::tcp::NEARBY));
        assert!(super::device_connector().through.is_none());
        assert_eq!(super::TcpConnector::default().liveness, None);
    }

    // Requirement: a device's connection is not kept idle for the next
    // request, where the kernel would probe it while nothing is asked
    // (decision 0224, amended 2026-12-23). Technique: state transition --
    // two requests in a row to a device that keeps each connection open
    // for more. Oracle: the device's own count of the connections it took:
    // one for each request, where an agent that pools reuses the first.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test of the transport under ureq's own read of a body, beneath the one bounded read (CONTRIBUTING.md §5d rule 38)"
    )]
    fn a_device_s_agent_keeps_no_connection_idle_between_its_requests() {
        let server = tls::Server::self_certified("scanner").expect("a device");
        let confirmed = server.fingerprint();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = atomos_testkit::port::Port::of_listener(&listener)
            .map(|port| port.address())
            .expect("its address")
            .port();
        let device = std::thread::spawn(move || {
            let (mut connections, mut answered) = (0, 0);
            while answered < 2 {
                let (socket, _) = listener.accept().expect("a connection");
                connections += 1;
                let socket = Uninterrupted::new(socket, Timeout::Answer.duration());
                let Ok(stream) = server.accept(socket) else {
                    continue;
                };
                let mut reader = std::io::BufReader::new(stream);
                // Each request on the connection answered, the connection
                // kept open for another, until the client closes it.
                let mut line = String::new();
                while answered < 2 && reader.read_line(&mut line).is_ok_and(|read| read > 0) {
                    if line == "\r\n" {
                        answered += 1;
                        let _ = std::io::Write::write_all(
                            reader.get_mut(),
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
                        );
                    }
                    line.clear();
                }
            }
            connections
        });
        let agent = super::agent_for_device(config(), Some(confirmed), super::Reached::any());
        #[expect(
            clippy::disallowed_methods,
            reason = "the agent's configuration read back, as atomos-https made it (CONTRIBUTING.md §5d rule 38)"
        )]
        let kept = (
            agent.config().max_idle_connections(),
            agent.config().max_idle_connections_per_host(),
        );
        assert_eq!(kept, (0, 0));
        for _ in 0..2 {
            let answer = agent
                .get(&format!("https://127.0.0.1:{port}/eSCL/ScannerStatus"))
                .call()
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            assert_eq!(answer.into_body().read_to_string().expect("read"), "ok");
        }
        assert_eq!(device.join().expect("the device ended"), 2);
    }

    #[test]
    fn a_device_agent_refuses_an_unconfirmed_or_changed_key_and_says_which() {
        let server = tls::Server::self_certified("scanner").expect("a device");
        let shown = server.fingerprint().to_string();
        let device = device(server);
        let port = device.address().port();
        let address = format!("https://127.0.0.1:{port}/eSCL/ScannerStatus");
        let unconfirmed = super::agent_for_device(config(), None, super::Reached::any())
            .get(&address)
            .call()
            .map_err(super::Failure::from)
            .expect_err("no key confirmed");
        match unconfirmed.device_refusal() {
            Some(tls::Error::Unconfirmed { presented, .. }) => {
                assert_eq!(presented.key.to_string(), shown);
            }
            other => panic!("not unconfirmed: {other:?}"),
        }
        let elsewhere = tls::Fingerprint::of(b"another key");
        let changed = super::agent_for_device(config(), Some(elsewhere), super::Reached::any())
            .get(&address)
            .call()
            .map_err(super::Failure::from)
            .expect_err("another key confirmed");
        match changed.device_refusal() {
            Some(tls::Error::Changed {
                presented,
                confirmed,
                ..
            }) => {
                assert_eq!(presented.key.to_string(), shown);
                assert_eq!(confirmed, &elsewhere.to_string());
            }
            other => panic!("not changed: {other:?}"),
        }
        // Both connections taken, and neither came to a request: the
        // handshake is where each agent refused.
        assert_eq!(
            device.record(|record| (record.accepted, record.exchanges.len())),
            (2, 0)
        );
    }

    #[test]
    fn a_failure_that_is_no_device_s_refusal_is_none() {
        let untrusted = super::Failure::from(super::said(tls::Error::Untrusted(
            tls::trust::Error::Nowhere {
                read: "neither is set, ",
            },
        )));
        assert!(untrusted.device_refusal().is_none());
        let unmet = super::Failure::from(super::said(tls::Error::Unmet {
            host: "scanner".to_owned(),
            why: "refused".to_owned(),
        }));
        assert!(unmet.device_refusal().is_none());
        assert!(super::Failure::Unfound.device_refusal().is_none());
    }

    #[test]
    fn the_machine_s_own_agent_trusts_the_machine_s_store_alone() {
        // A server whose root is a test's: refused by the agent every caller
        // makes, which knows no root the machine's store does not hold.
        let temporary = directory("store");
        let at = temporary.path();
        certificates(at, "127.0.0.1");
        let server = Server::start(at);
        let refused = super::agent(config())
            .get(&format!("https://127.0.0.1:{}/", server.port))
            .call()
            .expect_err("refused")
            .to_string();
        assert!(refused.contains("certificate verify failed"), "{refused}");
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
    )]
    fn no_agent_takes_a_proxy_whatever_its_configuration_names() {
        // `ureq` writes the environment's HTTPS_PROXY, HTTP_PROXY or
        // ALL_PROXY into this very field when a configuration is begun
        // (`Config::default`); a builder that names one is the same case.
        let proxied = || {
            ureq::Agent::config_builder().proxy(Some(
                ureq::Proxy::new("http://proxy.invalid:3128").expect("a proxy"),
            ))
        };
        assert!(proxied().build().proxy().is_some(), "ureq would take it");
        assert!(super::finished(proxied()).proxy().is_none());
        assert!(super::agent(proxied()).config().proxy().is_none());
        assert!(
            super::agent_resolving(proxied(), Loopback, super::Reached::any())
                .config()
                .proxy()
                .is_none()
        );
        let temporary = directory("proxy");
        certificates(temporary.path(), "registry.test");
        let pem = std::fs::read_to_string(temporary.path().join("root.crt")).expect("the root");
        let agent = super::agent_trusting_only(
            proxied(),
            &pem,
            super::Patient::default(),
            super::Reached::any(),
        )
        .expect("an agent");
        assert!(agent.config().proxy().is_none());
    }

    /// A clock that moves only as the test moves it: what a transport's
    /// peer takes is dated on it, never waited for.
    #[derive(Debug, Clone)]
    struct Moved(std::sync::Arc<std::sync::Mutex<std::time::Instant>>);

    impl Moved {
        fn new() -> Self {
            Self(std::sync::Arc::new(std::sync::Mutex::new(
                std::time::Instant::now(),
            )))
        }

        /// The clock moved on by `by`.
        fn on(&self, by: Duration) {
            *self.0.lock().expect("the clock") += by;
        }
    }

    impl super::Clock for Moved {
        fn now(&self) -> std::time::Instant {
            *self.0.lock().expect("the clock")
        }
    }

    /// A transport whose peer gives a byte, or takes what is sent, `pause`
    /// on `clock` after it was asked: noting the timeout each wait is
    /// given.
    #[derive(Debug)]
    struct Dripping {
        buffers: LazyBuffers,
        pause: Duration,
        clock: Moved,
        given: std::sync::Arc<std::sync::Mutex<Vec<NextTimeout>>>,
    }

    impl Dripping {
        fn new(pause: Duration, clock: Moved) -> Self {
            Self {
                buffers: LazyBuffers::new(64, 64),
                pause,
                clock,
                given: std::sync::Arc::default(),
            }
        }
    }

    impl Transport for Dripping {
        fn buffers(&mut self) -> &mut dyn Buffers {
            &mut self.buffers
        }

        fn transmit_output(&mut self, _: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
            self.given.lock().expect("the notes").push(timeout);
            self.clock.on(self.pause);
            Ok(())
        }

        fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
            self.given.lock().expect("the notes").push(timeout);
            self.clock.on(self.pause);
            self.buffers.input_append_buf()[0] = b'x';
            self.buffers.input_appended(1);
            Ok(true)
        }

        fn is_open(&mut self) -> bool {
            true
        }
    }

    /// The timeouts `given` noted since it was last asked, in milliseconds,
    /// each of `reason`.
    fn noted(given: &std::sync::Mutex<Vec<NextTimeout>>, reason: ureq::Timeout) -> Vec<u128> {
        given
            .lock()
            .expect("the notes")
            .drain(..)
            .map(|timeout| {
                assert_eq!(timeout.reason, reason, "{timeout:?}");
                timeout.after.as_millis()
            })
            .collect()
    }

    #[test]
    fn every_read_and_write_of_one_tls_operation_ends_by_one_deadline() {
        use std::io::{Read as _, Write as _};

        let clock = Moved::new();
        let dripping = Dripping::new(Duration::from_millis(20), clock.clone());
        let given = std::sync::Arc::clone(&dripping.given);
        let bound = Duration::from_millis(50);
        let mut socket =
            super::Deadlined::new(Box::new(dripping), None, ureq::Timeout::Global, clock);
        let operation = NextTimeout {
            after: time::Duration::Exact(bound),
            reason: ureq::Timeout::RecvBody,
        };
        // A byte every 20 ms on the socket's clock, each well inside the
        // operation's 50: read byte by byte, as OpenSSL reads a record that
        // trickles in, the operation still ends by its deadline, as the
        // timeout `ureq` named -- after the third byte, each wait given what
        // was left of the deadline when it began.
        socket.until(operation);
        let mut read = 0;
        let ended = loop {
            match socket.read(&mut [0; 1]) {
                Ok(amount) => read += amount,
                Err(error) => break ureq::Error::from(error),
            }
        };
        assert!(
            matches!(ended, ureq::Error::Timeout(ureq::Timeout::RecvBody)),
            "{ended:?}"
        );
        assert_eq!(read, 3, "bytes read before the deadline");
        assert_eq!(noted(&given, ureq::Timeout::RecvBody), [50, 30, 10]);
        // A write the same way; nothing is held back to flush.
        socket.until(operation);
        let mut written = 0;
        let ended = loop {
            match socket.write(b"y") {
                Ok(amount) => written += amount,
                Err(error) => break ureq::Error::from(error),
            }
        };
        assert!(
            matches!(ended, ureq::Error::Timeout(ureq::Timeout::RecvBody)),
            "{ended:?}"
        );
        assert_eq!(written, 3, "bytes written before the deadline");
        assert_eq!(noted(&given, ureq::Timeout::RecvBody), [50, 30, 10]);
        socket.flush().expect("nothing to flush");
        // An operation `ureq` bounds by nothing waits as long as it takes.
        socket.until(NextTimeout {
            after: time::Duration::NotHappening,
            reason: ureq::Timeout::Global,
        });
        socket.read_exact(&mut [0; 2]).expect("read on");
        assert_eq!(
            given
                .lock()
                .expect("the notes")
                .last()
                .map(|timeout| timeout.after),
            Some(time::Duration::NotHappening)
        );
    }

    #[test]
    fn the_moment_ureq_names_is_read_on_the_standard_library_s_clock() {
        let then = std::time::Instant::now();
        assert_eq!(super::reckoned(time::Instant::Exact(then)), then);
        for unnamed in [time::Instant::AlreadyHappened, time::Instant::NotHappening] {
            let before = std::time::Instant::now();
            let reckoned = super::reckoned(unnamed);
            assert!(reckoned >= before && reckoned <= std::time::Instant::now());
        }
    }

    #[test]
    fn a_server_that_drips_its_hello_is_given_up_on_when_the_time_to_connect_is_over() {
        // A server that answers a hello with a TLS record's header for
        // 16 KiB and then a byte every 20 ms: each read of the handshake
        // gets a byte well inside its bound. The handshake ends all the
        // same once the agent's 300 ms are over -- not 16 384 bytes later.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let listening = Port::of_listener(&listener).expect("its port");
        let port = listening.number();
        let dripping = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("a connection");
            let started = std::time::Instant::now();
            let mut sent = 0_usize;
            let header = [0x16_u8, 0x03, 0x03, 0x40, 0x00];
            while started.elapsed() < Timeout::Answer.duration() {
                let byte = header.get(sent).copied().unwrap_or(0);
                if std::io::Write::write_all(&mut stream, &[byte]).is_err() {
                    break;
                }
                sent += 1;
                #[expect(
                    clippy::disallowed_methods,
                    reason = "debt (ci/pauses.tsv): the server drips its hello a byte every 20 ms, \
                              so that each read is within its bound and the time to connect passes; the \
                              event it should wait on instead: a clock the test moves, handed to the agent"
                )]
                std::thread::sleep(Duration::from_millis(20));
            }
            sent
        });
        let bound = Duration::from_millis(300);
        let started = std::time::Instant::now();
        let failed = super::agent(config().timeout_global(Some(bound)))
            .get(&format!("https://127.0.0.1:{port}/"))
            .call()
            .expect_err("never made");
        let took = started.elapsed();
        assert!(
            failed.to_string().contains("timeout: global"),
            "{}",
            atomos_error::said(&failed)
        );
        assert!(took >= bound, "{took:?}");
        assert!(took < Timeout::Answer.duration() / 2, "held for {took:?}");
        // The server stopped dripping once the client had gone.
        let sent = dripping.join().expect("the server");
        assert!(sent < 16_384, "{sent} bytes dripped");
    }

    /// A server of plain HTTP that answers every request with `ok`.
    fn answering() -> http::Server<impl Origin> {
        http::Server::start(
            |_: &Asked<'_>| Answer::new(200).with_body(b"ok".to_vec()),
            Settings::closing("the target"),
        )
    }

    /// The test's own request, sent to a proxy to learn whether the agent's
    /// connection was the one before it: a whole head, as a proxy reads it.
    const PROBE: &str = "GET /probe HTTP/1.1\r\n\r\n";

    /// The head `stream` sends next, as the one reader of heads reads it
    /// and writes it again; nothing where none comes whole.
    fn head_of(stream: &mut impl std::io::Read) -> String {
        atomos_http::receive::<Request>(stream, &Limits::STANDARD)
            .ok()
            .flatten()
            .map_or_default(|request| String::from_utf8_lossy(&request.written()).into_owned())
    }

    /// A proxy of the test's own, for one connection: the head it was sent,
    /// answered with `answer` -- and, where that is a `200`, the client
    /// joined to the target its `CONNECT` names, at the loopback.
    fn tunnelling(answer: &'static str) -> (u16, std::thread::JoinHandle<String>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = Port::of_listener(&listener).expect("its port").number();
        let thread = std::thread::spawn(move || {
            let (client, _) = listener.accept().expect("a connection");
            let within = Timeout::Answer.duration();
            let mut from_client = Uninterrupted::new(client.try_clone().expect("a clone"), within);
            let head = head_of(&mut from_client);
            let mut to_client = Uninterrupted::new(client, within);
            std::io::Write::write_all(&mut to_client, answer.as_bytes()).expect("answered");
            if answer.starts_with("HTTP/1.1 200") {
                let target_port = head
                    .split_whitespace()
                    .nth(1)
                    .and_then(|target| target.rsplit_once(':'))
                    .and_then(|(_, port)| port.parse::<u16>().ok())
                    .expect("a target");
                let target =
                    std::net::TcpStream::connect(("127.0.0.1", target_port)).expect("the target");
                let mut to_target =
                    Uninterrupted::new(target.try_clone().expect("a clone"), within);
                let mut from_target = Uninterrupted::new(target, within);
                // The client's end passed on as the target's: a client that
                // hangs up is not waited on by a target that waits for it.
                let onward = std::thread::spawn(move || {
                    let _ = std::io::copy(&mut from_client, &mut to_target);
                    let _ = to_target.get_ref().shutdown(std::net::Shutdown::Write);
                });
                let _ = std::io::copy(&mut from_target, &mut to_client);
                let _ = to_client.get_ref().shutdown(std::net::Shutdown::Both);
                let _ = onward.join();
            }
            head
        });
        (port, thread)
    }

    /// An answer of `ok`, its connection closed after it.
    const OK: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";

    /// A server of the test's own, for one connection: the head it was
    /// sent, answered with `answer`.
    fn heard_once(answer: &'static str) -> (u16, std::thread::JoinHandle<String>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = Port::of_listener(&listener).expect("its port").number();
        let thread = std::thread::spawn(move || {
            let (client, _) = listener.accept().expect("a connection");
            let mut client = Uninterrupted::new(client, Timeout::Answer.duration());
            let head = head_of(&mut client);
            let _ = std::io::Write::write_all(&mut client, answer.as_bytes());
            head
        });
        (port, thread)
    }

    /// A forward proxy of the test's own: the heads of the `requests` its
    /// first connection carries, each answered `ok` and the connection
    /// kept; then the head its next connection sends.
    fn forwarding(requests: usize) -> (u16, std::thread::JoinHandle<(Vec<String>, String)>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = Port::of_listener(&listener).expect("its port").number();
        let thread = std::thread::spawn(move || {
            let within = Timeout::Answer.duration();
            let (client, _) = listener.accept().expect("a connection");
            let mut client = Uninterrupted::new(client, within);
            let heads = (0..requests)
                .map(|_| {
                    let head = head_of(&mut client);
                    std::io::Write::write_all(
                        &mut client,
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
                    )
                    .expect("answered");
                    head
                })
                .collect();
            let (next, _) = listener.accept().expect("a second connection");
            let next = head_of(&mut Uninterrupted::new(next, within));
            (heads, next)
        });
        (port, thread)
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test of the transport under ureq's own read of a body, beneath the one bounded read (CONTRIBUTING.md §5d rule 38)"
    )]
    fn a_plain_address_is_asked_of_a_forward_proxy_in_absolute_form_with_its_credentials() {
        let answering = answering();
        let target = answering.address().port();
        let (port, proxy) = forwarding(2);
        // `p@ss`, percent-encoded as a URL's credentials are; and the
        // archive's host spared on the port the test's own server is at.
        let through = super::Proxy::read(&format!("http://user:p%40ss@proxy.test:{port}"))
            .expect("a proxy")
            .sparing(&format!("archive.test:{target}"))
            .expect("reads");
        let agent = super::agent_through(config(), Loopback, both(through), super::Reached::any());
        let paths = ["/pool/a.deb", "/dists/trixie/InRelease?by-hash=1"];
        for path in paths {
            let body = agent
                .get(&format!("http://archive.test:8080{path}"))
                .call()
                .expect("answered by the proxy")
                .body_mut()
                .read_to_string()
                .expect("a body");
            assert_eq!(body, "ok");
        }
        // The same host on the port no_proxy names is asked directly.
        let body = agent
            .get(&format!("http://archive.test:{target}/"))
            .call()
            .expect("answered directly")
            .body_mut()
            .read_to_string()
            .expect("a body");
        assert_eq!(body, "ok");
        let mut probe = std::net::TcpStream::connect(("127.0.0.1", port)).expect("the proxy");
        std::io::Write::write_all(&mut probe, PROBE.as_bytes()).expect("written");
        let (heads, next) = proxy.join().expect("the proxy");
        // Both requests over the one connection, each in absolute form
        // with the credentials, the target's own Host kept; no `CONNECT`.
        assert_eq!(heads.len(), paths.len());
        for (head, path) in heads.iter().zip(paths) {
            assert!(
                head.starts_with(&format!(
                    "GET http://archive.test:8080{path} HTTP/1.1\r\n\
                     Proxy-Authorization: Basic dXNlcjpwQHNz\r\n"
                )),
                "{head}"
            );
            assert!(
                head.to_ascii_lowercase()
                    .contains("\r\nhost: archive.test:8080\r\n"),
                "{head}"
            );
            assert!(!head.contains("CONNECT"), "{head}");
        }
        // The next connection the proxy took is the test's own: the agent
        // asked the spared host without it.
        assert_eq!(next, PROBE);
    }

    /// `proxy` for addresses of both schemes.
    fn both(proxy: super::Proxy) -> super::Proxies {
        super::Proxies {
            http: Some(proxy.clone()),
            https: Some(proxy),
        }
    }

    /// The proxies' names and `inside.test` at the loopback, and every
    /// other refused: the resolver of a network whose machines know their
    /// own names alone and reach every other through a proxy.
    #[derive(Debug)]
    struct Inside;

    impl ureq::unversioned::resolver::Resolver for Inside {
        #[expect(
            clippy::disallowed_types,
            reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
        )]
        fn resolve(
            &self,
            uri: &ureq::http::Uri,
            config: &ureq::config::Config,
            timeout: NextTimeout,
        ) -> Result<ureq::unversioned::resolver::ResolvedSocketAddrs, ureq::Error> {
            match uri.host() {
                Some("proxy.test" | "plain-proxy.test" | "inside.test") => {
                    Loopback.resolve(uri, config, timeout)
                }
                _ => Err(ureq::Error::HostNotFound),
            }
        }
    }

    /// The head a request of `agent` to a server of the test's own sends,
    /// with `named` as its own `User-Agent` header where it gives one.
    fn head_sent(agent: &ureq::Agent, named: Option<&str>) -> String {
        let (port, server) = heard_once(OK);
        let request = agent.get(&format!("http://127.0.0.1:{port}/"));
        let request = match named {
            Some(named) => request.header("User-Agent", named),
            None => request,
        };
        let answered = request.call().map(|answer| answer.status().as_u16());
        let head = server.join().expect("the server");
        assert_eq!(answered.ok(), Some(200), "{head}");
        // A field's name is the same in any case (RFC 9110 5.1).
        head.to_ascii_lowercase()
    }

    /// Requirement: M24.56, the agent's name is one product, the system's
    /// name and the workspace's version said apart. Technique:
    /// specification check. Oracle: RFC 9110 10.1.5's `product = token
    /// ["/" product-version]`, its token RFC 9110 5.6.2's characters.
    #[test]
    fn the_user_agent_is_one_product_the_name_and_the_version() {
        let token = |text: &str| {
            !text.is_empty()
                && text
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
        };
        let (name, version) = super::USER_AGENT
            .split_once('/')
            .expect("a product version");
        assert_eq!((name, version), ("atomos", env!("CARGO_PKG_VERSION")));
        assert!(token(name) && token(version), "{}", super::USER_AGENT);
    }

    /// Requirement: M24.56, every client names the system as its
    /// `os-release` does, and a service's terms may ask for the program.
    /// Technique: one request per way an agent is made. Oracle: the head
    /// the server received (RFC 9110 10.1.5).
    #[test]
    fn every_agent_names_the_system_unless_its_request_names_the_program() {
        let named = format!("\r\nuser-agent: {}\r\n", super::USER_AGENT);
        // Whatever the configuration said: a client of its own making, and
        // ureq's own.
        let own = config().user_agent("another/1");
        for agent in [
            super::agent_resolving(config(), Loopback, super::Reached::any()),
            super::agent_resolving(own, Loopback, super::Reached::any()),
        ] {
            let head = head_sent(&agent, None);
            assert!(head.contains(&named), "{head}");
            assert_eq!(head.matches("user-agent:").count(), 1, "{head}");
        }
        // A request that names its program, as MET's terms ask.
        let head = head_sent(
            &super::agent_resolving(config(), Loopback, super::Reached::any()),
            Some("atomos-forecasts/1"),
        );
        assert!(
            head.contains("\r\nuser-agent: atomos-forecasts/1\r\n"),
            "{head}"
        );
        assert_eq!(head.matches("user-agent:").count(), 1, "{head}");
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test of the transport under ureq's own read of a body, beneath the one bounded read (CONTRIBUTING.md §5d rule 38)"
    )]
    fn with_a_proxy_no_name_it_takes_is_looked_up_on_the_machine() {
        // A plain-HTTP address, asked of the forward proxy: answered,
        // though the machine's resolver knows no `archive.test`.
        let (port, forward) = heard_once(OK);
        let through = super::Proxy::read(&format!("http://proxy.test:{port}")).expect("a proxy");
        let body = super::agent_through(config(), Inside, both(through), super::Reached::any())
            .get("http://archive.test/pool/a.deb")
            .call()
            .map_err(|error| atomos_error::said(&error))
            .and_then(|mut answer| {
                answer
                    .body_mut()
                    .read_to_string()
                    .map_err(|error| atomos_error::said(&error))
            });
        if body.is_err() {
            // The agent never came by: the proxy's one connection is the
            // test's own, so that it ends.
            let mut probe = std::net::TcpStream::connect(("127.0.0.1", port)).expect("the proxy");
            std::io::Write::write_all(&mut probe, PROBE.as_bytes()).expect("written");
        }
        let head = forward.join().expect("the proxy");
        assert_eq!(body.as_deref(), Ok("ok"));
        assert!(
            head.starts_with("GET http://archive.test/pool/a.deb HTTP/1.1\r\n"),
            "{head}"
        );
        // An `https` address, tunnelled: the proxy is asked, and its
        // refusal is what the agent says -- not a name it could not find.
        let (port, tunnel) = tunnelling("HTTP/1.1 403 Forbidden\r\n\r\n");
        let through = super::Proxy::read(&format!("http://proxy.test:{port}")).expect("a proxy");
        let refused = super::agent_through(config(), Inside, both(through), super::Reached::any())
            .get("https://registry.test/v2/")
            .call()
            .expect_err("refused by the proxy");
        let said = atomos_error::said(&refused);
        if !said.contains("refused the tunnel") {
            let mut probe = std::net::TcpStream::connect(("127.0.0.1", port)).expect("the proxy");
            std::io::Write::write_all(&mut probe, PROBE.as_bytes()).expect("written");
        }
        let head = tunnel.join().expect("the proxy");
        assert!(said.contains("refused the tunnel"), "{said}");
        assert!(
            head.starts_with("CONNECT registry.test:443 HTTP/1.1\r\n"),
            "{head}"
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
    )]
    fn a_secure_address_is_tunnelled_and_its_tls_made_with_the_origin_by_its_name() {
        let temporary = directory("tunnel");
        let at = temporary.path();
        certificates(at, "registry.test");
        let server = Server::start(at);
        let root = std::fs::read(at.join("root.crt")).expect("the root");
        // Asking `name` at the server through a tunnelling proxy of the
        // test's own named `proxy.test`: the answer's status, and what the
        // proxy was sent.
        let through_to = |name: &str| {
            let (port, proxy) = tunnelling("HTTP/1.1 200 Connection established\r\n\r\n");
            let answer = {
                let through = super::Proxy::read(&format!("http://user:secret@proxy.test:{port}"))
                    .expect("a proxy");
                let client = OnceLock::from(tls::Client::trusting_only(&root).expect("a client"));
                let connector = ureq::unversioned::transport::Connector::chain(
                    super::TcpConnector {
                        through: Some(super::Through {
                            proxies: both(through),
                            resolver: std::sync::Arc::new(Loopback),
                        }),
                        liveness: None,
                        still: None,
                    },
                    TlsConnector {
                        client,
                        device: None,
                        ..TlsConnector::default()
                    },
                );
                ureq::Agent::with_parts(super::finished(config()), connector, Loopback)
                    .get(&format!("https://{name}:{}/", server.port))
                    .call()
                    .map(|answer| answer.status().as_u16())
                    .map_err(|error| atomos_error::said(&error))
            };
            (answer, proxy.join().expect("the proxy"))
        };
        let (answer, head) = through_to("registry.test");
        assert_eq!(answer, Ok(200));
        assert!(
            head.starts_with(&format!(
                "CONNECT registry.test:{0} HTTP/1.1\r\nHost: registry.test:{0}\r\n",
                server.port
            )),
            "{head}"
        );
        // `user:secret` in base64, as RFC 7617 sends it.
        assert!(
            head.contains("\r\nProxy-Authorization: Basic dXNlcjpzZWNyZXQ=\r\n"),
            "{head}"
        );
        // The certificate is checked for the name asked for, not the
        // proxy's: another name than the certificate's is refused.
        let (answer, _) = through_to("elsewhere.test");
        let why = answer.expect_err("refused");
        assert!(
            why.contains("TLS with elsewhere.test: certificate verify failed"),
            "{why}"
        );
    }

    #[test]
    fn a_proxy_that_refuses_the_tunnel_is_said_with_its_status_line() {
        let (port, proxy) = tunnelling("HTTP/1.1 403 Forbidden\r\n\r\n");
        let through = super::Proxy::read(&format!("proxy.test:{port}")).expect("a proxy");
        let refused =
            super::agent_through(config(), Loopback, both(through), super::Reached::any())
                .get("https://archive.test:443/")
                .call()
                .expect_err("refused");
        let said = atomos_error::said(&refused);
        assert!(
            said.contains(&format!(
                "the proxy http://proxy.test:{port} refused the tunnel: HTTP/1.1 403 Forbidden"
            )),
            "{said}"
        );
        let head = proxy.join().expect("the proxy");
        assert!(!head.contains("Proxy-Authorization"), "{head}");
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test of the transport under ureq's own read of a body, beneath the one bounded read (CONTRIBUTING.md §5d rule 38)"
    )]
    fn a_host_no_proxy_names_is_asked_directly_and_never_through_it() {
        let answering = answering();
        let target = answering.address().port();
        let (port, proxy) = tunnelling("HTTP/1.1 403 Forbidden\r\n\r\n");
        let through = super::Proxy::read(&format!("http://proxy.test:{port}"))
            .expect("a proxy")
            .sparing("elsewhere.test, .archive.test")
            .expect("reads");
        let body = super::agent_through(config(), Loopback, both(through), super::Reached::any())
            .get(&format!("http://mirror.archive.test:{target}/"))
            .call()
            .expect("answered directly")
            .body_mut()
            .read_to_string()
            .expect("a body");
        assert_eq!(body, "ok");
        // The first connection the proxy took is the test's own, after the
        // agent's request: the agent never came by.
        let mut probe = std::net::TcpStream::connect(("127.0.0.1", port)).expect("the proxy");
        std::io::Write::write_all(&mut probe, PROBE.as_bytes()).expect("written");
        assert_eq!(proxy.join().expect("the proxy"), PROBE);
    }

    /// What asking `url` through the proxy at `port` failed with, said whole.
    fn untunnelled(port: u16, url: &str, config: super::Configuration) -> String {
        let through = super::Proxy::read(&format!("proxy.test:{port}")).expect("a proxy");
        let failed = super::agent_through(config, Loopback, both(through), super::Reached::any())
            .get(url)
            .call()
            .expect_err("no tunnel");
        atomos_error::said(&failed)
    }

    #[test]
    fn a_tunnel_to_a_secure_address_without_a_port_is_asked_for_port_443() {
        let (port, proxy) = tunnelling("HTTP/1.1 403 Forbidden\r\n\r\n");
        let said = untunnelled(port, "https://archive.test/", config());
        assert!(said.contains("refused the tunnel"), "{said}");
        let head = proxy.join().expect("the proxy");
        assert!(
            head.starts_with("CONNECT archive.test:443 HTTP/1.1\r\n"),
            "{head}"
        );
    }

    #[test]
    fn a_proxy_that_refuses_the_connection_is_said_as_the_refusal() {
        let (_held, at) = atomos_testkit::listening::refusing();
        let through = super::Proxy::read(&format!("proxy.test:{}", at.port())).expect("a proxy");
        let failed = super::agent_through(config(), Loopback, both(through), super::Reached::any())
            .get("http://archive.test/")
            .call()
            .expect_err("refused");
        assert!(
            matches!(&failed, ureq::Error::Io(error)
                if error.kind() == std::io::ErrorKind::ConnectionRefused),
            "{}",
            atomos_error::said(&failed)
        );
    }

    #[test]
    fn a_proxy_whose_name_is_no_address_is_said_as_such_and_nothing_is_asked() {
        let through = super::Proxy::read("http://proxy{test:3128").expect("read as written");
        let failed = super::agent_through(config(), Loopback, both(through), super::Reached::any())
            .get("http://archive.test:80/")
            .call()
            .expect_err("no address");
        let said = atomos_error::said(&failed);
        assert!(
            said.contains("the proxy http://proxy{test:3128 is no address"),
            "{said}"
        );
    }

    #[test]
    fn a_proxy_that_closes_or_never_ends_its_answer_opens_no_tunnel() {
        let (port, proxy) = tunnelling("");
        let said = untunnelled(port, "https://archive.test:443/", config());
        assert!(
            said.contains(&format!(
                "the proxy http://proxy.test:{port} closed the connection"
            )),
            "{said}"
        );
        proxy.join().expect("the proxy");

        // A line that never ends, and a head past 16 KiB of lines that do:
        // each refused at its limit, by the one reader of heads.
        let endless: &'static str = Box::leak("x".repeat(17 << 10).into_boxed_str());
        // Lines each within 8 KiB, together past 16 KiB, under a status that
        // opens no tunnel were it read.
        let field = format!("X: {}\r\n", "y".repeat(4 << 10));
        let large: &'static str = Box::leak(
            format!(
                "HTTP/1.1 407 Proxy Authentication Required\r\n{}\r\n",
                field.repeat(5)
            )
            .into_boxed_str(),
        );
        for (answer, why) in [
            (endless, "line 1 is longer than 8192 bytes"),
            (large, "the head is longer than 16384 bytes"),
        ] {
            let (port, proxy) = tunnelling(answer);
            let said = untunnelled(port, "https://archive.test:443/", config());
            assert!(
                said.contains(&format!(
                    "the proxy http://proxy.test:{port} answered no HTTP head: {why}"
                )),
                "{said}"
            );
            proxy.join().expect("the proxy");
        }
    }

    #[test]
    fn a_proxy_that_does_not_answer_in_time_is_the_requests_timeout() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let listening = Port::of_listener(&listener).expect("its port");
        let port = listening.number();
        let silent = std::thread::spawn(move || {
            let (client, _) = listener.accept().expect("a connection");
            let mut client = Uninterrupted::new(client, Timeout::Answer.duration());
            let head = head_of(&mut client);
            // Silent until the client gives up and hangs up.
            let _ = std::io::Read::read(&mut client, &mut [0_u8]);
            head
        });
        let said = untunnelled(
            port,
            "https://archive.test:443/",
            config().timeout_global(Some(Duration::from_millis(300))),
        );
        assert!(said.contains("timeout: global"), "{said}");
        assert!(
            silent
                .join()
                .expect("the proxy")
                .starts_with("CONNECT archive.test:443 ")
        );
    }

    /// What asking `url` with `proxies` comes to, said whole where it
    /// fails; and the head each of `servers`, ports of the test's own
    /// that take one connection, was sent -- each given a connection of
    /// the test's own where the agent made none, so that it ends.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test of the transport under ureq's own read of a body, beneath the one bounded read (CONTRIBUTING.md §5d rule 38)"
    )]
    fn asked_through(
        proxies: super::Proxies,
        url: &str,
        servers: Vec<(u16, std::thread::JoinHandle<String>)>,
    ) -> (Result<String, ureq::Error>, Vec<String>) {
        let answer = super::agent_through(config(), Inside, proxies, super::Reached::any())
            .get(url)
            .call()
            .and_then(|mut answer| answer.body_mut().read_to_string());
        let heads = servers
            .into_iter()
            .map(|(port, server)| {
                if !server.is_finished() {
                    // Either the agent's connection is under way, and this
                    // one waits behind it, or this one ends the server.
                    if let Ok(mut probe) = std::net::TcpStream::connect(("127.0.0.1", port)) {
                        let _ = std::io::Write::write_all(&mut probe, PROBE.as_bytes());
                    }
                }
                server.join().expect("the server")
            })
            .collect();
        (answer, heads)
    }

    #[test]
    fn each_request_goes_through_the_proxy_of_its_own_scheme_a_redirect_s_included() {
        const ONWARD: &str = "HTTP/1.1 301 Moved Permanently\r\n\
                              Location: https://registry.test/v2/\r\n\
                              Content-Length: 0\r\nConnection: close\r\n\r\n";
        let secure = |port: u16| {
            Some(super::Proxy::read(&format!("http://proxy.test:{port}")).expect("a proxy"))
        };
        // Only `https_proxy` given: a plain-HTTP address of the inside is
        // asked directly, and its redirect to `https` goes through the
        // proxy -- not around it.
        let origin = heard_once(ONWARD);
        let tunnel = heard_once("HTTP/1.1 403 Forbidden\r\n\r\n");
        let (port, origin_port) = (tunnel.0, origin.0);
        let (answer, heads) = asked_through(
            super::Proxies {
                http: None,
                https: secure(port),
            },
            &format!("http://inside.test:{origin_port}/"),
            vec![origin, tunnel],
        );
        let said = answer.map_err(|error| atomos_error::said(&error));
        assert!(
            said.as_ref().is_err_and(|said| said.contains(&format!(
                "the proxy http://proxy.test:{port} refused the tunnel"
            ))),
            "{said:?}"
        );
        assert!(heads[0].starts_with("GET / HTTP/1.1\r\n"), "{heads:?}");
        assert!(
            heads[1].starts_with("CONNECT registry.test:443 HTTP/1.1\r\n"),
            "{heads:?}"
        );
        // Both given, apart: the plain-HTTP address goes to the forward
        // proxy, its redirect to `https` through the other one.
        let forward = heard_once(ONWARD);
        let tunnel = heard_once("HTTP/1.1 403 Forbidden\r\n\r\n");
        let (port, forward_port) = (tunnel.0, forward.0);
        let plain = super::Proxy::read(&format!("http://plain-proxy.test:{forward_port}"))
            .expect("a proxy");
        let (answer, heads) = asked_through(
            super::Proxies {
                http: Some(plain),
                https: secure(port),
            },
            "http://archive.test/dists/",
            vec![forward, tunnel],
        );
        let said = answer.map_err(|error| atomos_error::said(&error));
        assert!(
            said.as_ref().is_err_and(|said| said.contains(&format!(
                "the proxy http://proxy.test:{port} refused the tunnel"
            ))),
            "{said:?}"
        );
        assert!(
            heads[0].starts_with("GET http://archive.test/dists/ HTTP/1.1\r\n"),
            "{heads:?}"
        );
        assert!(
            heads[1].starts_with("CONNECT registry.test:443 HTTP/1.1\r\n"),
            "{heads:?}"
        );
    }

    #[test]
    fn a_forward_proxy_s_407_ends_the_request_naming_the_proxy_and_never_its_credentials() {
        let proxy = heard_once(
            "HTTP/1.1 407 Proxy Authentication Required\r\n\
             Proxy-Authenticate: Basic realm=\"inside\"\r\nContent-Length: 0\r\n\r\n",
        );
        let port = proxy.0;
        let through =
            super::Proxy::read(&format!("http://user:secret@proxy.test:{port}")).expect("a proxy");
        let (answer, heads) =
            asked_through(both(through), "http://archive.test/pool/a.deb", vec![proxy]);
        let refused = answer.expect_err("refused by the proxy");
        assert!(
            matches!(&refused, ureq::Error::Io(error)
                if error.kind() == std::io::ErrorKind::PermissionDenied),
            "{refused:?}"
        );
        let said = atomos_error::said(&refused);
        assert!(super::Failure::from(refused).refused_by_proxy());
        assert!(
            said.contains(&format!(
                "the proxy http://proxy.test:{port} asks for credentials, or refused those it \
                 was given: HTTP/1.1 407 Proxy Authentication Required"
            )),
            "{said}"
        );
        assert!(
            !said.contains("secret") && !said.contains("c2VjcmV0"),
            "{said}"
        );
        assert!(
            heads[0].contains("\r\nProxy-Authorization: Basic dXNlcjpzZWNyZXQ=\r\n"),
            "{heads:?}"
        );
    }

    #[test]
    fn a_proxy_s_own_refusal_is_final_and_its_failure_to_reach_the_target_is_not() {
        for (answer, lasting) in [
            ("HTTP/1.1 403 Forbidden\r\n\r\n", true),
            ("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n", true),
            ("HTTP/1.1 2000 OK\r\n\r\n", true),
            ("HTTP/1.1 502 Bad Gateway\r\n\r\n", false),
            ("", false),
        ] {
            let proxy = heard_once(answer);
            let port = proxy.0;
            let (failed, _) = asked_through(
                both(super::Proxy::read(&format!("proxy.test:{port}")).expect("a proxy")),
                "https://registry.test/v2/",
                vec![proxy],
            );
            let failed = failed.expect_err("no tunnel");
            let said = atomos_error::said(&failed);
            assert_eq!(
                super::Failure::from(failed).refused_by_proxy(),
                lasting,
                "{answer:?}: {said}"
            );
        }
        // No error of a proxy's at all.
        for other in [
            ureq::Error::Timeout(ureq::Timeout::Connect),
            ureq::Error::Io(std::io::Error::from(std::io::ErrorKind::ConnectionRefused)),
            ureq::Error::Io(std::io::Error::other("refused")),
        ] {
            let said = format!("{other:?}");
            assert!(!super::Failure::from(other).refused_by_proxy(), "{said}");
        }
        let unforwarded = ureq::Error::Io(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            super::Unforwarded::Lineless,
        ));
        assert!(super::Failure::from(unforwarded).refused_by_proxy());
        assert!(!super::Failure::Unconnected.refused_by_proxy());
        assert!(
            !super::Failure::Connection(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
                .refused_by_proxy()
        );
    }

    #[test]
    fn a_proxy_that_ends_its_lines_with_a_bare_line_feed_is_refused_at_once() {
        // Where a head ended only at CRLF CRLF, the agent waited for the
        // rest until its time was over; a line feed alone ends no line of a
        // head (RFC 9112 section 2.2), so the answer is refused as it comes.
        let proxy = heard_once("HTTP/1.1 403 Forbidden\n\n");
        let port = proxy.0;
        let started = std::time::Instant::now();
        let (failed, _) = asked_through(
            both(super::Proxy::read(&format!("proxy.test:{port}")).expect("a proxy")),
            "https://registry.test/v2/",
            vec![proxy],
        );
        let said = atomos_error::said(&failed.expect_err("refused"));
        assert!(
            said.contains(&format!(
                "the proxy http://proxy.test:{port} answered no HTTP head: \
                 line 1 ends in a line feed alone"
            )),
            "{said}"
        );
        assert!(started.elapsed() < Timeout::Answer.duration() / 2);
    }

    /// The proxy's name at the loopback, found after `pause` -- slower than
    /// the time to connect -- and every other refused.
    #[derive(Debug)]
    struct Slow {
        pause: Duration,
    }

    impl ureq::unversioned::resolver::Resolver for Slow {
        #[expect(
            clippy::disallowed_types,
            reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
        )]
        fn resolve(
            &self,
            uri: &ureq::http::Uri,
            config: &ureq::config::Config,
            timeout: NextTimeout,
        ) -> Result<ureq::unversioned::resolver::ResolvedSocketAddrs, ureq::Error> {
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/pauses.tsv): a resolver slower than the time to connect, so \
                          that the lookup spends it on the clock the code reads; the event it should \
                          wait on instead: a clock the test moves, handed to the agent"
            )]
            std::thread::sleep(self.pause);
            Inside.resolve(uri, config, timeout)
        }
    }

    #[test]
    fn the_proxy_s_lookup_connection_and_tunnel_share_one_time_to_connect() {
        // The proxy's name takes longer to look up than the time to
        // connect: nothing is left to connect to it in, where each of the
        // three was given the whole time once.
        let bound = Duration::from_millis(300);
        let proxy = heard_once("HTTP/1.1 200 Connection established\r\n\r\n");
        let port = proxy.0;
        let through = super::Proxy::read(&format!("proxy.test:{port}")).expect("a proxy");
        let failed = super::agent_through(
            config().timeout_connect(Some(bound)),
            Slow { pause: bound * 2 },
            both(through),
            super::Reached::any(),
        )
        .get("https://registry.test/v2/")
        .call()
        .expect_err("out of time");
        assert!(
            matches!(failed, ureq::Error::Timeout(ureq::Timeout::Connect)),
            "{}",
            atomos_error::said(&failed)
        );
        // The proxy was never connected to: its one connection is the
        // test's.
        let mut probe = std::net::TcpStream::connect(("127.0.0.1", port)).expect("the proxy");
        std::io::Write::write_all(&mut probe, PROBE.as_bytes()).expect("written");
        assert_eq!(proxy.1.join().expect("the proxy"), PROBE);
    }
    /// A resolver that runs out of time.
    #[derive(Debug)]
    struct Late;

    impl ureq::unversioned::resolver::Resolver for Late {
        #[expect(
            clippy::disallowed_types,
            reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
        )]
        fn resolve(
            &self,
            _: &ureq::http::Uri,
            _: &ureq::config::Config,
            _: NextTimeout,
        ) -> Result<ureq::unversioned::resolver::ResolvedSocketAddrs, ureq::Error> {
            Err(ureq::Error::Timeout(ureq::Timeout::Resolve))
        }
    }

    #[test]
    fn a_proxy_that_cannot_be_reached_is_named_and_its_failure_said() {
        fn asked(resolver: impl ureq::unversioned::resolver::Resolver, proxy: &str) -> ureq::Error {
            let through = super::Proxy::read(proxy).expect("a proxy");
            super::agent_through(config(), resolver, both(through), super::Reached::any())
                .get("https://archive.test/dists/trixie/InRelease")
                .call()
                .expect_err("no proxy reached")
        }
        fn named(failed: ureq::Error, proxy: &str, why: &str) {
            let said = atomos_error::said(&failed);
            assert!(
                !super::Failure::from(failed).refused_by_proxy(),
                "asked again"
            );
            assert!(
                said.contains(&format!("the proxy {proxy} cannot be reached: {why}")),
                "{said}"
            );
        }
        let proxy = "http://typo.test:3128";
        named(asked(Inside, proxy), proxy, "its name has no address");
        let proxy = "http://proxy.test:3128";
        let failing = Failing {
            said: "Name or service not known",
            asked: std::sync::atomic::AtomicU32::new(0),
        };
        named(
            asked(failing, proxy),
            proxy,
            "failed to lookup address information: Name or service not known",
        );
        // A port held bound and never listened on: its connection refused.
        let (_held, closed) = atomos_testkit::listening::refusing();
        let proxy = format!("http://proxy.test:{}", closed.port());
        named(asked(Loopback, &proxy), &proxy, "Connection refused");
        // Out of time is said as out of time.
        let failed = asked(Late, "http://proxy.test:3128");
        assert!(
            matches!(failed, ureq::Error::Timeout(ureq::Timeout::Resolve)),
            "{failed:?}"
        );
    }

    /// A client certificate for `shipper`, of a P-256 key, which the root
    /// of [`certificates`] in `at` issues for TLS's clients alone, read as
    /// a client presents it.
    fn client_certificate(at: &Path) -> tls::Certified {
        openssl(
            at,
            &[
                "req",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-nodes",
                "-keyout",
                "client.key",
                "-out",
                "client.csr",
                "-subj",
                "/CN=shipper",
            ],
        );
        std::fs::write(at.join("client.ext"), "extendedKeyUsage=clientAuth\n").expect("written");
        openssl(
            at,
            &[
                "x509",
                "-req",
                "-in",
                "client.csr",
                "-CA",
                "root.crt",
                "-CAkey",
                "root.key",
                "-CAcreateserial",
                "-out",
                "client.crt",
                "-days",
                "2",
                "-extfile",
                "client.ext",
            ],
        );
        tls::Certified::read(
            &std::fs::read(at.join("client.crt")).expect("the certificate"),
            &atomos_secret::bytes(&std::fs::read(at.join("client.key")).expect("the key")),
        )
        .expect("read")
    }

    /// A server of the test's own over TLS, for one connection, showing
    /// `server.crt` in `at` and asking every client for a certificate its
    /// `root.crt` issued: the request it was sent, head and body, answered
    /// with [`OK`] -- or why it made no connection.
    fn asking_once(at: &Path) -> (u16, std::thread::JoinHandle<Result<String, String>>) {
        let read = |name: &str| std::fs::read(at.join(name)).expect("a fixture");
        let server = tls::Server::presenting_and_asking(
            &read("server.crt"),
            &read("server.key"),
            &read("root.crt"),
        )
        .expect("a server");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = Port::of_listener(&listener).expect("its port").number();
        let thread = std::thread::spawn(move || {
            let (client, _) = listener.accept().expect("a connection");
            let mut stream = server
                .accept(Uninterrupted::new(client, Timeout::Answer.duration()))
                .map_err(|error| atomos_error::said(&error))?;
            let head: Request = atomos_http::receive(&mut stream, &Limits::STANDARD)
                .map_err(|error| atomos_error::said(&error))?
                .ok_or("no head")?;
            let length = head
                .fields()
                .text("content-length")
                .and_then(|length| length.parse::<usize>().ok())
                .unwrap_or(0);
            let mut body = vec![0; length];
            std::io::Read::read_exact(&mut stream, &mut body)
                .map_err(|error| atomos_error::said(&error))?;
            std::io::Write::write_all(&mut stream, OK.as_bytes())
                .map_err(|error| atomos_error::said(&error))?;
            stream.close();
            Ok(format!(
                "{}{}",
                String::from_utf8_lossy(&head.written()),
                String::from_utf8_lossy(&body)
            ))
        });
        (port, thread)
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test of the transport under ureq's own read of a body, beneath the one bounded read (CONTRIBUTING.md §5d rule 38)"
    )]
    fn an_agent_presenting_a_certificate_posts_to_a_server_that_asks_for_one() {
        let temporary = directory("presenting");
        let at = temporary.path();
        certificates(at, "localhost");
        let certified = client_certificate(at);
        let root = std::fs::read_to_string(at.join("root.crt")).expect("the root");
        let (port, serving) = asking_once(at);
        let mut answer = super::agent_trusting_only_presenting(
            config(),
            &root,
            &certified,
            super::Patient::default(),
            super::Reached::any(),
        )
        .expect("an agent")
        .post(&format!("https://localhost:{port}/v1/logs"))
        .send("a record")
        .expect("answered");
        assert_eq!(answer.status().as_u16(), 200);
        assert_eq!(answer.body_mut().read_to_string().expect("its body"), "ok");
        let heard = serving
            .join()
            .expect("the server's thread")
            .expect("the agent admitted");
        assert!(heard.starts_with("POST /v1/logs HTTP/1.1\r\n"), "{heard}");
        assert!(heard.ends_with("\r\n\r\na record"), "{heard}");
        // An agent presenting it that trusts another root than the
        // server's: the server is refused before anything is presented.
        let elsewhere = directory("presenting-elsewhere");
        certificates(elsewhere.path(), "localhost");
        let other = std::fs::read_to_string(elsewhere.path().join("root.crt")).expect("a root");
        let (port, serving) = asking_once(at);
        let refused = super::agent_trusting_only_presenting(
            config(),
            &other,
            &certified,
            super::Patient::default(),
            super::Reached::any(),
        )
        .expect("an agent")
        .post(&format!("https://localhost:{port}/v1/logs"))
        .send("a record")
        .expect_err("refused")
        .to_string();
        assert!(
            refused.contains("TLS with localhost: certificate verify failed"),
            "{refused}"
        );
        assert!(serving.join().expect("the server's thread").is_err());
        // No root given: no agent.
        let none = super::agent_trusting_only_presenting(
            config(),
            "",
            &certified,
            super::Patient::default(),
            super::Reached::any(),
        )
        .map(|_| ())
        .expect_err("no root");
        assert_eq!(none.to_string(), "the roots given hold no certificate");
    }

    #[test]
    fn a_server_asking_for_a_certificate_refuses_an_agent_presenting_none() {
        let temporary = directory("unpresented");
        let at = temporary.path();
        certificates(at, "localhost");
        let root = std::fs::read_to_string(at.join("root.crt")).expect("the root");
        let (port, serving) = asking_once(at);
        let refused = super::agent_trusting_only(
            config(),
            &root,
            super::Patient::default(),
            super::Reached::any(),
        )
        .expect("an agent")
        .post(&format!("https://localhost:{port}/v1/logs"))
        .send("a record");
        // TLS 1.3: the agent's handshake ends before the server judged it,
        // and the server has closed the connection by the time the request
        // is written: the refusal is the server's to say.
        assert!(refused.is_err(), "{refused:?}");
        let why = serving
            .join()
            .expect("the server's thread")
            .expect_err("refused");
        assert!(
            why.starts_with("TLS with a client: ")
                && why.contains("peer did not return a certificate"),
            "{why}"
        );
    }

    /// A peer on the loopback that takes one connection and does with it
    /// what `peer` does, asked over HTTPS by an agent of `config` that
    /// trusts a certificate the peer never shows: what the request came to.
    fn asked_of_a_peer(
        config: super::Configuration,
        peer: impl FnOnce(std::net::TcpStream) + Send + 'static,
    ) -> ureq::Error {
        let shown = tls::Server::self_certified("registry.test").expect("a certificate");
        let agent = super::agent_trusting_only(
            config,
            shown.certificate(),
            super::Patient::default(),
            super::Reached::any(),
        )
        .expect("an agent");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = Port::of_listener(&listener).expect("its port");
        let peering = std::thread::spawn(move || {
            let (socket, _) = listener.accept().expect("a connection");
            peer(socket);
        });
        let failed = agent
            .get(&format!("https://127.0.0.1:{}/", port.number()))
            .call()
            .expect_err("no handshake");
        peering.join().expect("the peer ended");
        failed
    }

    /// The stream that fails inside the handshake is said as `ureq` says a
    /// failed stream: the time to connect run out, as that timeout -- which
    /// a caller tells from a refusal -- and a reset with its kind and the
    /// host it was asked of (equivalence classes: the agent's own deadline;
    /// a fault of the way to the server).
    #[test]
    fn a_handshake_whose_stream_fails_is_said_as_the_stream_s_failure() {
        let late = asked_of_a_peer(
            config().timeout_connect(Some(Duration::from_millis(300))),
            |mut socket| {
                // The hello heard, and nothing said, until the agent gave
                // up and closed its end.
                let _ = std::io::Read::read_to_end(&mut socket, &mut Vec::new());
            },
        );
        assert!(
            matches!(late, ureq::Error::Timeout(ureq::Timeout::Connect)),
            "{}",
            atomos_error::said(&late)
        );
        let reset = asked_of_a_peer(config(), |mut socket| {
            // One byte of the hello read, the rest left unread: the kernel
            // answers the close with a reset (RFC 9293 section 3.6.1).
            std::io::Read::read_exact(&mut socket, &mut [0u8; 1]).expect("the hello begun");
        });
        let said = atomos_error::said(&reset);
        let kind = match &reset {
            ureq::Error::Io(source) => Some(source.kind()),
            _ => None,
        };
        assert_eq!(kind, Some(std::io::ErrorKind::ConnectionReset), "{said}");
        assert!(
            said.contains("TLS with 127.0.0.1: the connection failed inside the handshake"),
            "{said}"
        );
    }
}
