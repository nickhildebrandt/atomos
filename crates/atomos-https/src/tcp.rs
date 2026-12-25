// SPDX-License-Identifier: Apache-2.0

//! The first step of the client's chain of connectors: a TCP connection to
//! the first of a name's addresses that takes one, read and written through
//! atomos-cryptography's [`Uninterrupted`] (CONTRIBUTING.md §5d rule 38).
//!
//! It stands where `ureq`'s own `TcpConnector` stood, whose transport gives
//! its socket a timeout and then reads it bare: a stop and a continue --
//! `Ctrl-Z` and `fg` on `atomos build`, a debugger, a cgroup's freezer --
//! interrupted that read, the error went up through OpenSSL, which takes an
//! interrupted read for a failed one, and a pull, a fetch or a feed failed.
//! Over [`Uninterrupted`] each read and write waits out a signal, and each
//! of `ureq`'s calls -- a whole output sent, one input awaited -- ends by
//! the deadline what `ureq` says is left of its timeout makes, however
//! slowly a peer takes or gives its bytes.
//!
//! The addresses are tried in the resolver's order -- the C library's, A
//! and AAAA as RFC 6724 sorts them -- and share the time to connect as
//! `ureq` and curl share it: the first given 2^(n-1)/(2^n-1) of what is
//! left, more than half, the next as much of what is left then, never less
//! than 10 ms. Where an address fails early, the later ones inherit what it
//! did not use, which `ureq`'s fixed shares gave up. Any failure moves on
//! to the next address -- `ureq` stopped at one it did not take for the
//! address's own, such as `EPERM` or `EACCES`, yet that is what a firewall
//! of the machine's says when it refuses one family, and one that is no
//! address's fails at once for each, costing nothing. The last failure is
//! said.
//!
//! A proxy is taken only where the agent was handed one
//! ([`crate::Client::through`]) for the scheme of the address asked for, and
//! it takes the host on the port asked for -- decided for each connection,
//! a redirect's included ([`crate::Proxies::taking`]): the connection is
//! made to it, its own address asked of the resolver the agent was given.
//! The agent's resolver looks up no name a proxy takes ([`Through`]): the
//! proxy resolves it. For an `https` address a tunnel to the target is
//! opened through the proxy (`CONNECT`, [`crate::Proxy`]) before anything
//! else is said, and TLS is made with the target inside it. For a
//! plain-HTTP address the connection is the proxy's own, and each request
//! is rewritten for it as it is sent: its line in absolute form, the
//! proxy's credentials after it ([`Forwarding`]); a `407` it answers is its
//! own, and ends the request. One `ureq` was told of -- one a request set,
//! since every agent atomos-https makes is given none, the environment's
//! `HTTPS_PROXY` among them -- is refused, never connected to in the
//! target's place.
//!
//! The proxy's address looked up, the connection made and the tunnel
//! opened share one deadline, the time to connect `ureq` names, reckoned
//! from when it named it; the TLS step after them ends by the same.

use std::fmt;
use std::io::{ErrorKind, Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use atomos_cryptography::tls::Uninterrupted;
use atomos_http::{Response, Unreceived};
use ureq::unversioned::resolver::{ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{
    Buffers, ConnectionDetails, Connector, LazyBuffers, NextTimeout, Transport, time,
};

use crate::proxy::{Unforwarded, Untunnelled};

/// The TCP step, the first of the chain: a connection opened -- through
/// the proxy of the address's scheme, where it was handed one that takes
/// the host -- and watched for a network gone, where it is a device's.
#[derive(Debug, Default)]
pub(crate) struct TcpConnector {
    pub(crate) through: Option<Through>,
    pub(crate) liveness: Option<Liveness>,
    /// How long a wait for input may pass with nothing arriving, where an
    /// agent bounds it ([`crate::Client::through`]): a peer alive but
    /// silent, which no probe of the kernel's notices.
    pub(crate) still: Option<Duration>,
}

/// A wait for input that passed with nothing arriving for as long as the
/// agent allows a peer to stand still ([`crate::Client::through`]):
/// said apart from `ureq`'s own timeouts, which bound a part of the
/// conversation as a whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("nothing came for {after:?}")]
pub struct StoodStill {
    /// How long nothing came.
    pub after: Duration,
}

/// How a connection is watched for its peer's network gone, by the kernel:
/// probed once it has been quiet for `quiet`, again every `between`, and
/// ended once it has been quiet for `unanswered` with a probe unanswered --
/// or once what was sent has been unanswered that long (`SO_KEEPALIVE`,
/// `TCP_KEEPIDLE`, `TCP_KEEPINTVL`, `TCP_USER_TIMEOUT`; tcp(7), RFC 5482).
/// A probe is answered by the peer's kernel, whatever its program does:
/// a device that takes minutes over a page is quiet and answers, one whose
/// network is gone answers nothing. The read waiting on it then fails with
/// `ETIMEDOUT`, which `ureq`'s own timeout would have said only after a
/// page's whole time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Liveness {
    /// How long the connection is quiet before its first probe.
    pub(crate) quiet: Duration,
    /// How long after a probe the next is sent.
    pub(crate) between: Duration,
    /// How long the connection may be quiet, a probe unanswered, before it
    /// is ended.
    pub(crate) unanswered: Duration,
}

/// The liveness of a connection to a device of the local network (decision
/// 0224, desktop-quality SC-7): its network gone is noticed within ten
/// seconds of its last word -- ended at `unanswered`, by a timer that runs
/// every `between`.
pub(crate) const NEARBY: Liveness = Liveness {
    quiet: Duration::from_secs(2),
    between: Duration::from_secs(1),
    unanswered: Duration::from_secs(8),
};

// Desktop-quality SC-7 (a scan ends within 10 s of a network loss) held
// against the kernel's rule (`tcp_keepalive_timer`): a probed connection is
// ended once it has been quiet for the user timeout with a probe out, its
// timer running every interval -- so a probe is out before the user
// timeout, and the timeout and one interval more are the latest it is
// noticed. Whole seconds, as the kernel keeps a keepalive's times.
const _: () = assert!(
    NEARBY.quiet.as_secs() + NEARBY.between.as_secs() <= NEARBY.unanswered.as_secs()
        && NEARBY.unanswered.as_secs() + NEARBY.between.as_secs() <= 10
        && NEARBY.unanswered.subsec_nanos() == 0
);

/// `stream` watched as `liveness` says.
fn watched(stream: &TcpStream, liveness: Liveness) -> Result<(), std::io::Error> {
    use atomos_syscall::net::sockopt;
    sockopt::set_socket_keepalive(stream, true)?;
    sockopt::set_tcp_keepalive_idle(stream, liveness.quiet)?;
    sockopt::set_tcp_keepalive_interval(stream, liveness.between)?;
    sockopt::set_tcp_user_timeout(stream, Some(liveness.unanswered))?;
    Ok(())
}

/// The proxies an agent is handed, and the resolver it was given. As the
/// agent's resolver it answers no addresses for a name a proxy takes --
/// `ureq` looks a name up before the TCP step is asked, wherever its own
/// configuration names no proxy, which atomos's never does -- so that a
/// network whose machines resolve their own names alone reaches every
/// other through the proxy, and no name asked for reaches the machine's
/// resolver; the TCP step asks the resolver given for the proxy's own
/// address.
#[derive(Debug, Clone)]
pub(crate) struct Through {
    pub(crate) proxies: crate::Proxies,
    pub(crate) resolver: Arc<dyn Resolver>,
}

impl Resolver for Through {
    #[expect(
        clippy::disallowed_types,
        reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
    )]
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        match self.proxies.taking(uri) {
            Some(_) => Ok(self.empty()),
            None => self.resolver.resolve(uri, config, timeout),
        }
    }
}

impl Connector for TcpConnector {
    type Out = TcpTransport;

    /// A connection to the first of the addresses `details` holds that
    /// takes one; the step before it, `()`, is the chain's start and
    /// carries nothing.
    fn connect(
        &self,
        details: &ConnectionDetails,
        _: Option<()>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        unproxied(details.config)?;
        // One deadline for all of it, reckoned from when `ureq` named the
        // time to connect, as the TLS step after this one reckons it.
        let ends = deadline(crate::reckoned(details.now), details.timeout);
        let host = details.uri.host().unwrap_or_default();
        let secure = details.needs_tls();
        let port = details
            .uri
            .port_u16()
            .unwrap_or(if secure { 443 } else { 80 });
        let through = self.through.as_ref().and_then(|through| {
            let proxy = through.proxies.taking(details.uri)?;
            Some((proxy, &through.resolver))
        });
        let addresses = match through {
            Some((proxy, resolver)) => {
                let (host, port) = proxy.address();
                let uri: ureq::http::Uri =
                    format!("http://{host}:{port}/").parse().map_err(|_| {
                        refused(Untunnelled::Unaddressed {
                            proxy: proxy.to_string(),
                        })
                    })?;
                resolver
                    .resolve(
                        &uri,
                        details.config,
                        left(ends, Instant::now(), details.timeout.reason)?,
                    )
                    .map_err(|error| match error {
                        ureq::Error::Io(error) => ureq::Error::Io(unreached(Some(proxy), error)),
                        ureq::Error::HostNotFound => ureq::Error::Io(unreached(
                            Some(proxy),
                            std::io::Error::new(ErrorKind::NotFound, "its name has no address"),
                        )),
                        other => other,
                    })?
            }
            None => details.addrs.clone(),
        };
        let within = ends.map(|ends| ends.saturating_duration_since(Instant::now()));
        #[expect(
            clippy::disallowed_methods,
            reason = "each address is given its share of the request's own deadline, which its caller set"
        )]
        let stream = connected(&addresses, within, |address, share| match share {
            Some(share) => TcpStream::connect_timeout(address, share),
            None => TcpStream::connect(address),
        })
        .map_err(|error| {
            timed(
                unreached(through.map(|(proxy, _)| proxy), error),
                details.timeout,
            )
        })?;
        let forwarding = match through {
            Some((proxy, _)) if secure => {
                tunnelled(
                    &stream,
                    proxy,
                    &format!("{host}:{port}"),
                    ends,
                    details.timeout,
                )?;
                None
            }
            // `ureq` keeps a connection for the scheme and authority it was
            // made for, and asks over it again only for those: a forward
            // proxy's connection carries requests to one origin alone.
            Some((proxy, _)) => Some(Forwarding {
                proxy: proxy.clone(),
                origin: origin(host, port),
                beginning: true,
                answering: false,
            }),
            None => None,
        };
        nagled_as(&stream, details.config)?;
        if let Some(liveness) = self.liveness {
            watched(&stream, liveness)?;
        }
        let mut transport = TcpTransport::new(
            stream,
            LazyBuffers::new(
                details.config.input_buffer_size(),
                details.config.output_buffer_size(),
            ),
            forwarding,
        );
        transport.still = self.still;
        Ok(Some(transport))
    }
}

/// The origin a request for `host` on `port` names in absolute form, a
/// plain-HTTP address's: `http://host`, its port after it where it is not
/// HTTP's own, 80.
fn origin(host: &str, port: u16) -> String {
    match port {
        80 => format!("http://{host}"),
        port => format!("http://{host}:{port}"),
    }
}

/// A connection to a forward proxy, for one origin's plain-HTTP requests
/// (RFC 9112 section 3.2.2): each request's line rewritten in absolute
/// form, the proxy's credentials after it, as [`crate::Proxy`] forwards
/// one. `ureq` writes a request's line whole at the start of the first
/// output it sends of it and has no way to write it otherwise; a request
/// begins with the connection's first output and with the first after it
/// has awaited an answer. GET and HEAD alone are forwarded, which have no
/// body: a body, and above all `Expect: 100-continue`, which awaits an
/// answer before the body, would leave no sure mark of where a request
/// begins.
#[derive(Debug)]
struct Forwarding {
    proxy: crate::Proxy,
    /// `http://host[:port]`.
    origin: String,
    /// Whether the next output begins a request.
    beginning: bool,
    /// Whether a request was sent whose answer's status line has not come
    /// whole yet.
    answering: bool,
}

/// A request not sent to a forward proxy, or its answer not taken, for
/// `error`.
fn unforwarded(error: Unforwarded) -> ureq::Error {
    let kind = match error {
        Unforwarded::Method { .. } => ErrorKind::Unsupported,
        Unforwarded::Lineless | Unforwarded::Statusless { .. } => ErrorKind::InvalidData,
        Unforwarded::Unauthorised { .. } => ErrorKind::PermissionDenied,
    };
    ureq::Error::Io(std::io::Error::new(kind, error))
}

/// Refused where `config` names a proxy: atomos connects to the address it
/// asked for, never through one a request or the environment names.
#[expect(
    clippy::disallowed_types,
    reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
)]
fn unproxied(config: &ureq::config::Config) -> Result<(), ureq::Error> {
    match config.proxy() {
        None => Ok(()),
        Some(proxy) => Err(ureq::Error::Io(std::io::Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "atomos connects without a proxy, and a request names {}",
                proxy.uri()
            ),
        ))),
    }
}

/// A tunnel to `target` opened through `proxy` over `stream`: its
/// `CONNECT` sent and its answer's head taken by the one reader of heads, a
/// byte at a time -- nothing of what follows is the proxy's to take -- by
/// `ends`, what is left of `timeout`.
fn tunnelled(
    stream: &TcpStream,
    proxy: &crate::Proxy,
    target: &str,
    ends: Option<Instant>,
    timeout: NextTimeout,
) -> Result<(), ureq::Error> {
    let failed = |error| timed(error, timeout);
    let mut socket = Uninterrupted::unbounded(stream);
    socket.set_deadline(ends);
    socket
        .write_all(proxy.connect(target).expose_secret())
        .map_err(failed)?;
    let answer = match atomos_http::receive::<Response>(&mut socket, &crate::Proxy::ANSWER) {
        Ok(Some(answer)) => answer,
        Ok(None) | Err(Unreceived::Ended { .. }) => {
            return Err(refused(Untunnelled::Closed {
                proxy: proxy.to_string(),
            }));
        }
        Err(Unreceived::Malformed(error)) => {
            return Err(refused(Untunnelled::Statusless {
                proxy: proxy.to_string(),
                why: error,
            }));
        }
        Err(Unreceived::Unread(error)) => return Err(failed(error)),
    };
    proxy.opened(&answer).map_err(refused)
}

/// `error`, met looking up or connecting to `proxy` where one is taken:
/// of the same kind, naming the proxy. A lookup or a connection out of
/// time stays `ureq`'s timeout, which names no host.
fn unreached(proxy: Option<&crate::Proxy>, error: std::io::Error) -> std::io::Error {
    match proxy {
        Some(proxy) => std::io::Error::new(
            error.kind(),
            Untunnelled::Unreached {
                proxy: proxy.to_string(),
                why: error.to_string(),
            },
        ),
        None => error,
    }
}

/// A connection refused: no tunnel through the proxy, for `error`.
fn refused(error: Untunnelled) -> ureq::Error {
    ureq::Error::Io(std::io::Error::new(ErrorKind::ConnectionRefused, error))
}

/// `stream` sending each write at once, Nagle's algorithm off, where
/// `config` says so -- `ureq`'s default -- and left as the kernel made it
/// otherwise.
#[expect(
    clippy::disallowed_types,
    reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
)]
fn nagled_as(stream: &TcpStream, config: &ureq::config::Config) -> Result<(), std::io::Error> {
    if config.no_delay() {
        stream.set_nodelay(true)?;
    }
    Ok(())
}

/// How long `timeout` gives, where it gives a bound: none where it never
/// passes, and as `ureq` reads it, a second where it has passed already.
fn bound(timeout: NextTimeout) -> Option<Duration> {
    timeout.not_zero().map(|after| *after)
}

/// The time `timeout`, reckoned from `from`, passes; none where it never
/// does.
pub(crate) fn deadline(from: Instant, timeout: NextTimeout) -> Option<Instant> {
    bound(timeout).map(|after| from + after)
}

/// What is left before `deadline` at `now`, as `ureq` names a timeout for
/// `reason`: no bound where there is no deadline, and the timeout itself
/// once it has passed.
pub(crate) fn left(
    deadline: Option<Instant>,
    now: Instant,
    reason: ureq::Timeout,
) -> Result<NextTimeout, ureq::Error> {
    let after = match deadline {
        None => time::Duration::NotHappening,
        Some(deadline) => {
            let left = deadline.saturating_duration_since(now);
            if left.is_zero() {
                return Err(ureq::Error::Timeout(reason));
            }
            time::Duration::Exact(left)
        }
    };
    Ok(NextTimeout { after, reason })
}

/// What a failure to read, write or connect is said as: one whose time
/// passed as the timeout `ureq` named, any other as it is -- the kernel's
/// own `ETIMEDOUT` among them, which carries the kernel's number: a
/// connection that died, its probes or what it sent unanswered
/// ([`Liveness`]), never a bound of `ureq`'s that passed.
fn timed(error: std::io::Error, timeout: NextTimeout) -> ureq::Error {
    if passed(&error) {
        ureq::Error::Timeout(timeout.reason)
    } else {
        ureq::Error::Io(error)
    }
}

/// Whether `error` is the deadline a read or write was given passing --
/// never the kernel's own `ETIMEDOUT`, which carries the kernel's number.
fn passed(error: &std::io::Error) -> bool {
    let died = error.raw_os_error().is_some() && error.kind() == ErrorKind::TimedOut;
    !died && matches!(error.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock)
}

/// The least share of the time to connect an address is given, as `ureq`
/// gives it: enough for a SYN and its answer on a link nearby.
const LEAST_SHARE: Duration = Duration::from_millis(10);

/// The share of `left` the first of `untried` addresses is given:
/// 2^(n-1)/(2^n-1) of it, the first term of a halving series that sums to
/// the whole -- all of it for the last address, more than half for any
/// other -- never under [`LEAST_SHARE`], never over `left`.
fn share(left: Duration, untried: usize) -> Duration {
    // Past 64 addresses the share is half of what is left to the
    // nanosecond; u128 holds a century's nanoseconds times 2^63.
    let terms = u32::try_from(untried).unwrap_or(u32::MAX).clamp(1, 64);
    let whole = (1_u128 << terms) - 1;
    let first = 1_u128 << (terms - 1);
    let nanos = left.as_nanos() * first / whole;
    Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX))
        .max(LEAST_SHARE)
        .min(left)
}

/// The first of `addresses` that `connect` makes a connection to, each
/// given its [`share`] of what is left of `within`, or as long as it takes
/// where there is no bound; or the last failure.
fn connected(
    addresses: &[SocketAddr],
    within: Option<Duration>,
    mut connect: impl FnMut(&SocketAddr, Option<Duration>) -> Result<TcpStream, std::io::Error>,
) -> Result<TcpStream, std::io::Error> {
    let deadline = within.map(|within| Instant::now() + within);
    let mut failed = std::io::Error::new(ErrorKind::AddrNotAvailable, "no address to connect to");
    for (tried, address) in addresses.iter().enumerate() {
        let given = match deadline {
            None => None,
            Some(deadline) => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(std::io::Error::new(
                        ErrorKind::TimedOut,
                        format!("no address of {} taken in time", addresses.len()),
                    ));
                }
                Some(share(left, addresses.len() - tried))
            }
        };
        match connect(address, given) {
            Ok(stream) => return Ok(stream),
            Err(error) => failed = error,
        }
    }
    Err(failed)
}

/// A TCP connection, its socket read and written within what `ureq` says
/// is left of its timeouts, a signal never ending a read or a write; each
/// request rewritten for the forward proxy it is made to, where it is made
/// to one.
pub(crate) struct TcpTransport {
    socket: Uninterrupted<TcpStream>,
    buffers: LazyBuffers,
    forwarding: Option<Forwarding>,
    /// How long a wait for input may pass with nothing arriving: none
    /// where only `ureq`'s timeouts bound it.
    still: Option<Duration>,
}

impl TcpTransport {
    /// `stream`, each read and write on it bounded by the timeout `ureq`
    /// gives with it, and each request rewritten as `forwarding` says.
    fn new(stream: TcpStream, buffers: LazyBuffers, forwarding: Option<Forwarding>) -> Self {
        Self {
            socket: Uninterrupted::unbounded(stream),
            buffers,
            forwarding,
            still: None,
        }
    }
}

/// When a wait for input that begins `now` ends: by `ureq`'s `timeout`, or
/// sooner where a peer may stand still for `still` -- with whether that
/// is the bound that ends it.
fn waited_until(
    now: Instant,
    timeout: NextTimeout,
    still: Option<Duration>,
) -> (Option<Instant>, bool) {
    let given = deadline(now, timeout);
    match (given, still.map(|still| now + still)) {
        (Some(given), Some(stood)) if stood < given => (Some(stood), true),
        (None, Some(stood)) => (Some(stood), true),
        (given, _) => (given, false),
    }
}

impl fmt::Debug for TcpTransport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TcpTransport")
            .field("peer", &self.socket.get_ref().peer_addr().ok())
            .finish_non_exhaustive()
    }
}

impl Transport for TcpTransport {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        // One deadline for all of it: a peer that takes a byte at a time
        // cannot stretch it write by write.
        self.socket.set_deadline(deadline(Instant::now(), timeout));
        let output = &self.buffers.output()[..amount];
        let forwarded;
        let output = match &mut self.forwarding {
            Some(forwarding) if forwarding.beginning => {
                forwarded = forwarding
                    .proxy
                    .forwarded(output, &forwarding.origin)
                    .map_err(unforwarded)?;
                forwarding.beginning = false;
                forwarding.answering = true;
                forwarded.expose_secret().as_slice()
            }
            // The rest of a request's head goes as `ureq` wrote it.
            _ => output,
        };
        self.socket
            .write_all(output)
            .map_err(|error| timed(error, timeout))
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        // What is sent after an answer is awaited begins the next request.
        if let Some(forwarding) = &mut self.forwarding {
            forwarding.beginning = true;
        }
        let (ends, standing) = waited_until(Instant::now(), timeout, self.still);
        self.socket.set_deadline(ends);
        let still = self.still;
        let input = self.buffers.input_append_buf();
        let amount = self.socket.read(input).map_err(|error| match still {
            Some(after) if standing && passed(&error) => ureq::Error::Io(std::io::Error::new(
                ErrorKind::TimedOut,
                StoodStill { after },
            )),
            _ => timed(error, timeout),
        })?;
        self.buffers.input_appended(amount);
        // A forward proxy's answer, its status line whole: a `407` is its
        // own, never the origin's.
        if let Some(forwarding) = &mut self.forwarding
            && forwarding.answering
            && self.buffers.input().contains(&b'\n')
        {
            forwarding.answering = false;
            forwarding
                .proxy
                .admitted(self.buffers.input())
                .map_err(unforwarded)?;
        }
        Ok(amount > 0)
    }

    fn is_open(&mut self) -> bool {
        open(self.socket.get_ref())
    }
}

/// Whether `socket` may be asked over again: nothing waiting on it -- a
/// server that sent what was not asked for, or closed it, is done -- looked
/// at without waiting and without taking a byte.
fn open(socket: &TcpStream) -> bool {
    let looked = socket
        .set_nonblocking(true)
        .and_then(|()| socket.peek(&mut [0]));
    let waiting = matches!(&looked, Err(error) if error.kind() == ErrorKind::WouldBlock);
    socket.set_nonblocking(false).is_ok() && waiting
}

#[cfg(test)]
mod tests {
    use std::io::{ErrorKind, Read as _, Write as _};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::time::{Duration, Instant};

    use atomos_cryptography::tls::Uninterrupted;
    use atomos_testkit::http::{self, Answer, Asked, Settings};
    use atomos_testkit::port::Port;
    use atomos_testkit::timeout::Timeout;
    use ureq::unversioned::transport::time;
    use ureq::unversioned::transport::{LazyBuffers, NextTimeout, Transport as _};

    use super::{
        Forwarding, LEAST_SHARE, StoodStill, TcpTransport, bound, connected, nagled_as, open,
        origin, share, timed, unproxied, waited_until,
    };

    /// The timeout `ureq` names for an answer, `after` from now; none where
    /// it is given none.
    fn next(after: Option<Duration>) -> NextTimeout {
        NextTimeout {
            after: after.map_or(time::Duration::NotHappening, time::Duration::Exact),
            reason: ureq::Timeout::RecvResponse,
        }
    }

    /// [`next`], within [`Timeout::Answer`]: a wait that is no subject.
    fn answer() -> NextTimeout {
        next(Some(Timeout::Answer.duration()))
    }

    fn address(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    /// A connection to a listener of the loopback's, and the listener's
    /// end of it.
    fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind(address(0)).expect("a port");
        let listening = Port::of_listener(&listener).expect("its port");
        let client = TcpStream::connect(listening.address()).expect("a connection");
        let (server, _) = listener.accept().expect("accepted");
        (client, server)
    }

    fn transport(stream: TcpStream) -> TcpTransport {
        TcpTransport::new(stream, LazyBuffers::new(64, 64), None)
    }

    /// A transport to a forward proxy, `user:secret` its credentials, for
    /// `http://archive.test:8080`.
    fn forwarding(stream: TcpStream) -> TcpTransport {
        let forwarding = Forwarding {
            proxy: crate::Proxy::read("http://user:secret@proxy.test:3128").expect("a proxy"),
            origin: origin("archive.test", 8080),
            beginning: true,
            answering: false,
        };
        TcpTransport::new(stream, LazyBuffers::new(64, 64), Some(forwarding))
    }

    #[test]
    fn a_wait_ends_by_the_sooner_of_ureq_s_timeout_and_the_silence_allowed() {
        let now = std::time::Instant::now();
        let second = Duration::from_secs(1);
        // Silence shorter than ureq's timeout: it ends the wait, and says so.
        assert_eq!(
            waited_until(now, next(Some(second * 30)), Some(second)),
            (Some(now + second), true)
        );
        // ureq's timeout sooner, or no silence allowed: ureq's.
        assert_eq!(
            waited_until(now, next(Some(second)), Some(second * 30)),
            (Some(now + second), false)
        );
        assert_eq!(
            waited_until(now, next(Some(second)), None),
            (Some(now + second), false)
        );
        // No timeout of ureq's: the silence alone; neither, no end.
        assert_eq!(
            waited_until(now, next(None), Some(second)),
            (Some(now + second), true)
        );
        assert_eq!(waited_until(now, next(None), None), (None, false));
        // A tie is ureq's own timeout.
        assert_eq!(
            waited_until(now, next(Some(second)), Some(second)),
            (Some(now + second), false)
        );
    }

    #[test]
    fn a_peer_silent_past_the_silence_allowed_is_said_as_standing_still() {
        let (client, mut server) = pair();
        let mut transport = transport(client);
        transport.still = Some(Duration::from_millis(100));
        server.write_all(b"HTTP/1.1 200 OK\r\n").expect("written");
        assert!(transport.await_input(answer()).expect("its first bytes"));
        let stood = transport
            .await_input(answer())
            .expect_err("nothing more came");
        assert_eq!(
            crate::stood_still(&stood),
            Some(Duration::from_millis(100)),
            "{stood:?}"
        );
        // The same, wrapped as a body's reader and TLS wrap it.
        let wrapped = std::io::Error::other(stood);
        assert_eq!(
            crate::stood_still(&wrapped),
            Some(Duration::from_millis(100))
        );
        assert_eq!(
            crate::stood_still(&StoodStill {
                after: Duration::from_millis(100)
            }),
            Some(Duration::from_millis(100))
        );
        // ureq's own timeout, and any other failure, is none.
        assert_eq!(
            crate::stood_still(&ureq::Error::Timeout(ureq::Timeout::RecvBody)),
            None
        );
        drop(server);
    }

    /// `text` sent through `transport`, as `ureq` sends an output.
    fn sent(transport: &mut TcpTransport, text: &[u8]) -> Result<(), ureq::Error> {
        transport.buffers().output()[..text.len()].copy_from_slice(text);
        transport.transmit_output(text.len(), answer())
    }

    /// The `length` bytes `server` was sent next, as text.
    fn heard(server: &mut TcpStream, length: usize) -> String {
        let mut bytes = vec![0_u8; length];
        server.read_exact(&mut bytes).expect("heard");
        String::from_utf8(bytes).expect("text")
    }

    #[test]
    fn a_bound_is_what_ureq_says_is_left_and_a_failure_in_time_its_timeout() {
        assert_eq!(bound(next(None)), None);
        assert_eq!(
            bound(next(Some(Duration::ZERO))),
            Some(Duration::from_secs(1))
        );
        assert_eq!(
            bound(next(Some(Duration::from_millis(5)))),
            Some(Duration::from_millis(5))
        );
        for kind in [ErrorKind::TimedOut, ErrorKind::WouldBlock] {
            let said = timed(std::io::Error::from(kind), next(None));
            assert!(
                matches!(said, ureq::Error::Timeout(ureq::Timeout::RecvResponse)),
                "{said:?}"
            );
        }
        // The kernel's ETIMEDOUT (Linux's 110, which the standard library
        // reads as a timeout): a connection that died, said as it is.
        let died = std::io::Error::from_raw_os_error(110);
        assert_eq!(died.kind(), ErrorKind::TimedOut);
        let said = timed(died, next(None));
        assert!(
            matches!(&said, ureq::Error::Io(error) if error.raw_os_error() == Some(110)),
            "{said:?}"
        );
        // Ended by its user timeout with the soft error the kernel recorded
        // meanwhile (`tcp_write_err`): the scanner's address no longer
        // resolved on the wire. A connection that died too.
        let unresolved = timed(std::io::Error::from_raw_os_error(113), next(None));
        assert!(
            matches!(&unresolved, ureq::Error::Io(error) if error.raw_os_error() == Some(113)),
            "{unresolved:?}"
        );
        let said = timed(std::io::Error::from(ErrorKind::ConnectionReset), next(None));
        assert!(
            matches!(&said, ureq::Error::Io(error) if error.kind() == ErrorKind::ConnectionReset),
            "{said:?}"
        );
    }

    #[test]
    fn what_is_left_of_a_deadline_is_a_timeout_until_it_has_passed() {
        let left = |deadline| super::left(deadline, Instant::now(), ureq::Timeout::Connect);
        let unbounded = left(None).expect("no deadline");
        assert_eq!(unbounded.after, time::Duration::NotHappening);
        assert_eq!(unbounded.reason, ureq::Timeout::Connect);
        let ahead = Timeout::Answer.duration();
        let bounded = left(Some(Instant::now() + ahead)).expect("time left");
        assert!(
            *bounded.after <= ahead && *bounded.after > ahead / 2,
            "{bounded:?}"
        );
        // Reckoned at the moment given, never at the clock's own now.
        let now = Instant::now();
        let exact = super::left(Some(now + ahead), now, ureq::Timeout::Connect).expect("time left");
        assert_eq!(exact.after, time::Duration::Exact(ahead));
        let passed = left(Some(Instant::now())).expect_err("passed");
        assert!(
            matches!(passed, ureq::Error::Timeout(ureq::Timeout::Connect)),
            "{passed:?}"
        );
    }

    #[test]
    fn the_first_address_that_takes_a_connection_is_kept_each_given_a_share() {
        // An AAAA record whose network is not there, an A record that
        // refuses, a firewall of the machine's refusing a third, and the
        // fourth listening: each moves on, in the resolver's order.
        let listener = TcpListener::bind(address(0)).expect("a port");
        let listening = Port::of_listener(&listener).expect("its port");
        let port = listening.number();
        let unreachable = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 1));
        let addresses = [unreachable, address(2), address(3), address(port)];
        let mut given = Vec::new();
        let stream = connected(&addresses, Some(Duration::from_secs(3)), |at, share| {
            given.push((*at, share.expect("a share")));
            match at.port() {
                1 => Err(std::io::Error::from(ErrorKind::NetworkUnreachable)),
                2 => Err(std::io::Error::from(ErrorKind::ConnectionRefused)),
                3 => Err(std::io::Error::from(ErrorKind::PermissionDenied)),
                _ => TcpStream::connect(at),
            }
        })
        .expect("the fourth taken");
        assert_eq!(stream.peer_addr().expect("its peer").port(), port);
        assert_eq!(
            given.iter().map(|(at, _)| *at).collect::<Vec<_>>(),
            addresses
        );
        // The first is given 8/15 of the three seconds; each later one,
        // what was left as the first of fewer -- all of it, the last.
        let shares: Vec<_> = given.iter().map(|(_, share)| *share).collect();
        assert!(shares[0] <= Duration::from_secs(3) * 8 / 15, "{shares:?}");
        assert!(shares[0] > Duration::from_secs(1), "{shares:?}");
        assert!(shares[1] > shares[0], "{shares:?}");
        assert!(shares[2] > shares[1], "{shares:?}");
        assert!(shares[3] > Duration::from_secs(2), "{shares:?}");
    }

    #[test]
    fn a_share_is_the_first_of_a_halving_series_never_under_ten_milliseconds() {
        let ten = Duration::from_secs(10);
        assert_eq!(share(ten, 1), ten);
        assert_eq!(share(ten, 2), ten * 2 / 3);
        // A registry's eight A records: the first given more than half,
        // where an equal share gave it 1.25 s -- one lost SYN's
        // retransmission.
        assert_eq!(share(ten, 8), Duration::from_nanos(5_019_607_843));
        assert_eq!(share(ten, 100), ten / 2);
        assert_eq!(share(ten, usize::MAX), ten / 2);
        assert_eq!(share(Duration::from_millis(15), 8), LEAST_SHARE);
        assert_eq!(
            share(Duration::from_millis(4), 2),
            Duration::from_millis(4),
            "never more than is left"
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        clippy::disallowed_types,
        reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
    )]
    fn a_proxy_a_request_names_is_refused_none_is_taken() {
        unproxied(&ureq::config::Config::builder().proxy(None).build()).expect("no proxy");
        let proxied = ureq::config::Config::builder()
            .proxy(Some(
                ureq::Proxy::new("http://proxy.invalid:3128").expect("a proxy"),
            ))
            .build();
        let refused = unproxied(&proxied).expect_err("refused");
        assert!(
            matches!(&refused, ureq::Error::Io(error) if error.kind() == ErrorKind::PermissionDenied),
            "{refused:?}"
        );
        assert_eq!(
            refused.to_string(),
            "io: atomos connects without a proxy, and a request names http://proxy.invalid:3128/"
        );
    }

    #[test]
    fn with_no_bound_each_address_takes_as_long_as_it_takes_and_the_last_failure_is_said() {
        let failed = connected(&[address(1), address(2)], None, |at, share| {
            assert_eq!(share, None);
            Err(std::io::Error::other(format!("refused at {}", at.port())))
        })
        .expect_err("none taken");
        assert_eq!(failed.to_string(), "refused at 2");
        let none = connected(&[], None, |_, _| unreachable!("no address")).expect_err("no address");
        assert_eq!(none.kind(), ErrorKind::AddrNotAvailable);
        assert_eq!(none.to_string(), "no address to connect to");
    }

    #[test]
    fn once_the_time_to_connect_has_passed_no_address_is_tried() {
        let passed = Some(Duration::ZERO);
        let late = connected(&[address(1)], passed, |_, _| unreachable!("late"));
        let late = late.expect_err("too late");
        assert_eq!(late.kind(), ErrorKind::TimedOut);
        assert_eq!(late.to_string(), "no address of 1 taken in time");
    }

    /// State transition of a connection: written, silent, answered, closed.
    /// Oracle: ureq's `Transport` contract -- what is written is sent, what
    /// comes back is read, a read past its bound is the timeout of a
    /// response, and a connection the peer closed is done.
    #[test]
    fn a_watched_connection_is_probed_and_ended_as_its_liveness_says() {
        // Oracle: tcp(7) -- what the kernel keeps of a connection's
        // options, read back; a connection nobody watches keeps the
        // kernel's own (no probes, no user timeout).
        use atomos_syscall::net::sockopt;
        let (client, server) = pair();
        super::watched(&client, super::NEARBY).expect("watched");
        assert_eq!(sockopt::socket_keepalive(&client), Ok(true));
        assert_eq!(
            sockopt::tcp_keepalive_idle(&client),
            Ok(super::NEARBY.quiet)
        );
        assert_eq!(
            sockopt::tcp_keepalive_interval(&client),
            Ok(super::NEARBY.between)
        );
        assert_eq!(
            sockopt::tcp_user_timeout(&client),
            Ok(Some(super::NEARBY.unanswered))
        );
        assert_eq!(sockopt::socket_keepalive(&server), Ok(false));
        assert_eq!(sockopt::tcp_user_timeout(&server), Ok(None));
        // A socket that is no TCP connection cannot be watched, and says so.
        let datagrams = std::net::UdpSocket::bind(address(0)).expect("a socket");
        let unwatched = TcpStream::from(std::os::fd::OwnedFd::from(datagrams));
        assert!(super::watched(&unwatched, super::NEARBY).is_err());
    }

    #[test]
    fn what_is_written_is_sent_what_is_sent_back_read_and_silence_a_timeout() {
        let (client, mut server) = pair();
        let mut transport = transport(client);
        assert!(
            format!("{transport:?}").starts_with("TcpTransport { peer: Some(127.0.0.1:"),
            "{transport:?}"
        );
        transport.buffers().output()[..3].copy_from_slice(b"GET");
        transport.transmit_output(3, answer()).expect("sent");
        let mut asked = [0_u8; 3];
        server.read_exact(&mut asked).expect("heard");
        assert_eq!(&asked, b"GET");
        // Nothing said back: the read waits out its bound, and is the
        // timeout ureq named. The 30 ms are the bound under test, handed to
        // the code, and held by their cause -- the timeout the read says --
        // never by how soon it came (§5d rule 45); nothing can arrive within
        // them, since the server writes only after the read has answered.
        let silent = transport
            .await_input(next(Some(Duration::from_millis(30))))
            .expect_err("nothing came");
        assert!(
            matches!(silent, ureq::Error::Timeout(ureq::Timeout::RecvResponse)),
            "{silent:?}"
        );
        assert!(transport.is_open(), "silent is not closed");
        server.write_all(b"200").expect("answered");
        assert!(transport.await_input(answer()).expect("read"));
        assert_eq!(transport.buffers().input(), b"200");
        server.shutdown(std::net::Shutdown::Both).expect("closed");
        assert!(!transport.await_input(answer()).expect("the end"));
        assert!(!transport.is_open(), "a closed connection is done");
    }

    #[test]
    fn a_connection_with_something_waiting_on_it_is_not_asked_over_again() {
        let (client, mut server) = pair();
        server.write_all(b"x").expect("unasked");
        // Until the byte has come, the connection looks open.
        let mut peeked = [0_u8; 1];
        client.peek(&mut peeked).expect("arrived");
        assert!(!open(&client), "a server that said what was not asked");
        // The byte is still there: the look took nothing.
        let mut taken = [0_u8; 1];
        (&client).read_exact(&mut taken).expect("still there");
        assert_eq!(&taken, b"x");
        assert!(open(&client));
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy, and its test of the transport reads a body by ureq's own read, beneath the one bounded read (CONTRIBUTING.md §5d rule 38)"
    )]
    fn an_agent_given_no_timeout_asks_over_plain_http_through_it() {
        let server = http::Server::start(
            |_: &Asked<'_>| Answer::new(200).with_body(b"plain".to_vec()),
            Settings::closing("the plain server"),
        );
        let port = server.address().port();
        let config = ureq::Agent::config_builder()
            .timeout_global(None)
            .timeout_per_call(None)
            .timeout_resolve(None)
            .timeout_connect(None)
            .timeout_send_request(None)
            .timeout_send_body(None)
            .timeout_recv_response(None)
            .timeout_recv_body(None);
        let agent = ureq::Agent::with_parts(
            crate::finished(config),
            super::TcpConnector::default(),
            ureq::unversioned::resolver::DefaultResolver::default(),
        );
        let body = agent
            .get(&format!("http://127.0.0.1:{port}/"))
            .call()
            .and_then(|mut answer| answer.body_mut().read_to_string())
            .expect("answered");
        assert_eq!(body, "plain");
        let head = server.record(|record| {
            assert_eq!(record.exchanges.len(), 1, "{record:?}");
            record.exchanges[0].request.clone()
        });
        assert_eq!(head.line().written(), b"GET / HTTP/1.1\r\n", "{head:?}");
    }

    #[test]
    fn an_origin_names_its_port_only_where_it_is_not_http_s_own() {
        assert_eq!(origin("archive.test", 80), "http://archive.test");
        assert_eq!(origin("archive.test", 8080), "http://archive.test:8080");
        assert_eq!(origin("[::1]", 3142), "http://[::1]:3142");
    }

    #[test]
    fn each_request_to_a_forward_proxy_is_rewritten_at_its_start_and_its_rest_passed_on() {
        let (client, mut server) = pair();
        let mut transport = forwarding(client);
        // A request's line and its first header, then the rest of its
        // head in an output of its own: the first rewritten, the second
        // sent as it is.
        sent(
            &mut transport,
            b"GET /pool/a.deb?x=1 HTTP/1.1\r\nHost: archive.test\r\n",
        )
        .expect("sent");
        let rewritten = "GET http://archive.test:8080/pool/a.deb?x=1 HTTP/1.1\r\n\
                         Proxy-Authorization: Basic dXNlcjpzZWNyZXQ=\r\nHost: archive.test\r\n";
        assert_eq!(heard(&mut server, rewritten.len()), rewritten);
        sent(&mut transport, b"Accept: */*\r\n\r\n").expect("sent");
        assert_eq!(heard(&mut server, 15), "Accept: */*\r\n\r\n");
        // An answer awaited: the next request on the kept connection is
        // rewritten again.
        server.write_all(b"HTTP/1.1 200 OK\r\n").expect("answered");
        assert!(transport.await_input(answer()).expect("read"));
        sent(&mut transport, b"HEAD / HTTP/1.1\r\n\r\n").expect("sent");
        let rewritten = "HEAD http://archive.test:8080/ HTTP/1.1\r\n\
                         Proxy-Authorization: Basic dXNlcjpzZWNyZXQ=\r\n\r\n";
        assert_eq!(heard(&mut server, rewritten.len()), rewritten);
    }

    #[test]
    fn a_request_to_a_forward_proxy_that_is_no_get_or_no_request_is_refused_unsent() {
        let (client, mut server) = pair();
        let mut transport = forwarding(client);
        let refused = sent(&mut transport, b"POST /upload HTTP/1.1\r\n").expect_err("refused");
        assert!(
            matches!(&refused, ureq::Error::Io(error) if error.kind() == ErrorKind::Unsupported),
            "{refused:?}"
        );
        assert!(
            refused.to_string().ends_with("and this request is POST"),
            "{}",
            atomos_error::said(&refused)
        );
        let refused = sent(&mut transport, b"x\r\n").expect_err("refused");
        assert!(
            matches!(&refused, ureq::Error::Io(error) if error.kind() == ErrorKind::InvalidData),
            "{refused:?}"
        );
        // Nothing of either reached the proxy.
        drop(transport);
        let mut rest = Vec::new();
        server.read_to_end(&mut rest).expect("the end");
        assert!(rest.is_empty(), "{rest:?}");
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
    )]
    fn nagles_algorithm_is_turned_off_only_where_the_configuration_says_so() {
        for no_delay in [true, false] {
            let (client, _server) = pair();
            let config = ureq::Agent::config_builder().no_delay(no_delay).build();
            nagled_as(&client, &config).expect("configured");
            assert_eq!(client.nodelay().expect("read back"), no_delay);
        }
    }

    #[test]
    fn a_failure_to_send_is_said_as_it_is() {
        let (client, server) = pair();
        // Gone once its FIN has come: sent when the last copy of its
        // descriptor closes, which a program another test thread starts
        // carries until its exec -- the drop alone is not the moment.
        drop(server);
        let mut gone = Uninterrupted::new(
            client.try_clone().expect("a copy"),
            Timeout::Answer.duration(),
        );
        assert_eq!(gone.read(&mut [0u8; 1]).expect("the peer's FIN"), 0);
        drop(gone);
        let mut transport = transport(client);
        let sent = (0..64).try_for_each(|_| {
            transport.buffers().output()[..64].fill(b'x');
            transport.transmit_output(64, answer())
        });
        let failed = sent.expect_err("the peer is gone");
        assert!(
            matches!(&failed, ureq::Error::Io(error)
                if matches!(error.kind(), ErrorKind::BrokenPipe | ErrorKind::ConnectionReset)),
            "{failed:?}"
        );
    }
}
