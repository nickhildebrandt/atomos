// SPDX-License-Identifier: Apache-2.0

//! The one HTTP client's driver (Q-237, decision 0405): atomos-http's
//! client machine for HTTP/1.1 ([`atomos_http::client`], decision 0395)
//! driven over a stream a caller connects ([`Connect`], [`Stream`]) or over
//! a device's links ([`Links`]), one exchange at a time, every wait bounded
//! by the deadline of the step it is in, and a request handed a stop
//! ([`Request::until`]) ended within the step it waits in once the stop is
//! set ([`Failure::Stopped`]); a link hears it before it connects. It
//! holds no TLS and no network of its own: `atomos-https` connects over
//! TCP and TLS and hands this driver the stream, and a program with no network that relays HTTP over a
//! device's links -- IPP over USB -- asks through it alone and links no
//! OpenSSL. It depends on `atomos-http`, `atomos-secret`, `atomos-uri` and
//! `thiserror` alone (section 5). There is no HTTP library under it but
//! atomos's own (D-20261225-0902): one reader of a head and one machine of
//! an exchange for every client, server and proxy of atomos.
//!
//! A program asks through a [`Client`] made for its [`policy::Policy`] --
//! one constant a program, every one in [`policy::ALL`], none made
//! elsewhere: the time a request is given, HTTPS unless a reason for plain
//! HTTP is stated, the redirects it follows and the hosts it reaches -- by
//! [`Request`]s of its own, answered as an [`Answer`] or failed as a
//! [`Failure`].
//!
//! Every client names itself as the system does, `atomos/<version>`
//! ([`USER_AGENT`]): the one identity `os-release` says, never a library's.
//!
//! A request that fails is said as a [`Failure`]: never the address, which
//! may carry a key in its path or its query, so that a crate a secret
//! passes through holds a cause of atomos's own (CONTRIBUTING.md §6).
//!
//! An answer's head is read by atomos-http's reader, strictly and within
//! its limits -- a line of 8 KiB, 100 fields, a head of 64 KiB -- and one
//! past them is refused with its reason ([`Failure::Malformed`]), never
//! taken in part. An answer's body is read by one bounded read alone
//! ([`Request::call`], [`Request::send`], [`Answer`]): its caller states the
//! most bytes it takes and the time the body is given ([`Bound`]), and a
//! body past either is refused as an [`Unread`] that says which.
//!
//! A body's content coding (RFC 9110 section 8.4) is read and written by
//! atomos-http's one table ([`atomos_http::coding`]) and coded by atomos's
//! one encoder and decoder, never by a caller's own -- each method named by
//! its type, so that a program links the library of each coding it codes or
//! decodes and no other: a request sends its body coded by a method
//! ([`Request::send_coded`]) -- a caller that bounds what it sends bounds
//! the body before it is coded -- and asks for the codings it takes
//! ([`Request::accepting`]), its answer then decoded as it is read, what it
//! decodes to held to the same bound and the decoder to RFC 9659's window,
//! and one coded otherwise refused ([`Unread::Coding`]). An answer whose
//! request accepted none is read as it came ([`Answer::undecoded`] for one
//! kept coded).
//!
//! A server that answers 429 or 503 may ask, in its `Retry-After`, to be
//! left alone for a while; the clients that honour one -- the threat feeds'
//! fetcher and the build's fetch scheduler -- read it, and an HTTP date
//! anywhere else, by atomos-http's one reader of them
//! ([`atomos_http::retry_after`], [`atomos_http::http_date`]).
//! The clients themselves wait for nothing: a request is made when it is
//! asked for.
//!
//! A device that carries HTTP over links of its own, one exchange at a
//! time -- a scanner's interfaces of IPP over USB (decision 0305) -- is
//! asked by a client over them ([`Client::over`], [`Links`]): the same
//! machine over a link in place of a connection, without TLS, each request
//! over a free link, an answer abandoned half-read read to its end or its
//! link reset before the link carries another, and an answer that says no
//! end of its own refused at its head ([`Failure::Unbounded`]).
//!
//! A client is made with what connects it. One whose connector reaches
//! nothing fails every request before a byte is written, as the
//! connector's failure:
//!
//! ```
//! use std::time::Duration;
//!
//! use atomos_http_agent::{Address, Bound, Client, Connect, Connection, Failure, Times, policy};
//!
//! /// A connector that reaches no address.
//! #[derive(Debug)]
//! struct Nowhere;
//!
//! impl Connect for Nowhere {
//!     fn connect(&self, address: &Address, _: &Times) -> Result<Connection, Failure> {
//!         Err(Failure::Unconnected {
//!             at: address.authority(),
//!             cause: std::io::ErrorKind::NetworkUnreachable.into(),
//!         })
//!     }
//! }
//!
//! let client = Client::connecting(policy::REGISTRY, Box::new(Nowhere), None)
//!     .reaching("https://registry.test/");
//! let asked = client
//!     .get("https://registry.test/v2/")
//!     .call(Bound::new(1 << 20, Duration::from_secs(5)));
//! let failed = asked.expect_err("nowhere reached");
//! assert_eq!(
//!     atomos_error::said(&failed),
//!     "no connection to registry.test:443 could be made: network unreachable"
//! );
//! ```

#![forbid(unsafe_code)]

mod agent;
mod body;
mod client;
mod failure;
mod link;
pub mod policy;

pub use agent::{
    Bounded, Connect, Connection, Forward, Servers, StoodStill, Stream, Times, passed, tunnelled,
};
pub use body::{Answer, Bound, Content, Incoming, Reading, Unread, Unsucceeded, succeeded};
pub use client::{Address, Bodied, Bodiless, Client, Request, Unaddressed};
pub use failure::{Came, Failure, Given, Incomplete, Late, Step};
pub use link::{DRAINED_WITHIN, Link, Links, MADE_READY_WITHIN};

/// How an HTTP client of atomos's names itself (RFC 9110, 10.1.5): one
/// product, the system's name and its release, as its `os-release` says them
/// (M24.56) -- nothing of the machine or of a person. The release is the
/// workspace's version, the one every program says (decision 0068), as Cargo
/// states it to this crate: `atomos-version`'s build script runs again on
/// every commit, and this library, below every client, would with it. A
/// request whose service asks, in its terms, to be told the program says
/// its own in its header, which is sent in place of this one.
pub const USER_AGENT: &str = concat!("atomos/", env!("CARGO_PKG_VERSION"));

/// How long nothing came where `error` is a wait a client standing still
/// gave up for that: found however deep the error carries it -- a
/// [`Failure`], an [`Unread`], an I/O error a body's reader wrapped either
/// in, or a cause of any of them.
#[must_use]
pub fn stood_still(error: &(dyn std::error::Error + 'static)) -> Option<std::time::Duration> {
    let mut cause = Some(error);
    while let Some(now) = cause {
        if let Some(stood) = now.downcast_ref::<StoodStill>() {
            return Some(stood.after);
        }
        if let Some(Unread::Stalled { still, .. }) = now.downcast_ref::<Unread>() {
            return Some(still.after);
        }
        // What an I/O error wraps is no `source()` of its own: it is
        // stepped into by hand.
        let wrapped = now
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref)
            .map(|inner| inner as &(dyn std::error::Error + 'static));
        cause = wrapped.or_else(|| now.source());
    }
    None
}

#[cfg(test)]
mod tests {
    use std::io::BufReader;
    use std::net::TcpStream;
    use std::time::{Duration, Instant};

    use atomos_cryptography::tls::Uninterrupted;
    use atomos_http::{Head as _, Limits, Request};
    use atomos_testkit::timeout::Timeout;

    use crate::policy::{self, Policy};
    use crate::{
        Address, Bound, Client, Connect, Connection, Failure, Servers, StoodStill, Stream, Times,
        Unread,
    };

    /// The policy a test's client asks by: any host, plain HTTP for a
    /// test's server on the loopback, within the harness's bound.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's servers on the loopback, asked over plain HTTP within the harness's bound (CONTRIBUTING.md §5d rule 38)"
    )]
    pub(crate) fn policy() -> Policy {
        policy::REGISTRY
            .plain("a test's server on the loopback")
            .within(Timeout::Answer.duration())
    }

    /// What every answer of these tests is read within.
    pub(crate) fn bound() -> Bound {
        Bound::new(1 << 20, Timeout::Answer.duration())
    }

    /// The head of the request `stream` carries next, written as the one
    /// reader of heads read it; empty where none came. What follows the
    /// head stays in `stream`'s buffer for the next reading.
    pub(crate) fn head_of(stream: &mut impl std::io::BufRead) -> String {
        atomos_http::receive::<Request>(stream, &Limits::STANDARD)
            .ok()
            .flatten()
            .map_or_default(|request| String::from_utf8_lossy(&request.written()).into_owned())
    }

    /// `stream`, a test server's end, read and written through
    /// `Uninterrupted` within the harness's bound (§5d rule 38).
    pub(crate) fn served(stream: TcpStream) -> Uninterrupted<TcpStream> {
        Uninterrupted::new(stream, Timeout::Answer.duration())
    }

    /// `stream`, a test server's end, as [`served`] makes it, buffered for
    /// its life: its heads read through the buffer, so that a request that
    /// came after one is kept for the next reading, and its answers
    /// written through `get_mut`.
    pub(crate) fn heard(stream: TcpStream) -> BufReader<Uninterrupted<TcpStream>> {
        BufReader::new(served(stream))
    }

    /// A test's stream: plain TCP through `Uninterrupted`, each wait ended
    /// by its deadline.
    pub(crate) struct Plain(pub(crate) Uninterrupted<TcpStream>);

    impl std::io::Read for Plain {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            self.0.read(buffer)
        }
    }

    impl std::io::Write for Plain {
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

        fn heeding(&mut self, stop: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>) {
            self.0.set_stop(stop);
        }

        fn reusable(&mut self) -> bool {
            let socket = self.0.get_ref();
            socket.set_nonblocking(true).expect("non-blocking");
            let looked = socket.peek(&mut [0]);
            socket.set_nonblocking(false).expect("blocking");
            matches!(&looked, Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
        }

        fn secured(&self) -> bool {
            false
        }
    }

    /// A test's connector: every host at the loopback, on the port its
    /// address names.
    #[derive(Debug)]
    pub(crate) struct Loopback;

    impl Connect for Loopback {
        fn connect(&self, address: &Address, _: &Times) -> Result<Connection, Failure> {
            let (at, port) = (address.authority(), address.port());
            let connected = TcpStream::connect(("127.0.0.1", port));
            let stream = connected.map_err(|cause| Failure::Unconnected { at, cause })?;
            Ok(Connection::new(
                Box::new(Plain(Uninterrupted::unbounded(stream))),
                Servers::Others,
                address,
            ))
        }
    }

    /// A client of `policy` over the loopback.
    pub(crate) fn client(policy: Policy) -> Client {
        Client::connecting(policy, Box::new(Loopback), None)
    }

    // Requirement: a wait given up for silence is said as such however
    // deep it is carried (`stood_still`). Technique: each wrapping. Oracle:
    // the silence said.
    #[test]
    fn a_wait_given_up_for_silence_is_found_however_deep_it_is_carried() {
        let stood = StoodStill {
            after: Duration::from_secs(3),
        };
        let io = std::io::Error::new(std::io::ErrorKind::TimedOut, stood);
        let failure = Failure::Connection {
            at: "registry.test:443".to_owned(),
            cause: io,
        };
        assert_eq!(super::stood_still(&failure), Some(Duration::from_secs(3)));
        assert_eq!(
            atomos_error::said(&failure),
            "the connection to registry.test:443 failed: nothing came for 3 s"
        );
        let unread = Unread::Broken(failure);
        let wrapped = std::io::Error::other(unread);
        assert_eq!(super::stood_still(&wrapped), Some(Duration::from_secs(3)));
        let unfound = Failure::Unfound {
            host: "registry.test".to_owned(),
            cause: None,
        };
        assert_eq!(super::stood_still(&unfound), None);
    }
}
