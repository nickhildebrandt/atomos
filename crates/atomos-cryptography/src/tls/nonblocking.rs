// SPDX-License-Identifier: Apache-2.0

//! TLS over a socket that never waits: a connection made a step at a time,
//! as an event loop says its socket is ready -- the server's of
//! `atomos-reactor`, which serves many connections on one thread, and a
//! client's over the same loop.
//!
//! A [`Session`] says what it waits for instead of waiting: each step --
//! the handshake, a read, a write, the close -- is [`Step::Done`], or
//! [`Step::Wants`] the socket readable or writable, and is made again once
//! it is. A read may want the socket writable and a write readable: TLS
//! 1.3 answers a key update, and OpenSSL flushes what it owes, inside
//! either.
//!
//! The server, an [`Acceptor`], speaks as every server of atomos's does
//! ([`crate::policy::TLS_SERVER`]: TLS 1.3 alone, the hybrid groups in the
//! server's order, the 256-bit suites), and agrees an application protocol
//! by ALPN (RFC 7301) in its own order of preference among those the
//! client offers (`SSL_select_next_proto`) -- a client that offers none
//! agrees none, and one that offers only others is refused with the fatal
//! alert RFC 7301 section 3.2 names. It issues no session ticket and
//! resumes no session unless it is given [`Tickets`], as a server of the
//! edge is (decision 0261, amended 2026-12-25); it asks no client for a
//! certificate. A client's session is made by [`Client::session`], as
//! every client of atomos's is ([`crate::policy::TLS_CLIENT`]), offering
//! the protocols it is given by ALPN. Every buffer
//! OpenSSL holds for a connection is let go while it is idle
//! (`SSL_MODE_RELEASE_BUFFERS`, which atomos-openssl's server and client
//! contexts set), which a server of many idle connections is measured by.
//!
//! ```
//! use std::io::{Read, Write};
//! use std::os::unix::net::UnixStream;
//!
//! use atomos_cryptography::tls::Client;
//! use atomos_cryptography::tls::nonblocking::{Acceptor, Step};
//!
//! let acceptor = Acceptor::self_certified("example.test", &[b"h2", b"http/1.1"], None)?;
//! let client = Client::trusting_only(acceptor.certificate().as_bytes())?;
//! let (theirs, ours) = UnixStream::pair()?;
//! theirs.set_nonblocking(true)?;
//! ours.set_nonblocking(true)?;
//! let mut accepted = acceptor.session(theirs)?;
//! let mut connecting = client.session("example.test", ours, &[b"http/1.1", b"h2"])?;
//! // Each side steps until both are done; a loop would wait on its socket.
//! while !(accepted.handshake()?.is_done() & connecting.handshake()?.is_done()) {}
//! assert_eq!(accepted.version(), "TLSv1.3");
//! assert_eq!(connecting.protocol(), Some(&b"h2"[..]));
//! assert_eq!(connecting.write(b"hello")?, Step::Done(5));
//! let mut read = [0; 8];
//! let mut got = accepted.read(&mut read)?;
//! while !got.is_done() {
//!     got = accepted.read(&mut read)?;
//! }
//! assert_eq!(got, Step::Done(5));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use std::fmt;
use std::io::{Read, Write};
use std::time::Instant;

use atomos_openssl::ec::{EcGroup, EcKey};
use atomos_openssl::error::ErrorStack;
use atomos_openssl::nid::Nid;
use atomos_openssl::pkey::PKey;
use atomos_openssl::ssl::{
    self, Ssl, SslAcceptor, SslAcceptorBuilder, SslOptions, SslStream, Unagreed, select_next_proto,
};
use atomos_openssl::x509::X509;

use super::{Client, Tickets, alpn_list, server};

/// What a step of a [`Session`] came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Step<T> {
    /// It is done: its result.
    Done(T),
    /// It waits for the socket: made again once the socket is ready for
    /// what it wants.
    Wants(Want),
}

impl<T> Step<T> {
    /// Whether it is done.
    #[must_use]
    pub const fn is_done(&self) -> bool {
        matches!(self, Self::Done(_))
    }
}

/// What a step waits for its socket to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Want {
    /// Readable.
    Read,
    /// Writable.
    Write,
}

/// Why a session cannot go on.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// OpenSSL would not make the server, the client's configuration, the
    /// session or a ticket's key; or the policy refused what it was given
    /// before OpenSSL was asked -- a protocol's name ALPN's list cannot
    /// carry, a ticket's lifetime past a day.
    #[error("OpenSSL's TLS: {why}")]
    Unmade {
        /// What OpenSSL said.
        why: crate::Refused,
    },
    /// The handshake failed: the peer offered no version, group, suite or
    /// protocol of ours, spoke no TLS, or -- a client's -- the server's
    /// certificate was refused.
    #[error("the TLS handshake failed: {why}")]
    Unmet {
        /// The certificate's verdict where that refused it, else OpenSSL's.
        why: String,
    },
    /// The peer broke the protocol, or an alert of its ended the session.
    #[error("the TLS session was refused: {why}")]
    Refused {
        /// What OpenSSL said.
        why: String,
    },
    /// The socket ended without the peer's `close_notify`: what was read
    /// may be cut short anywhere (RFC 8446 section 6.1).
    #[error("the TLS connection ended without the peer's close_notify")]
    Truncated,
    /// The socket failed under the session.
    #[error("the socket under the TLS session failed")]
    Socket(#[source] std::io::Error),
}

/// A server of many connections over sockets that do not wait: what
/// [`Acceptor::session`] makes each connection's [`Session`] from.
pub struct Acceptor {
    acceptor: SslAcceptor,
    /// Its certificate, as PEM.
    certificate: String,
}

impl fmt::Debug for Acceptor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Acceptor").finish_non_exhaustive()
    }
}

impl Acceptor {
    /// A server showing `certificate` -- PEM, its own first and any of
    /// the chain above it after -- under `key`, PEM, agreeing the first of
    /// `protocols` a client offers by ALPN, and resuming sessions by
    /// tickets sealed under `tickets` where it is given them.
    ///
    /// # Errors
    ///
    /// [`Error::Unmade`] where OpenSSL read no certificate or key, or the
    /// key is not the certificate's, or a protocol's name is empty or
    /// longer than 255 bytes.
    pub fn presenting(
        certificate: &[u8],
        key: &[u8],
        protocols: &[&[u8]],
        tickets: Option<&Tickets>,
    ) -> Result<Self, Error> {
        let made = (|| -> Result<_, ErrorStack> {
            let own = X509::from_pem(certificate)?;
            let key = PKey::private_key_from_pem(key)?;
            let mut acceptor = server::acceptor(&own, &key)?;
            for above in X509::stack_from_pem(certificate)?.into_iter().skip(1) {
                acceptor.add_extra_chain_cert(above)?;
            }
            Ok((acceptor, own))
        })();
        let (acceptor, own) = made.map_err(unmade)?;
        Self::of(acceptor, protocols, &own, tickets)
    }

    /// A server for `name`, under a certificate its own key signs, valid
    /// for a day from now, as [`super::Server::self_certified`] makes one:
    /// for a world a test stands up itself, whose client is handed
    /// [`Acceptor::certificate`] to trust; `protocols` and `tickets` as
    /// [`Acceptor::presenting`] takes them.
    ///
    /// # Errors
    ///
    /// [`Error::Unmade`] where OpenSSL would not make the key, the
    /// certificate or the server, or a protocol's name is empty or longer
    /// than 255 bytes.
    pub fn self_certified(
        name: &str,
        protocols: &[&[u8]],
        tickets: Option<&Tickets>,
    ) -> Result<Self, Error> {
        let made = (|| -> Result<_, ErrorStack> {
            let curve = EcGroup::from_curve_name(Nid::SECP384R1)?;
            let key = PKey::from_ec_key(EcKey::generate(&curve)?)?;
            let own = server::certified(name, &key)?;
            Ok((server::acceptor(&own, &key)?, own))
        })();
        let (acceptor, own) = made.map_err(unmade)?;
        Self::of(acceptor, protocols, &own, tickets)
    }

    /// The server `acceptor` makes, showing `own`: agreeing the first of
    /// `protocols` a client offers, and resuming sessions by tickets
    /// sealed under `tickets` where it is given them.
    fn of(
        mut acceptor: SslAcceptorBuilder,
        protocols: &[&[u8]],
        own: &X509,
        tickets: Option<&Tickets>,
    ) -> Result<Self, Error> {
        let list = alpn_list(protocols).map_err(|why| Error::Unmade { why })?;
        let made = (|| -> Result<_, ErrorStack> {
            if !list.is_empty() {
                acceptor.set_alpn_select_callback(move |_, offered| {
                    select_next_proto(&list, offered).ok_or(Unagreed::ALERT_FATAL)
                });
            }
            if let Some(tickets) = tickets {
                resuming(&mut acceptor, tickets)?;
            }
            Ok(Self {
                acceptor: acceptor.build(),
                certificate: String::from_utf8_lossy(&own.to_pem()?).into_owned(),
            })
        })();
        made.map_err(unmade)
    }

    /// Its certificate, as PEM: the first of its chain.
    #[must_use]
    pub fn certificate(&self) -> &str {
        &self.certificate
    }

    /// A connection's session over `stream`, a socket that does not wait,
    /// its handshake not begun: [`Session::handshake`] makes it.
    ///
    /// # Errors
    ///
    /// [`Error::Unmade`] where OpenSSL would not make the session.
    pub fn session<S: Read + Write>(&self, stream: S) -> Result<Session<S>, Error> {
        let made = Ssl::new(self.acceptor.context()).and_then(|ssl| SslStream::new(ssl, stream));
        made.map(|stream| Session {
            stream,
            side: Side::Server,
            established: false,
        })
        .map_err(unmade)
    }
}

/// Why OpenSSL would not make a server, a configuration or a session.
fn unmade(why: ErrorStack) -> Error {
    Error::Unmade { why: why.into() }
}

/// `acceptor` issuing a ticket at each handshake and resuming a session
/// by a ticket a client offers, for the lifetime of `tickets`, the ticket
/// sealed and opened under their keys. TLS 1.3's tickets alone are
/// issued, resumed by `psk_dhe_ke` (`SSL_OP_ALLOW_NO_DHE_KEX` stays
/// unset), and no early data is accepted (`SSL_CTX_set_max_early_data`
/// stays 0). No session is cached: a ticket holds its session.
fn resuming(acceptor: &mut SslAcceptorBuilder, tickets: &Tickets) -> Result<(), ErrorStack> {
    acceptor.clear_options(SslOptions::NO_TICKET);
    acceptor.set_num_tickets(1)?;
    let seconds = u32::try_from(tickets.lifetime().as_secs()).unwrap_or(u32::MAX);
    acceptor.set_session_timeout(seconds);
    let tickets = tickets.clone();
    acceptor.set_ticket_keys(move |asked| tickets.answer(asked, Instant::now()))
}

impl Client {
    /// A connection's session to `host` over `stream`, a socket that does
    /// not wait, its handshake not begun: the server asked for `host` by
    /// name (SNI, where it is no address) and its certificate checked for
    /// it, as [`Client::connect`] does, and `protocols` offered by ALPN in
    /// the order given -- none where it is empty.
    ///
    /// # Errors
    ///
    /// [`Error::Unmade`] where OpenSSL would not configure the session: a
    /// `host` with a NUL in it, a protocol's name empty or longer than 255
    /// bytes.
    pub fn session<S: Read + Write>(
        &self,
        host: &str,
        stream: S,
        protocols: &[&[u8]],
    ) -> Result<Session<S>, Error> {
        let list = alpn_list(protocols).map_err(|why| Error::Unmade { why })?;
        let made = self
            .connector
            .configure()
            .and_then(|configured| configured.into_ssl(host))
            .and_then(|mut ssl| {
                if !list.is_empty() {
                    ssl.set_alpn_protos(&list)?;
                }
                SslStream::new(ssl, stream)
            });
        made.map(|stream| Session {
            stream,
            side: Side::Client,
            established: false,
        })
        .map_err(unmade)
    }
}

/// Which end of the connection a session is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
    Server,
    Client,
}

/// A TLS connection over a socket that does not wait, made and used a
/// step at a time.
pub struct Session<S> {
    stream: SslStream<S>,
    side: Side,
    established: bool,
}

impl<S> fmt::Debug for Session<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Session")
            .field("side", &self.side)
            .field("established", &self.established)
            .finish_non_exhaustive()
    }
}

impl<S> Session<S> {
    /// The socket it is made over.
    #[must_use]
    pub fn get_ref(&self) -> &S {
        self.stream.get_ref()
    }

    /// Whether its handshake is done.
    #[must_use]
    pub const fn is_established(&self) -> bool {
        self.established
    }

    /// Whether it holds bytes of the peer's it read from the socket and
    /// has not handed over yet -- the rest of a record a read had no room
    /// for: a read made now answers them, though the socket may say it
    /// has nothing.
    #[must_use]
    pub fn pending(&self) -> bool {
        self.stream.ssl().has_pending()
    }

    /// Whether its handshake resumed a session by a ticket the client
    /// offered, rather than made one anew.
    #[must_use]
    pub fn resumed(&self) -> bool {
        self.stream.ssl().session_reused()
    }

    /// The protocol agreed by ALPN, where one was.
    #[must_use]
    pub fn protocol(&self) -> Option<&[u8]> {
        self.stream.ssl().selected_alpn_protocol()
    }

    /// The group its key was agreed in, by OpenSSL's name
    /// (`SecP384r1MLKEM1024`), once the handshake began.
    #[must_use]
    pub fn group(&self) -> Option<&str> {
        self.stream.ssl().group_name()
    }

    /// The suite it encrypts under, by OpenSSL's name
    /// (`TLS_AES_256_GCM_SHA384`), once one is agreed.
    #[must_use]
    pub fn suite(&self) -> Option<&'static str> {
        self.stream
            .ssl()
            .current_cipher()
            .map(ssl::SslCipherRef::name)
    }

    /// The version of TLS it speaks, by OpenSSL's name (`TLSv1.3`).
    #[must_use]
    pub fn version(&self) -> &'static str {
        self.stream.ssl().version_str()
    }
}

impl<S: Read + Write> Session<S> {
    /// The handshake, as far as the socket lets it go.
    ///
    /// # Errors
    ///
    /// [`Error::Unmet`] where it failed, [`Error::Socket`] where the
    /// socket did.
    pub fn handshake(&mut self) -> Result<Step<()>, Error> {
        if self.established {
            return Ok(Step::Done(()));
        }
        let made = match self.side {
            Side::Server => self.stream.accept(),
            Side::Client => self.stream.connect(),
        };
        let Err(error) = made else {
            self.established = true;
            return Ok(Step::Done(()));
        };
        if matches!(
            error,
            ssl::Error::WantRead(_) | ssl::Error::WantWrite(_) | ssl::Error::Stream(Some(_))
        ) {
            return stepped(error);
        }
        Err(Error::Unmet {
            why: unmet(&self.stream, &error),
        })
    }

    /// What the peer sent, into `buffer`: [`Step::Done`] of how many bytes,
    /// nought at the peer's `close_notify` alone.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] where the socket ended without the peer's close,
    /// [`Error::Refused`] where the peer broke the protocol,
    /// [`Error::Socket`] where the socket failed.
    pub fn read(&mut self, buffer: &mut [u8]) -> Result<Step<usize>, Error> {
        // A message of the protocol's own read in place of data is read
        // past (`SSL_MODE_AUTO_RETRY`, which atomos-openssl's contexts
        // set): a read that waits waits for the socket.
        match self.stream.ssl_read(buffer) {
            Ok(count) => Ok(Step::Done(count)),
            Err(ssl::Error::Closed) => Ok(Step::Done(0)),
            Err(error) => stepped(error),
        }
    }

    /// `bytes` written, as far as the socket takes them: [`Step::Done`] of
    /// how many went. One that waits is made again with the same bytes, or
    /// as many of them at least, as `SSL_write(3)` asks.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] where the session can write no more,
    /// [`Error::Socket`] where the socket failed.
    pub fn write(&mut self, bytes: &[u8]) -> Result<Step<usize>, Error> {
        match self.stream.ssl_write(bytes) {
            Ok(count) => Ok(Step::Done(count)),
            Err(error) => stepped(error),
        }
    }

    /// The session closed as TLS closes one: its `close_notify` sent, so
    /// that the peer can tell the end from a connection cut short.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] where the close cannot be sent, [`Error::Socket`]
    /// where the socket failed.
    pub fn close(&mut self) -> Result<Step<()>, Error> {
        match self.stream.shutdown() {
            Ok(_) => Ok(Step::Done(())),
            Err(error) => stepped(error),
        }
    }
}

/// What a step that did not finish came to: waiting for the socket, or an
/// error that ends the session.
fn stepped<T>(error: ssl::Error) -> Result<Step<T>, Error> {
    match error {
        ssl::Error::WantRead(Some(error)) | ssl::Error::WantWrite(Some(error))
            if error.kind() != std::io::ErrorKind::WouldBlock =>
        {
            Err(Error::Socket(error))
        }
        ssl::Error::WantRead(_) => Ok(Step::Wants(Want::Read)),
        ssl::Error::WantWrite(_) => Ok(Step::Wants(Want::Write)),
        ssl::Error::Truncated(_) => Err(Error::Truncated),
        ssl::Error::Stream(Some(error)) => Err(Error::Socket(error)),
        refused => Err(Error::Refused {
            why: atomos_error::said(&refused),
        }),
    }
}

/// Why a handshake failed: the certificate's verdict where that refused
/// it, else OpenSSL's.
fn unmet<S>(stream: &SslStream<S>, error: &ssl::Error) -> String {
    use atomos_openssl::x509::X509VerifyResult;
    match stream.ssl().verify_result() {
        X509VerifyResult::OK => atomos_error::said(error),
        verdict => format!("certificate verify failed: {}", verdict.error_string()),
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::os::unix::net::UnixStream;
    use std::thread::JoinHandle;

    use atomos_openssl::ec::{EcGroup, EcKey};
    use atomos_openssl::nid::Nid;
    use atomos_openssl::pkey::PKey;
    use atomos_openssl::ssl::{self, SslSession, SslStream};
    use atomos_testkit::timeout::Timeout;

    use super::{Acceptor, Error, Session, Side, Step, Want, stepped};
    use crate::tls::{Client, LONGEST, Tickets, Uninterrupted, server};

    /// A server's session from `acceptor` and a client's from `client` to
    /// `host` offering `protocols`, over a pair of sockets that do not
    /// wait.
    fn paired(
        acceptor: &Acceptor,
        client: &Client,
        host: &str,
        protocols: &[&[u8]],
    ) -> (Session<UnixStream>, Session<UnixStream>) {
        let (theirs, ours) = UnixStream::pair().expect("a pair");
        theirs.set_nonblocking(true).expect("not waiting");
        ours.set_nonblocking(true).expect("not waiting");
        let server = acceptor.session(theirs).expect("a server's session");
        let client = client
            .session(host, ours, protocols)
            .expect("a client's session");
        (server, client)
    }

    /// Both sessions' handshakes stepped, the server's first, until both
    /// are done -- or the first error either side meets.
    fn handshaken(
        server: &mut Session<UnixStream>,
        client: &mut Session<UnixStream>,
    ) -> Result<(), Error> {
        for _ in 0..100 {
            let both = (server.handshake()?, client.handshake()?);
            if both == (Step::Done(()), Step::Done(())) {
                return Ok(());
            }
        }
        panic!("the handshake did not end in a hundred steps");
    }

    /// A server's and a client's session over a pair of sockets that do
    /// not wait, each stepped until both are established: how many steps
    /// that took, at most a hundred.
    fn established() -> (Session<UnixStream>, Session<UnixStream>, usize) {
        let acceptor = Acceptor::self_certified("pair.test", &[b"h2"], None).expect("an acceptor");
        let client = Client::trusting_only(acceptor.certificate().as_bytes()).expect("a client");
        let (mut server, mut client) = paired(&acceptor, &client, "pair.test", &[]);
        for steps in 1..=100 {
            let both = (
                server.handshake().expect("the server's step"),
                client.handshake().expect("the client's step"),
            );
            if both == (Step::Done(()), Step::Done(())) {
                return (server, client, steps);
            }
        }
        panic!("the handshake did not end in a hundred steps");
    }

    #[test]
    fn a_handshake_over_sockets_that_do_not_wait_is_made_a_step_at_a_time() {
        let (mut server, mut client, steps) = established();
        // A TLS 1.3 handshake is two flights of the client's and one of the
        // server's: neither side is done at its first step.
        assert!(steps >= 2, "{steps}");
        assert!(server.is_established() && client.is_established());
        assert!(!server.resumed());
        assert_eq!(server.version(), "TLSv1.3");
        // One of the policy's two suites.
        assert!(server.suite().is_some_and(|suite| {
            ["TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"].contains(&suite)
        }));
        assert!(server.group().is_some_and(|group| group.contains("MLKEM")));
        // The client offered no protocol: none is agreed.
        assert_eq!(server.protocol(), None);
        // Nothing to read yet: the read waits for the socket.
        let mut room = [0; 16];
        assert_eq!(
            server.read(&mut room).expect("read"),
            Step::Wants(super::Want::Read)
        );
        assert_eq!(client.write(b"hello").expect("written"), Step::Done(5));
        assert_eq!(server.read(&mut room).expect("read"), Step::Done(5));
        assert_eq!(&room[..5], b"hello");
        // A close is read as the end, nought bytes.
        assert_eq!(client.close().expect("closed"), Step::Done(()));
        assert_eq!(server.read(&mut room).expect("read"), Step::Done(0));
    }

    #[test]
    fn a_socket_that_ends_without_the_peer_s_close_is_a_truncated_session() {
        let (mut server, client, _) = established();
        // The socket ends, whoever else holds a descriptor of it.
        client
            .get_ref()
            .shutdown(std::net::Shutdown::Both)
            .expect("ended");
        let mut room = [0; 16];
        assert!(matches!(server.read(&mut room), Err(Error::Truncated)));
    }

    #[test]
    fn a_step_is_done_only_with_its_result_and_neither_side_shows_its_keys() {
        assert!(Step::Done(3).is_done());
        assert!(!Step::<()>::Wants(Want::Write).is_done());
        let acceptor = Acceptor::self_certified("shown.test", &[], None).expect("an acceptor");
        assert_eq!(format!("{acceptor:?}"), "Acceptor { .. }");
        let client = Client::trusting_only(acceptor.certificate().as_bytes()).expect("a client");
        let (server, _) = paired(&acceptor, &client, "shown.test", &[]);
        assert_eq!(
            format!("{server:?}"),
            "Session { side: Server, established: false, .. }"
        );
    }

    #[test]
    fn a_server_presents_the_certificate_and_key_it_is_handed_with_the_chain_above() {
        let curve = EcGroup::from_curve_name(Nid::SECP384R1).expect("the curve");
        let key = PKey::from_ec_key(EcKey::generate(&curve).expect("a key")).expect("the key");
        let own = server::certified("presented.test", &key).expect("a certificate");
        let pem = own.to_pem().expect("its PEM");
        let key = key.private_key_to_pem_pkcs8().expect("the key's PEM");
        // The certificate again stands for the chain above it.
        let chain = [pem.as_slice(), pem.as_slice()].concat();
        let acceptor = Acceptor::presenting(&chain, &key, &[b"h2"], None).expect("a server");
        assert_eq!(acceptor.certificate().as_bytes(), pem);
        let client = Client::trusting_only(&pem).expect("a client");
        let (mut server, mut client) = paired(&acceptor, &client, "presented.test", &[]);
        handshaken(&mut server, &mut client).expect("established");
        assert!(matches!(
            Acceptor::presenting(b"no certificate", &key, &[], None),
            Err(Error::Unmade { .. })
        ));
        assert!(matches!(
            Acceptor::presenting(&chain, &key, &[b""], None),
            Err(Error::Unmade { .. })
        ));
    }

    #[test]
    fn alpn_agrees_the_server_s_first_protocol_the_client_offers_and_refuses_a_client_of_others() {
        let acceptor = Acceptor::self_certified("alpn.test", &[b"http/1.1", b"h2"], None)
            .expect("an acceptor");
        let client = Client::trusting_only(acceptor.certificate().as_bytes()).expect("a client");
        let (mut server, mut connecting) =
            paired(&acceptor, &client, "alpn.test", &[b"h2", b"http/1.1"]);
        handshaken(&mut server, &mut connecting).expect("established");
        assert_eq!(server.protocol(), Some(&b"http/1.1"[..]));
        assert_eq!(connecting.protocol(), Some(&b"http/1.1"[..]));
        let (mut server, mut connecting) = paired(&acceptor, &client, "alpn.test", &[b"h3"]);
        let refused = handshaken(&mut server, &mut connecting);
        assert!(
            matches!(&refused, Err(Error::Unmet { why }) if why.contains("no application protocol")),
            "{refused:?}"
        );
        // A name ALPN's list cannot carry is refused before OpenSSL is asked.
        let (_, ours) = UnixStream::pair().expect("a pair");
        let long = [b'x'; 256];
        for unnamed in [&b""[..], &long] {
            let refused = client.session("alpn.test", &ours, &[b"h2", unnamed]);
            assert!(matches!(refused, Err(Error::Unmade { .. })), "{refused:?}");
            let refused = Acceptor::self_certified("alpn.test", &[unnamed], None);
            assert!(matches!(refused, Err(Error::Unmade { .. })), "{refused:?}");
        }
    }

    #[test]
    fn a_client_refuses_a_server_whose_certificate_it_does_not_trust() {
        let acceptor = Acceptor::self_certified("trusted.test", &[], None).expect("an acceptor");
        let stranger = Acceptor::self_certified("trusted.test", &[], None).expect("another");
        let client = Client::trusting_only(stranger.certificate().as_bytes()).expect("a client");
        let (mut server, mut client) = paired(&acceptor, &client, "trusted.test", &[]);
        let refused = handshaken(&mut server, &mut client);
        assert!(
            matches!(&refused, Err(Error::Unmet { why }) if why.starts_with("certificate verify failed")),
            "{refused:?}"
        );
    }

    #[test]
    fn a_close_over_a_socket_that_ended_is_an_error() {
        let (mut server, client, _) = established();
        client
            .get_ref()
            .shutdown(std::net::Shutdown::Both)
            .expect("ended");
        assert!(server.close().is_err());
    }

    #[test]
    fn a_step_that_did_not_finish_waits_or_ends_the_session_by_its_cause() {
        let failed = || Some(std::io::Error::other("failed"));
        let would = || Some(std::io::Error::from(std::io::ErrorKind::WouldBlock));
        assert!(matches!(
            stepped::<()>(ssl::Error::WantRead(failed())),
            Err(Error::Socket(_))
        ));
        assert!(matches!(
            stepped::<()>(ssl::Error::WantWrite(failed())),
            Err(Error::Socket(_))
        ));
        assert_eq!(
            stepped::<()>(ssl::Error::WantRead(would())).ok(),
            Some(Step::Wants(Want::Read))
        );
        assert_eq!(
            stepped::<()>(ssl::Error::WantWrite(None)).ok(),
            Some(Step::Wants(Want::Write))
        );
        assert!(matches!(
            stepped::<()>(ssl::Error::Stream(failed())),
            Err(Error::Socket(_))
        ));
        let refused = stepped::<()>(ssl::Error::Unexpected(9));
        assert!(
            matches!(&refused, Err(Error::Refused { why }) if why.contains("outcome 9")),
            "{refused:?}"
        );
    }

    /// A connection of a client that keeps its session to a server of
    /// `acceptor`, offering `offered`: whether the server resumed it, and
    /// the session the client keeps, with the ticket the server issued
    /// after its handshake -- the client reads past it to the server's
    /// first byte, and closes as TLS closes, so that OpenSSL does not
    /// strike the session as one not to resume.
    fn kept(acceptor: &Acceptor, offered: Option<&SslSession>) -> (bool, Option<SslSession>) {
        let client = Client::trusting_only(acceptor.certificate().as_bytes()).expect("a client");
        let (theirs, ours) = UnixStream::pair().expect("a pair");
        theirs.set_nonblocking(true).expect("not waiting");
        ours.set_nonblocking(true).expect("not waiting");
        let mut server = acceptor.session(theirs).expect("a server's session");
        let mut ssl = client
            .connector
            .configure()
            .and_then(|configured| configured.into_ssl("kept.test"))
            .expect("a client's session");
        if let Some(offered) = offered {
            ssl.set_session(offered).expect("offered");
        }
        let mut client = Session {
            stream: SslStream::new(ssl, ours).expect("its stream"),
            side: Side::Client,
            established: false,
        };
        handshaken(&mut server, &mut client).expect("established");
        assert_eq!(server.write(b"x").expect("written"), Step::Done(1));
        assert_eq!(client.read(&mut [0; 1]).expect("read"), Step::Done(1));
        assert_eq!(client.close().expect("closed"), Step::Done(()));
        assert_eq!(client.resumed(), server.resumed());
        (server.resumed(), client.stream.ssl().session())
    }

    #[test]
    fn a_server_given_tickets_resumes_a_session_once_by_each_ticket_and_issues_another_in_its_place()
     {
        let tickets = Tickets::new(LONGEST).expect("tickets");
        let acceptor =
            Acceptor::self_certified("kept.test", &[], Some(&tickets)).expect("an acceptor");
        let (resumed, first) = kept(&acceptor, None);
        assert!(!resumed);
        let first = first.expect("a session");
        let (resumed, second) = kept(&acceptor, Some(&first));
        assert!(resumed);
        // Its ticket was opened once: offered again, it is passed over.
        assert!(!kept(&acceptor, Some(&first)).0);
        // The resumed session was issued a ticket of its own.
        assert!(kept(&acceptor, second.as_ref()).0);
        // A server not given them resumes nothing.
        let without = Acceptor::self_certified("kept.test", &[], None).expect("an acceptor");
        let (_, session) = kept(&without, None);
        assert!(!kept(&without, session.as_ref()).0);
    }

    /// An acceptor of `localhost` given `tickets`, on a port of the
    /// loopback's taking `connections` connections in turn over sockets
    /// that wait at most [`Timeout::Answer`]: each read once and answered
    /// with a page, then closed as TLS closes. The port, and whether each
    /// was resumed.
    fn serving(tickets: &Tickets, connections: usize) -> (u16, JoinHandle<Vec<bool>>) {
        let acceptor =
            Acceptor::self_certified("localhost", &[], Some(tickets)).expect("an acceptor");
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("a port of the loopback");
        let port = listener.local_addr().expect("its address").port();
        let serving = std::thread::spawn(move || {
            (0..connections)
                .map(|_| {
                    let (accepted, _) = listener.accept().expect("a connection");
                    let bounded = Uninterrupted::new(accepted, Timeout::Answer.duration());
                    let mut session = acceptor.session(bounded).expect("a session");
                    // A socket that waits: each step is done, or timed out.
                    assert_eq!(session.handshake().expect("a handshake"), Step::Done(()));
                    assert!(session.read(&mut [0; 64]).expect("asked").is_done());
                    let answer = b"HTTP/1.0 200 ok\r\n\r\n";
                    assert_eq!(session.write(answer).expect("answered"), Step::Done(19));
                    assert_eq!(session.close().expect("closed"), Step::Done(()));
                    session.resumed()
                })
                .collect()
        });
        (port, serving)
    }

    /// OpenSSL's own client keeps the session a server given tickets
    /// issued it, and resumes it once by the ticket: offered again, the
    /// ticket is passed over for a full handshake.
    #[test]
    fn openssl_s_client_resumes_a_session_once_by_a_ticket_of_a_server_given_tickets() {
        let directory = super::super::tests::directory("ticketed");
        let at = directory.path().join("session.pem");
        let tickets = Tickets::new(LONGEST / 24).expect("tickets");
        let (port, served) = serving(&tickets, 3);
        assert!(!super::super::tests::s_client(port, "-sess_out", &at));
        assert!(super::super::tests::s_client(port, "-sess_in", &at));
        assert!(!super::super::tests::s_client(port, "-sess_in", &at));
        assert_eq!(
            served.join().expect("the server's thread"),
            [false, true, false]
        );
    }

    /// A client offers the protocols it is given to OpenSSL's own server,
    /// which agrees the first of its own the client offers -- and refuses
    /// a client offering only others with the alert RFC 7301 names.
    #[test]
    fn openssl_s_server_agrees_a_protocol_a_client_offers_by_alpn() {
        let directory = super::super::tests::directory("alpn");
        let at = directory.path();
        super::super::tests::certificates(at, "localhost");
        let control = super::super::tests::Server::start(at, &["-alpn", "h2,http/1.1"]);
        let root = std::fs::read(at.join("root.crt")).expect("the root");
        let client = Client::trusting_only(&root).expect("a client");
        let connected = |offered: &[&[u8]]| {
            let stream = super::super::tests::connected(control.port());
            let mut session = client
                .session("localhost", stream, offered)
                .expect("a session");
            session.handshake().map(|step| (step, session))
        };
        let (step, mut session) = connected(&[b"http/1.1", b"h2"]).expect("a handshake");
        assert_eq!(step, Step::Done(()));
        assert_eq!(session.protocol(), Some(&b"h2"[..]));
        let asked = b"GET / HTTP/1.0\r\n\r\n";
        assert_eq!(session.write(asked).expect("asked"), Step::Done(18));
        let mut answer = Vec::new();
        let mut space = [0; 4096];
        while let Step::Done(count @ 1..) = session.read(&mut space).expect("read") {
            answer.extend_from_slice(&space[..count]);
        }
        assert!(answer.starts_with(b"HTTP/1.0 200 ok"), "{answer:?}");
        // Closed, so that the server, which serves one at a time, takes
        // the next.
        assert_eq!(session.close().expect("closed"), Step::Done(()));
        drop(session);
        let refused = connected(&[b"h3"]).map(|(step, _)| step);
        assert!(
            matches!(&refused, Err(Error::Unmet { why }) if why.contains("no application protocol")),
            "{refused:?}"
        );
    }
}
