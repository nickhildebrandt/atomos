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
//! ([`crate::policy::TLS_SERVING`]: TLS 1.3 alone, the highest
//! post-quantum exchange and the middle one, the 256-bit suites), and
//! agrees an application protocol by ALPN (RFC 7301) in its own order of
//! preference among those the client offers (`SSL_select_next_proto`) --
//! a client that offers none agrees none, and one that offers only others
//! is refused with the fatal alert RFC 7301 section 3.2 names. It issues
//! no session ticket and resumes no session (decision 0261, as amended on
//! 2026-12-26); it asks no client for a certificate. Its sessions read
//! ahead: one `read(2)` takes all the socket has, whole records and a part
//! of one, rather than a record's header and then its body, and a session
//! says what it holds unread ([`Session::holds_unread`]). A client's
//! session is made by [`Client::session`], as every client of atomos's
//! is, as its [`Client`] was made for its peer, a declared exception for
//! the host applied, offering the protocols it is given by ALPN. Every
//! buffer OpenSSL holds for a connection is let go while it is idle
//! (`SSL_MODE_RELEASE_BUFFERS`, which atomos-openssl's server and client
//! contexts set), which a server of many idle connections is measured by.
//!
//! ```
//! use std::io::{Read, Write};
//! use std::os::unix::net::UnixStream;
//!
//! use atomos_cryptography::tls::Client;
//! use atomos_cryptography::tls::nonblocking::{Acceptor, Step};
//! use atomos_cryptography::tls::revocation::{Authority, Checked, Unchecked};
//!
//! let acceptor = Acceptor::self_certified("example.test", &[b"h2", b"http/1.1"])?;
//! // A world the example stands up itself: no list names its certificate.
//! // A program hands every client the machine's source instead.
//! let unchecked = Checked::Not(Unchecked::TestAuthority);
//! let pem = acceptor.certificate();
//! let client = Client::trusting_only(pem.as_bytes(), Authority::Project, unchecked)?;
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

#![expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]

use std::fmt;
use std::io::{Read, Write};

use atomos_openssl::error::ErrorStack;
use atomos_openssl::pkey::PKey;
use atomos_openssl::ssl::{
    self, Ssl, SslAcceptor, SslAcceptorBuilder, SslStream, Unagreed, select_next_proto,
};
use atomos_openssl::x509::X509;

use super::revocation::{Checked, Judgement, Kept, Slot, refusal};
use super::{Asked, Client, NO_SITE_READ, Offered, alpn_list, server};
use crate::key::PrivateKey;
use crate::policy::keys::KeyKind;
use crate::policy::{Named, Peer};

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

/// What a step waits for: its socket to be readable or writable, or the
/// holder of a forwarded key to answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Want {
    /// Readable.
    Read,
    /// Writable.
    Write,
    /// The holder of the server's key ([`super::forwarding`]): the step is
    /// made again once one of [`Session::holder_descriptors`] is readable,
    /// on the thread that made this one -- on another it is refused.
    Holder,
}

atomos_error::error! {
    /// Why a session cannot go on.
    #[derive(Debug)]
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
            /// The certificate's verdict where that refused it; the older offer
            /// refused, whom it was and the exception that would let it in,
            /// where the handshake says one ([`super::Error::Unoffered`]); else
            /// OpenSSL's.
            why: String,
        },
        /// The peer broke the protocol, or an alert of its ended the session.
        #[error("the TLS session was refused: {why}")]
        Refused {
            /// What OpenSSL said.
            why: String,
        },
        /// The socket ended without the peer's `close_notify`: what was read
        /// may be cut short anywhere (RFC 9846 section 6.1).
        #[error("the TLS connection ended without the peer's close_notify")]
        Truncated,
        /// The socket failed under the session.
        #[error("the socket under the TLS session failed")]
        Socket(#[source] std::io::Error),
        /// The revocation check refused the server, as a blocking client's
        /// does: [`super::Error::Revoked`], naming the host, the certificate,
        /// who said it is revoked and as of when; or [`super::Error::Unjudged`],
        /// a chain that could not be asked of the list.
        #[error(transparent)]
        Revocation(super::Error),
    }
}

/// A server of many connections over sockets that do not wait: what
/// [`Acceptor::session`] makes each connection's [`Session`] from.
pub struct Acceptor {
    server: SslAcceptor,
    /// Its certificate, as PEM.
    certificate: String,
    /// The name its certificate is for, which a refusal names.
    site: Option<String>,
}

impl fmt::Debug for Acceptor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Acceptor").finish_non_exhaustive()
    }
}

impl Acceptor {
    /// A server showing `certificate` -- PEM, its own first and any of
    /// the chain above it after -- under `key`, which signs through its
    /// holder, agreeing the first of `protocols` a client offers by ALPN:
    /// a handshake waits for the holder as it waits for its socket
    /// ([`Want::Holder`]), never blocking the thread. A session's
    /// handshake stays on one thread, a worker's, as each key object's
    /// bound of signatures in flight is the worker's: a session is stepped
    /// and dropped on its thread, since one dropped on another while it
    /// waits keeps one of the key's signatures in flight for ever
    /// ([`Session`]).
    ///
    /// # Errors
    ///
    /// [`Error::Unmade`] where the key is not a TLS 1.3 server's
    /// ([`super::forwarding::Usage::Tls13`] of [`super::forwarding::Role::Server`]),
    /// where OpenSSL read no certificate, or the key is not the
    /// certificate's, or a protocol's name is empty or longer than 255
    /// bytes, or where OpenSSL made an asynchronous job's stack before
    /// atomos-openssl set the size of its stacks.
    pub fn forwarding(
        certificate: &[u8],
        key: &super::forwarding::ForwardingKey,
        protocols: &[&[u8]],
    ) -> Result<Self, Error> {
        use super::forwarding::{Role, Usage};
        if *key.usage() != Usage::Tls13(Role::Server) {
            return Err(Error::Unmade {
                why: crate::Refused::policy("a forwarded key whose use is no TLS 1.3 server's"),
            });
        }
        let made = (|| -> Result<_, ErrorStack> {
            let own = X509::from_pem(certificate)?;
            let mut acceptor = server::forwarding_acceptor(&own, key, Peer::Visitor(None))?;
            for above in X509::stack_from_pem(certificate)?.into_iter().skip(1) {
                acceptor.add_extra_chain_cert(above)?;
            }
            Ok((acceptor, own))
        })();
        let (acceptor, own) = made.map_err(unmade)?;
        Self::of(acceptor, protocols, &own)
    }

    /// A server showing `certificate` -- PEM, its own first and any of
    /// the chain above it after -- under `key`, PEM, agreeing the first of
    /// `protocols` a client offers by ALPN.
    ///
    /// # Errors
    ///
    /// [`Error::Unmade`] where OpenSSL read no certificate or key, the key
    /// is not the certificate's, a DNS name of the certificate holds a NUL
    /// or a byte past 0x7F, or a protocol's name is empty or longer than
    /// 255 bytes.
    pub fn presenting(certificate: &[u8], key: &[u8], protocols: &[&[u8]]) -> Result<Self, Error> {
        let made = (|| -> Result<_, ErrorStack> {
            let own = X509::from_pem(certificate)?;
            let key = PKey::private_key_from_pem(key)?;
            let mut acceptor = server::acceptor(&own, &key, Peer::Visitor(None))?;
            for above in X509::stack_from_pem(certificate)?.into_iter().skip(1) {
                acceptor.add_extra_chain_cert(above)?;
            }
            Ok((acceptor, own))
        })();
        let (acceptor, own) = made.map_err(unmade)?;
        Self::of(acceptor, protocols, &own)
    }

    /// A server for `name`, under a certificate its own key signs, valid
    /// from a day before now to a day after, as
    /// [`super::Server::self_certified`] makes one:
    /// for a world a test stands up itself, whose client is handed
    /// [`Acceptor::certificate`] to trust; `protocols` as
    /// [`Acceptor::presenting`] takes them.
    ///
    /// # Errors
    ///
    /// [`Error::Unmade`] where OpenSSL would not make the key, the
    /// certificate or the server, or a protocol's name is empty or longer
    /// than 255 bytes.
    pub fn self_certified(name: &str, protocols: &[&[u8]]) -> Result<Self, Error> {
        let key = PrivateKey::made(KeyKind::TestServer).map_err(|why| Error::Unmade { why })?;
        let own = server::certified(name, &key).map_err(|why| Error::Unmade { why })?;
        let acceptor =
            server::acceptor(&own.x509, &key.key, Peer::Visitor(None)).map_err(unmade)?;
        Self::of(acceptor, protocols, &own.x509)
    }

    /// The server `acceptor` makes, showing `own`: agreeing the first of
    /// `protocols` a client offers.
    fn of(
        mut acceptor: SslAcceptorBuilder,
        protocols: &[&[u8]],
        own: &X509,
    ) -> Result<Self, Error> {
        let list = alpn_list(protocols).map_err(|why| Error::Unmade { why })?;
        // Each read takes all the socket has, records whole and in part,
        // rather than a record's header and then its body: one `read(2)` a
        // record where the socket holds it whole (measurements 0568 and 0591).
        acceptor.set_read_ahead(true);
        let made = (|| -> Result<_, ErrorStack> {
            if !list.is_empty() {
                acceptor.set_alpn_select_callback(move |_, offered| {
                    select_next_proto(&list, offered).ok_or(Unagreed::ALERT_FATAL)
                });
            }
            Ok(Self {
                server: acceptor.build(),
                certificate: String::from_utf8_lossy(&own.to_pem()?).into_owned(),
                site: server::site_of(own)?,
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
        let made = Ssl::new(self.server.context()).and_then(|ssl| SslStream::new(ssl, stream));
        made.map(|stream| Session {
            stream,
            judging: None,
            judged: None,
            side: Side::Server,
            established: false,
            refused: (
                self.site.clone().map(Named::Site),
                Asked::Fixed(NO_SITE_READ),
            ),
        })
        .map_err(unmade)
    }
}

/// Why OpenSSL would not make a server, a configuration or a session.
fn unmade(why: ErrorStack) -> Error {
    Error::Unmade { why: why.into() }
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
        let (connector, asked) = super::asked_by(&self.excepted, &self.connector, host);
        let (configured, slot) = self.configured(connector).map_err(unmade)?;
        let made = configured.into_ssl(host).and_then(|mut ssl| {
            if !list.is_empty() {
                ssl.set_alpn_protos(&list)?;
            }
            SslStream::new(ssl, stream)
        });
        made.map(|stream| Session {
            stream,
            judging: self.checked.source().map(|_| Judging {
                host: host.to_owned(),
                slot,
                checked: self.checked.clone(),
            }),
            judged: None,
            side: Side::Client,
            established: false,
            refused: (
                Some(Named::Server(host.to_ascii_lowercase())),
                self.asking(asked),
            ),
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
///
/// One that waits for a forwarded key's holder ([`Want::Holder`]) is
/// stepped and dropped on its thread, the one its paused job's stack is on
/// (REQ-CRYPTO-287): a step on another thread is refused, and a drop there
/// leaves the job paused for ever, holding the holder's connection, the
/// deadline's alarm and one of the key's signatures in flight -- after as
/// many such drops as the key allows in flight, the key refuses every
/// signature until the process restarts.
pub struct Session<S> {
    stream: SslStream<S>,
    /// How a client's handshake judges its server (decision 0415 item 5);
    /// none for a server's, which asks no client for a certificate.
    judging: Option<Judging>,
    /// The server as its handshake judged it, the verdict, and the source
    /// that judges it again, once the handshake is done.
    judged: Option<Kept>,
    side: Side,
    established: bool,
    /// Whom a refusal of an older offer names -- the server, or the site
    /// a visitor asked for, where its certificate names one -- and how
    /// this end asked.
    refused: (Option<Named>, Asked),
}

/// How a client's session that checks judges its server: by the host it
/// asked for, what its revocation check leaves for the handshake to read,
/// and how it was checked.
struct Judging {
    /// The host asked for, as an error names the server.
    host: String,
    /// What the verification callback found.
    slot: Slot,
    /// How the server is checked.
    checked: Checked,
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

    /// The server's verdict of revocation as the client's handshake judged
    /// it, once it is done ([`super::Stream::revocation`]); none for a
    /// server's session, which judges no client.
    #[must_use]
    pub fn revocation(&self) -> Option<&Judgement> {
        self.judged.as_ref().map(Kept::judgement)
    }

    /// The server judged again by the source its handshake was judged by,
    /// as that holds the parts now ([`super::Stream::judged_again`]): what
    /// a program that holds the session open asks at each change of them.
    /// None where nothing was judged.
    #[must_use]
    pub fn judged_again(&mut self) -> Option<Judgement> {
        self.judged.as_mut().map(Kept::judged_again)
    }

    /// Whether its handshake resumed a session by a ticket the client
    /// offered, rather than made one anew.
    #[must_use]
    pub fn resumed(&self) -> bool {
        self.stream.ssl().session_reused()
    }

    /// Whether it holds bytes of the peer's that no read has handed over:
    /// a server's session reads all its socket has at once, and hands over
    /// a record at a read, so that it may hold whole records the socket
    /// says nothing of, which a read hands over without the socket -- or a
    /// part of one, which waits for the rest from the socket
    /// (`SSL_has_pending`).
    #[must_use]
    pub fn holds_unread(&self) -> bool {
        self.stream.ssl().has_pending()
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

impl<S> Session<S> {
    /// What a step that answered [`Want::Holder`] waits for: the
    /// descriptors of the key's holder -- its connection and its deadline's
    /// alarm -- one of which is readable when the step is to be made again;
    /// none while the session waits for nothing of the holder's. A session
    /// dropped on its thread while it waits ends the wait first
    /// (`atomos_openssl::ssl::SslStream`'s drop); dropped on another, it
    /// leaves the wait paused for ever, as [`Session`] says. A step is made
    /// on the thread the session's wait began on alone; on another it is
    /// refused.
    #[must_use]
    pub fn holder_descriptors(&self) -> Vec<std::os::fd::BorrowedFd<'_>> {
        self.stream.ssl().asynchronous_descriptors()
    }
}

impl<S: Read + Write> Session<S> {
    /// The handshake, as far as the socket lets it go.
    ///
    /// # Errors
    ///
    /// [`Error::Revocation`] where the revocation check refused a client's
    /// server, [`Error::Unmet`] where it failed otherwise, [`Error::Socket`]
    /// where the socket did.
    pub fn handshake(&mut self) -> Result<Step<()>, Error> {
        if self.established {
            return Ok(Step::Done(()));
        }
        let made = match self.side {
            Side::Server => self.stream.accept(),
            Side::Client => self.stream.connect(),
        };
        // The slot is read once the handshake is done or failed, never at
        // a step that waits: the callback may have judged the server in a
        // step before the last (TLS 1.2's Finished, a flight read over
        // several reads).
        let Err(error) = made else {
            self.established = true;
            self.judged = self
                .judging
                .as_ref()
                .and_then(|judging| Kept::taken(&judging.slot, &judging.checked));
            return Ok(Step::Done(()));
        };
        if let Some(refused) = self
            .judging
            .as_ref()
            .and_then(|judging| refusal(&judging.host, &judging.slot))
        {
            return Err(Error::Revocation(refused));
        }
        if matches!(
            error,
            ssl::Error::WantRead(_)
                | ssl::Error::WantWrite(_)
                | ssl::Error::WantAsync
                | ssl::Error::Stream(Some(_))
        ) {
            return stepped(error);
        }
        let (named, asked) = &self.refused;
        let why = match (named, Offered::read(&error, super::allowed(*asked))) {
            (Some(named), Some(offered)) => {
                super::offered_refusal(named.clone(), offered, *asked).to_string()
            }
            _ => unmet(&self.stream, &error),
        };
        Err(Error::Unmet { why })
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
        ssl::Error::WantAsync => Ok(Step::Wants(Want::Holder)),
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
    use std::os::unix::net::UnixStream;

    use atomos_openssl::ssl;

    use super::{Acceptor, Error, Session, Step, Want, stepped};
    use crate::key::{Kind, PrivateKey};
    use crate::policy::keys::KeyKind;
    use crate::tls::{Client, server};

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
        let acceptor = Acceptor::self_certified("pair.test", &[b"h2"]).expect("an acceptor");
        let client = Client::trusting_only(
            acceptor.certificate().as_bytes(),
            crate::tls::revocation::Authority::Project,
            crate::tls::revocation::tests::unchecked(),
        )
        .expect("a client");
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

    /// Verifies: decision 0381 §6 (a TLS record a read). Technique:
    /// scenario, two records in the socket at once. Oracle: specification
    /// (`SSL_has_pending(3)`).
    ///
    /// A server's session reads both records the socket holds at its
    /// first read, hands over one a read, and says it holds the second
    /// until a read hands it over, the socket asked nothing more.
    #[test]
    fn a_server_s_session_reads_ahead_and_says_it_holds_the_next_record() {
        let (mut server, mut client, _) = established();
        assert!(!server.holds_unread());
        assert_eq!(client.write(b"one").expect("written"), Step::Done(3));
        assert_eq!(client.write(b"two").expect("written"), Step::Done(3));
        let mut room = [0; 16];
        assert_eq!(server.read(&mut room).expect("read"), Step::Done(3));
        assert_eq!((&room[..3], server.holds_unread()), (&b"one"[..], true));
        // The socket ends: the second record is the session's alone.
        client
            .get_ref()
            .shutdown(std::net::Shutdown::Write)
            .expect("ended");
        assert_eq!(server.read(&mut room).expect("read"), Step::Done(3));
        assert_eq!((&room[..3], server.holds_unread()), (&b"two"[..], false));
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
        let acceptor = Acceptor::self_certified("shown.test", &[]).expect("an acceptor");
        assert_eq!(format!("{acceptor:?}"), "Acceptor { .. }");
        let client = Client::trusting_only(
            acceptor.certificate().as_bytes(),
            crate::tls::revocation::Authority::Project,
            crate::tls::revocation::tests::unchecked(),
        )
        .expect("a client");
        let (server, _) = paired(&acceptor, &client, "shown.test", &[]);
        assert_eq!(
            format!("{server:?}"),
            "Session { side: Server, established: false, .. }"
        );
    }

    #[test]
    fn a_server_presents_the_certificate_and_key_it_is_handed_with_the_chain_above() {
        let key = PrivateKey::made(KeyKind::TestServer).expect("a key");
        let own = server::certified("presented.test", &key).expect("a certificate");
        let pem = own.x509.to_pem().expect("its PEM");
        let key = key
            .key
            .private_key_to_pem_pkcs8()
            .expect("the key's PEM")
            .expose_secret()
            .to_vec();
        // The certificate again stands for the chain above it.
        let chain = [pem.as_slice(), pem.as_slice()].concat();
        let acceptor = Acceptor::presenting(&chain, &key, &[b"h2"]).expect("a server");
        assert_eq!(acceptor.certificate().as_bytes(), pem);
        let client = Client::trusting_only(
            &pem,
            crate::tls::revocation::Authority::Project,
            crate::tls::revocation::tests::unchecked(),
        )
        .expect("a client");
        let (mut server, mut client) = paired(&acceptor, &client, "presented.test", &[]);
        handshaken(&mut server, &mut client).expect("established");
        assert!(matches!(
            Acceptor::presenting(b"no certificate", &key, &[]),
            Err(Error::Unmade { .. })
        ));
        assert!(matches!(
            Acceptor::presenting(&chain, &key, &[b""]),
            Err(Error::Unmade { .. })
        ));
    }

    #[test]
    fn alpn_agrees_the_server_s_first_protocol_the_client_offers_and_refuses_a_client_of_others() {
        let acceptor =
            Acceptor::self_certified("alpn.test", &[b"http/1.1", b"h2"]).expect("an acceptor");
        let client = Client::trusting_only(
            acceptor.certificate().as_bytes(),
            crate::tls::revocation::Authority::Project,
            crate::tls::revocation::tests::unchecked(),
        )
        .expect("a client");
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
            let refused = Acceptor::self_certified("alpn.test", &[unnamed]);
            assert!(matches!(refused, Err(Error::Unmade { .. })), "{refused:?}");
        }
    }

    #[test]
    fn a_client_refuses_a_server_whose_certificate_it_does_not_trust() {
        let acceptor = Acceptor::self_certified("trusted.test", &[]).expect("an acceptor");
        let stranger = Acceptor::self_certified("trusted.test", &[]).expect("another");
        let client = Client::trusting_only(
            stranger.certificate().as_bytes(),
            crate::tls::revocation::Authority::Project,
            crate::tls::revocation::tests::unchecked(),
        )
        .expect("a client");
        let (mut server, mut client) = paired(&acceptor, &client, "trusted.test", &[]);
        let refused = handshaken(&mut server, &mut client);
        assert!(
            matches!(&refused, Err(Error::Unmet { why }) if why.starts_with("certificate verify failed")),
            "{refused:?}"
        );
    }

    /// Requirement: a refusal of an older offer says whom and what, and the
    /// exception that would let it in, on either side
    /// (D-20261227-2253-12). Technique: one end of OpenSSL's own, in a
    /// thread, in the classical X25519 alone; the other a session of this
    /// module, its socket bounded in time. Oracle: what the session's error
    /// says.
    #[test]
    fn a_refused_older_exchange_names_the_peer_and_the_exception_on_either_side() {
        use std::thread;

        use atomos_openssl::ssl::{SslAcceptor, SslConnector, SslMethod, SslVerifyMode};

        use crate::tls::{Exceptions, Uninterrupted};

        // Each session's socket waits, within a bound, so that its
        // handshake's one step runs to its end: the other end is a thread
        // of its own.
        let waiting = |socket| {
            Uninterrupted::new(socket, atomos_testkit::timeout::Timeout::Answer.duration())
        };
        // A visitor of the classical group alone, to a site of atomos's.
        let acceptor = Acceptor::self_certified("site.test", &[]).expect("an acceptor");
        let (theirs, ours) = UnixStream::pair().expect("a pair");
        let visitor = thread::spawn(move || {
            let mut connector = SslConnector::builder(SslMethod::tls_client()).expect("made");
            connector.set_groups_list("X25519").expect("X25519");
            connector.set_verify(SslVerifyMode::NONE);
            let _ = connector.build().connect("site.test", theirs);
        });
        let mut server = acceptor.session(waiting(ours)).expect("a server's session");
        let said = server
            .handshake()
            .map(drop)
            .expect_err("refused")
            .to_string();
        visitor.join().expect("the visitor ended");
        assert!(
            said.starts_with("the TLS handshake failed: TLS with a visitor of site.test: it offered none of the key exchanges served")
                && said.ends_with(super::NO_SITE_READ),
            "{said}"
        );
        // A server of the world's in the classical group alone, to a client
        // of atomos's.
        let key = PrivateKey::generated(Kind::EcdsaP384).expect("a key");
        let own = server::certified("world.test", &key).expect("a certificate");
        let pem = own.x509.to_pem().expect("its PEM");
        let (theirs, ours) = UnixStream::pair().expect("a pair");
        let world = thread::spawn(move || {
            let mut acceptor =
                SslAcceptor::mozilla_modern_v5(SslMethod::tls_server()).expect("made");
            acceptor.set_private_key(&key.key).expect("its key");
            acceptor
                .set_certificate(&own.x509)
                .expect("its certificate");
            acceptor.set_groups_list("X25519").expect("X25519");
            let _ = acceptor.build().accept(theirs);
        });
        let client = Client::trusting_roots(
            &pem,
            None,
            crate::policy::Peer::Foreign(None),
            &Exceptions::none(),
            crate::tls::revocation::tests::unchecked(),
        )
        .expect("a client");
        let mut session = client
            .session("World.test", waiting(ours), &[])
            .expect("a session");
        let said = session
            .handshake()
            .map(drop)
            .expect_err("refused")
            .to_string();
        world.join().expect("the server ended");
        assert!(
            said.starts_with("the TLS handshake failed: TLS with world.test: it agreed none of the key exchanges asked of it")
                && said.contains("{server: world.test, allows: classical_key_agreement}"),
            "{said}"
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

    /// A client offers the protocols it is given to OpenSSL's own server,
    /// which agrees the first of its own the client offers -- and refuses
    /// a client offering only others with the alert RFC 7301 names. The
    /// client trusts one root alone, as between atomos's machines: the
    /// server is told the highest level, which its defaults lack.
    #[test]
    fn openssl_s_server_agrees_a_protocol_a_client_offers_by_alpn() {
        let directory = super::super::tests::directory("alpn");
        let at = directory.path();
        super::super::tests::certificates(at, "localhost");
        let control = super::super::tests::Server::start(
            at,
            &["-alpn", "h2,http/1.1", "-groups", crate::policy::HIGHEST],
        );
        let root = std::fs::read(at.join("root.crt")).expect("the root");
        let client = Client::trusting_only(
            &root,
            crate::tls::revocation::Authority::Project,
            crate::tls::revocation::tests::unchecked(),
        )
        .expect("a client");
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
