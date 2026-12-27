// SPDX-License-Identifier: Apache-2.0

//! TLS, as atomos's clients speak it: the groups a key is agreed in, the
//! suites and the oldest version -- the policy's client profile
//! ([`crate::policy::TLS_CLIENT`], decision 0066) -- and the one [`Client`]
//! every HTTPS request of atomos's is made over: the machine's own trust
//! store, as [`trust`] finds it, and the host name checked. And a
//! [`Server`] as the policy's server profile says one speaks
//! ([`crate::policy::TLS_SERVER`]), which a test stands up for those
//! clients to ask. And the socket a connection is
//! made over, read within a bound that no signal ends sooner,
//! [`Uninterrupted`] -- which OpenSSL, taking an interrupted read for a
//! failed one, needs under it (CONTRIBUTING.md §5d rule 38) -- its bound and
//! deadline reckoned on a [`Clock`], the machine's [`Monotonic`] one unless a
//! test hands in its own. And the mutual
//! TLS a version is pushed to a machine over, without a Management Server
//! (decision 0098): the machine's [`Receiver`], the administrator's
//! [`Pinned`] client, the [`admission`] certificate an administrator's key
//! issues for one connection, and the key a machine is taken by
//! ([`Identity`], [`Pin`]). And the certificate and key a client presents
//! where a server asks it for one ([`Certified`]): the client that presents
//! it ([`Client::trusting_only_presenting`]), and the server a test stands up
//! that asks for it ([`Server::presenting_and_asking`]). And the client of
//! a device of the local network that certifies itself -- a scanner --
//! taken by the key a person confirmed it by ([`Device`], [`Fingerprint`],
//! decision 0224).
//! NTS's key exchange ([`NtsClient`], RFC 8915), TLS 1.3 alone with
//! `ntske/1` agreed by ALPN, which judges a certificate's dates by the
//! image's [`Dates`] while the clock is not set, and the exporter its keys
//! come from ([`Stream::exported`]); and its server ([`NtsServer`]), which
//! requires `ntske/1`. And RADIUS/TLS's server ([`RadiusServer`],
//! decision 0390), which agrees `radius/1.1` alone and admits the
//! authenticators the project's authority for them certified. And the
//! machine's own OpenSSL configuration ([`system`]), which holds every
//! other program that speaks TLS through OpenSSL to the same version,
//! suites and groups.
//!
//! Moved here from `atomos-https` (decision 0074), call for call: every
//! handshake offers what it offered. `atomos-https` keeps HTTP. The
//! checker's own handshake, which offers what the policy refuses, is
//! `tls::audit`, compiled only with the feature `audit`, which the test daemon
//! alone enables (decision 0074, amended by 0261).

pub mod admission;
#[cfg(feature = "audit")]
pub mod audit;
mod certified;
mod device;
mod mutual;
pub mod nonblocking;
mod nts;
mod radius;
mod server;
pub mod system;
pub mod trust;
mod uninterrupted;

use std::fmt;
use std::io::{Read, Write};
use std::path::Path;

use atomos_error::said;
use atomos_openssl::ssl::{SslConnector, SslConnectorBuilder, SslMethod, SslStream, SslVersion};
use atomos_openssl::x509::X509;
use atomos_openssl::x509::store::{X509Store, X509StoreBuilder};

use crate::policy::{self, TlsVersion};

pub use certified::Certified;
pub use device::{Device, Fingerprint, Presented, Unfingerprinted};
pub use mutual::{Identity, Pin, Pinned, Receiver};
pub use nts::{Dates, NTS_PROTOCOL, NtsClient, NtsServer, Validity, Window};
pub use radius::{RADIUS_PROTOCOL, RadiusServer};
pub use server::Server;
pub use uninterrupted::{Clock, Monotonic, Socket, Uninterrupted};

/// The groups a client of atomos's agrees a key in, as OpenSSL's list says
/// them, most wanted first: the policy's ([`policy::TLS_CLIENT`], decision
/// 0066) -- the hybrid X25519MLKEM768 and X25519, a share of each sent at
/// once, then P-384 and P-256 -- and nothing under 128 bits. Every client
/// atomos configures is told this list, never left to its default.
pub const GROUPS: &str = policy::TLS_CLIENT.groups;

/// The one version of TLS a client of atomos's speaks, a [`Client`], a
/// [`Device`], a [`Pinned`] and an [`NtsClient`] alike: the policy's client
/// profile's ([`policy::TLS_CLIENT`]), TLS 1.3 alone (D-20261222-2056-2,
/// which allows TLS 1.2 only as an acknowledged exception for a named
/// service, and grants none).
const VERSION: SslVersion = match policy::TLS_CLIENT.version {
    TlsVersion::Tls13 => SslVersion::TLS1_3,
};

/// Why there is no client, or no connection.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The machine's trust store could not be found or read.
    #[error(transparent)]
    Untrusted(#[from] trust::Error),
    /// OpenSSL would not make the client.
    #[error("OpenSSL's TLS client: {why}")]
    Unmade {
        /// What OpenSSL said.
        why: crate::Refused,
    },
    /// The roots given hold no certificate: a client trusting nothing
    /// would refuse every server, so none is made.
    #[error("the roots given hold no certificate")]
    Rootless,
    /// The PEM given for a client's [`Certified`] certificate holds no
    /// certificate.
    #[error("the PEM given for a client's certificate holds none")]
    Uncertified,
    /// The key given for a client's [`Certified`] certificate is no
    /// private key OpenSSL reads, or one under a passphrase.
    #[error("the client's key is none OpenSSL reads: {why}")]
    Unread {
        /// What OpenSSL said.
        why: crate::Refused,
    },
    /// The key given for a client's [`Certified`] certificate is not the
    /// one the certificate certifies.
    #[error("the client's key is not the one its certificate certifies")]
    Mismatched,
    /// The handshake did not come to a connection: the certificate or the
    /// protocol was refused.
    #[error("TLS with {host}: {why}")]
    Unmet {
        /// The host asked for.
        host: String,
        /// Why: the certificate's verdict where that refused it, else
        /// OpenSSL's.
        why: String,
    },
    /// NTS's key exchange came to a connection without the protocol it
    /// asks for ([`NtsClient`], RFC 8915 section 4).
    #[error(
        "TLS with {host}: the server agreed no NTS key exchange (ALPN ntske/1, RFC 8915 section \
         4)"
    )]
    Unagreed {
        /// The host asked for.
        host: String,
    },
    /// The connection's exporter gave no keys (RFC 8446 section 7.5).
    #[error("TLS's exporter gave no keys: {why}")]
    Unexported {
        /// What OpenSSL said.
        why: crate::Refused,
    },
    /// The stream beneath the handshake failed before the handshake was
    /// done -- a bound passed, a reset, a broken or an interrupted read or
    /// write -- with no certificate refused: never a refusal of the server's
    /// certificate or its protocol.
    #[error("TLS with {host}: the connection failed inside the handshake")]
    Transport {
        /// The host asked for.
        host: String,
        /// What the stream said.
        source: std::io::Error,
    },
    /// A [`Server`]'s handshake did not come to a connection.
    #[error("TLS with a client: {why}")]
    Unaccepted {
        /// Why, as OpenSSL said it.
        why: String,
    },
    /// An [`NtsServer`]'s handshake completed with a client that offered
    /// no protocol by ALPN, and so did not ask for NTS's key exchange.
    #[error(
        "TLS with a client: it asked for no NTS key exchange (ALPN ntske/1, RFC 8915 section 4)"
    )]
    Unasked,
    /// A [`RadiusServer`]'s handshake completed with a client that offered
    /// no protocol by ALPN (RFC 9765 section 3.3, "Close-S"): it is closed
    /// unread.
    #[error(
        "TLS with a client: it offered no protocol by ALPN, where the server agrees {protocol} \
         alone (RFC 9765 section 3.3)"
    )]
    Unoffered {
        /// The protocol the server agrees.
        protocol: &'static str,
    },
    /// A [`RadiusServer`] took the client's certificate for no
    /// authenticator's: it chains to the project's root through another
    /// authority than the project's authority for authenticators.
    #[error(
        "TLS with a client: its certificate is no authenticator's: it is issued by {issuer}, \
         where an authenticator's is issued by {authenticators} (decision 0390)"
    )]
    NoAuthenticator {
        /// The common name of the authority that issued it.
        issuer: String,
        /// The common name of the project's authority for authenticators.
        authenticators: String,
    },
    /// A [`Receiver`] took no certificate of the client's.
    #[error("TLS with a client: {0}")]
    Unadmitted(admission::Refusal),
    /// A machine answered a [`Pinned`] client with a key that is not the
    /// one its project made for it.
    #[error(
        "TLS with {host}: it answered with the key {answered}, where the project made {expected} \
         for the machine -- another machine, or one standing in its place: nothing is shown or \
         said to it"
    )]
    Impostor {
        /// The machine asked for.
        host: String,
        /// The fingerprint of the key it answered with.
        answered: String,
        /// The fingerprint of the key its project made for it.
        expected: String,
    },
    /// A [`Device`] answered with a key nobody confirmed for it yet: what
    /// it showed is said, for a person to compare with what the device
    /// itself says, and nothing was sent to it.
    #[error(
        "TLS with {host}: it answered with the key {answered}, which nobody has confirmed for \
         it yet -- compare it with the one the device itself shows before it is trusted",
        answered = presented.key
    )]
    Unconfirmed {
        /// The device asked.
        host: String,
        /// What it presented: its key, and its whole certificate's digest.
        presented: Box<Presented>,
    },
    /// A [`Device`] answered with another key than the one confirmed for
    /// it: another device in its place, or the same device reset, which a
    /// person confirms again. Nothing was sent to it.
    #[error(
        "TLS with {host}: it answered with the key {answered}, where {confirmed} was confirmed \
         for it -- another device in its place, or the same device reset: nothing is sent to it \
         until a person confirms its key again",
        answered = presented.key
    )]
    Changed {
        /// The device asked.
        host: String,
        /// What it presented: its key, and its whole certificate's digest.
        presented: Box<Presented>,
        /// The fingerprint of the key confirmed for it.
        confirmed: String,
    },
    /// A key that is not one of P-384, which every key a TLS server of
    /// atomos's answers with is.
    #[error("the key is not one of P-384")]
    Unkeyed,
    /// A client made to speak TLS 1.2 with one acknowledged service
    /// ([`Client::machine_speaking_tls_1_2_with`]) asked for another host:
    /// no handshake is begun, and nothing of TLS is sent to it.
    #[error(
        "TLS with {host}: this client speaks TLS 1.2 with {service} alone, the one service \
         acknowledged for it, and asks no other host"
    )]
    Elsewhere {
        /// The host asked for.
        host: String,
        /// The one service it speaks TLS 1.2 with.
        service: String,
    },
}

/// A TLS client as atomos's clients are: TLS 1.3 alone, the key agreed in
/// [`GROUPS`] -- the hybrid X25519MLKEM768 first -- and the
/// server's certificate checked against the roots it trusts, with the host
/// name. Or, made for the one outside service a project acknowledged as
/// speaking TLS 1.2 alone ([`Client::machine_speaking_tls_1_2_with`]),
/// TLS 1.2 too, as [`policy::TLS_1_2_ACKNOWLEDGED`] says, with that service
/// and no other host.
pub struct Client {
    connector: SslConnector,
    /// The application protocols it offers by ALPN (RFC 7301), as the
    /// list writes them: none where it offers none.
    offered: Option<Vec<u8>>,
    /// The one host it speaks TLS 1.2 with, where it was made for one: it
    /// connects to no other.
    tls_1_2_with: Option<String>,
}

impl fmt::Debug for Client {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Client").finish_non_exhaustive()
    }
}

impl Client {
    /// A client trusting the machine's store as [`trust`] finds it -- never
    /// where OpenSSL was built to look, and never nothing.
    ///
    /// # Errors
    ///
    /// [`Error::Untrusted`] where the machine has no store, or it yields no
    /// root; [`Error::Unmade`] where OpenSSL would not make the client.
    pub fn machine() -> Result<Self, Error> {
        Self::trusting(trust::machine)
    }

    /// [`Client::machine`], which speaks TLS 1.2 too, with `service` and
    /// with no other host: the one outside service a project acknowledged
    /// as speaking nothing newer (D-20261222-2056-2), by ECDHE with
    /// AES-256-GCM alone ([`policy::TLS_1_2_ACKNOWLEDGED`]), its certificate
    /// checked as every other is. TLS 1.3 is offered first all the same.
    /// Asked for any other host, it refuses before its handshake begins
    /// ([`Error::Elsewhere`]): every other connection stays TLS 1.3's.
    ///
    /// # Errors
    ///
    /// As [`Client::machine`].
    pub fn machine_speaking_tls_1_2_with(service: &str) -> Result<Self, Error> {
        Ok(Self {
            connector: machine_connector(speaking_tls_1_2(builder(None)?)?, trust::machine)?,
            offered: None,
            tls_1_2_with: Some(service.to_ascii_lowercase()),
        })
    }

    /// [`Client::machine`], with the machine's store as `machine` finds it.
    fn trusting(
        machine: impl FnOnce() -> Result<trust::Store, trust::Error>,
    ) -> Result<Self, Error> {
        Ok(Self {
            connector: machine_connector(builder(None)?, machine)?,
            offered: None,
            tls_1_2_with: None,
        })
    }

    /// A client that trusts the roots `pem` holds, and only them -- not the
    /// machine's store: for a server only its own authority may certify --
    /// the project's telemetry receiver, by the project's root (decision
    /// 0122, item 7) -- and a world a test stands up itself, whose servers
    /// are certified by an authority of its own and by nothing else.
    ///
    /// # Errors
    ///
    /// [`Error::Rootless`] where `pem` holds no certificate, and
    /// [`Error::Unmade`] where OpenSSL cannot read it, or would not make the
    /// client.
    pub fn trusting_only(pem: &[u8]) -> Result<Self, Error> {
        Self::trusting_roots(pem, None, None)
    }

    /// [`Client::trusting_only`], presenting `certified` to every server
    /// that asks for a certificate: for such a server that admits a client
    /// by a certificate its authority issued -- the telemetry receiver, and
    /// a test's world.
    ///
    /// # Errors
    ///
    /// As [`Client::trusting_only`].
    pub fn trusting_only_presenting(pem: &[u8], certified: &Certified) -> Result<Self, Error> {
        Self::trusting_roots(pem, Some(certified), None)
    }

    /// [`Client::trusting_only_presenting`], offering `protocol` alone by
    /// ALPN (RFC 7301): an authenticator of the project's asking its RADIUS
    /// server, which agrees `radius/1.1` alone ([`RadiusServer`], decision
    /// 0390). Which protocol was agreed, the connection says
    /// ([`Stream::protocol`]).
    ///
    /// # Errors
    ///
    /// As [`Client::trusting_only`], and [`Error::Unmade`] for a protocol
    /// of no byte or more than 255.
    pub fn trusting_only_presenting_speaking(
        pem: &[u8],
        certified: &Certified,
        protocol: &[u8],
    ) -> Result<Self, Error> {
        Self::trusting_roots(pem, Some(certified), Some(protocol))
    }

    /// [`Client::trusting_only`], which speaks TLS 1.2 with `service` as
    /// [`Client::machine_speaking_tls_1_2_with`] does: for a world a test
    /// stands up itself, whose provider of TLS 1.2 alone stands for the
    /// world's.
    ///
    /// # Errors
    ///
    /// As [`Client::trusting_only`].
    pub fn trusting_only_speaking_tls_1_2_with(pem: &[u8], service: &str) -> Result<Self, Error> {
        let mut builder = speaking_tls_1_2(builder(None)?)?;
        builder.set_verify_cert_store(roots(pem)?).map_err(unmade)?;
        Ok(Self {
            connector: builder.build(),
            offered: None,
            tls_1_2_with: Some(service.to_ascii_lowercase()),
        })
    }

    /// [`Client::trusting_only`], presenting what it is given to present and
    /// offering what it is given to offer.
    fn trusting_roots(
        pem: &[u8],
        presenting: Option<&Certified>,
        offering: Option<&[u8]>,
    ) -> Result<Self, Error> {
        let store = roots(pem)?;
        let mut builder = builder(presenting)?;
        builder.set_verify_cert_store(store).map_err(unmade)?;
        if let Some(protocol) = offering {
            builder
                .set_alpn_protos(&offered(protocol)?)
                .map_err(unmade)?;
        }
        Ok(Self {
            connector: builder.build(),
            offered: None,
            tls_1_2_with: None,
        })
    }

    /// The same, offering `protocols` by ALPN (RFC 7301) in every
    /// handshake, the one it prefers first: what the server agreed is the
    /// stream's [`Stream::protocol`].
    ///
    /// # Errors
    ///
    /// [`Error::Unmade`] where a protocol's name is empty or longer than
    /// 255 bytes, which ALPN's list cannot carry.
    pub fn offering(self, protocols: &[&[u8]]) -> Result<Self, Error> {
        let list = alpn_list(protocols).map_err(|why| Error::Unmade { why })?;
        Ok(Self {
            offered: Some(list),
            ..self
        })
    }

    /// A handshake for `host` over `stream`: the connection, or why there
    /// is none. How long each step may take is the stream's to say.
    ///
    /// # Errors
    ///
    /// [`Error::Unmade`] where OpenSSL would not configure the connection,
    /// [`Error::Transport`] where the stream failed inside the handshake,
    /// [`Error::Unmet`] where the handshake was refused.
    pub fn connect<S: Read + Write>(&self, host: &str, stream: S) -> Result<Stream<S>, Error> {
        if let Some(service) = &self.tls_1_2_with
            && !service.eq_ignore_ascii_case(host)
        {
            return Err(Error::Elsewhere {
                host: host.to_owned(),
                service: service.clone(),
            });
        }
        let mut configured = self.connector.configure().map_err(unmade)?;
        if let Some(list) = &self.offered {
            configured.set_alpn_protos(list).map_err(unmade)?;
        }
        configured
            .connect(host, stream)
            .map(Stream)
            .map_err(|error| failed(host, error))
    }
}

/// ALPN's list of one protocol, `protocol` after the byte of its length
/// (RFC 7301 section 3.1).
///
/// # Errors
///
/// [`Error::Unmade`] for a protocol of no byte or more than 255, which no
/// list can name.
fn offered(protocol: &[u8]) -> Result<Vec<u8>, Error> {
    let length = u8::try_from(protocol.len())
        .ok()
        .filter(|length| *length > 0)
        .ok_or_else(|| Error::Unmade {
            why: crate::Refused::policy("ALPN names a protocol of 1 to 255 bytes, and no other"),
        })?;
    let mut list = vec![length];
    list.extend_from_slice(protocol);
    Ok(list)
}

/// OpenSSL's client, [`VERSION`] alone, the key agreed in [`GROUPS`],
/// presenting `presenting` where it is given one.
fn builder(presenting: Option<&Certified>) -> Result<SslConnectorBuilder, Error> {
    let made = (|| {
        let mut builder = SslConnector::builder(SslMethod::tls_client())?;
        builder.set_min_proto_version(Some(VERSION))?;
        // Said here rather than left to OpenSSL's default, which holds
        // ffdhe2048 and may change with a release (decision 0066).
        builder.set_groups_list(GROUPS)?;
        if let Some(certified) = presenting {
            certified.presented(&mut builder)?;
        }
        Ok(builder)
    })();
    made.map_err(unmade)
}

/// `builder` made to speak TLS 1.2 as well, as
/// [`policy::TLS_1_2_ACKNOWLEDGED`] says: its oldest version TLS 1.2, and
/// that version's suites ECDHE with AES-256-GCM alone. TLS 1.3's are left as
/// [`builder`] has them.
fn speaking_tls_1_2(mut builder: SslConnectorBuilder) -> Result<SslConnectorBuilder, Error> {
    builder
        .set_min_proto_version(Some(SslVersion::TLS1_2))
        .map_err(unmade)?;
    builder
        .set_cipher_list(policy::TLS_1_2_ACKNOWLEDGED.suites)
        .map_err(unmade)?;
    Ok(builder)
}

/// A store of the roots `pem` holds, and of nothing else: what a
/// [`Client`] trusting only them checks a server against, and what a
/// [`Server`] asking for a client's certificate checks it against.
///
/// # Errors
///
/// [`Error::Rootless`] where `pem` holds no certificate, and
/// [`Error::Unmade`] where OpenSSL cannot read it.
fn roots(pem: &[u8]) -> Result<X509Store, Error> {
    let mut store = X509StoreBuilder::new().map_err(unmade)?;
    for root in certificates(pem)? {
        store.add_cert(root).map_err(unmade)?;
    }
    Ok(store.build())
}

/// The certificates `pem` holds, one at the least.
///
/// # Errors
///
/// [`Error::Rootless`] where `pem` holds none, and [`Error::Unmade`] where
/// OpenSSL cannot read it.
fn certificates(pem: &[u8]) -> Result<Vec<X509>, Error> {
    let certificates = X509::stack_from_pem(pem).map_err(unmade)?;
    if certificates.is_empty() {
        return Err(Error::Rootless);
    }
    Ok(certificates)
}

/// The client `builder` makes, trusting the machine's store as `machine`
/// finds it, and nothing else: a [`Client`]'s and an [`NtsClient`]'s. A
/// directory found holds a root ([`trust`]); a file is read here, once.
///
/// # Errors
///
/// [`Error::Untrusted`] where the machine has no store, it cannot be read,
/// or its file yields no root.
fn machine_connector(
    mut builder: SslConnectorBuilder,
    machine: impl FnOnce() -> Result<trust::Store, trust::Error>,
) -> Result<SslConnector, Error> {
    let store = machine()?;
    loaded(&mut builder, &store)?;
    let connector = builder.build();
    if store.file.is_some()
        && connector
            .context()
            .cert_store()
            .all_certificates()
            .map_or(true, |all| all.is_empty())
    {
        return Err(Error::Untrusted(trust::Error::Unread {
            store,
            why: "its file holds no certificate".to_owned(),
        }));
    }
    Ok(connector)
}

/// What OpenSSL said where it would not make or configure a client.
fn unmade(why: atomos_openssl::error::ErrorStack) -> Error {
    Error::Unmade { why: why.into() }
}

/// `protocols` as ALPN's list writes them, each name after the byte of
/// its length (RFC 7301 section 3.1): what a client offers, and what a
/// server chooses among a client's offer by
/// ([`atomos_openssl::ssl::select_next_proto`]).
///
/// # Errors
///
/// The policy's refusal where a name is empty or longer than 255 bytes,
/// which the list cannot carry.
pub(crate) fn alpn_list(protocols: &[&[u8]]) -> Result<Vec<u8>, crate::Refused> {
    let mut list = Vec::new();
    for protocol in protocols {
        let length = u8::try_from(protocol.len())
            .ok()
            .filter(|&length| length > 0);
        let words = "an application protocol's name is of 1 to 255 bytes";
        list.push(length.ok_or_else(|| crate::Refused::policy(words))?);
        list.extend_from_slice(protocol);
    }
    Ok(list)
}

/// `builder`, whose store is empty, trusting `store`: its file read whole,
/// its directories looked in when a root is needed.
///
/// # Errors
///
/// [`trust::Error::Unread`] where OpenSSL could not read the store.
fn loaded(builder: &mut SslConnectorBuilder, store: &trust::Store) -> Result<(), trust::Error> {
    let directories = store.lookup_path();
    builder
        .load_verify_locations(
            store.file.as_ref().map(|file| file.path.as_path()),
            directories.as_deref().map(Path::new),
        )
        .map_err(|error| trust::Error::Unread {
            store: store.clone(),
            why: said(&error),
        })
}

/// Why a client's handshake with `host` did not come to a connection:
/// [`Error::Transport`] where the stream beneath it failed and the
/// certificate was not refused; else [`Error::Unmet`], as [`unmet`] says it.
fn failed<S>(host: &str, error: atomos_openssl::ssl::Unfinished<S>) -> Error {
    use atomos_openssl::ssl::{Error as Session, Unfinished};
    use atomos_openssl::x509::X509VerifyResult;
    let why = match error {
        Unfinished::Failure(midway) | Unfinished::WouldBlock(midway)
            if midway.ssl().verify_result() == X509VerifyResult::OK =>
        {
            match midway.into_error() {
                Session::Stream(Some(source)) => {
                    return Error::Transport {
                        host: host.to_owned(),
                        source,
                    };
                }
                session => said(&session),
            }
        }
        refused => unmet(refused),
    };
    Error::Unmet {
        host: host.to_owned(),
        why,
    }
}

/// Why a handshake did not come to a connection: the certificate's verdict
/// where that refused it, else OpenSSL's.
fn unmet<S>(error: atomos_openssl::ssl::Unfinished<S>) -> String {
    use atomos_openssl::ssl::Unfinished;
    use atomos_openssl::x509::X509VerifyResult;
    match error {
        Unfinished::SetupFailure(stack) => stack.to_string(),
        Unfinished::Failure(midway) | Unfinished::WouldBlock(midway) => {
            match midway.ssl().verify_result() {
                X509VerifyResult::OK => said(midway.error()),
                verdict => format!("certificate verify failed: {}", verdict.error_string()),
            }
        }
    }
}

/// A connection over TLS, over the stream it was made on.
pub struct Stream<S>(SslStream<S>);

impl<S> fmt::Debug for Stream<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Stream").finish_non_exhaustive()
    }
}

impl<S> Stream<S> {
    /// The stream it is made over, to set how long a step may take.
    pub fn get_mut(&mut self) -> &mut S {
        self.0.get_mut()
    }

    /// Whether its handshake resumed a session an earlier connection was
    /// given, rather than agreeing a key anew: a connection a server could
    /// link to that earlier one. A [`Client`]'s never does -- no session it
    /// was given is handed to a connection after it.
    #[must_use]
    pub fn resumed(&self) -> bool {
        self.0.ssl().session_reused()
    }

    /// The protocol the handshake agreed by ALPN (RFC 7301), where it
    /// agreed one.
    #[must_use]
    pub fn protocol(&self) -> Option<&[u8]> {
        self.0.ssl().selected_alpn_protocol()
    }

    /// `length` bytes of keys from the connection's exporter, under
    /// `label` and `context` (RFC 8446 section 7.5; RFC 5705): what NTS's
    /// keys are (RFC 8915 section 5.1), the same at both ends and nowhere
    /// else. Made in the box they are kept in.
    ///
    /// # Errors
    ///
    /// [`Error::Unexported`] where OpenSSL would export none: the handshake
    /// is not complete, or the length is beyond the exporter's.
    pub fn exported(
        &self,
        label: &str,
        context: &[u8],
        length: usize,
    ) -> Result<atomos_secret::Bytes, Error> {
        let mut keys = atomos_secret::Bytes::from(vec![0u8; length].into_boxed_slice());
        self.exported_into(label, context, keys.expose_secret_mut())?;
        Ok(keys)
    }

    /// As [`Stream::exported`], into `keys`, as many bytes as it holds: a
    /// key written where it is kept, so that no copy of it is left behind.
    ///
    /// # Errors
    ///
    /// As [`Stream::exported`].
    pub fn exported_into(&self, label: &str, context: &[u8], keys: &mut [u8]) -> Result<(), Error> {
        self.0
            .ssl()
            .export_keying_material(keys, label, Some(context))
            .map_err(|why| Error::Unexported { why: why.into() })
    }
}

impl<S: Read + Write> Stream<S> {
    /// The connection closed as TLS closes one: its `close_notify` sent,
    /// so that the peer can tell the end from a connection cut short. Every
    /// writer of atomos's ends so once all it had to say is written, and
    /// only then: a stream dropped without it reads to the peer as cut
    /// short (decision 0261, amended 2026-12-23). Where it can no longer be
    /// sent, the stream is dropped all the same.
    pub fn close(mut self) {
        let _ = self.0.shutdown();
    }
}

impl<S: Read + Write> Read for Stream<S> {
    /// What the peer sent; 0 at its closure (`close_notify`) alone. Any
    /// other end of the stream -- a cut, a reset -- is an error, the cut
    /// one of the kind `UnexpectedEof` (decision 0261, amended
    /// 2026-12-23): what came before it may be cut short anywhere.
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buffer)
    }
}

impl<S: Read + Write> Write for Stream<S> {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.0.write(buffer)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::{BufRead as _, Read as _, Write as _};
    use std::net::{TcpListener, TcpStream};
    use std::path::Path;
    use std::process::{Child, Stdio};
    use std::sync::mpsc;

    use atomos_testkit::port::Port;
    use atomos_testkit::timeout::Timeout;

    use super::{Client, Error, Stream, Uninterrupted, trust};

    /// How many roots `client` holds whole -- a directory's are looked up
    /// when needed, and are not among them.
    fn held(client: &Client) -> usize {
        client
            .connector
            .context()
            .cert_store()
            .all_certificates()
            .expect("the store's certificates")
            .len()
    }

    // A TLS server for a test to ask, from OpenSSL's own command: a root and
    // a server certificate it signs, made by `openssl req` and `openssl
    // x509`, and `openssl s_server` showing it -- the reference the client
    // is held to. Each panics where the command fails: a test that cannot
    // make its fixture has nothing to say.

    /// `openssl` with `arguments`, in `at`, which has to succeed.
    ///
    /// # Panics
    ///
    /// Where it does not run, or fails.
    pub(crate) fn openssl(at: &Path, arguments: &[&str]) {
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

    /// A root, and a server certificate it signs for `name`, in `at`:
    /// `root.crt` and its `root.key`, `server.crt` and `server.key`, each of a
    /// P-256 key, and `names.ext`, the name the server's is for. The root
    /// says it is an authority itself, rather than by the `v3_ca` section of
    /// whichever `openssl.cnf` the command reads: the machine's says nothing
    /// of the `openssl` command's (`system`).
    ///
    /// # Panics
    ///
    /// Where OpenSSL's command fails.
    pub(crate) fn certificates(at: &Path, name: &str) {
        openssl(
            at,
            &[
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-nodes",
                "-keyout",
                "root.key",
                "-out",
                "root.crt",
                "-days",
                "2",
                "-subj",
                "/CN=a test's root",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
            ],
        );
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
                "server.key",
                "-out",
                "server.csr",
                "-subj",
                &format!("/CN={name}"),
            ],
        );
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

    /// A second server certificate for `name` in `at`, of an RSA key, which
    /// the root of [`certificates`] signs: what `openssl s_server` is told to
    /// show beside its own, for the suites of TLS 1.2 that need one -- the
    /// arguments that tell it.
    ///
    /// # Panics
    ///
    /// Where OpenSSL's command fails.
    #[must_use]
    pub(crate) fn rsa_certificate(at: &Path, name: &str) -> [&'static str; 4] {
        openssl(
            at,
            &[
                "req",
                "-newkey",
                "rsa:3072",
                "-nodes",
                "-keyout",
                "rsa.key",
                "-out",
                "rsa.csr",
                "-subj",
                &format!("/CN={name}"),
            ],
        );
        openssl(
            at,
            &[
                "x509",
                "-req",
                "-in",
                "rsa.csr",
                "-CA",
                "root.crt",
                "-CAkey",
                "root.key",
                "-CAcreateserial",
                "-out",
                "rsa.crt",
                "-days",
                "2",
                "-extfile",
                "names.ext",
            ],
        );
        ["-dcert", "rsa.crt", "-dkey", "rsa.key"]
    }

    /// `openssl s_server` with `server.crt`, answering a page, with what more it
    /// is told, on a port of its own choosing -- killed when it goes.
    ///
    /// The port is the one it says it listens on, once it does: one picked
    /// beforehand and handed to it was taken in between, under a test run that
    /// binds many, and the test asked somebody else's server.
    #[derive(Debug)]
    pub(crate) struct Server {
        child: Child,
        port: u16,
    }

    impl Server {
        /// The server, in `at`, `more` said to it.
        ///
        /// # Panics
        ///
        /// Where it does not start, or does not say where it listens within its
        /// time.
        #[must_use]
        pub(crate) fn start(at: &Path, more: &[&str]) -> Self {
            let mut child = atomos_testkit::run::command("openssl")
                .args([
                    "s_server",
                    "-accept",
                    "127.0.0.1:0",
                    "-cert",
                    "server.crt",
                    "-key",
                    "server.key",
                    "-www",
                ])
                .args(more)
                .current_dir(at)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .expect("openssl s_server");
            let output = child.stdout.take().expect("its output");
            let (said, heard) = mpsc::channel();
            // What it says after its port is read on, so that it never waits on
            // a pipe nobody empties.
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

        /// The loopback's port it listens on.
        #[must_use]
        pub(crate) fn port(&self) -> u16 {
            self.port
        }
    }

    impl Drop for Server {
        fn drop(&mut self) {
            atomos_testkit::run::stopped(&mut self.child);
        }
    }

    /// A directory of the test's own, gone when the test is.
    pub(crate) fn directory(name: &str) -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix(&format!("atomos-cryptography-{name}-"))
            .tempdir()
            .expect("a directory of the test's own")
    }

    /// OpenSSL's own client to `port`, `keeping` its session in `session`
    /// (`-sess_out` keeps the one it is given, `-sess_in` offers the one
    /// kept): whether the connection was resumed, as it says (`Reused` or
    /// `New`).
    pub(crate) fn s_client(port: u16, keeping: &str, session: &std::path::Path) -> bool {
        let mut client = atomos_testkit::run::command("openssl")
            .args(["s_client", "-connect", &format!("127.0.0.1:{port}")])
            .args(["-servername", "localhost", "-ign_eof", keeping])
            .arg(session)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("openssl s_client");
        client
            .stdin
            .take()
            .expect("its input")
            .write_all(b"GET / HTTP/1.0\r\n\r\n")
            .expect("asked");
        let done = atomos_testkit::run::finished(client, Timeout::Start).expect("s_client ends");
        assert!(
            done.status.success(),
            "{keeping}: {}",
            String::from_utf8_lossy(&done.stderr)
        );
        let said = String::from_utf8_lossy(&done.stdout);
        assert!(
            said.contains("\nNew, TLSv1.3") ^ said.contains("\nReused, TLSv1.3"),
            "{said}"
        );
        said.contains("\nReused, TLSv1.3")
    }

    /// A connection to the loopback's `port`, read and written within
    /// [`Timeout::Answer`].
    pub(crate) fn connected(port: u16) -> Uninterrupted<TcpStream> {
        let stream = TcpStream::connect(("127.0.0.1", port)).expect("a connection");
        Uninterrupted::new(stream, Timeout::Answer.duration())
    }

    /// A client of the roots in `root`, or the machine's store where it is
    /// given none, asking for `name` at the loopback's `port`: the page
    /// `openssl s_server -www` answers, which says what the client offered.
    fn answered(root: Option<&Path>, name: &str, port: u16) -> Result<String, String> {
        let client = match root {
            Some(root) => Client::trusting_only(&std::fs::read(root).expect("the root")),
            None => Client::machine(),
        }
        .map_err(|error| atomos_error::said(&error))?;
        let mut stream = client
            .connect(name, connected(port))
            .map_err(|error| atomos_error::said(&error))?;
        stream
            .write_all(format!("GET / HTTP/1.0\r\nHost: {name}\r\n\r\n").as_bytes())
            .map_err(|error| atomos_error::said(&error))?;
        let mut page = String::new();
        // `s_server -www` ends its page with TLS's closure, which alone
        // reads as the end.
        stream
            .read_to_string(&mut page)
            .expect("the page, ended by TLS's closure");
        Ok(page)
    }

    #[test]
    fn a_server_whose_root_is_trusted_is_answered_and_any_other_refused() {
        let temporary = directory("trusted");
        let at = temporary.path();
        certificates(at, "registry.test");
        let server = Server::start(at, &[]);
        let root = at.join("root.crt");
        let page = answered(Some(&root), "registry.test", server.port()).expect("answered");
        assert!(page.starts_with("HTTP/1.0 200 ok"), "{page}");
        // Its root not trusted: the machine's store holds no root of a
        // test's.
        let why = answered(None, "registry.test", server.port()).expect_err("refused");
        assert!(
            why.starts_with("TLS with registry.test: certificate verify failed"),
            "{why}"
        );
        // Another name than the certificate's.
        let why = answered(Some(&root), "elsewhere.test", server.port()).expect_err("refused");
        assert!(why.contains("certificate verify failed"), "{why}");
    }

    /// Requirement: the library speaking TLS 1.0 and 1.1 for the TLS
    /// checker alone (decision 0261) never lets a client of atomos speak
    /// either (the coordinator's ruling on archreview-r30 R30-4, item 1),
    /// and a client speaks TLS 1.3 alone (D-20261222-2056-2), as the server
    /// (`server.rs`), the mutual administration link (`mutual.rs`) and the
    /// machine's `MinProtocol` (`system.rs`) do: a server of TLS 1.2 is
    /// refused too,
    /// whatever its suites -- ECDHE's among them. Technique: one server of
    /// each old version, and TLS 1.2 with the suites a client of it would
    /// have taken. Oracle: RFC 8446 appendix D and RFC 8996 -- a client
    /// whose oldest version is newer than the server's ends with
    /// `protocol_version`.
    #[test]
    fn a_server_that_speaks_nothing_newer_than_tls_1_2_is_refused() {
        let temporary = directory("old");
        let at = temporary.path();
        certificates(at, "registry.test");
        let rsa = rsa_certificate(at, "registry.test");
        for old in [
            &["-tls1", "-cipher", "DEFAULT@SECLEVEL=0"][..],
            &["-tls1_1", "-cipher", "DEFAULT@SECLEVEL=0"],
            &["-tls1_2", "-groups", "P-256"],
            &[
                &rsa[..],
                &["-tls1_2", "-cipher", "ECDHE-RSA-AES128-GCM-SHA256"],
            ]
            .concat(),
        ] {
            let server = Server::start(at, old);
            let why = answered(Some(&at.join("root.crt")), "registry.test", server.port())
                .expect_err("refused");
            assert!(
                why.starts_with("TLS with registry.test") && why.contains("protocol version"),
                "{old:?}: {why}"
            );
        }
    }

    /// Whether `openssl s_server -www` at the loopback's `port` answers
    /// `client` asking for `name` with its page, or why not.
    fn asked_by(client: &Client, name: &str, port: u16) -> Result<(), String> {
        let mut stream = client
            .connect(name, connected(port))
            .map_err(|error| atomos_error::said(&error))?;
        stream
            .write_all(format!("GET / HTTP/1.0\r\nHost: {name}\r\n\r\n").as_bytes())
            .map_err(|error| atomos_error::said(&error))?;
        let mut page = String::new();
        stream
            .read_to_string(&mut page)
            .expect("the page, ended by TLS's closure");
        assert!(page.starts_with("HTTP/1.0 200 ok"), "{page}");
        Ok(())
    }

    /// Requirement: D-20261222-2056-2 (the owner's F8 (b) and F45 (b)):
    /// TLS 1.2 is spoken only with the one outside service a project
    /// acknowledged, by ECDHE with AES-256-GCM alone
    /// (`policy::TLS_1_2_ACKNOWLEDGED`), its certificate checked; every other
    /// host stays TLS 1.3's. Technique: equivalence classes of the server's
    /// one version and, under TLS 1.2, its one suite -- ECDHE with
    /// AES-256-GCM under an ECDSA and
    /// an RSA key; ECDHE with AES-128-GCM and with `ChaCha20-Poly1305`; RSA's key
    /// transport with AES-256-GCM -- an older version, a server of TLS 1.3,
    /// another name, and the same server asked by a client of TLS 1.3
    /// alone. Oracle: RFC 5246 section 7.4.1.2 and RFC 8446 appendix D --
    /// a server whose one suite the client does not offer ends the handshake
    /// (`handshake failure`), one whose newest version is older than the
    /// client's oldest with `protocol_version`.
    #[test]
    fn tls_1_2_is_spoken_with_the_acknowledged_service_alone_by_ecdhe_and_aes_256_gcm() {
        let temporary = directory("acknowledged");
        let at = temporary.path();
        certificates(at, "provider.test");
        let rsa = rsa_certificate(at, "provider.test");
        let root = std::fs::read(at.join("root.crt")).expect("the root");
        // Named in another case: the host is the same (RFC 4343).
        let client =
            Client::trusting_only_speaking_tls_1_2_with(&root, "Provider.TEST").expect("a client");
        for taken in [
            &["-tls1_2", "-cipher", "ECDHE-ECDSA-AES256-GCM-SHA384"][..],
            &[
                &rsa[..],
                &["-tls1_2", "-cipher", "ECDHE-RSA-AES256-GCM-SHA384"],
            ]
            .concat(),
        ] {
            let server = Server::start(at, taken);
            assert_eq!(
                asked_by(&client, "provider.test", server.port()),
                Ok(()),
                "{taken:?}"
            );
        }
        for refused in [
            &["-tls1_2", "-cipher", "ECDHE-ECDSA-AES128-GCM-SHA256"][..],
            &["-tls1_2", "-cipher", "ECDHE-ECDSA-CHACHA20-POLY1305"],
            &[&rsa[..], &["-tls1_2", "-cipher", "AES256-GCM-SHA384"]].concat(),
        ] {
            let server = Server::start(at, refused);
            let why = asked_by(&client, "provider.test", server.port()).expect_err("refused");
            assert!(
                why.starts_with("TLS with provider.test: ") && why.contains("handshake failure"),
                "{refused:?}: {why}"
            );
        }
        let older = Server::start(at, &["-tls1_1", "-cipher", "DEFAULT@SECLEVEL=0"]);
        let why = asked_by(&client, "provider.test", older.port()).expect_err("refused");
        assert!(why.contains("protocol version"), "{why}");
        // A service that speaks TLS 1.3 alone is spoken to in it.
        let newer = Server::start(at, &["-tls1_3"]);
        assert_eq!(asked_by(&client, "provider.test", newer.port()), Ok(()));
        // Every other host: refused before a handshake, by the client
        // that speaks TLS 1.2 with the acknowledged one -- and by a client
        // of TLS 1.3 alone, the server's own name among them.
        let twelve = Server::start(at, &["-tls1_2"]);
        let elsewhere = client
            .connect("other.test", connected(twelve.port()))
            .map(|_| ())
            .expect_err("refused");
        assert!(
            matches!(&elsewhere, Error::Elsewhere { host, service }
                if host == "other.test" && service == "provider.test"),
            "{elsewhere:?}"
        );
        assert_eq!(
            elsewhere.to_string(),
            "TLS with other.test: this client speaks TLS 1.2 with provider.test alone, the one \
             service acknowledged for it, and asks no other host"
        );
        // The machine's own store, which holds no root of a test's: the
        // service's certificate is checked as every other is.
        let machine = Client::machine_speaking_tls_1_2_with("provider.test").expect("a client");
        let why = asked_by(&machine, "provider.test", twelve.port()).expect_err("refused");
        assert!(
            why.starts_with("TLS with provider.test: certificate verify failed"),
            "{why}"
        );
        let thirteen = Client::trusting_only(&root).expect("a client");
        let why = asked_by(&thirteen, "provider.test", twelve.port()).expect_err("refused");
        assert!(why.contains("protocol version"), "{why}");
    }

    #[test]
    fn the_key_is_agreed_in_the_hybrid_where_the_server_has_it_and_classically_where_not() {
        let temporary = directory("groups");
        let at = temporary.path();
        certificates(at, "registry.test");
        let root = at.join("root.crt");
        // A server of the hybrid alone answers: the client offered it. Its
        // page says what the client offered, in the client's order.
        let hybrid = Server::start(at, &["-groups", "X25519MLKEM768"]);
        let page = answered(Some(&root), "registry.test", hybrid.port()).expect("answered");
        assert!(
            page.contains("Supported groups: X25519MLKEM768:x25519:secp384r1:secp256r1\n"),
            "{page}"
        );
        assert!(page.contains("Shared groups: X25519MLKEM768\n"), "{page}");
        drop(hybrid);
        // A server without it: X25519, or the curves of NIST alone.
        for groups in [
            &["-groups", "X25519"][..],
            &["-groups", "P-256"],
            &["-groups", "P-384"],
        ] {
            let server = Server::start(at, groups);
            assert!(
                answered(Some(&root), "registry.test", server.port()).is_ok(),
                "{groups:?}"
            );
        }
        // A group under 128 bits is not offered at all.
        let weak = Server::start(at, &["-groups", "ffdhe2048"]);
        let why = answered(Some(&root), "registry.test", weak.port()).expect_err("refused");
        assert!(why.starts_with("TLS with registry.test"), "{why}");
    }

    #[test]
    fn a_client_and_its_connection_say_nothing_of_themselves_and_pem_without_a_root_is_refused() {
        let client = Client::trusting_only(b"").map(|_| ()).expect_err("refused");
        assert_eq!(client.to_string(), "the roots given hold no certificate");
        let client = Client::trusting_only(b"-----BEGIN CERTIFICATE-----\nAAAA\n")
            .map(|_| ())
            .expect_err("refused");
        assert!(
            client.to_string().starts_with("OpenSSL's TLS client: "),
            "{}",
            atomos_error::said(&client)
        );
        let temporary = directory("said");
        let at = temporary.path();
        certificates(at, "registry.test");
        let client = Client::trusting_only(&std::fs::read(at.join("root.crt")).expect("the root"))
            .expect("a client");
        assert_eq!(format!("{client:?}"), "Client { .. }");
        let server = Server::start(at, &[]);
        let mut stream = client
            .connect("registry.test", connected(server.port()))
            .expect("a connection");
        assert_eq!(format!("{stream:?}"), "Stream { .. }");
        stream.flush().expect("flushed");
        let under = stream.get_mut().get_ref();
        assert_eq!(
            under
                .peer_addr()
                .expect("the stream under it reached")
                .port(),
            server.port()
        );
        // A stream that is no server's is said as OpenSSL's refusal.
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("a port");
        let bound = Port::of_listener(&listener).expect("its port");
        let port = bound.number();
        std::thread::spawn(move || {
            let (mut accepted, _) = listener.accept().expect("a connection");
            let _ = accepted.write_all(b"SSH-2.0-OpenSSH_10.0\r\n");
        });
        let said = client
            .connect("registry.test", connected(port))
            .expect_err("refused")
            .to_string();
        assert!(said.starts_with("TLS with registry.test: "), "{said}");
        assert!(!said.contains("certificate verify failed"), "{said}");
    }

    /// A name OpenSSL cannot be given -- one holding a NUL -- fails the
    /// session's setup, before the handshake: said as OpenSSL's refusal
    /// for that host, and not one byte written to the stream (equivalence
    /// class: the setup refused; the oracle is atomos-openssl's words for a
    /// NUL and the stream left as it was).
    #[test]
    fn a_name_openssl_cannot_be_given_is_refused_before_the_handshake() {
        let temporary = directory("unset");
        let at = temporary.path();
        certificates(at, "registry.test");
        let client = Client::trusting_only(&std::fs::read(at.join("root.crt")).expect("the root"))
            .expect("a client");
        let mut stream = std::io::Cursor::new(Vec::new());
        let refused = client
            .connect("registry\0.test", &mut stream)
            .map(|_| ())
            .expect_err("a NUL");
        assert!(
            matches!(&refused, Error::Unmet { host, why }
                if host == "registry\0.test"
                    && why.contains("a string given to OpenSSL holds a NUL byte")),
            "{}",
            atomos_error::said(&refused)
        );
        assert_eq!(stream.into_inner(), Vec::<u8>::new());
    }

    /// A file of roots: the test's own root, made in `at`.
    fn rooted(at: &Path) -> trust::Store {
        certificates(at, "registry.test");
        trust::Store {
            file: Some(trust::Place {
                path: at.join("root.crt"),
                named_by: Some(trust::FILE_VARIABLE),
            }),
            directories: Vec::new(),
        }
    }

    #[test]
    fn the_store_found_is_the_only_one_trusted() {
        // One root in the file, one root held: nothing of where OpenSSL was
        // built to look -- Debian's `/usr/lib/ssl/cert.pem` holds the whole
        // bundle -- beside it.
        let temporary = directory("only");
        let mut store = rooted(temporary.path());
        let client = Client::trusting(|| Ok(store.clone())).expect("a client");
        assert_eq!(held(&client), 1);
        // A directory beside it is looked in, not read.
        store.directories.push(trust::Place {
            path: temporary.path().to_path_buf(),
            named_by: None,
        });
        let client = Client::trusting(|| Ok(store)).expect("a client");
        assert_eq!(held(&client), 1);
    }

    #[test]
    fn a_store_that_yields_no_root_is_refused_naming_it() {
        let temporary = directory("yields");
        let at = temporary.path();
        let refused = |contents: &str| {
            std::fs::write(at.join("roots.pem"), contents).expect("a file");
            let store = trust::Store {
                file: Some(trust::Place {
                    path: at.join("roots.pem"),
                    named_by: Some(trust::FILE_VARIABLE),
                }),
                directories: Vec::new(),
            };
            Client::trusting(|| Ok(store))
                .map(|_| ())
                .expect_err("refused")
                .to_string()
        };
        let named = format!(
            "the trust store, the file {} (named by SSL_CERT_FILE), yields no root: ",
            at.join("roots.pem").display()
        );
        // Empty, and no certificate at all: OpenSSL reads nothing.
        for contents in ["", "no certificate\n"] {
            let said = refused(contents);
            assert!(said.contains(&named), "{said}");
        }
        // A revocation list alone, which OpenSSL reads without complaint,
        // and no root in it.
        certificates(at, "registry.test");
        std::fs::write(at.join("index.txt"), "").expect("the authority's database");
        std::fs::write(at.join("crlnumber"), "01\n").expect("its number");
        std::fs::write(
            at.join("ca.cnf"),
            "[ca]\ndefault_ca = here\n[here]\ndatabase = index.txt\ncrlnumber = crlnumber\n\
             default_md = sha256\ndefault_crl_days = 1\n",
        )
        .expect("the authority's configuration");
        openssl(
            at,
            &[
                "ca", "-gencrl", "-config", "ca.cnf", "-keyfile", "root.key", "-cert", "root.crt",
                "-out", "list.pem",
            ],
        );
        let list = std::fs::read_to_string(at.join("list.pem")).expect("the list");
        assert_eq!(
            refused(&list),
            format!("{named}its file holds no certificate")
        );
    }

    #[test]
    fn a_machine_with_no_store_is_refused_rather_than_trusted_with_nothing() {
        let error = Client::trusting(|| {
            Err(trust::Error::Nowhere {
                read: "neither SSL_CERT_FILE nor SSL_CERT_DIR is set, ",
            })
        })
        .map(|_| ())
        .expect_err("refused");
        assert!(
            matches!(error, Error::Untrusted(_)),
            "{}",
            atomos_error::said(&error)
        );
        assert!(
            error.to_string().contains("no trust store on this machine"),
            "{}",
            atomos_error::said(&error)
        );
    }

    /// The test `name` run again, with `set` set and `removed` unset in its
    /// environment, its end awaited for a minute: passed, and as the one
    /// test it names -- a filter that matched nothing would pass too.
    pub(crate) fn again(name: &str, set: &[(&str, &std::ffi::OsStr)], removed: &[&str]) {
        let mut command = atomos_testkit::run::command(std::env::current_exe().expect("this test"));
        command
            .args(["--exact", name, "--test-threads=1"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (variable, value) in set {
            command.env(variable, value);
        }
        for variable in removed {
            command.env_remove(variable);
        }
        let child = command.spawn().expect("the test again");
        let (said, heard) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = said.send(atomos_testkit::run::finished(child, Timeout::Answer));
        });
        let ran = atomos_testkit::waited::received(&heard, Timeout::Start)
            .expect("the test run again ends within a minute")
            .expect("its output");
        let stdout = String::from_utf8_lossy(&ran.stdout);
        assert!(
            ran.status.success() && stdout.contains("1 passed"),
            "{stdout}{}",
            String::from_utf8_lossy(&ran.stderr)
        );
    }

    /// Set in a test run again, for the part of it that runs there.
    const AGAIN: &str = "ATOMOS_CRYPTOGRAPHY_TEST_AGAIN";

    /// The root a test run again trusts alone, beside the store's.
    const OTHER: &str = "ATOMOS_CRYPTOGRAPHY_TEST_OTHER_ROOT";

    /// Set in a test run again: the port of a server no root of its store
    /// certifies.
    const REFUSED: &str = "ATOMOS_CRYPTOGRAPHY_TEST_REFUSED_PORT";

    /// Verifies: with neither variable set, a build machine's client looks
    /// its roots up in the distribution's hashed directory and reads none
    /// whole -- neither the bundle beside it nor where OpenSSL was built to
    /// look, which a compiled-in OpenSSL has under its own `/usr/local/ssl`
    /// (decision 0045). Technique: the test run again with neither
    /// variable, as the process's own are not changed in place (`set_var`
    /// is unsafe). Oracle: the rule of `trust` (decision 0261, amended
    /// 2026-12-26), and the store's certificates.
    #[test]
    fn the_machine_s_hashed_directory_is_looked_in_and_its_bundle_left_unread() {
        if std::env::var_os(AGAIN).is_some() {
            let store = trust::machine().expect("the machine's store");
            assert_eq!(
                store,
                trust::Store {
                    file: None,
                    directories: vec![trust::Place {
                        path: trust::DIRECTORY.into(),
                        named_by: None,
                    }],
                },
                "a build machine has ca-certificates's hashed names"
            );
            let client = Client::machine().expect("a client");
            assert_eq!(held(&client), 0);
            return;
        }
        again(
            "tls::tests::the_machine_s_hashed_directory_is_looked_in_and_its_bundle_left_unread",
            &[(AGAIN, "1".as_ref())],
            &[trust::FILE_VARIABLE, trust::DIRECTORY_VARIABLE],
        );
    }

    /// A directory in `at` of the roots `roots`, each under the name
    /// OpenSSL looks it up by ([`trust::Hashed::name`]).
    fn hashed_directory(at: &Path, roots: &[&Path]) {
        std::fs::create_dir(at).expect("the directory");
        for root in roots {
            let pem = std::fs::read(root).expect("the root");
            let name = trust::Hashed::read(&pem).expect("one certificate").name(0);
            std::fs::write(at.join(name), pem).expect("written");
        }
    }

    /// Verifies: a client whose store is hashed directories alone -- a test
    /// image's, the distribution's directory and the world's authority's
    /// (`SSL_CERT_DIR`) -- reads no root whole, verifies a server a root in
    /// them certifies, and refuses one another root certifies. Technique:
    /// the test run again under the variable; a server of each root.
    /// Oracle: RFC 5280 section 6 through OpenSSL's verification, and the
    /// store's certificates.
    #[test]
    fn a_client_of_hashed_directories_alone_verifies_by_their_roots_and_reads_none_whole() {
        if let Some(port) = std::env::var_os(AGAIN) {
            let store = trust::machine().expect("the machine's store");
            assert_eq!(store.file, None, "{store}");
            assert_eq!(held(&Client::machine().expect("a client")), 0);
            let port = port.to_string_lossy().parse().expect("a port");
            assert!(answered(None, "registry.test", port).is_ok());
            let refused = std::env::var_os(REFUSED).expect("the refused server");
            let refused = refused.to_string_lossy().parse().expect("a port");
            let why = answered(None, "registry.test", refused).expect_err("refused");
            assert!(
                why.starts_with("TLS with registry.test: certificate verify failed"),
                "{why}"
            );
            return;
        }
        let temporary = directory("hashed-alone");
        let at = temporary.path();
        certificates(at, "registry.test");
        let roots = at.join("roots");
        hashed_directory(&roots, &[&at.join("root.crt")]);
        let server = Server::start(at, &[]);
        let elsewhere = directory("hashed-alone-elsewhere");
        certificates(elsewhere.path(), "registry.test");
        let other = Server::start(elsewhere.path(), &[]);
        let port = server.port().to_string();
        let refused = other.port().to_string();
        let mut named = std::ffi::OsString::from(trust::DIRECTORY);
        named.push(":");
        named.push(&roots);
        again(
            "tls::tests::a_client_of_hashed_directories_alone_verifies_by_their_roots_and_reads_none_whole",
            &[
                (AGAIN, port.as_ref()),
                (REFUSED, refused.as_ref()),
                (trust::DIRECTORY_VARIABLE, named.as_os_str()),
            ],
            &[trust::FILE_VARIABLE],
        );
    }

    /// Verifies: a directory without a certificate under a name OpenSSL
    /// looks one up by yields no root, and the client is refused naming
    /// it, rather than made to trust nothing. Technique: equivalence
    /// classes -- the root under another name, a hashed name of nothing.
    /// Oracle: OpenSSL's lookup of a hashed directory.
    #[test]
    fn a_directory_without_a_hashed_root_is_refused_naming_it() {
        let temporary = directory("unhashed");
        let at = temporary.path();
        certificates(at, "registry.test");
        let root = std::fs::read(at.join("root.crt")).expect("the root");
        let name = trust::Hashed::read(&root).expect("one certificate").name(0);
        let roots = at.join("roots");
        std::fs::create_dir(&roots).expect("the directory");
        std::fs::write(roots.join("root.pem"), &root).expect("written");
        std::fs::write(roots.join(&name), "").expect("written");
        let found = || {
            trust::found(
                |variable| {
                    (variable == trust::DIRECTORY_VARIABLE).then(|| roots.clone().into_os_string())
                },
                |_| false,
                trust::hashed,
                false,
            )
        };
        let error = Client::trusting(found).map(|_| ()).expect_err("refused");
        assert!(
            matches!(error, Error::Untrusted(trust::Error::Unhashed { .. })),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(
            error.to_string(),
            format!(
                "the trust store's directory {} (named by SSL_CERT_DIR) holds no root under \
                 the first name of its subject's hash (`<hash>.0`); run `openssl rehash` on \
                 it, or name another",
                roots.display()
            )
        );
        // The root under its name: taken, and looked up rather than read.
        std::fs::write(roots.join(&name), &root).expect("written");
        let client = Client::trusting(found).expect("a client");
        assert_eq!(held(&client), 0);
    }

    #[test]
    fn the_machine_s_client_trusts_the_roots_ssl_cert_file_names_and_no_others() {
        // The roots are where `SSL_CERT_FILE` says, in place of the bundle,
        // in every build: one root in the file, one root held, and a server
        // it certifies answered.
        if let Some(port) = std::env::var_os(AGAIN) {
            let client = Client::machine().expect("a client");
            assert_eq!(held(&client), 1);
            let port = port.to_string_lossy().parse().expect("a port");
            assert!(answered(None, "registry.test", port).is_ok());
            return;
        }
        let temporary = directory("variable");
        let at = temporary.path();
        certificates(at, "registry.test");
        let server = Server::start(at, &[]);
        let port = server.port().to_string();
        let root = at.join("root.crt");
        again(
            "tls::tests::the_machine_s_client_trusts_the_roots_ssl_cert_file_names_and_no_others",
            &[
                (AGAIN, port.as_ref()),
                (trust::FILE_VARIABLE, root.as_os_str()),
            ],
            &[trust::DIRECTORY_VARIABLE],
        );
    }

    #[test]
    fn a_client_trusting_only_its_roots_takes_none_the_machine_s_store_holds() {
        // Breaker (decision 0122, item 7, amended 2026-12-23): a server
        // certified by a root the machine's store holds -- the client
        // trusting the store answers it, the control -- is refused by a
        // client trusting only another root, as the journal's shipper is.
        if let Some(port) = std::env::var_os(AGAIN) {
            let port = port.to_string_lossy().parse().expect("a port");
            assert!(answered(None, "registry.test", port).is_ok());
            let other = std::env::var_os(OTHER).expect("the other root");
            let why =
                answered(Some(Path::new(&other)), "registry.test", port).expect_err("refused");
            assert!(
                why.starts_with("TLS with registry.test: certificate verify failed"),
                "{why}"
            );
            return;
        }
        let temporary = directory("only");
        let at = temporary.path();
        certificates(at, "registry.test");
        let server = Server::start(at, &[]);
        let port = server.port().to_string();
        let elsewhere = directory("only-elsewhere");
        certificates(elsewhere.path(), "registry.test");
        let root = at.join("root.crt");
        let other = elsewhere.path().join("root.crt");
        again(
            "tls::tests::a_client_trusting_only_its_roots_takes_none_the_machine_s_store_holds",
            &[
                (AGAIN, port.as_ref()),
                (OTHER, other.as_os_str()),
                (trust::FILE_VARIABLE, root.as_os_str()),
            ],
            &[trust::DIRECTORY_VARIABLE],
        );
    }

    #[test]
    fn what_the_variables_name_that_holds_no_root_is_refused() {
        // A file that is not there, or a directory that is not: refused by
        // the variable's name, not a client that trusts nothing.
        if let Some(expected) = std::env::var_os(AGAIN) {
            let said = Client::machine()
                .map(|_| ())
                .expect_err("refused")
                .to_string();
            assert!(said.contains(&*expected.to_string_lossy()), "{said}");
            return;
        }
        let name = "tls::tests::what_the_variables_name_that_holds_no_root_is_refused";
        again(
            name,
            &[
                (
                    AGAIN,
                    "/nonexistent.pem (named by SSL_CERT_FILE) is not there".as_ref(),
                ),
                (trust::FILE_VARIABLE, "/nonexistent.pem".as_ref()),
            ],
            &[trust::DIRECTORY_VARIABLE],
        );
        again(
            name,
            &[
                (
                    AGAIN,
                    "/nonexistent (named by SSL_CERT_DIR) holds no root under the first name"
                        .as_ref(),
                ),
                (trust::DIRECTORY_VARIABLE, "/nonexistent".as_ref()),
            ],
            &[trust::FILE_VARIABLE],
        );
    }

    /// A client of a server certified for `registry.test`, and a
    /// connection to a peer on the loopback that does with what it is sent
    /// what `peer` does: whatever the handshake came to.
    fn handshake_with(
        peer: impl FnOnce(TcpStream) + Send + 'static,
        bound: std::time::Duration,
    ) -> Result<(), Error> {
        let certified = super::Server::self_certified("registry.test").expect("a certificate");
        let client = Client::trusting_only(certified.certificate().as_bytes()).expect("a client");
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = Port::of_listener(&listener).expect("its address");
        let (done, ended) = mpsc::channel();
        let peering = std::thread::spawn(move || {
            let (socket, _) = listener.accept().expect("a connection");
            peer(socket);
            let _ = done.send(());
        });
        let socket = TcpStream::connect(port.address()).expect("connected");
        let made = client
            .connect("registry.test", Uninterrupted::new(socket, bound))
            .map(Stream::close);
        atomos_testkit::waited::received(&ended, Timeout::Answer).expect("the peer ended");
        peering.join().expect("the peer ended");
        made
    }

    /// A connection that fails beneath the handshake -- the peer says
    /// nothing within the stream's bound, or resets the connection with
    /// the client's hello unread -- is a fault of the way to the server,
    /// said with what the stream said, never a refusal of a certificate or
    /// a protocol (equivalence classes: a bound passed; a reset).
    #[test]
    fn a_connection_that_fails_inside_the_handshake_is_the_way_s_fault_not_the_server_s() {
        let silent = handshake_with(
            |mut socket| {
                // The hello heard, and nothing said, until the client gave
                // up and closed its end.
                let _ = socket.read_to_end(&mut Vec::new());
            },
            std::time::Duration::from_millis(200),
        );
        let reset = handshake_with(
            |mut socket| {
                // One byte of the hello read, the rest left unread: the
                // kernel answers the close with a reset (RFC 9293 section
                // 3.6.1).
                socket.read_exact(&mut [0u8; 1]).expect("the hello begun");
                drop(socket);
            },
            Timeout::Answer.duration(),
        );
        for (failed, kind) in [
            (silent, std::io::ErrorKind::TimedOut),
            (reset, std::io::ErrorKind::ConnectionReset),
        ] {
            match failed {
                Err(Error::Transport { host, source }) => {
                    assert_eq!((host.as_str(), source.kind()), ("registry.test", kind));
                    let said = atomos_error::said(&Error::Transport { host, source });
                    assert!(
                        said.starts_with(
                            "TLS with registry.test: the connection failed inside the \
                             handshake: "
                        ),
                        "{said}"
                    );
                }
                other => panic!("{kind:?}: not the transport's failure: {other:?}"),
            }
        }
    }

    /// A handshake that cannot be begun -- a name no hello can carry -- is
    /// unmet, with what OpenSSL said, before anything is sent.
    #[test]
    fn a_name_no_hello_can_carry_is_unmet_before_anything_is_sent() {
        let certified = super::Server::self_certified("registry.test").expect("a certificate");
        let client = Client::trusting_only(certified.certificate().as_bytes()).expect("a client");
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = Port::of_listener(&listener).expect("its address");
        let socket = TcpStream::connect(port.address()).expect("connected");
        let (mut accepted, _) = listener.accept().expect("a connection");
        match client.connect("registry\0.test", socket) {
            Err(Error::Unmet { host, why }) => {
                assert_eq!(host, "registry\0.test");
                assert!(
                    why.contains("a string given to OpenSSL holds a NUL byte"),
                    "{why}"
                );
            }
            other => panic!("not unmet: {:?}", other.map(|_| ())),
        }
        // The client's end is closed with nothing sent on it.
        let mut sent = Vec::new();
        accepted.read_to_end(&mut sent).expect("its end");
        assert_eq!(sent, Vec::<u8>::new());
    }
}
