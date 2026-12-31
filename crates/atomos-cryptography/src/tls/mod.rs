// SPDX-License-Identifier: Apache-2.0

//! TLS, as atomos speaks it: the profile each end of a connection is held
//! to by whom it meets -- another atomos machine, a visitor of what atomos
//! serves, a server of the world's ([`crate::policy::Peer`], decision 0066 as
//! amended by the owner on 2026-12-27) -- applied to OpenSSL's contexts here
//! alone (`spoken`); and the one [`Client`] every HTTPS request of
//! atomos's is made over: the machine's own trust store, as [`trust`] finds
//! it, the host name checked, the declared exceptions ([`Exceptions`])
//! a project names for a server it asks, and the servers atomos approves
//! for what a client fetches ([`Client::machine_for`], [`crate::approved`]).
//! And a [`Server`] as atomos's
//! servers speak, which a test stands up for those clients to ask. And the
//! socket a connection is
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
//! decision 0224). The device and the machine a [`Pinned`] client asks are
//! both taken by their key alone, one way (`pinning`): no chain built, a
//! key refused told as `certificate_unknown`, the certificates they send
//! bounded to one record's plaintext.
//! NTS's key exchange ([`NtsClient`], RFC 8915), TLS 1.3 alone with
//! `ntske/1` agreed by ALPN, which judges a certificate's dates by the
//! image's [`Dates`] while the clock is not set, and the exporter its keys
//! come from ([`Stream::exported`]); and its server ([`NtsServer`]), which
//! requires `ntske/1`. And the machine's own OpenSSL configuration
//! ([`system`]), which holds every other program that speaks TLS through
//! OpenSSL to the same version, suites and groups.
//!
//! A peer that offers nothing its profile agrees is refused, and the
//! refusal says what it lacked and the declared exception that would let it
//! in ([`Error::Unoffered`]): never a fallback to an older exchange.
//!
//! Moved here from `atomos-https` (decision 0074), call for call. `atomos-https`
//! keeps HTTP. The
//! checker's own handshake, which offers what the policy refuses, is
//! `tls::audit`, compiled only with the feature `audit`, which the test daemon
//! alone enables (decision 0074, amended by 0261). The fuzz targets' look at
//! OpenSSL's error queue is `tls::harness`, behind the feature `harness`,
//! which no build of the workspace turns on (`fuzzing-only`, C-CRYPTO-3).

pub mod admission;
#[cfg(feature = "audit")]
pub mod audit;
mod certified;
mod device;
mod exceptions;
#[cfg(feature = "harness")]
pub mod harness;
mod mutual;
pub mod nonblocking;
mod nts;
mod pinning;
mod server;
pub mod system;
pub mod trust;
mod uninterrupted;

use std::collections::BTreeMap;
use std::fmt;
use std::io::{Read, Write};
use std::path::Path;

use atomos_error::said;
use atomos_openssl::ssl::{
    SslConnector, SslConnectorBuilder, SslContextBuilder, SslMethod, SslStream, SslVersion,
    Unshared,
};
use atomos_openssl::x509::X509;
use atomos_openssl::x509::store::{X509Store, X509StoreBuilder};

use crate::approved::Need;
use crate::policy::{self, Allowance, Named, Peer, TlsProfile, TlsVersion};

pub use certified::Certified;
pub use device::{Device, Fingerprint, Presented, Unfingerprinted};
pub use exceptions::{EXCEPTIONS, Exceptions, Unread};
pub use mutual::{Identity, Pin, Pinned, Receiver};
pub use nts::{Dates, NTS_PROTOCOL, NtsClient, NtsServer, Validity, Window};
pub use server::Server;
pub use uninterrupted::{Clock, Monotonic, Socket, Uninterrupted};

/// The groups a client of atomos's offers a server it does not know to be
/// atomos's, as OpenSSL's list says them: the policy's
/// ([`policy::TLS_FOREIGN`]) -- the highest level listed, the middle level's
/// share sent, nothing else. What atomos configures another program's client
/// with (Unbound's, a test's `openssl s_client`), never left to its default.
pub const GROUPS: &str = policy::TLS_FOREIGN.groups;

/// OpenSSL's version for the policy's.
const fn openssl_version(version: TlsVersion) -> SslVersion {
    match version {
        TlsVersion::Tls12 => SslVersion::TLS1_2,
        TlsVersion::Tls13 => SslVersion::TLS1_3,
    }
}

/// `context` made to speak `profile`, as every client and server of
/// atomos's is, here alone: its oldest version, its groups, its suites of
/// TLS 1.3, and those of TLS 1.2 where it speaks it -- said rather than left
/// to OpenSSL's defaults, which hold `ffdhe2048`, a key carried under the
/// server's RSA key and 128-bit suites, and change with a release (decision
/// 0066).
pub(crate) fn spoken(
    context: &mut SslContextBuilder,
    profile: &TlsProfile,
) -> Result<(), atomos_openssl::error::ErrorStack> {
    context.set_min_proto_version(Some(openssl_version(profile.oldest)))?;
    context.set_ciphersuites(profile.tls13_suites)?;
    if let Some(suites) = profile.tls12_suites {
        context.set_cipher_list(suites)?;
    }
    context.set_groups_list(profile.groups)
}

/// What a peer that was refused offered, as far as its handshake says it:
/// what a refusal names ([`Error::Unoffered`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Offered {
    /// TLS 1.2 or older, and nothing newer.
    OlderVersion,
    /// None of the key exchanges asked of it, under a 256-bit suite: no
    /// post-quantum exchange, most often.
    OlderExchange,
}

impl Offered {
    /// What it offered, read from a handshake's error -- the alert the peer
    /// ended it with, or what this end found missing in the peer's offer --
    /// where it says so, this end having asked as `asked` allows.
    ///
    /// A peer's `handshake_failure` says only that it shares nothing with
    /// what it was offered: no post-quantum exchange, most often, which is
    /// what it is read as -- but also TLS 1.2 alone, from a server that
    /// does not read TLS 1.3's offer of its versions and finds none of its
    /// suites among TLS 1.3's. So where the classical groups were offered
    /// already, it is read as TLS 1.2 alone. What an allowance in force
    /// already lets in is no older offer an exception would change -- an
    /// older version under TLS 1.2's, a group missing under either, the
    /// peer's `handshake_failure` under TLS 1.2's -- and is read as none.
    pub(crate) fn read(
        error: &atomos_openssl::ssl::Error,
        asked: Option<Allowance>,
    ) -> Option<Self> {
        let version = |unshared| {
            matches!(
                unshared,
                Unshared::Version | Unshared::Alert(ALERT_PROTOCOL_VERSION)
            )
        };
        let failure = |unshared| {
            matches!(
                unshared,
                Unshared::Alert(ALERT_HANDSHAKE_FAILURE | ALERT_INSUFFICIENT_SECURITY)
            )
        };
        let unshared = error.unshared()?;
        match asked {
            None if version(unshared) => Some(Self::OlderVersion),
            None if failure(unshared) || unshared == Unshared::Group => Some(Self::OlderExchange),
            Some(Allowance::ClassicalKeyAgreement) if version(unshared) || failure(unshared) => {
                Some(Self::OlderVersion)
            }
            None | Some(Allowance::ClassicalKeyAgreement | Allowance::Tls12) => None,
        }
    }

    /// The allowance that would let it in.
    #[must_use]
    pub const fn allowance(self) -> Allowance {
        match self {
            Self::OlderVersion => Allowance::Tls12,
            Self::OlderExchange => Allowance::ClassicalKeyAgreement,
        }
    }
}

impl fmt::Display for Offered {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OlderVersion => formatter.write_str("it speaks TLS 1.2 or older alone"),
            Self::OlderExchange => write!(
                formatter,
                "it agreed none of the key exchanges asked of it -- {} or {} under a 256-bit \
                 suite",
                policy::HIGHEST,
                policy::MIDDLE
            ),
        }
    }
}

/// `handshake_failure` (RFC 9846 section 6.2).
const ALERT_HANDSHAKE_FAILURE: u8 = 40;

/// `protocol_version` (RFC 9846 section 6.2).
const ALERT_PROTOCOL_VERSION: u8 = 70;

/// `insufficient_security` (RFC 9846 section 6.2).
const ALERT_INSUFFICIENT_SECURITY: u8 = 71;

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
    /// The connection's exporter gave no keys (RFC 9846 section 7.5).
    #[error("TLS's exporter gave no keys: {why}")]
    Unexported {
        /// What OpenSSL said.
        why: crate::Refused,
    },
    /// The stream beneath the handshake failed before the handshake was
    /// done -- a bound passed, a reset, a broken or an interrupted read or
    /// write, or its end without the peer's `close_notify`
    /// (`ErrorKind::UnexpectedEof`) -- with no certificate refused: never a
    /// refusal of the server's certificate or its protocol.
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
    /// The machine's declared exceptions ([`EXCEPTIONS`]) could not be
    /// read: no client is made, rather than one asking more strictly or
    /// less than the project declared.
    #[error("the machine's declared exceptions, {EXCEPTIONS}: {why}")]
    Unexcepted {
        /// Why: the file's error, or the line refused.
        why: String,
    },
    /// The peer offered nothing its profile agrees -- an older version, an
    /// older key exchange -- and no declared exception names it: refused,
    /// said with what it offered and the exception that would let it in,
    /// never answered by a fallback (D-20261227-2253-12).
    #[error("{}", refusal(named, *offered))]
    Unoffered {
        /// The server asked, or the site a visitor asked for.
        named: Named,
        /// What it offered.
        offered: Offered,
    },
    /// The peer offered nothing its profile agrees, and no declared
    /// exception changes what this end asks it: a machine of the project,
    /// or a visitor of a server that reads none. Said with what it offered
    /// and why no exception is named.
    #[error(
        "{}: {}. atomos agrees nothing older with it, and no declared exception changes that \
         here: {because}",
        side(named),
        lacked(named, *offered)
    )]
    Unexceptable {
        /// The server asked, or the site a visitor asked for.
        named: Named,
        /// What it offered.
        offered: Offered,
        /// Why no declared exception applies.
        because: &'static str,
    },
    /// A server a build fetches from offered nothing its profile agrees,
    /// and no declared exception of the machine that builds names it:
    /// refused, said with what it offered and where that machine declares
    /// the exception that would let it in -- never the project built, whose
    /// exceptions are its machines' (D-20261227-2253-12).
    #[error("{}", build_refusal(host, *offered))]
    UnofferedToBuild {
        /// The server asked.
        host: String,
        /// What it offered.
        offered: Offered,
    },
    /// The peer of an NTS key exchange speaks TLS 1.2 or older alone, which
    /// NTS never agrees (RFC 8915 section 3): refused, and no declared
    /// exception lets it in.
    #[error(
        "{}: it speaks TLS 1.2 or older alone, and NTS's key exchange is TLS 1.3's alone (RFC \
         8915 section 3): no declared exception lets it in",
        side(named)
    )]
    Unspoken {
        /// The server asked, or the site a visitor asked for.
        named: Named,
    },
}

/// Whom a refusal is with: the server, or a visitor of the site.
fn side(named: &Named) -> String {
    match named {
        Named::Server(host) => format!("TLS with {host}"),
        Named::Site(site) => format!("TLS with a visitor of {site}"),
    }
}

/// What the peer `named` lacked, offering `offered`.
fn lacked(named: &Named, offered: Offered) -> String {
    match (named, offered) {
        (Named::Server(_), offered) => offered.to_string(),
        (Named::Site(_), Offered::OlderVersion) => "it speaks TLS 1.2 or older alone".to_owned(),
        (Named::Site(_), Offered::OlderExchange) => format!(
            "it offered none of the key exchanges served -- {} or {} under a 256-bit suite",
            policy::HIGHEST,
            policy::MIDDLE
        ),
    }
}

/// What a client of atomos's says of a machine of the project it refused:
/// no exception changes how one is asked.
pub(crate) const BETWEEN_MACHINES: &str =
    "a machine of the project is asked in the highest exchange alone (D-20261227-1555-8)";

/// What a server of atomos's that reads no site's exception says of a
/// visitor it refused.
pub(crate) const NO_SITE_READ: &str =
    "this server reads no declared exception for its sites -- the clock's key exchange alone does";

/// How a handshake's end asked its peer: as the peer's declared exception,
/// where one names it, allows -- strictly, where none does -- or as no
/// declared exception changes, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Asked {
    /// As the peer's declared exception allows, where one names it.
    Excepting(Option<Allowance>),
    /// As no declared exception changes.
    Fixed(&'static str),
}

/// What a refusal of an older offer says: whom, what it offered, and the
/// declared exception to write where it is wanted.
fn refusal(named: &Named, offered: Offered) -> String {
    let whom = side(named);
    let (field, name, form) = match named {
        Named::Server(host) => (
            "server",
            host,
            "a server by its host name or its IPv4 address",
        ),
        Named::Site(site) => (
            "served",
            site,
            "a site by the host name its certificate is for",
        ),
    };
    let lacked = lacked(named, offered);
    if !Exceptions::nameable(name) {
        return format!(
            "{whom}: {lacked}. atomos agrees nothing older with it but by a declared exception \
             named for it and acknowledged, which names {form}: this one is not, so none can be \
             declared for it (D-20261227-2253-12)"
        );
    }
    format!(
        "{whom}: {lacked}. atomos agrees nothing older with it but by a declared exception named \
         for it and acknowledged: `cryptographic_exceptions: [{{{field}: {name}, allows: {}}}]` in \
         the project's file (D-20261227-2253-12)",
        offered.allowance().word()
    )
}

/// What a refusal of an older offer to a build's fetch says: the server,
/// what it offered, and where the machine that builds declares the
/// exception -- a build fetches as the machine it runs on, which reads its
/// own file of exceptions ([`EXCEPTIONS`]); an atomos machine's is written
/// from its project's acknowledged ones.
fn build_refusal(host: &str, offered: Offered) -> String {
    format!(
        "TLS with {host}: {offered}. A build fetches as the machine it runs on, which agrees \
         nothing older with it but by a declared exception named for it there -- the line \
         `server {host} {}` in its {EXCEPTIONS}, which an atomos machine's project declares and \
         acknowledges -- never by the project being built (D-20261227-2253-12)",
        offered.allowance().word()
    )
}

/// A TLS client as atomos's clients are: the server's certificate checked
/// against the roots it trusts, with the host name, and the key agreed as
/// its [`Peer`]'s profile says -- towards the world's servers
/// ([`Client::machine`]) the highest level listed and the middle level's
/// share sent, a server a declared exception names asked as it allows
/// ([`Client::machine_excepting`]), and a server atomos approves for what
/// it fetches as approved ([`Client::machine_for`]); towards atomos's own
/// servers
/// ([`Client::trusting_only`]) the highest level alone.
pub struct Client {
    /// The connection every server is asked by.
    connector: SslConnector,
    /// The application protocols it offers by ALPN (RFC 7301), as the
    /// list writes them: none where it offers none.
    offered: Option<Vec<u8>>,
    /// Whose servers it asks.
    peer: Peer,
    /// The exceptions it applies, and for each allowance one of them gives
    /// the connection a server it names is asked by.
    excepted: (Exceptions, BTreeMap<Allowance, SslConnector>),
    /// Whether it fetches for a build ([`Client::machine_for`]).
    building: bool,
}

impl fmt::Debug for Client {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Client")
            .field("peer", &self.peer)
            .finish_non_exhaustive()
    }
}

impl Client {
    /// A client of the world's servers, trusting the machine's store as
    /// [`trust`] finds it -- never where OpenSSL was built to look, and
    /// never nothing -- asking every server strictly but those the
    /// machine's declared exceptions name ([`Exceptions::machine`]), each as
    /// its exception allows.
    ///
    /// # Errors
    ///
    /// [`Error::Untrusted`] where the machine has no store, or it yields no
    /// root; [`Error::Unexcepted`] where its declared exceptions cannot be
    /// read; [`Error::Unmade`] where OpenSSL would not make the client.
    pub fn machine() -> Result<Self, Error> {
        Self::machine_excepting(&Exceptions::machine()?)
    }

    /// [`Client::machine`], for what atomos itself fetches for `need`:
    /// each server atomos approves for it asked as approved
    /// ([`crate::approved`]) -- no exception, and none to declare -- and
    /// every other as the machine's declared exceptions say. A build
    /// fetches as the machine it runs on, and a server it refuses is said
    /// with the place that machine declares an exception in
    /// ([`Error::UnofferedToBuild`]), never the project built's file.
    ///
    /// # Errors
    ///
    /// As [`Client::machine`].
    pub fn machine_for(need: Need) -> Result<Self, Error> {
        Self::machine_excepting(&Exceptions::machine()?.approving(need)).map(|client| Self {
            building: need == Need::Build,
            ..client
        })
    }

    /// [`Client::machine`], asking each server `exceptions` names as its
    /// declared exception allows, and no other.
    ///
    /// # Errors
    ///
    /// As [`Client::machine`], but for the machine's exceptions, which it
    /// does not read.
    pub fn machine_excepting(exceptions: &Exceptions) -> Result<Self, Error> {
        Self::trusting(trust::machine, exceptions)
    }

    /// [`Client::machine_excepting`], with the machine's store as `machine`
    /// finds it.
    fn trusting(
        machine: impl Fn() -> Result<trust::Store, trust::Error>,
        exceptions: &Exceptions,
    ) -> Result<Self, Error> {
        let mut excepted = BTreeMap::new();
        for allowance in exceptions.allowances() {
            let profile = Peer::Foreign(Some(allowance)).tls();
            excepted.insert(
                allowance,
                machine_connector(builder(profile, None)?, &machine)?,
            );
        }
        Ok(Self {
            connector: machine_connector(builder(Peer::Foreign(None).tls(), None)?, &machine)?,
            peer: Peer::Foreign(None),
            excepted: (exceptions.clone(), excepted),
            building: false,
            offered: None,
        })
    }

    /// A client of atomos's own servers that trusts the roots `pem` holds,
    /// and only them -- not the machine's store: for a server only atomos's
    /// own authority may certify -- the project's telemetry receiver, by
    /// the project's root (decision 0122, item 7), a cluster's members --
    /// and a world a test stands up itself, whose servers speak as atomos's
    /// do ([`Server`]). It agrees the highest level alone ([`Peer::Own`]).
    ///
    /// # Errors
    ///
    /// [`Error::Rootless`] where `pem` holds no certificate, and
    /// [`Error::Unmade`] where OpenSSL cannot read it, or would not make the
    /// client.
    pub fn trusting_only(pem: &[u8]) -> Result<Self, Error> {
        Self::trusting_roots(pem, None, Peer::Own, &Exceptions::none())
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
        Self::trusting_roots(pem, Some(certified), Peer::Own, &Exceptions::none())
    }

    /// A client of one server that is not atomos's, trusting the authority
    /// `pem` holds alone and presenting `certified` where it is asked: the
    /// telemetry receiver outside the project's domain, by the authority
    /// the project names for it (decision 0122). It asks as every foreign
    /// server is asked ([`Peer::Foreign`]) -- as its declared exception in
    /// `exceptions` allows, where the machine's name one for it.
    ///
    /// # Errors
    ///
    /// As [`Client::trusting_only`].
    pub fn trusting_authority_presenting(
        pem: &[u8],
        certified: &Certified,
        exceptions: &Exceptions,
    ) -> Result<Self, Error> {
        Self::trusting_roots(pem, Some(certified), Peer::Foreign(None), exceptions)
    }

    /// A client of `peer` trusting the roots `pem` holds alone, presenting
    /// what it is given to present, and asking a server of the world's that
    /// `exceptions` names as its declared exception allows: none applies to
    /// atomos's own servers.
    fn trusting_roots(
        pem: &[u8],
        presenting: Option<&Certified>,
        peer: Peer,
        exceptions: &Exceptions,
    ) -> Result<Self, Error> {
        let made = |peer: Peer| -> Result<SslConnector, Error> {
            let mut builder = builder(peer.tls(), presenting)?;
            builder.set_verify_cert_store(roots(pem)?).map_err(unmade)?;
            Ok(builder.build())
        };
        let exceptions = match peer {
            Peer::Foreign(_) => exceptions.clone(),
            Peer::Own | Peer::Visitor(_) => Exceptions::none(),
        };
        let mut excepted = BTreeMap::new();
        for allowance in exceptions.allowances() {
            excepted.insert(allowance, made(Peer::Foreign(Some(allowance)))?);
        }
        Ok(Self {
            connector: made(peer)?,
            peer,
            excepted: (exceptions, excepted),
            building: false,
            offered: None,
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
    /// [`Error::Unoffered`] where the server offered nothing the profile
    /// agrees, [`Error::Unmet`] where the handshake was refused otherwise.
    pub fn connect<S: Read + Write>(&self, host: &str, stream: S) -> Result<Stream<S>, Error> {
        let (connector, asked) = asked_by(&self.excepted, &self.connector, host);
        let mut configured = connector.configure().map_err(unmade)?;
        if let Some(list) = &self.offered {
            configured.set_alpn_protos(list).map_err(unmade)?;
        }
        configured
            .connect(host, stream)
            .map(Stream)
            .map_err(|error| self.building(refused(host, error, self.asking(asked))))
    }

    /// `error`, said as a build's fetch says it where this client fetches
    /// for one: the place the machine that builds declares an exception.
    fn building(&self, error: Error) -> Error {
        match error {
            Error::Unoffered {
                named: Named::Server(host),
                offered,
            } if self.building && Exceptions::nameable(&host) => {
                Error::UnofferedToBuild { host, offered }
            }
            other => other,
        }
    }

    /// How this client asks a server, asked as `allowed`: as its declared
    /// exception allows, where it is a client of the world's servers; as
    /// none changes, where it asks atomos's own.
    fn asking(&self, allowed: Option<Allowance>) -> Asked {
        match self.peer {
            Peer::Foreign(_) => Asked::Excepting(allowed),
            Peer::Own | Peer::Visitor(_) => Asked::Fixed(BETWEEN_MACHINES),
        }
    }
}

/// The connection `host` is asked by, and the allowance it asks as: its
/// declared exception's among `excepted`, where one names it, else
/// `strict`, allowing nothing.
fn asked_by<'a>(
    (exceptions, excepted): &'a (Exceptions, BTreeMap<Allowance, SslConnector>),
    strict: &'a SslConnector,
    host: &str,
) -> (&'a SslConnector, Option<Allowance>) {
    exceptions
        .allowed(host)
        .and_then(|allowance| Some((excepted.get(&allowance)?, Some(allowance))))
        .unwrap_or((strict, None))
}

/// The refusal of `named` for what it `offered`, asked as `asked`: the
/// exception to write, where one would change it.
fn offered_refusal(named: Named, offered: Offered, asked: Asked) -> Error {
    match asked {
        Asked::Excepting(_) => Error::Unoffered { named, offered },
        Asked::Fixed(because) => Error::Unexceptable {
            named,
            offered,
            because,
        },
    }
}

/// What `asked` allows already.
const fn allowed(asked: Asked) -> Option<Allowance> {
    match asked {
        Asked::Excepting(allowed) => allowed,
        Asked::Fixed(_) => None,
    }
}

/// Why a client's handshake with `host`, asked as `asked`, came to no
/// connection: the older offer it was refused for, where the handshake
/// says one, else as [`failed`] says it.
fn refused<S>(host: &str, error: atomos_openssl::ssl::Unfinished<S>, asked: Asked) -> Error {
    use atomos_openssl::ssl::Unfinished;
    let offered = match &error {
        Unfinished::Failure(midway) => Offered::read(midway.error(), allowed(asked)),
        Unfinished::SetupFailure(_) | Unfinished::WouldBlock(_) => None,
    };
    match offered {
        Some(offered) => offered_refusal(Named::Server(host.to_ascii_lowercase()), offered, asked),
        None => failed(host, error),
    }
}

/// Why a server's handshake with a visitor of `site`, served as `served`,
/// came to no connection: the older offer it refused, where the handshake
/// says one and the server knows its site, else [`Error::Unaccepted`].
fn unaccepted<S>(
    site: Option<&str>,
    error: atomos_openssl::ssl::Unfinished<S>,
    served: Asked,
) -> Error {
    use atomos_openssl::ssl::Unfinished;
    let offered = match &error {
        Unfinished::Failure(midway) => Offered::read(midway.error(), allowed(served)),
        Unfinished::SetupFailure(_) | Unfinished::WouldBlock(_) => None,
    };
    match (site, offered) {
        (Some(site), Some(offered)) => {
            offered_refusal(Named::Site(site.to_ascii_lowercase()), offered, served)
        }
        _ => Error::Unaccepted { why: unmet(error) },
    }
}

/// OpenSSL's client speaking `profile`, presenting `presenting` where it is
/// given one.
fn builder(
    profile: &TlsProfile,
    presenting: Option<&Certified>,
) -> Result<SslConnectorBuilder, Error> {
    let made = (|| {
        let mut builder = SslConnector::builder(SslMethod::tls_client())?;
        spoken(&mut builder, profile)?;
        if let Some(certified) = presenting {
            certified.presented(&mut builder)?;
        }
        Ok(builder)
    })();
    made.map_err(unmade)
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
    machine: impl Fn() -> Result<trust::Store, trust::Error>,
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
/// [`Error::Transport`] where the stream beneath it failed or ended and the
/// certificate was not refused -- an end as `ErrorKind::UnexpectedEof`,
/// what a server that took the connection and closed it before it answered
/// gives; else [`Error::Unmet`], as [`unmet`] says it.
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
                ended @ Session::Truncated(_) => {
                    return Error::Transport {
                        host: host.to_owned(),
                        source: std::io::Error::new(std::io::ErrorKind::UnexpectedEof, ended),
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

    /// The group its key was agreed in, by OpenSSL's name
    /// (`SecP384r1MLKEM1024`): what a check of a server's exchange reads.
    #[must_use]
    pub fn group(&self) -> Option<&str> {
        self.0.ssl().group_name()
    }

    /// The protocol the handshake agreed by ALPN (RFC 7301), where it
    /// agreed one.
    #[must_use]
    pub fn protocol(&self) -> Option<&[u8]> {
        self.0.ssl().selected_alpn_protocol()
    }

    /// `length` bytes of keys from the connection's exporter, under
    /// `label` and `context` (RFC 9846 section 7.5; RFC 5705): what NTS's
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

    use atomos_testkit::timeout::Timeout;

    use super::{
        Allowance, BETWEEN_MACHINES, Client, Error, Exceptions, Named, Need, Offered, Peer, Stream,
        Uninterrupted, trust,
    };
    use crate::policy::DeclaredException;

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

    /// A third server certificate in `at`, beside [`certificates`]': of the
    /// server's key, which their root signs, and carrying the name as its
    /// subject's Common Name alone, no subject alternative name --
    /// `common.crt`; the arguments that tell `openssl s_server` to show it
    /// in place of `server.crt`, which its later `-cert` does.
    ///
    /// # Panics
    ///
    /// Where OpenSSL's command fails.
    #[must_use]
    pub(crate) fn common_name_only(at: &Path) -> [&'static str; 2] {
        signed_again(at, "common.crt", &[])
    }

    /// Another server certificate in `at`, beside [`certificates`]': as
    /// [`common_name_only`]'s, but carrying `name` as its one subject
    /// alternative name -- `file`.
    ///
    /// # Panics
    ///
    /// Where OpenSSL's command fails.
    #[must_use]
    pub(crate) fn alternatively_named(
        at: &Path,
        file: &'static str,
        name: &str,
    ) -> [&'static str; 2] {
        let extensions = format!("{file}.ext");
        std::fs::write(at.join(&extensions), format!("subjectAltName=DNS:{name}\n"))
            .expect("written");
        signed_again(at, file, &["-extfile", &extensions])
    }

    /// The server's request in `at` signed by [`certificates`]' root into
    /// `file`, with `more` of `openssl x509`'s arguments; the arguments that
    /// tell `openssl s_server` to show it.
    fn signed_again(at: &Path, file: &'static str, more: &[&str]) -> [&'static str; 2] {
        let mut arguments = vec![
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
            file,
            "-days",
            "2",
        ];
        arguments.extend_from_slice(more);
        openssl(at, &arguments);
        ["-cert", file]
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
            let address = heard
                .recv_timeout(Timeout::Start.duration())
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
            let _ = self.child.kill();
            let _ = self.child.wait();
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
        let done = client.wait_with_output().expect("s_client ends");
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

    /// A client of the world's servers, of the roots in `root` or the
    /// machine's store where it is given none, asking for `name` at the
    /// loopback's `port`: the page `openssl s_server -www` answers, which
    /// says what the client offered. `openssl s_server` stands for a server
    /// that is not atomos's.
    fn answered(root: Option<&Path>, name: &str, port: u16) -> Result<String, String> {
        answered_excepting(root, name, port, &Exceptions::none())
    }

    /// [`answered`], by a client that applies `exceptions`.
    fn answered_excepting(
        root: Option<&Path>,
        name: &str,
        port: u16,
        exceptions: &Exceptions,
    ) -> Result<String, String> {
        let client = match root {
            Some(root) => Client::trusting_roots(
                &std::fs::read(root).expect("the root"),
                None,
                Peer::Foreign(None),
                exceptions,
            ),
            None => Client::machine_excepting(exceptions),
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

    /// The exceptions of one server, `host`, allowing `allows`.
    fn excepted(host: &str, allows: Allowance) -> Exceptions {
        Exceptions::of(&[DeclaredException {
            named: Named::Server(host.to_owned()),
            allows,
        }])
    }

    /// The refusal of `host` for what it `offered`, as a client says it.
    fn refusal_of(host: &str, offered: Offered) -> String {
        Error::Unoffered {
            named: Named::Server(host.to_owned()),
            offered,
        }
        .to_string()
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
        // The machine's store with a declared exception for the server:
        // what it allows changes nothing of whom the client trusts.
        let why = answered_excepting(
            None,
            "registry.test",
            server.port(),
            &excepted("registry.test", Allowance::Tls12),
        )
        .expect_err("refused");
        assert!(
            why.starts_with("TLS with registry.test: certificate verify failed"),
            "{why}"
        );
    }

    /// Verifies: REQ-CRYPTO-278. Technique: partition. Oracle: reference.
    ///
    /// The server's certificate naming the host among its subject alternative names, and one of the
    /// same key and root naming it in its Common Name alone, each shown by `openssl s_server`,
    /// through the client of the world's servers and the client trusting its roots alone: the
    /// second refused, as RFC 9525 has a client never seek a match in the Common Name (section 2
    /// and Appendix A).
    #[test]
    fn a_server_named_by_its_common_name_alone_is_refused_for_the_name() {
        let temporary = directory("common");
        let at = temporary.path();
        certificates(at, "registry.test");
        // Both levels of exchange: the client trusting its roots alone asks
        // the highest alone, as between atomos machines.
        let groups = ["-groups", "SecP384r1MLKEM1024:X25519MLKEM768"];
        let named = Server::start(at, &groups);
        let common = Server::start(at, &[&groups[..], &common_name_only(at)].concat());
        let root = at.join("root.crt");
        let only =
            Client::trusting_only(&std::fs::read(&root).expect("the root")).expect("a client");
        let page = answered(Some(&root), "registry.test", named.port()).expect("answered");
        assert!(page.starts_with("HTTP/1.0 200 ok"), "{page}");
        only.connect("registry.test", connected(named.port()))
            .expect("connected by the name it carries")
            .close();
        let refused = "TLS with registry.test: certificate verify failed: hostname mismatch";
        let why = answered(Some(&root), "registry.test", common.port()).expect_err("refused");
        assert_eq!(why, refused);
        let error = only
            .connect("registry.test", connected(common.port()))
            .map(|_| ())
            .expect_err("refused");
        assert_eq!(atomos_error::said(&error), refused);
    }

    /// Verifies: REQ-CRYPTO-278. Technique: partition. Oracle: reference.
    ///
    /// A server whose certificate names it by a wildcard as the whole left-most label,
    /// `*.registry.test`, and one of the same key and root that names it by a wildcard inside the
    /// label, `w*.registry.test`, each shown by `openssl s_server`, through the client trusting its
    /// roots alone, asked for `www.registry.test`: the first connected, the second refused, as RFC
    /// 9525 has a wildcard stand for the whole left-most label and nothing less (section 6.3).
    #[test]
    fn a_wildcard_names_a_host_as_its_whole_left_most_label_alone() {
        let temporary = directory("wildcard");
        let at = temporary.path();
        certificates(at, "registry.test");
        let groups = ["-groups", "SecP384r1MLKEM1024:X25519MLKEM768"];
        let whole = alternatively_named(at, "whole.crt", "*.registry.test");
        let whole = Server::start(at, &[&groups[..], &whole].concat());
        let partial = alternatively_named(at, "partial.crt", "w*.registry.test");
        let partial = Server::start(at, &[&groups[..], &partial].concat());
        let root = std::fs::read(at.join("root.crt")).expect("the root");
        let only = Client::trusting_only(&root).expect("a client");
        only.connect("www.registry.test", connected(whole.port()))
            .expect("connected by the whole label")
            .close();
        let error = only
            .connect("www.registry.test", connected(partial.port()))
            .map(|_| ())
            .expect_err("refused");
        assert_eq!(
            atomos_error::said(&error),
            "TLS with www.registry.test: certificate verify failed: hostname mismatch"
        );
    }

    /// Requirement: the library speaking TLS 1.0 and 1.1 for the TLS
    /// checker alone (decision 0261) never lets a client of atomos speak
    /// either (the coordinator's ruling on archreview-r30 R30-4, item 1),
    /// and a client speaks TLS 1.2 only with a server a declared exception
    /// names for it (Q-412, D-20261227-2253-12): refused otherwise, saying
    /// so and naming the exception. Technique: one server of each old
    /// version, with and without the exception, and one for another
    /// server. Oracle: RFC 9846 appendix E and RFC 8996 -- a client whose
    /// oldest version is newer than the server's ends with
    /// `protocol_version`.
    #[test]
    fn a_server_that_speaks_nothing_newer_than_tls_1_2_is_refused_but_by_its_exception() {
        let temporary = directory("old");
        let at = temporary.path();
        certificates(at, "registry.test");
        let root = at.join("root.crt");
        let rsa = rsa_certificate(at, "registry.test");
        let tls12 = excepted("registry.test", Allowance::Tls12);
        for (old, excepted_too) in [
            (&["-tls1", "-cipher", "DEFAULT@SECLEVEL=0"][..], false),
            (&["-tls1_1", "-cipher", "DEFAULT@SECLEVEL=0"], false),
            (&["-tls1_2", "-groups", "P-256"], true),
        ] {
            let server = Server::start(at, &[&rsa[..], old].concat());
            let why = answered(Some(&root), "registry.test", server.port()).expect_err("refused");
            assert_eq!(
                why,
                refusal_of("registry.test", Offered::OlderVersion),
                "{old:?}"
            );
            // Another server's exception changes nothing for this one.
            let why = answered_excepting(
                Some(&root),
                "registry.test",
                server.port(),
                &excepted("other.test", Allowance::Tls12),
            )
            .expect_err("refused");
            assert_eq!(
                why,
                refusal_of("registry.test", Offered::OlderVersion),
                "{old:?}"
            );
            // Its own exception lets TLS 1.2 in, and nothing older.
            let answer = answered_excepting(Some(&root), "registry.test", server.port(), &tls12);
            assert_eq!(answer.is_ok(), excepted_too, "{old:?}: {answer:?}");
        }
    }

    /// Requirement: a build's fetch refused for what its server offered is
    /// told where the machine that builds declares the exception -- the
    /// line of its file of exceptions -- and never the project built's
    /// file; a server by an address no exception names is told as any
    /// client tells it (ruling 2 of 2026-12-28 on D-20261227-2253-12).
    /// Technique: the machine's client for a build, of the roots
    /// `SSL_CERT_FILE` names, asking a TLS 1.2 server in a test of its own;
    /// the address alike. Oracle: the ruling's words.
    #[test]
    fn a_build_s_fetch_refused_is_told_the_place_of_the_machine_that_builds() {
        if let Some(port) = std::env::var_os(AGAIN) {
            let port = port.to_string_lossy().parse().expect("a port");
            let client = Client::machine_for(Need::Build).expect("a client");
            let why = client
                .connect("registry.test", connected(port))
                .map(|_| ())
                .expect_err("refused");
            assert_eq!(
                why.to_string(),
                "TLS with registry.test: it speaks TLS 1.2 or older alone. A build fetches as the \
                 machine it runs on, which agrees nothing older with it but by a declared \
                 exception named for it there -- the line `server registry.test tls_1_2` in its \
                 /etc/atomos/cryptographic-exceptions, which an atomos machine's project declares \
                 and acknowledges -- never by the project being built (D-20261227-2253-12)"
            );
            assert!(!why.to_string().contains("project's file"), "{why}");
            return;
        }
        let temporary = directory("building");
        let at = temporary.path();
        certificates(at, "registry.test");
        let rsa = rsa_certificate(at, "registry.test");
        let server = Server::start(at, &[&rsa[..], &["-tls1_2", "-groups", "P-256"]].concat());
        let port = server.port().to_string();
        let root = at.join("root.crt");
        again(
            "tls::tests::a_build_s_fetch_refused_is_told_the_place_of_the_machine_that_builds",
            &[
                (AGAIN, port.as_ref()),
                (trust::FILE_VARIABLE, root.as_os_str()),
            ],
            &[trust::DIRECTORY_VARIABLE],
        );
        // An address no exception names is told so, building or not.
        let building = Client {
            building: true,
            ..Client::machine_excepting(&Exceptions::default()).expect("a client")
        };
        let unnameable = Error::Unoffered {
            named: Named::Server("2001:db8::7".to_owned()),
            offered: Offered::OlderVersion,
        };
        assert_eq!(
            building.building(unnameable).to_string(),
            refusal_of("2001:db8::7", Offered::OlderVersion)
        );
        // A client not building tells the project's file.
        let named = Error::Unoffered {
            named: Named::Server("registry.test".to_owned()),
            offered: Offered::OlderVersion,
        };
        let fetching = Client::machine_excepting(&Exceptions::default()).expect("a client");
        assert_eq!(
            fetching.building(named).to_string(),
            refusal_of("registry.test", Offered::OlderVersion)
        );
    }

    /// Requirement: a server atomos approves for a need is asked as
    /// approved by a client fetching for that need, with no exception
    /// declared, and strictly by any other (the owner's answer of
    /// 2026-12-29 to he-1). Technique: an `openssl s_server` of X25519
    /// alone certified for `github.com`, asked for a build and for the
    /// feeds. Oracle: `s_server -www`'s page, and the refusal's words.
    #[test]
    fn a_server_atomos_approves_is_asked_as_approved_for_its_need_alone() {
        let temporary = directory("approved");
        let at = temporary.path();
        certificates(at, "github.com");
        let server = Server::start(at, &["-groups", "X25519"]);
        let root = at.join("root.crt");
        let page = answered_excepting(
            Some(&root),
            "github.com",
            server.port(),
            &Exceptions::none().approving(Need::Build),
        )
        .expect("approved for a build");
        assert!(page.contains("Shared groups: x25519\n"), "{page}");
        let refused = answered_excepting(
            Some(&root),
            "github.com",
            server.port(),
            &Exceptions::none().approving(Need::Feeds),
        )
        .expect_err("not approved for the feeds");
        assert_eq!(refused, refusal_of("github.com", Offered::OlderExchange));
    }

    /// Requirement: towards a server that is not atomos's, the highest
    /// level is listed first and the middle level's share sent, and
    /// nothing else is offered; a server of neither is refused, saying
    /// what it lacked and the exception that would let it in -- and its
    /// declared exception lets the classical groups in for it alone, TLS
    /// 1.2's ECDHE under a 256-bit suite too where it allows TLS 1.2, never
    /// a key carried under RSA, finite-field DHE, a 128-bit suite or a
    /// group under 128 bits (D-20261227-1555-8, D-20261227-2253-12).
    /// Technique: one `openssl s_server` of each group, version and suite,
    /// each asked without an exception, with another server's and with its
    /// own. Oracle: `s_server -www`'s page, which says what the client
    /// offered and what the two shared.
    #[test]
    fn a_foreign_server_agrees_a_post_quantum_exchange_or_only_what_its_exception_allows() {
        let temporary = directory("groups");
        let at = temporary.path();
        certificates(at, "registry.test");
        let root = at.join("root.crt");
        // The client's offer, as the server read it: the highest and the
        // middle level, nothing else.
        for (groups, shared) in [
            ("SecP384r1MLKEM1024", "SecP384r1MLKEM1024"),
            ("X25519MLKEM768", "X25519MLKEM768"),
            (
                "SecP384r1MLKEM1024:X25519MLKEM768",
                "SecP384r1MLKEM1024:X25519MLKEM768",
            ),
        ] {
            let server = Server::start(at, &["-groups", groups]);
            let page = answered(Some(&root), "registry.test", server.port()).expect("answered");
            assert!(
                page.contains("Supported groups: SecP384r1MLKEM1024:X25519MLKEM768\n"),
                "{page}"
            );
            assert!(
                page.contains(&format!("Shared groups: {shared}\n")),
                "{page}"
            );
        }
        let classical = excepted("registry.test", Allowance::ClassicalKeyAgreement);
        let tls12 = excepted("registry.test", Allowance::Tls12);
        let other = excepted("other.test", Allowance::Tls12);
        // A server without either: refused, but by its own exception.
        for groups in ["X25519", "P-256", "P-384"] {
            let server = Server::start(at, &["-groups", groups]);
            for exceptions in [&Exceptions::none(), &other] {
                let why =
                    answered_excepting(Some(&root), "registry.test", server.port(), exceptions)
                        .expect_err("refused");
                assert_eq!(
                    why,
                    refusal_of("registry.test", Offered::OlderExchange),
                    "{groups}"
                );
            }
            for exceptions in [&classical, &tls12] {
                let page =
                    answered_excepting(Some(&root), "registry.test", server.port(), exceptions)
                        .expect("answered by its exception");
                assert!(
                    page.contains(
                        "Supported groups: \
                         SecP384r1MLKEM1024:X25519MLKEM768:x25519:secp384r1:secp256r1\n"
                    ),
                    "{page}"
                );
            }
        }
        // TLS 1.2: only by its exception's tls_1_2, by ECDHE under a 256-bit
        // AEAD alone.
        let rsa = rsa_certificate(at, "registry.test");
        for (suite, agreed) in [
            ("AES256-GCM-SHA384", false),
            ("DHE-RSA-AES256-GCM-SHA384", false),
            ("ECDHE-RSA-AES128-GCM-SHA256", false),
            ("ECDHE-RSA-AES256-GCM-SHA384", true),
            ("ECDHE-RSA-CHACHA20-POLY1305", true),
        ] {
            let server = Server::start(at, &[&rsa[..], &["-tls1_2", "-cipher", suite]].concat());
            for exceptions in [&Exceptions::none(), &classical, &other] {
                let why =
                    answered_excepting(Some(&root), "registry.test", server.port(), exceptions)
                        .expect_err("refused");
                assert_eq!(
                    why,
                    refusal_of("registry.test", Offered::OlderVersion),
                    "{suite}"
                );
            }
            let answer = answered_excepting(Some(&root), "registry.test", server.port(), &tls12);
            assert_eq!(answer.is_ok(), agreed, "{suite}: {answer:?}");
        }
        // A suite of 128 bits alone, under TLS 1.3, and a group under 128
        // bits are refused whatever is excepted. The server says only
        // `handshake_failure`, as a server of TLS 1.2 alone that does not
        // read TLS 1.3's offer of versions says it too: asked strictly, it
        // reads as no post-quantum exchange; asked in the classical groups
        // already, as TLS 1.2 alone; asked in TLS 1.2 too, as nothing an
        // exception lets in -- each refusal names the next exception, and
        // none names one twice.
        for more in [
            &["-ciphersuites", "TLS_AES_128_GCM_SHA256"][..],
            &["-groups", "ffdhe2048"],
        ] {
            let server = Server::start(at, more);
            for (exceptions, said) in [
                (&Exceptions::none(), Some(Offered::OlderExchange)),
                (&classical, Some(Offered::OlderVersion)),
                (&tls12, None),
            ] {
                let why =
                    answered_excepting(Some(&root), "registry.test", server.port(), exceptions)
                        .expect_err("refused");
                match said {
                    Some(offered) => {
                        assert_eq!(why, refusal_of("registry.test", offered), "{more:?}");
                    }
                    None => assert!(
                        why.starts_with("TLS with registry.test: ")
                            && why.contains("handshake failure")
                            && !why.contains("cryptographic_exceptions"),
                        "{more:?}: {why}"
                    ),
                }
            }
        }
    }

    /// Requirement: a handshake over a socket that does not wait -- which
    /// the waiting client and server are not made for -- ends said unmet on
    /// either side, never taken for an older offer. Technique: error
    /// guessing. Oracle: the kind of error.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_handshake_over_a_socket_that_does_not_wait_is_unmet_on_either_side() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let ours =
            TcpStream::connect(listener.local_addr().expect("its address")).expect("a connection");
        let (theirs, _) = listener.accept().expect("accepted");
        ours.set_nonblocking(true).expect("not waiting");
        theirs.set_nonblocking(true).expect("not waiting");
        let served = super::Server::self_certified("site.test").expect("a server");
        let client = Client::trusting_only(served.certificate().as_bytes()).expect("a client");
        // The client's hello is sent, and its read of the answer would wait;
        // its socket is kept open, for the server to wait on it in turn.
        let unmet = client.connect("site.test", &ours).map(|_| ());
        assert!(matches!(unmet, Err(Error::Unmet { .. })), "{unmet:?}");
        // The server answers the hello, and its read of the client's
        // finish would wait.
        let unaccepted = served.accept(theirs).map(|_| ());
        assert!(
            matches!(unaccepted, Err(Error::Unaccepted { .. })),
            "{unaccepted:?}"
        );
        drop(ours);
    }

    /// Requirement: a refusal names the server, what it offered, and the
    /// field to write (D-20261227-2253-12, the brief's item 4).
    /// Technique: each kind of refusal, said whole. Oracle: the decision's
    /// words and the project file's form.
    #[test]
    fn a_refusal_says_whom_what_it_offered_and_the_exception_to_write() {
        assert_eq!(
            refusal_of("dynupdate.no-ip.com", Offered::OlderVersion),
            "TLS with dynupdate.no-ip.com: it speaks TLS 1.2 or older alone. atomos agrees \
             nothing older with it but by a declared exception named for it and acknowledged: \
             `cryptographic_exceptions: [{server: dynupdate.no-ip.com, allows: tls_1_2}]` in the \
             project's file (D-20261227-2253-12)"
        );
        assert_eq!(
            refusal_of("s3.example.net", Offered::OlderExchange),
            "TLS with s3.example.net: it agreed none of the key exchanges asked of it -- \
             SecP384r1MLKEM1024 or X25519MLKEM768 under a 256-bit suite. atomos agrees nothing \
             older with it but by a declared exception named for it and acknowledged: \
             `cryptographic_exceptions: [{server: s3.example.net, allows: \
             classical_key_agreement}]` in the project's file (D-20261227-2253-12)"
        );
        let site = |offered| {
            Error::Unoffered {
                named: Named::Site("time.example.org".to_owned()),
                offered,
            }
            .to_string()
        };
        assert_eq!(
            site(Offered::OlderExchange),
            "TLS with a visitor of time.example.org: it offered none of the key exchanges served \
             -- SecP384r1MLKEM1024 or X25519MLKEM768 under a 256-bit suite. atomos agrees nothing \
             older with it but by a declared exception named for it and acknowledged: \
             `cryptographic_exceptions: [{served: time.example.org, allows: \
             classical_key_agreement}]` in the project's file (D-20261227-2253-12)"
        );
        assert!(
            site(Offered::OlderVersion).starts_with(
                "TLS with a visitor of time.example.org: it speaks TLS 1.2 or older alone."
            ),
            "{}",
            site(Offered::OlderVersion)
        );
        // A server asked by an address no exception can name -- IPv6's --
        // is told how one could be declared, and no field it cannot take.
        let unnameable = refusal_of("2001:db8::7", Offered::OlderExchange);
        assert!(
            unnameable.ends_with(
                "which names a server by its host name or its IPv4 address: this one is not, so \
                 none can be declared for it (D-20261227-2253-12)"
            ) && !unnameable.contains("cryptographic_exceptions"),
            "{unnameable}"
        );
        // A site of a certificate for a wildcard alike.
        assert!(
            Error::Unoffered {
                named: Named::Site("*.example.org".to_owned()),
                offered: Offered::OlderExchange,
            }
            .to_string()
            .contains(
                "which names a site by the host name its certificate is for: this one is not"
            )
        );
        // A machine of the project: no exception is named, and why.
        assert_eq!(
            Error::Unexceptable {
                named: Named::Server("hub.office.example.org".to_owned()),
                offered: Offered::OlderExchange,
                because: BETWEEN_MACHINES,
            }
            .to_string(),
            "TLS with hub.office.example.org: it agreed none of the key exchanges asked of it -- \
             SecP384r1MLKEM1024 or X25519MLKEM768 under a 256-bit suite. atomos agrees nothing \
             older with it, and no declared exception changes that here: a machine of the \
             project is asked in the highest exchange alone (D-20261227-1555-8)"
        );
        // An NTS peer of TLS 1.2 alone: no exception lets it in.
        assert_eq!(
            Error::Unspoken {
                named: Named::Site("time.example.org".to_owned()),
            }
            .to_string(),
            "TLS with a visitor of time.example.org: it speaks TLS 1.2 or older alone, and NTS's \
             key exchange is TLS 1.3's alone (RFC 8915 section 3): no declared exception lets it \
             in"
        );
    }

    /// Requirement: the exceptions a client applies are its servers', each
    /// by its name whatever its case, a site passed over; and one server's
    /// leaves every other strict. Technique: specification-based.
    #[test]
    fn exceptions_are_read_per_server_and_sites_are_a_server_s_to_apply() {
        let exceptions = Exceptions::of(&[
            DeclaredException {
                named: Named::Server("Registry.Test".to_owned()),
                allows: Allowance::Tls12,
            },
            DeclaredException {
                named: Named::Site("time.example.org".to_owned()),
                allows: Allowance::ClassicalKeyAgreement,
            },
        ]);
        assert_eq!(exceptions.allowed("registry.test"), Some(Allowance::Tls12));
        assert_eq!(exceptions.allowed("REGISTRY.test"), Some(Allowance::Tls12));
        assert_eq!(exceptions.allowed("time.example.org"), None);
        assert_eq!(exceptions.allowed("other.test"), None);
        assert_eq!(Exceptions::none().allowed("registry.test"), None);
        assert_eq!(
            exceptions.allowances().into_iter().collect::<Vec<_>>(),
            [Allowance::Tls12]
        );
        assert_eq!(Offered::OlderVersion.allowance(), Allowance::Tls12);
        assert_eq!(
            Offered::OlderExchange.allowance(),
            Allowance::ClassicalKeyAgreement
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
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
        assert_eq!(format!("{client:?}"), "Client { peer: Own, .. }");
        let server = Server::start(at, &["-groups", "SecP384r1MLKEM1024"]);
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
        let port = listener.local_addr().expect("its address").port();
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
        let client =
            Client::trusting(|| Ok(store.clone()), &super::Exceptions::none()).expect("a client");
        assert_eq!(held(&client), 1);
        // A directory beside it is looked in, not read.
        store.directories.push(trust::Place {
            path: temporary.path().to_path_buf(),
            named_by: None,
        });
        let client =
            Client::trusting(|| Ok(store.clone()), &super::Exceptions::none()).expect("a client");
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
            Client::trusting(|| Ok(store.clone()), &super::Exceptions::none())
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
        let error = Client::trusting(
            || {
                Err(trust::Error::Nowhere {
                    read: "neither SSL_CERT_FILE nor SSL_CERT_DIR is set, ",
                })
            },
            &super::Exceptions::none(),
        )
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
            let _ = said.send(child.wait_with_output());
        });
        let ran = heard
            .recv_timeout(Timeout::Start.duration())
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
        let error = Client::trusting(found, &super::Exceptions::none())
            .map(|_| ())
            .expect_err("refused");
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
        let client = Client::trusting(found, &super::Exceptions::none()).expect("a client");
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

    /// Verifies: REQ-CRYPTO-278. Technique: partition. Oracle: reference.
    ///
    /// The machine's client of the roots `SSL_CERT_FILE` names, in a run of its own, asking a
    /// server whose certificate names the host among its subject alternative names and one whose
    /// certificate of the same key and root names it in its Common Name alone, each shown by
    /// `openssl s_server` (RFC 9525 section 2 and Appendix A).
    #[test]
    fn the_machine_s_client_refuses_a_server_named_by_its_common_name_alone() {
        if let Some(ports) = std::env::var_os(AGAIN) {
            let ports = ports.to_string_lossy().into_owned();
            let (named, common) = ports.split_once(',').expect("two ports");
            let port = |port: &str| port.parse().expect("a port");
            assert!(answered(None, "registry.test", port(named)).is_ok());
            assert_eq!(
                answered(None, "registry.test", port(common)).expect_err("refused"),
                "TLS with registry.test: certificate verify failed: hostname mismatch"
            );
            return;
        }
        let temporary = directory("machine-common");
        let at = temporary.path();
        certificates(at, "registry.test");
        let named = Server::start(at, &[]);
        let common = Server::start(at, &common_name_only(at));
        let ports = format!("{},{}", named.port(), common.port());
        let root = at.join("root.crt");
        again(
            "tls::tests::the_machine_s_client_refuses_a_server_named_by_its_common_name_alone",
            &[
                (AGAIN, ports.as_ref()),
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
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn handshake_with(
        peer: impl FnOnce(TcpStream) + Send + 'static,
        bound: std::time::Duration,
    ) -> Result<(), Error> {
        let certified = super::Server::self_certified("registry.test").expect("a certificate");
        let client = Client::trusting_only(certified.certificate().as_bytes()).expect("a client");
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let (done, ended) = mpsc::channel();
        let peering = std::thread::spawn(move || {
            let (socket, _) = listener.accept().expect("a connection");
            peer(socket);
            let _ = done.send(());
        });
        let socket = TcpStream::connect(("127.0.0.1", port)).expect("connected");
        let made = client
            .connect("registry.test", Uninterrupted::new(socket, bound))
            .map(Stream::close);
        ended
            .recv_timeout(Timeout::Answer.duration())
            .expect("the peer ended");
        peering.join().expect("the peer ended");
        made
    }

    /// A connection that fails beneath the handshake -- the peer says
    /// nothing within the stream's bound, resets the connection with the
    /// client's hello unread, or reads the hello and ends the connection
    /// without a word -- is a fault of the way to the server, said with what
    /// the stream said, never a refusal of a certificate or a protocol
    /// (equivalence classes: a bound passed; a reset; an end, which OpenSSL
    /// reports as its own error and not the stream's).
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
        let ended = handshake_with(
            |mut socket| {
                // The hello's record read whole -- its header, then the
                // length it gives (RFC 9846 section 5.1) -- so that the
                // close is an end, not a reset; then whatever the client
                // says until it closes.
                let mut header = [0u8; 5];
                socket.read_exact(&mut header).expect("the record's header");
                let [_, _, _, high, low] = header;
                let length = u16::from_be_bytes([high, low]);
                socket
                    .read_exact(&mut vec![0u8; usize::from(length)])
                    .expect("the hello whole");
                socket.shutdown(std::net::Shutdown::Write).expect("its end");
                let _ = socket.read_to_end(&mut Vec::new());
            },
            Timeout::Answer.duration(),
        );
        for (failed, kind) in [
            (silent, std::io::ErrorKind::TimedOut),
            (reset, std::io::ErrorKind::ConnectionReset),
            (ended, std::io::ErrorKind::UnexpectedEof),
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
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_name_no_hello_can_carry_is_unmet_before_anything_is_sent() {
        let certified = super::Server::self_certified("registry.test").expect("a certificate");
        let client = Client::trusting_only(certified.certificate().as_bytes()).expect("a client");
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let socket =
            TcpStream::connect(listener.local_addr().expect("its address")).expect("connected");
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

    mod matrix {
        //! Every listener of atomos's against every client of atomos's, in one
        //! matrix: what each pair agrees, whether the server asked the client
        //! again, or why it is refused (D-20261227-1555-8; the review of
        //! 2026-12-28, finding 5). Each producer's own tests hold it to its profile
        //! and to OpenSSL's own peers; these hold the profiles to each other, so
        //! that a change in how two of them meet -- an exchange no longer agreed, a
        //! server that asks again (RFC 9846 section 4.2.4), a refusal of a pair
        //! that agreed -- is red here.
        //!
        //! Not here: [`Client::machine`] and [`Client::machine_for`] trust
        //! the machine's store alone, which no test's server is in; they are
        //! [`Client::trusting_authority_presenting`]'s profile, which is.

        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use atomos_testkit::timeout::Timeout;

        use crate::policy::{Allowance, DeclaredException, HIGHEST, MIDDLE, Named};
        use crate::tls::mutual::tests::{credential, pinned, receiver};
        use crate::tls::nonblocking::{Acceptor, Session};
        use crate::tls::{
            Certified, Client, Dates, Device, Exceptions, Fingerprint, Identity, NtsClient,
            NtsServer, Pinned, Receiver, Server, Stream, Uninterrupted,
        };

        /// A client's connection, counting the handshake records it writes in the
        /// clear: its `ClientHello`, and a second one where the server asked it
        /// again for another share (RFC 9846 section 4.2.4); everything after is
        /// encrypted, and counts nothing.
        struct Watched {
            stream: Uninterrupted<TcpStream>,
            hellos: Arc<AtomicUsize>,
        }

        impl Read for Watched {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                self.stream.read(buffer)
            }
        }

        impl Write for Watched {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                // OpenSSL hands each flight's records whole: each a type, a
                // version and a length (RFC 9846 section 5.1).
                let mut rest = bytes;
                while let Some((head, after)) = rest.split_first_chunk::<5>() {
                    let [kind, _, _, high, low] = *head;
                    if kind == 22 {
                        self.hellos.fetch_add(1, Ordering::SeqCst);
                    }
                    let length = usize::from(u16::from_be_bytes([high, low]));
                    rest = after.get(length..).unwrap_or_default();
                }
                self.stream.write_all(bytes)?;
                Ok(bytes.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                self.stream.flush()
            }
        }

        /// What one pair did: the group the client agreed or why it failed, the
        /// group the server agreed or why it refused, and the `ClientHello`s the
        /// client sent.
        #[derive(Debug)]
        struct Met {
            asked: Result<String, String>,
            served: Result<String, String>,
            hellos: usize,
        }

        impl Met {
            /// That both ends agreed `group`, the client's first offer taken.
            fn agreed_at_once(&self, group: &str, pair: &str) {
                assert_eq!(self.asked.as_deref(), Ok(group), "{pair}: {self:?}");
                assert_eq!(self.served.as_deref(), Ok(group), "{pair}: {self:?}");
                assert_eq!(self.hellos, 1, "{pair}: asked again");
            }
        }

        /// A server's side of one connection, the group it agreed or why not.
        type Accept = Box<dyn FnOnce(Uninterrupted<TcpStream>) -> Result<String, String> + Send>;

        /// A server on a port of the loopback's, bound to port 0 and held (section
        /// 5d rule 37), taking one connection by `accept`, and the client of it
        /// `ask` makes over a watched connection to it: what each did.
        #[expect(
            clippy::disallowed_methods,
            reason = "a test's own server accepts its own client (decision 0381)"
        )]
        fn met(accept: Accept, ask: impl FnOnce(Watched) -> Result<String, String>) -> Met {
            let listener = TcpListener::bind(("127.0.0.1", 0)).expect("a port of the loopback");
            let port = listener.local_addr().expect("its address").port();
            let serving = std::thread::spawn(move || {
                let (accepted, _) = listener.accept().expect("a connection");
                accept(Uninterrupted::new(accepted, Timeout::Answer.duration()))
            });
            let hellos = Arc::new(AtomicUsize::new(0));
            let asked = ask(Watched {
                stream: super::connected(port),
                hellos: Arc::clone(&hellos),
            });
            Met {
                asked,
                served: serving.join().expect("the server"),
                hellos: hellos.load(Ordering::SeqCst),
            }
        }

        /// The group a session agreed, its connection closed: the client's side
        /// reads first, so that the server's close is what it reads.
        fn agreed<S: Read + Write>(mut stream: Stream<S>, client: bool) -> String {
            let group = stream.0.ssl().group_name().unwrap_or_default().to_owned();
            if client {
                let _ = stream.read(&mut [0; 1]);
            }
            stream.close();
            group
        }

        /// The group a session that does not wait agreed, its handshake made in
        /// one step over a socket that does wait.
        fn stepped<S: Read + Write>(mut session: Session<S>) -> Result<String, String> {
            let step = session
                .handshake()
                .map_err(|error| atomos_error::said(&error))?;
            assert!(step.is_done(), "a socket that waits ends it in one step");
            Ok(session.group().unwrap_or_default().to_owned())
        }

        /// An error, said whole.
        fn said(error: &crate::tls::Error) -> String {
            atomos_error::said(error)
        }

        /// A certificate and its key for `name`, as a client of a world's server
        /// presents one where it is asked.
        fn certified(name: &str) -> Certified {
            let (certificate, key) = NtsServer::self_certified(name).expect("a certificate");
            let key = atomos_secret::Bytes::from(key.expose_secret().as_bytes().to_vec());
            Certified::read(certificate.as_bytes(), &key).expect("read")
        }

        /// [`Server`] for `matrix.test`, serving one connection: its certificate,
        /// its key's fingerprint, and its side of the connection.
        fn server_once() -> (String, Fingerprint, Accept) {
            let server = Server::self_certified("matrix.test").expect("a server");
            let certificate = server.certificate().to_owned();
            let fingerprint = server.fingerprint();
            let accept: Accept = Box::new(move |stream| {
                server
                    .accept(stream)
                    .map(|stream| agreed(stream, false))
                    .map_err(|error| said(&error))
            });
            (certificate, fingerprint, accept)
        }

        /// Requirement: a machine's own clients -- blocking or not -- agree the
        /// highest level with a server of atomos's; its clients of the world's
        /// servers and of devices agree the middle level that such a server serves
        /// the world with, their one share; none is asked again. Technique: each
        /// client of atomos's against [`Server`]. Oracle: the group OpenSSL says
        /// both sessions agreed, and the `ClientHello`s the client sent.
        #[test]
        fn every_client_meets_a_server_of_atomos_s_at_its_own_level_at_once() {
            let (certificate, _, accept) = server_once();
            met(accept, |stream| {
                Client::trusting_only(certificate.as_bytes())
                    .and_then(|client| client.connect("matrix.test", stream))
                    .map(|stream| agreed(stream, true))
                    .map_err(|error| said(&error))
            })
            .agreed_at_once(HIGHEST, "a machine's own client");
            let (certificate, _, accept) = server_once();
            met(accept, |stream| {
                Client::trusting_authority_presenting(
                    certificate.as_bytes(),
                    &certified("client.test"),
                    &Exceptions::none(),
                )
                .and_then(|client| client.connect("matrix.test", stream))
                .map(|stream| agreed(stream, true))
                .map_err(|error| said(&error))
            })
            .agreed_at_once(MIDDLE, "a client of the world's servers");
            let (_, fingerprint, accept) = server_once();
            met(accept, |stream| {
                Device::excepting(&Exceptions::none())
                    .and_then(|device| device.connect("matrix.test", stream, Some(fingerprint)))
                    .map(|stream| agreed(stream, true))
                    .map_err(|error| said(&error))
            })
            .agreed_at_once(MIDDLE, "a device's client");
            let (certificate, _, accept) = server_once();
            met(accept, |stream| {
                let client = Client::trusting_only(certificate.as_bytes()).expect("a client");
                let session = client
                    .session("matrix.test", stream, &[])
                    .map_err(|error| atomos_error::said(&error))?;
                stepped(session)
            })
            .agreed_at_once(HIGHEST, "a session that does not wait");
        }

        /// Requirement: a server that does not wait meets a machine's own client,
        /// blocking or not, at the highest level; the NTS client asking a clock of
        /// the project's agrees the highest level, and asking a clock of the
        /// world's the middle one, with atomos's own NTS server -- one that serves
        /// a site by its declared exception alike, the client having a hybrid; none
        /// is asked again. Technique: the remaining servers against the clients
        /// that ask them. Oracle: the group OpenSSL says each session agreed, and
        /// the `ClientHello`s the client sent.
        #[test]
        fn the_server_that_does_not_wait_and_the_clock_meet_their_clients_at_once() {
            for blocking in [true, false] {
                let acceptor = Acceptor::self_certified("matrix.test", &[]).expect("a server");
                let certificate = acceptor.certificate().to_owned();
                let accept: Accept = Box::new(move |stream| {
                    let session = acceptor
                        .session(stream)
                        .map_err(|error| atomos_error::said(&error))?;
                    stepped(session)
                });
                met(accept, |stream| {
                    let client = Client::trusting_only(certificate.as_bytes()).expect("a client");
                    if blocking {
                        return client
                            .connect("matrix.test", stream)
                            .map(|stream| agreed(stream, true))
                            .map_err(|error| said(&error));
                    }
                    let session = client
                        .session("matrix.test", stream, &[])
                        .map_err(|error| atomos_error::said(&error))?;
                    stepped(session)
                })
                .agreed_at_once(HIGHEST, &format!("blocking {blocking}"));
            }
            let dates = Dates {
                floor: 0,
                unsynchronised: false,
            };
            let site = Exceptions::of(&[DeclaredException {
                named: Named::Site("matrix.test".to_owned()),
                allows: Allowance::ClassicalKeyAgreement,
            }]);
            for (own, exceptions, group) in [
                (true, Exceptions::none(), HIGHEST),
                (false, Exceptions::none(), MIDDLE),
                (false, site, MIDDLE),
            ] {
                let (certificate, key) =
                    NtsServer::self_certified("matrix.test").expect("credentials");
                let clock = NtsServer::presenting_excepting(
                    certificate.as_bytes(),
                    key.expose_secret().as_bytes(),
                    &exceptions,
                )
                .expect("a server");
                let accept: Accept = Box::new(move |stream| {
                    clock
                        .accept(stream)
                        .map(|stream| agreed(stream, false))
                        .map_err(|error| said(&error))
                });
                met(accept, |stream| {
                    let client =
                        NtsClient::trusting_only(certificate.as_bytes()).expect("a client");
                    let made = if own {
                        client.connect_own("matrix.test", stream, dates)
                    } else {
                        client.connect("matrix.test", stream, dates)
                    };
                    made.map(|(stream, _)| agreed(stream, true))
                        .map_err(|error| said(&error))
                })
                .agreed_at_once(group, &format!("own {own}, {exceptions:?}"));
            }
        }

        /// Requirement: a machine's receiver of pushed versions, which speaks the
        /// highest level alone, agrees it at once with the administrator's client;
        /// it takes no client of the world's servers -- but by whom it trusts,
        /// never by its exchange: that client is asked again for the highest
        /// level, agrees it, and then finds the receiver's certificate untrusted.
        /// Technique: the administrator's client, and the client of the world's
        /// servers trusting another certificate, against [`Receiver`]. Oracle: the
        /// group agreed and the `ClientHello`s sent; the second client's refusal is
        /// its check of the certificate, which TLS 1.3 makes only once a key is
        /// agreed (RFC 9846 section 4.5.1).
        #[test]
        fn a_receiver_meets_its_client_at_once_and_refuses_a_world_s_client_by_trust_alone() {
            let (receiving, _, _) = receiver();
            let pin = receiving.pin().clone();
            let accept: Accept = Box::new(move |stream| {
                receiving
                    .accept(stream)
                    .map(|(stream, _)| agreed(stream, false))
                    .map_err(|error| said(&error))
            });
            met(accept, |stream| {
                Pinned::new(&pin, &credential(1, "update:gw"))
                    .and_then(|client| client.connect("gw", stream))
                    .map(|stream| agreed(stream, true))
                    .map_err(|error| said(&error))
            })
            .agreed_at_once(HIGHEST, "the administrator's client");
            let (key, _) = Identity::generated().expect("a key");
            let receiving = Receiver::new(&pinned("gw", &key), &key, Vec::new(), Vec::new())
                .expect("a receiver");
            let (other, _) = NtsServer::self_certified("gw").expect("another certificate");
            let accept: Accept = Box::new(move |stream| {
                receiving
                    .accept(stream)
                    .map(|(stream, _)| agreed(stream, false))
                    .map_err(|error| said(&error))
            });
            let world = met(accept, |stream| {
                Client::trusting_authority_presenting(
                    other.as_bytes(),
                    &certified("client.test"),
                    &Exceptions::none(),
                )
                .and_then(|client| client.connect("gw", stream))
                .map(|stream| agreed(stream, true))
                .map_err(|error| said(&error))
            });
            let why = world.asked.as_ref().expect_err("refused");
            assert!(why.contains("certificate verify failed"), "{why}");
            assert!(world.served.is_err(), "{world:?}");
            assert_eq!(world.hellos, 2, "asked again for the highest level");
        }
    }
}
