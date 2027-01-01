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
//! requires `ntske/1`. DNS over TLS has its server ([`ResolverServer`], RFC 7858) and client
//! ([`ResolverClient`]). And the machine's own OpenSSL configuration ([`system`]), which holds
//! every other program that speaks TLS through OpenSSL to the same version, suites and groups.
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
pub mod forwarding;
#[cfg(feature = "harness")]
pub mod harness;
mod mutual;
pub mod nonblocking;
mod nts;
mod pinning;
mod resolver;
pub mod revocation;
mod server;
mod stream;
pub mod system;
pub mod trust;
mod uninterrupted;

use std::collections::BTreeMap;
use std::fmt;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::Arc;

use atomos_error::said;
use atomos_openssl::ssl::{
    SslConnector, SslConnectorBuilder, SslContextBuilder, SslMethod, SslVerifyMode, SslVersion,
    Unshared,
};
use atomos_openssl::x509::X509;
use atomos_openssl::x509::store::{X509Store, X509StoreBuilder};

use crate::approved::Need;
use crate::policy::{self, Allowance, Named, Peer, TlsProfile, TlsVersion};
use revocation::{Authority, Checked, Slot};

pub use certified::Certified;
pub use device::{Device, Fingerprint, Presented, Unfingerprinted};
pub use exceptions::{EXCEPTIONS, Exceptions, Unread};
pub use mutual::{Identity, Pin, Pinned, Receiver};
pub use nts::{Dates, Ends, NTS_PROTOCOL, NtsClient, NtsServer, Untimely, Validity, Window};
pub use resolver::{DOT_PROTOCOL, ResolverClient, ResolverServer};
pub use server::Server;
pub use stream::Stream;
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

atomos_error::error! {
    /// Why there is no client, or no connection.
    #[derive(Debug)]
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
        /// A [`ResolverClient`] refused for a certificate's dates (decision 0392, REQ-TIME-288).
        #[error("TLS with {host}: {why}")]
        OutOfTime {
            /// The host asked for.
            host: String,
            /// Why, as the certificate's verdict says it.
            why: String,
            /// The certificate refused, its dates and the moment judged at.
            certificate: Untimely,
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
            #[source]
            source: std::io::Error,
        },
        /// A [`Server`]'s handshake did not come to a connection.
        #[error("TLS with a client: {why}")]
        Unaccepted {
            /// Why, as OpenSSL said it.
            why: String,
        },
        /// The peer's certificate, or one of its chain, is revoked, as the
        /// machine's revocation list or the project's register says
        /// (decision 0415): the handshake ended with TLS's
        /// `certificate_revoked` alert.
        #[error(
            "TLS with {peer}: the certificate of {subject} is revoked, as {} said, as of {} \
             (milliseconds since 1970)",
            authority.said(),
            as_of.0
        )]
        Revoked {
            /// The host asked for, or "a client".
            peer: String,
            /// The peer's certificate, by its subject's name, or the key it
            /// was taken by.
            subject: String,
            /// Who said it is revoked.
            authority: revocation::Source,
            /// The moment of what said so.
            as_of: revocation::Moment,
        },
        /// The peer's chain was found valid by OpenSSL but could not be
        /// described to the revocation check: refused, as nothing unjudged
        /// passes.
        #[error("TLS with {peer}: its chain could not be asked of the revocation list: {why}")]
        Unjudged {
            /// The host asked for, or "a client".
            peer: String,
            /// What OpenSSL said.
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
    /// What every chain it verifies is asked of (decision 0415), or why
    /// nothing is.
    checked: Checked,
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
    /// its exception allows; every chain it verifies asked as `checked`
    /// says ([`revocation`]).
    ///
    /// # Errors
    ///
    /// [`Error::Untrusted`] where the machine has no store, or it yields no
    /// root; [`Error::Unexcepted`] where its declared exceptions cannot be
    /// read; [`Error::Unmade`] where OpenSSL would not make the client.
    pub fn machine(checked: Checked) -> Result<Self, Error> {
        Self::machine_excepting(&Exceptions::machine()?, checked)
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
    pub fn machine_for(need: Need, checked: Checked) -> Result<Self, Error> {
        Self::machine_excepting(&Exceptions::machine()?.approving(need), checked).map(|client| {
            Self {
                building: need == Need::Build,
                ..client
            }
        })
    }

    /// [`Client::machine`], asking each server `exceptions` names as its
    /// declared exception allows, and no other.
    ///
    /// # Errors
    ///
    /// As [`Client::machine`], but for the machine's exceptions, which it
    /// does not read.
    pub fn machine_excepting(exceptions: &Exceptions, checked: Checked) -> Result<Self, Error> {
        Self::trusting(trust::machine, exceptions, checked)
    }

    /// [`Client::machine_excepting`], with the machine's store as `machine`
    /// finds it.
    fn trusting(
        machine: impl Fn() -> Result<trust::Store, trust::Error>,
        exceptions: &Exceptions,
        checked: Checked,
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
            checked,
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
    /// Whose authority `pem` is, `authority`, decides what a chain to it is
    /// asked of ([`Authority`]).
    ///
    /// # Errors
    ///
    /// [`Error::Rootless`] where `pem` holds no certificate, and
    /// [`Error::Unmade`] where OpenSSL cannot read it, or would not make the
    /// client.
    pub fn trusting_only(
        pem: &[u8],
        authority: Authority,
        checked: Checked,
    ) -> Result<Self, Error> {
        Self::trusting_roots(
            pem,
            None,
            Peer::Own,
            &Exceptions::none(),
            checked.for_authority(authority),
        )
    }

    /// [`Client::trusting_only`], presenting `certified` to every server
    /// that asks for a certificate: for such a server that admits a client
    /// by a certificate its authority issued -- the telemetry receiver, and
    /// a test's world.
    ///
    /// # Errors
    ///
    /// As [`Client::trusting_only`].
    pub fn trusting_only_presenting(
        pem: &[u8],
        certified: &Certified,
        authority: Authority,
        checked: Checked,
    ) -> Result<Self, Error> {
        Self::trusting_roots(
            pem,
            Some(certified),
            Peer::Own,
            &Exceptions::none(),
            checked.for_authority(authority),
        )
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
        authority: Authority,
        checked: Checked,
    ) -> Result<Self, Error> {
        Self::trusting_roots(
            pem,
            Some(certified),
            Peer::Foreign(None),
            exceptions,
            checked.for_authority(authority),
        )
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
        checked: Checked,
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
            checked,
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

    /// A connection's configuration by `connector`: the protocols it
    /// offers, and, where it checks, the revocation check in its
    /// verification callback, which leaves what it found in the slot.
    fn configured(
        &self,
        connector: &SslConnector,
    ) -> Result<(atomos_openssl::ssl::ConnectConfiguration, Slot), atomos_openssl::error::ErrorStack>
    {
        let mut configured = connector.configure()?;
        if let Some(list) = &self.offered {
            configured.set_alpn_protos(list)?;
        }
        let slot = Slot::default();
        if let Some(source) = self.checked.source() {
            let (source, found) = (Arc::clone(source), Arc::clone(&slot));
            configured.set_verify_callback(SslVerifyMode::PEER, move |verified, context| {
                revocation::verified(&*source, verified, context, &found)
            });
        }
        Ok((configured, slot))
    }

    /// A handshake for `host` over `stream`: the connection, or why there
    /// is none. How long each step may take is the stream's to say. The
    /// server's chain, once OpenSSL found it valid, is asked of the
    /// revocation list and the project's register ([`revocation`]):
    /// [`Error::Revoked`] where a certificate of it is revoked, and the
    /// verdict otherwise on the stream ([`Stream::revocation`]).
    ///
    /// # Errors
    ///
    /// [`Error::Unmade`] where OpenSSL would not configure the connection,
    /// [`Error::Transport`] where the stream failed inside the handshake,
    /// [`Error::Unoffered`] where the server offered nothing the profile
    /// agrees, [`Error::Unmet`] where the handshake was refused otherwise.
    pub fn connect<S: Read + Write>(&self, host: &str, stream: S) -> Result<Stream<S>, Error> {
        let (connector, asked) = asked_by(&self.excepted, &self.connector, host);
        let (configured, slot) = self.configured(connector).map_err(unmade)?;
        configured
            .connect(host, stream)
            .map(|ssl| Stream::judged(ssl, &slot, &self.checked))
            .map_err(|error| {
                revocation::refusal(host, &slot)
                    .unwrap_or_else(|| self.building(refused(host, error, self.asking(asked))))
            })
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

#[cfg(test)]
pub(crate) mod tests;
