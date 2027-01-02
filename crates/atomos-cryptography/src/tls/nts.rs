// SPDX-License-Identifier: Apache-2.0

//! The client of NTS's key exchange (RFC 8915 section 4): TLS 1.3 alone
//! ([`policy::NTS`]), the key agreed as its peer's profile says -- the
//! clock of a machine of the project in the highest post-quantum exchange
//! alone ([`NtsClient::connect_own`]), a server of the world's as its
//! category is ([`crate::approved::PUBLIC_TIME`]): the post-quantum groups
//! first and the classical after them, which no declared exception changes
//! -- the
//! protocol `ntske/1` asked for by ALPN and refused where the server does
//! not agree it, and a server's certificate checked against the machine's
//! trust store and its host name, its dates by the rule of [`Dates`] -- a
//! chain judged while the clock is not set said so, with the window of
//! times it is valid at ([`Validity::Within`], [`Validity::Lapsed`]).
//!
//! Its connection is a [`Stream`], whose [`Stream::exported`] is the
//! exporter NTS's keys come from (RFC 8915 section 5.1).
//!
//! And the server of the key exchange, [`NtsServer`], `atomos-time
//! serve`'s: TLS 1.3 alone, as every server to the outside speaks
//! ([`policy::Peer::Visitor`]) -- the highest post-quantum exchange, then the
//! middle one, the classical groups only where a declared exception for its
//! site allows them -- and `ntske/1` required: a client that offers
//! other protocols by ALPN gets the fatal `no_application_protocol` alert
//! (RFC 7301 section 3.2), and one that offers none, which OpenSSL's server
//! completes the handshake with as RFC 7301 says, is closed at once.

#![expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]

use std::fmt;
use std::io::{Read, Write};
use std::sync::atomic::{self, AtomicBool, AtomicI64};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use atomos_openssl::asn1::{Asn1Time, Asn1TimeRef};
use atomos_openssl::error::ErrorStack;
use atomos_openssl::ex_data::Index;
use atomos_openssl::pkey::PKey;
use atomos_openssl::ssl::{
    Ssl, SslAcceptor, SslConnector, SslConnectorBuilder, SslMethod, SslVerifyMode, SslVersion,
    Unagreed, Unfinished, select_next_proto,
};
use atomos_openssl::x509::{X509, X509StoreContextRef};
use atomos_secret::SecretString;

use super::revocation::{self, Checked, Slot};
use super::{Asked, Error, Exceptions, Offered, Stream, server, spoken, trust, unmade};
use crate::Refused;
use crate::approved::PUBLIC_TIME;
use crate::key::PrivateKey;
use crate::policy::keys::KeyKind;
use crate::policy::{self, Allowance, Peer, TlsVersion};

/// `X509_V_ERR_CERT_NOT_YET_VALID`, OpenSSL's verdict on a certificate
/// whose start is after the moment it is judged at, which the `openssl`
/// crate names no constant for: held to it by the test that takes such a
/// certificate while the clock is not set.
const NOT_YET_VALID: i32 = 9;

/// `X509_V_ERR_CERT_HAS_EXPIRED`, OpenSSL's verdict on a certificate whose
/// end is before the moment it is judged at: held to it by the test that
/// takes a lapsed certificate while the clock is not set.
const HAS_EXPIRED: i32 = 10;

/// The protocol NTS's key exchange is asked for by (RFC 8915 section 4),
/// as ALPN writes it.
pub const NTS_PROTOCOL: &[u8] = b"ntske/1";

/// What the client offers by ALPN: [`NTS_PROTOCOL`] alone, after the byte
/// of its length, as ALPN's list writes each protocol (RFC 7301 section
/// 3.1).
const OFFERED: &[u8] = b"\x07ntske/1";

/// The one version the key exchange speaks: the policy's, TLS 1.3, as RFC
/// 8915 section 3 requires, whatever a declared exception allows.
const VERSION: SslVersion = match policy::NTS.version {
    TlsVersion::Tls12 => SslVersion::TLS1_2,
    TlsVersion::Tls13 => SslVersion::TLS1_3,
};

/// The time a server's certificate is judged at, and how, for a clock that
/// may not be set yet (Q-244, decision 0207): the chain is verified at the
/// later of the machine's clock and its `floor`, the latest time the
/// machine vouches for -- the image's date, or the last time its clock was
/// kept synchronised where that is later -- before which no clock of it
/// can be right. While the clock is `unsynchronised`, two verdicts of the
/// date are not final:
///
/// - a certificate not valid yet is taken -- a clock far behind at boot
///   finds every certificate so, and would never be set;
/// - a certificate that ended *after the floor* is taken as
///   [`Validity::Lapsed`] -- a clock far ahead, a battery-backed clock that
///   failed forward or one set years ahead by hand, finds every certificate
///   ended, and would never be set either (the owner's rule of 2026-12-22).
///   The caller counts a server so admitted only where a second,
///   independent operator agrees with it.
///
/// Whatever the verdict, a chain judged while the clock is not set was
/// judged at a moment that may not be the time: a certificate valid at
/// the floor may have ended since. So every such chain carries its
/// [`Window`], the times all of its certificates are valid at, and the
/// caller counts its server only for a time it gives inside it -- a time
/// past a certificate's end is one no key of it may vouch for (the
/// coordinator's narrowing of 2026-12-22) -- and asks it again once the
/// clock is set.
///
/// A certificate that ended before the floor is refused whatever the
/// clock says: no clock of the machine's was ever at a time it was valid
/// that it may still go back to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dates {
    /// The floor: the latest time the machine vouches for, in seconds since
    /// 1970 -- the image's date, or the last time its clock was kept
    /// synchronised where that is later -- the earliest time it can be.
    pub floor: i64,
    /// Whether the machine's clock is not set yet.
    pub unsynchronised: bool,
}

impl Dates {
    /// The moment a chain is verified at: the later of `now` and the floor.
    fn moment(self, now: i64) -> i64 {
        now.max(self.floor)
    }

    /// Whether OpenSSL's verdict on the certificate `context` stands at,
    /// by these dates, while the clock is not set -- the one time this is
    /// asked: a verdict that passed stands, and so does one of a
    /// certificate not valid yet, and one of a certificate that ended after
    /// the floor, which `judged` keeps as lapsed; nothing else does.
    /// Every certificate's dates are kept in `judged` on the way, whatever
    /// the verdict: the chain's window.
    fn stands(self, verified: bool, context: &X509StoreContextRef, judged: &Judged) -> bool {
        judged.dated(context);
        if verified {
            return true;
        }
        match context.error().as_raw() {
            NOT_YET_VALID => true,
            HAS_EXPIRED => {
                let taken = self.ended_since_the_floor(context).is_some();
                if taken {
                    judged.lapsed.store(true, atomic::Ordering::SeqCst);
                }
                taken
            }
            _ => false,
        }
    }

    /// When the certificate `context` is at -- OpenSSL names the one its
    /// verdict is on with the verdict -- ended, in seconds since 1970,
    /// where that is no earlier than the floor.
    fn ended_since_the_floor(self, context: &X509StoreContextRef) -> Option<i64> {
        context
            .current_cert()
            .and_then(|certificate| unix_seconds(certificate.not_after()))
            .filter(|&ended| ended >= self.floor)
    }
}

/// `time` in seconds since 1970.
fn unix_seconds(time: &Asn1TimeRef) -> Option<i64> {
    let since = Asn1Time::from_unix(0).ok()?.diff(time).ok()?;
    Some(i64::from(since.days) * 86_400 + i64::from(since.secs))
}

/// The times a chain is valid at, in seconds since 1970: from the latest
/// start of its certificates to the earliest end -- the times at which
/// every one of them is valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Window {
    /// The latest `notBefore` of the chain.
    pub begins: i64,
    /// The earliest `notAfter` of the chain.
    pub ends: i64,
}

impl Window {
    /// Whether `time`, in seconds since 1970, lies inside it: at its start
    /// or after, and before its end.
    #[must_use]
    pub fn holds(self, time: f64) -> bool {
        #[expect(
            clippy::cast_precision_loss,
            reason = "seconds since 1970 are exact in a double for 285 million years"
        )]
        let (begins, ends) = (self.begins as f64, self.ends as f64);
        begins <= time && time < ends
    }
}

/// How a server's certificate was taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Validity {
    /// Valid by a clock that is set.
    Current,
    /// Judged while the clock is not set ([`Dates`]) and valid at the
    /// moment it was judged at, or valid but for a start the unset clock is
    /// behind: the caller counts its server only for a time it gives
    /// inside `window`, as the moment it was judged at may not be the time
    /// -- a certificate valid at the floor may have ended since --
    /// and asks it again once the clock is set (decision 0207).
    Within {
        /// The times the chain is valid at.
        window: Window,
    },
    /// Judged while the clock is not set, ended at the moment it was
    /// judged at, after the floor, and taken for it ([`Dates`]):
    /// the caller counts its server only for a time it gives inside
    /// `window`, which ends before that moment, only where a second,
    /// independent operator agrees, and asks it again once the clock is
    /// set (decision 0207).
    Lapsed {
        /// The times the chain is valid at.
        window: Window,
    },
}

impl Validity {
    /// The window its server is counted inside, for a chain judged while
    /// the clock is not set.
    #[must_use]
    pub const fn window(self) -> Option<Window> {
        match self {
            Self::Current => None,
            Self::Within { window } | Self::Lapsed { window } => Some(window),
        }
    }
}

/// When the chain a server presented ends, as a handshake that verified it
/// read it: its own certificate's end and the end of the certificate that
/// issued it -- on a router's front for DNS over TLS, its issuing
/// intermediate `ca_issuing_<machine>`, which ends ninety days after the
/// router's last image (decision 0392). What the time service's daily look
/// at the project's resolvers says ahead of the day (REQ-TIME-287).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ends {
    /// The server's own certificate's `notAfter`, in seconds since 1970.
    pub own: i64,
    /// The `notAfter` of the certificate that issued it, in seconds since
    /// 1970: the server's own where the chain is that one certificate
    /// alone, its own root.
    pub issuer: i64,
}

impl Ends {
    /// The earlier of the two: from then on the chain is refused.
    #[must_use]
    pub const fn earliest(self) -> i64 {
        if self.own < self.issuer {
            self.own
        } else {
            self.issuer
        }
    }
}

/// A certificate of a server's chain refused for its dates -- ended, or
/// not valid yet, at the moment it was judged at -- with those dates: what
/// a client of the project's resolvers tells apart from every other
/// refusal ([`super::Error::OutOfTime`], REQ-TIME-288).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Untimely {
    /// How far up the chain it stands: 0 the server's own certificate, 1
    /// the one that issued it, and so on.
    pub depth: u32,
    /// Whether it ended (`X509_V_ERR_CERT_HAS_EXPIRED`); else it is not
    /// valid yet (`X509_V_ERR_CERT_NOT_YET_VALID`).
    pub ended: bool,
    /// Its `notBefore`, in seconds since 1970.
    pub begins: i64,
    /// Its `notAfter`, in seconds since 1970.
    pub ends: i64,
    /// The moment it was judged at, in seconds since 1970: the later of
    /// the machine's clock and its floor ([`Dates`]).
    pub judged: i64,
}

/// What the verdicts on a chain kept: while the clock is not set, the
/// chain's latest start and earliest end, and whether one of its
/// certificates was taken as lapsed; by any clock, the ends of the
/// server's certificate and its issuer's ([`Ends`]) and the certificate a
/// verdict refused for its dates ([`Untimely`]).
#[derive(Debug)]
struct Judged {
    /// The latest `notBefore` seen.
    begins: AtomicI64,
    /// The earliest `notAfter` seen.
    ends: AtomicI64,
    /// Whether a certificate was taken as lapsed.
    lapsed: AtomicBool,
    /// The `notAfter` of the certificate at depth 0, the server's own;
    /// the latest there is until one is seen.
    own: AtomicI64,
    /// The `notAfter` of the certificate at depth 1, its issuer's; the
    /// latest there is until one is seen.
    issuer: AtomicI64,
    /// The certificate a verdict refused for its dates, where one did.
    untimely: Mutex<Option<Untimely>>,
}

impl Judged {
    /// Nothing seen yet.
    const fn new() -> Self {
        Self {
            begins: AtomicI64::new(i64::MIN),
            ends: AtomicI64::new(i64::MAX),
            lapsed: AtomicBool::new(false),
            own: AtomicI64::new(i64::MAX),
            issuer: AtomicI64::new(i64::MAX),
            untimely: Mutex::new(None),
        }
    }

    /// The end of the certificate `context` is at, kept by its depth where
    /// that is the server's own or its issuer's. OpenSSL hands the callback
    /// every certificate of a chain it verifies, the root's first and the
    /// server's own last, each at its depth -- so that each depth holds the
    /// certificate verified there. A date that cannot be read keeps
    /// nothing.
    fn ended(&self, context: &X509StoreContextRef) {
        let Some(ends) = context
            .current_cert()
            .and_then(|certificate| unix_seconds(certificate.not_after()))
        else {
            return;
        };
        match context.error_depth() {
            0 => self.own.store(ends, atomic::Ordering::SeqCst),
            1 => self.issuer.store(ends, atomic::Ordering::SeqCst),
            _ => {}
        }
    }

    /// The certificate `context` is at kept as refused for its dates,
    /// judged at `moment`, where OpenSSL's verdict on it is one of its
    /// dates -- ended, or not valid yet -- and both its dates can be read;
    /// nothing kept for any other verdict.
    fn refused(&self, context: &X509StoreContextRef, moment: i64) {
        let ended = match context.error().as_raw() {
            HAS_EXPIRED => true,
            NOT_YET_VALID => false,
            _ => return,
        };
        let certificate = context.current_cert();
        let begins = certificate.and_then(|certificate| unix_seconds(certificate.not_before()));
        let ends = certificate.and_then(|certificate| unix_seconds(certificate.not_after()));
        let (Some(begins), Some(ends)) = (begins, ends) else {
            return;
        };
        *self.untimely.lock().unwrap_or_else(PoisonError::into_inner) = Some(Untimely {
            depth: context.error_depth(),
            ended,
            begins,
            ends,
            judged: moment,
        });
    }

    /// The ends of the chain, as [`Judged::ended`] kept them: the issuer's
    /// the server's own where none was seen above it.
    fn chain_ends(&self) -> Ends {
        let own = self.own.load(atomic::Ordering::SeqCst);
        let issuer = self.issuer.load(atomic::Ordering::SeqCst);
        Ends {
            own,
            issuer: if issuer == i64::MAX { own } else { issuer },
        }
    }

    /// The certificate refused for its dates, where one was.
    fn untimely(&self) -> Option<Untimely> {
        *self.untimely.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The dates of the certificate `context` is at, kept. A date that
    /// cannot be read narrows nothing: the window's start and end begin as
    /// the earliest and latest there are, which neither changes.
    fn dated(&self, context: &X509StoreContextRef) {
        let certificate = context.current_cert();
        let begins = certificate.and_then(|certificate| unix_seconds(certificate.not_before()));
        let ends = certificate.and_then(|certificate| unix_seconds(certificate.not_after()));
        self.begins
            .fetch_max(begins.unwrap_or(i64::MIN), atomic::Ordering::SeqCst);
        self.ends
            .fetch_min(ends.unwrap_or(i64::MAX), atomic::Ordering::SeqCst);
    }

    /// The chain's validity, by what was kept.
    fn validity(&self) -> Validity {
        let window = Window {
            begins: self.begins.load(atomic::Ordering::SeqCst),
            ends: self.ends.load(atomic::Ordering::SeqCst),
        };
        if self.lapsed.load(atomic::Ordering::SeqCst) {
            Validity::Lapsed { window }
        } else {
            Validity::Within { window }
        }
    }
}

/// A client of NTS's key exchange.
pub struct NtsClient {
    /// The connection a server of the world's is asked by: at its
    /// category's minimum ([`PUBLIC_TIME`]).
    foreign: SslConnector,
    /// The connection the clock of a machine of the project is asked by.
    own: SslConnector,
    /// What every chain it verifies is asked of (decision 0415), or why
    /// nothing is.
    checked: Checked,
}

/// How a server of the world's is asked: at the minimum of its category
/// ([`PUBLIC_TIME`]), in which no server atomos recommends agrees the
/// strict level yet.
const FOREIGN: Peer = Peer::Foreign(Some(PUBLIC_TIME.minimum));

/// What `allowed` lets in under NTS's key exchange, which is TLS 1.3's
/// alone whatever is excepted (RFC 8915 section 3): TLS 1.2's allowance
/// asks in the classical groups under TLS 1.3, as the classical one does.
const fn in_tls13(allowed: Option<Allowance>) -> Option<Allowance> {
    match allowed {
        Some(Allowance::Tls12 | Allowance::ClassicalKeyAgreement) => {
            Some(Allowance::ClassicalKeyAgreement)
        }
        None => None,
    }
}

/// `error`, where it is a refusal of TLS 1.2 or older: NTS's key exchange
/// is TLS 1.3's alone (RFC 8915 section 3), so no declared exception lets
/// such a peer in, and the refusal says so rather than name one.
fn tls13_alone(error: Error) -> Error {
    match error {
        Error::Unoffered {
            named,
            offered: Offered::OlderVersion,
        } => Error::Unspoken { named },
        error => error,
    }
}

impl fmt::Debug for NtsClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("NtsClient").finish_non_exhaustive()
    }
}

impl NtsClient {
    /// A client trusting the machine's store as [`trust`] finds it --
    /// `SSL_CERT_FILE` and `SSL_CERT_DIR` where they are set, as a test
    /// image's world names its own authority, the distribution's otherwise
    /// -- asking every server of the world's at its category's minimum
    /// ([`PUBLIC_TIME`]): the classical groups after the post-quantum ones,
    /// under TLS 1.3 still. No declared exception changes it. Every chain
    /// it verifies is asked as `checked` says ([`revocation`]).
    ///
    /// # Errors
    ///
    /// [`Error::Untrusted`] where the machine has no store or it yields no
    /// root; [`Error::Unmade`] where OpenSSL would not make the client.
    pub fn machine(checked: Checked) -> Result<Self, Error> {
        Self::trusting(trust::machine, checked)
    }

    /// [`NtsClient::machine`], with the machine's store as `machine` finds
    /// it.
    fn trusting(
        machine: impl Fn() -> Result<trust::Store, trust::Error>,
        checked: Checked,
    ) -> Result<Self, Error> {
        let made = |peer: Peer| super::machine_connector(builder(peer)?, &machine);
        Ok(Self {
            foreign: made(FOREIGN)?,
            own: made(Peer::Own)?,
            checked,
        })
    }

    /// A client that trusts the roots `pem` holds, and only them: for a
    /// world a test stands up itself; every chain it verifies asked as
    /// `checked` says, for the authority `pem` is, `authority`.
    ///
    /// # Errors
    ///
    /// [`Error::Rootless`] where `pem` holds no certificate, and
    /// [`Error::Unmade`] where OpenSSL cannot read it, or would not make
    /// the client.
    pub fn trusting_only(
        pem: &[u8],
        authority: super::revocation::Authority,
        checked: Checked,
    ) -> Result<Self, Error> {
        let checked = checked.for_authority(authority);
        let made = |peer: Peer| -> Result<SslConnector, Error> {
            let mut builder = builder(peer)?;
            builder
                .set_verify_cert_store(super::roots(pem)?)
                .map_err(unmade)?;
            Ok(builder.build())
        };
        Ok(Self {
            foreign: made(FOREIGN)?,
            own: made(Peer::Own)?,
            checked,
        })
    }

    /// The key exchange's handshake for `host` over `stream`, the server's
    /// certificate judged by `dates`: the connection, once the server has
    /// agreed [`NTS_PROTOCOL`], and how its certificate was taken -- or why
    /// there is none. How long each step may take is the stream's to say.
    ///
    /// # Errors
    ///
    /// [`Error::Unmade`] where OpenSSL would not configure the connection,
    /// [`Error::Unmet`] where the handshake failed, and
    /// [`Error::Unagreed`] where it completed without the protocol.
    pub fn connect<S: Read + Write>(
        &self,
        host: &str,
        stream: S,
        dates: Dates,
    ) -> Result<(Stream<S>, Validity), Error> {
        self.connect_at(host, stream, dates, now())
    }

    /// [`NtsClient::connect`], the machine's clock reading `now`.
    fn connect_at<S: Read + Write>(
        &self,
        host: &str,
        stream: S,
        dates: Dates,
        now: i64,
    ) -> Result<(Stream<S>, Validity), Error> {
        self.handshake(
            (
                &self.foreign,
                Asked::Excepting(in_tls13(Some(PUBLIC_TIME.minimum))),
            ),
            host,
            stream,
            dates,
            now,
        )
    }

    /// [`NtsClient::connect`], for the clock of a machine of the project
    /// -- the one that runs a network this machine is on (Q-243) -- which
    /// agrees the highest post-quantum exchange alone, as every connection
    /// between atomos machines does.
    ///
    /// # Errors
    ///
    /// As [`NtsClient::connect`].
    pub fn connect_own<S: Read + Write>(
        &self,
        host: &str,
        stream: S,
        dates: Dates,
    ) -> Result<(Stream<S>, Validity), Error> {
        self.handshake(
            (&self.own, Asked::Fixed(super::BETWEEN_MACHINES)),
            host,
            stream,
            dates,
            now(),
        )
    }

    /// The handshake by `connector`, the machine's clock reading `now`.
    fn handshake<S: Read + Write>(
        &self,
        (connector, asked): (&SslConnector, Asked),
        host: &str,
        stream: S,
        dates: Dates,
        now: i64,
    ) -> Result<(Stream<S>, Validity), Error> {
        let (stream, validity, _) = dated(
            connector,
            (host, stream),
            (dates, now),
            Some(&self.checked),
            |error, _| tls13_alone(super::refused(host, error, asked)),
        )?;
        // OpenSSL's client refuses a protocol it did not offer, so what
        // is left is a server that agreed none.
        if stream.protocol() != Some(NTS_PROTOCOL) {
            return Err(Error::Unagreed {
                host: host.to_owned(),
            });
        }
        Ok((stream, validity))
    }
}

/// The handshake of a client `connector` makes for `host` over `stream`,
/// the server's chain judged by `dates`, the machine's clock reading `now`
/// -- the rule of [`Dates`], an [`NtsClient`]'s and a
/// [`super::ResolverClient`]'s alike -- and asked of the revocation source
/// `checked` says, where it says one: the connection, how its chain was
/// taken and when it ends ([`Ends`]), or the revocation's refusal, or the
/// error `refused` makes of OpenSSL's word on why there is none and of the
/// certificate refused for its dates, where one was ([`Untimely`]).
///
/// # Errors
///
/// [`Error::Unmade`] where OpenSSL would not configure the connection, and
/// what `refused` makes of a handshake that failed.
pub(super) fn dated<S: Read + Write>(
    connector: &SslConnector,
    (host, stream): (&str, S),
    (dates, now): (Dates, i64),
    checked: Option<&Checked>,
    refused: impl FnOnce(Unfinished<S>, Option<Untimely>) -> Error,
) -> Result<(Stream<S>, Validity, Ends), Error> {
    let mut configured = connector.configure().map_err(unmade)?;
    let moment = dates.moment(now);
    configured.param_mut().set_time(moment);
    let judged = Arc::new(Judged::new());
    let slot = Slot::default();
    let source = checked.and_then(Checked::source).cloned();
    // Every verdict OpenSSL reaches is handed here, one a certificate of
    // the chain at least: its end kept by its depth, judged by the dates'
    // rule while the clock is not set -- by OpenSSL's verdict alone once
    // it is -- and a refusal of its dates kept with them; and the chain
    // found valid asked of the revocation source, where it checks, whether
    // the clock is set or not (decision 0415 item 5).
    let (told, found) = (Arc::clone(&judged), Arc::clone(&slot));
    configured.set_verify_callback(SslVerifyMode::PEER, move |verified, context| {
        told.ended(context);
        let stands = if dates.unsynchronised {
            dates.stands(verified, context, &told)
        } else {
            verified
        };
        if !stands {
            told.refused(context, moment);
        }
        match &source {
            Some(source) => revocation::verified(&**source, stands, context, &found),
            None => stands,
        }
    });
    let stream = configured
        .connect(host, stream)
        .map(|ssl| match checked {
            Some(checked) => Stream::judged(ssl, &slot, checked),
            None => Stream::unjudged(ssl),
        })
        .map_err(|error| {
            revocation::refusal(host, &slot).unwrap_or_else(|| refused(error, judged.untimely()))
        })?;
    let validity = if dates.unsynchronised {
        judged.validity()
    } else {
        Validity::Current
    };
    Ok((stream, validity, judged.chain_ends()))
}

/// A server of NTS's key exchange, showing one certificate and its chain.
pub struct NtsServer {
    acceptor: SslAcceptor,
    /// Where each handshake's session notes the site its visitor asked
    /// for, which a refusal names ([`Greeted`]).
    greeted: Index<Ssl, Greeted>,
}

/// The site a visitor of an [`NtsServer`] asked for, as the server read its
/// hello, and what the declared exception for that site allows, where one
/// does: the server agrees with the visitor as that allows, and a refusal
/// names that site.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Greeted {
    /// The name of the certificate's the visitor asked for (TLS's
    /// `server_name`, RFC 6066 section 3) -- else, where it asked for none
    /// of them, the certificate's first.
    site: Option<String>,
    /// What that site's declared exception allows under TLS 1.3.
    served: Option<Allowance>,
}

impl Greeted {
    /// The site of `sites` -- the certificate's names, in lower case -- a
    /// visitor asking for `asked` is a visitor of, and what `exceptions`
    /// allow it there.
    fn of(sites: &[String], exceptions: &Exceptions, asked: Option<&str>) -> Self {
        let site = asked
            .map(str::to_ascii_lowercase)
            .filter(|asked| sites.contains(asked))
            .or_else(|| sites.first().cloned());
        let served = in_tls13(site.as_deref().and_then(|site| exceptions.served(site)));
        Self { site, served }
    }
}

/// The slot each session of an [`NtsServer`] notes its [`Greeted`] in,
/// made once for the program.
static GREETED: OnceLock<Index<Ssl, Greeted>> = OnceLock::new();

/// The slot each session notes its [`Greeted`] in.
fn greeted_index() -> Result<Index<Ssl, Greeted>, ErrorStack> {
    if let Some(index) = GREETED.get() {
        return Ok(*index);
    }
    let made = Ssl::new_ex_index::<Greeted>()?;
    Ok(*GREETED.get_or_init(|| made))
}

impl fmt::Debug for NtsServer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("NtsServer").finish_non_exhaustive()
    }
}

impl NtsServer {
    /// A server showing `certificate` -- PEM, its own first and the chain
    /// above it after, as `nts.pem` holds it -- under `key`, PEM.
    ///
    /// # Errors
    ///
    /// [`Error::Unmade`] where OpenSSL reads no certificate or key, the key
    /// is not the certificate's, or a DNS name of the certificate holds a
    /// NUL or a byte past 0x7F, which no `dNSName` does (RFC 5280,
    /// 4.2.1.6).
    pub fn presenting(certificate: &[u8], key: &[u8]) -> Result<Self, Error> {
        Self::presenting_excepting(certificate, key, &Exceptions::default())
    }

    /// [`NtsServer::presenting`], serving each visitor as the declared
    /// exception among `exceptions` for the site it asks for -- the name of
    /// the certificate's its hello names, else the certificate's first --
    /// allows, where one names that site: the classical groups after the
    /// post-quantum ones, for the devices of a network whose NTS client has
    /// none, under TLS 1.3 still, as RFC 8915 section 3 requires. A visitor
    /// of another site of the same certificate is served as its own site's
    /// exception allows, or strictly.
    ///
    /// # Errors
    ///
    /// As [`NtsServer::presenting`].
    pub fn presenting_excepting(
        certificate: &[u8],
        key: &[u8],
        exceptions: &Exceptions,
    ) -> Result<Self, Error> {
        let made = (|| {
            let own = X509::from_pem(certificate)?;
            let key = PKey::private_key_from_pem(key)?;
            let mut acceptor = server::acceptor(&own, &key, Peer::Visitor(None))?;
            acceptor.set_min_proto_version(Some(VERSION))?;
            for above in X509::stack_from_pem(certificate)?.into_iter().skip(1) {
                acceptor.add_extra_chain_cert(above)?;
            }
            acceptor.set_alpn_select_callback(|_, offered| {
                agreed(offered).ok_or(Unagreed::ALERT_FATAL)
            });
            let greeted = greeted_index()?;
            let sites = server::sites_of(&own)?;
            let exceptions = exceptions.clone();
            acceptor.set_client_hello_callback(move |ssl| {
                let chosen = Greeted::of(&sites, &exceptions, ssl.client_hello_server_name());
                let served = chosen.served;
                // Noted first, so that a refusal names the site whatever
                // fails after.
                ssl.set_ex_data(greeted, chosen)?;
                served.map_or(Ok(()), |allows| {
                    ssl.set_groups_list(Peer::Visitor(Some(allows)).tls().groups)
                })
            });
            Ok(Self {
                acceptor: acceptor.build(),
                greeted,
            })
        })();
        made.map_err(unmade)
    }

    /// A certificate for `name` its own key signs, valid for a day, and the
    /// key, both PEM: the credentials a test hands a server it stands up
    /// itself, whose client is told to trust the certificate alone. The
    /// key is P-384, as [`super::Server`]'s.
    ///
    /// # Errors
    ///
    /// [`Error::Unmade`] where OpenSSL would not make the key or the
    /// certificate, and for a `name` that is no host's name by DNS's one
    /// rule, which no certificate of atomos's names.
    pub fn self_certified(name: &str) -> Result<(String, SecretString), Error> {
        let made = || -> Result<_, Refused> {
            let key = PrivateKey::made(KeyKind::TestServer)?;
            Ok((server::certified(name, &key)?.pem()?, key.pem()?))
        };
        made().map_err(|why| Error::Unmade { why })
    }

    /// The handshake of a client over `stream`: the connection, once
    /// `ntske/1` is agreed, or why there is none. How long each step may
    /// take is the stream's to say.
    ///
    /// # Errors
    ///
    /// [`Error::Unoffered`] where the client offered an older key exchange
    /// alone, [`Error::Unaccepted`] where the handshake failed otherwise --
    /// a client that offered other protocols than `ntske/1` among them --
    /// and
    /// [`Error::Unasked`] where it completed with a client that offered no
    /// protocol, which is then closed.
    pub fn accept<S: Read + Write>(&self, stream: S) -> Result<Stream<S>, Error> {
        let stream = self
            .acceptor
            .accept(stream)
            .map(Stream::unjudged)
            .map_err(|error| {
                let greeted = error
                    .midway()
                    .and_then(|midway| midway.ssl().ex_data(self.greeted).cloned());
                let (site, served) =
                    greeted.map_or((None, None), |greeted| (greeted.site, greeted.served));
                tls13_alone(super::unaccepted(
                    site.as_deref(),
                    error,
                    Asked::Excepting(served),
                ))
            })?;
        if stream.protocol() != Some(NTS_PROTOCOL) {
            stream.close();
            return Err(Error::Unasked);
        }
        Ok(stream)
    }
}

/// [`NTS_PROTOCOL`] among the protocols a client `offered` by ALPN, as its
/// list writes them (RFC 7301 section 3.1), each after the byte of its
/// length (`SSL_select_next_proto`): the entry in the list, or none where
/// it is not there -- nor after an entry the list cuts short.
fn agreed(offered: &[u8]) -> Option<&[u8]> {
    select_next_proto(OFFERED, offered)
}

/// The machine's clock, in seconds since 1970: nought for a clock before
/// it, which no clock of a machine that runs is.
pub(super) fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        })
}

/// OpenSSL's client for the key exchange: as `peer`'s profile says, under
/// [`VERSION`] alone, and [`NTS_PROTOCOL`] offered.
fn builder(peer: Peer) -> Result<SslConnectorBuilder, Error> {
    let made = (|| {
        let mut builder = SslConnector::builder(SslMethod::tls_client())?;
        spoken(&mut builder, peer.tls())?;
        builder.set_min_proto_version(Some(VERSION))?;
        builder.set_alpn_protos(OFFERED)?;
        Ok(builder)
    })();
    made.map_err(unmade)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::Read;
    use std::net::TcpListener;
    use std::sync::mpsc;

    use atomos_openssl::asn1::Asn1Time;
    use atomos_openssl::bn::BigNum;
    use atomos_openssl::ec::EcGroup;
    use atomos_openssl::nid::Nid;
    use atomos_openssl::pkey::{PKey, Private};
    use atomos_openssl::ssl::{
        SslAcceptor, SslConnector, SslConnectorBuilder, SslMethod, SslVerifyMode, SslVersion,
        Unagreed,
    };
    use atomos_openssl::x509::extension::{BasicConstraints, SubjectAlternativeName};
    use atomos_openssl::x509::{X509, X509NameBuilder};
    use atomos_testkit::timeout::Timeout;

    use super::{
        Dates, Ends, FOREIGN, Greeted, NTS_PROTOCOL, NtsClient, NtsServer, OFFERED, Untimely,
        Validity, Window, greeted_index, now,
    };
    use crate::policy::{Allowance, DeclaredException, Named, Peer};
    use crate::tls::server::tests::accepted;
    use crate::tls::tests::connected;
    use crate::tls::{
        Error, Exceptions, Offered, ResolverClient, ResolverServer, Uninterrupted, server, trust,
    };

    /// A day, in seconds.
    pub(in crate::tls) const DAY: i64 = 86_400;

    /// A key of P-256 and a certificate it signs itself for `name`, valid
    /// from `from` to `until`, seconds since 1970: its own root.
    pub(in crate::tls) fn certified(name: &str, from: i64, until: i64) -> (X509, PKey<Private>) {
        let curve = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("P-256");
        let key = PKey::generate_ec(&curve).expect("a key");
        let mut subject = X509NameBuilder::new().expect("a name");
        subject
            .append_entry_by_nid(Nid::COMMONNAME, name)
            .expect("named");
        let subject = subject.build().expect("a name");
        let mut builder = X509::builder().expect("a certificate");
        builder.set_version(2).expect("version 3");
        let serial = BigNum::from_u32(1).expect("a serial");
        builder
            .set_serial_number(serial.to_asn1_integer().expect("a serial").as_ref())
            .expect("its serial");
        builder.set_subject_name(&subject).expect("its subject");
        builder.set_issuer_name(&subject).expect("its issuer");
        builder.set_pubkey(&key).expect("its key");
        builder
            .set_not_before(&Asn1Time::from_unix(from).expect("a time"))
            .expect("its start");
        builder
            .set_not_after(&Asn1Time::from_unix(until).expect("a time"))
            .expect("its end");
        let names = SubjectAlternativeName::new()
            .dns(name)
            .build()
            .expect("its names");
        builder.append_extension(names).expect("named");
        builder
            .append_extension(
                BasicConstraints::new()
                    .critical()
                    .ca()
                    .build()
                    .expect("a root"),
            )
            .expect("a root");
        builder
            .sign(&key, crate::policy::Digest::Sha256.message_digest())
            .expect("signed");
        (builder.build(), key)
    }

    /// A key of P-256 and a certificate for `names`, the first its subject,
    /// valid from `from` to `until`, issued by `authority`: a server's, as
    /// a public authority issues it under its root -- or, where `issuing`,
    /// an intermediate authority's, which issues servers' in turn.
    pub(in crate::tls) fn issued(
        names: &[&str],
        (from, until): (i64, i64),
        authority: (&X509, &PKey<Private>),
        issuing: bool,
    ) -> (X509, PKey<Private>) {
        let (own, key) = certified(names.first().copied().expect("a name"), from, until);
        let mut builder = X509::builder().expect("a certificate");
        builder.set_version(2).expect("version 3");
        let serial = BigNum::from_u32(2).expect("a serial");
        builder
            .set_serial_number(serial.to_asn1_integer().expect("a serial").as_ref())
            .expect("its serial");
        builder
            .set_subject_name(own.subject_name())
            .expect("its subject");
        builder
            .set_issuer_name(authority.0.subject_name())
            .expect("its issuer");
        builder.set_pubkey(&key).expect("its key");
        builder.set_not_before(own.not_before()).expect("its start");
        builder.set_not_after(own.not_after()).expect("its end");
        let mut alternative = SubjectAlternativeName::new();
        for name in names {
            alternative.dns(name);
        }
        let names = alternative.build().expect("its names");
        builder.append_extension(names).expect("named");
        if issuing {
            builder
                .append_extension(
                    BasicConstraints::new()
                        .critical()
                        .ca()
                        .build()
                        .expect("an authority"),
                )
                .expect("an authority");
        }
        builder
            .sign(authority.1, crate::policy::Digest::Sha256.message_digest())
            .expect("signed");
        (builder.build(), key)
    }

    /// How a test's server answers ALPN.
    #[derive(Debug, Clone, Copy)]
    enum Answer {
        /// It agrees `ntske/1`.
        Agreeing,
        /// It agrees `http/1.1`, which no client of the test offered.
        Another,
        /// It says nothing of ALPN.
        Silent,
    }

    /// A server of TLS 1.3 under `certificate`, answering ALPN as `answer`
    /// says, for one connection on a port of its own choosing -- bound to
    /// port 0, which the kernel picks at the bind (§5d rule 37). What it
    /// exports under the label, context and length it is handed comes back
    /// over the channel, or the handshake's refusal.
    fn served(
        certificate: &X509,
        key: &PKey<Private>,
        answer: Answer,
        exporting: (&'static str, Vec<u8>, usize),
    ) -> (u16, mpsc::Receiver<Result<Vec<u8>, String>>) {
        served_with(certificate, None, key, (answer, exporting))
    }

    /// A server as [`served`] makes it, presenting the intermediate
    /// authority `chain` after its certificate where it has one.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn served_with(
        certificate: &X509,
        chain: Option<&X509>,
        key: &PKey<Private>,
        (answer, exporting): (Answer, (&'static str, Vec<u8>, usize)),
    ) -> (u16, mpsc::Receiver<Result<Vec<u8>, String>>) {
        let mut acceptor = SslAcceptor::mozilla_modern_v5(SslMethod::tls_server()).expect("made");
        acceptor
            .set_min_proto_version(Some(SslVersion::TLS1_3))
            .expect("TLS 1.3");
        acceptor
            .set_certificate(certificate)
            .expect("its certificate");
        if let Some(intermediate) = chain {
            acceptor
                .add_extra_chain_cert(intermediate.clone())
                .expect("its chain");
        }
        acceptor.set_private_key(key).expect("its key");
        match answer {
            Answer::Agreeing => acceptor.set_alpn_select_callback(|_, offered| {
                super::agreed(offered).ok_or(Unagreed::ALERT_FATAL)
            }),
            Answer::Another => acceptor.set_alpn_select_callback(|_, _| Ok(b"http/1.1")),
            Answer::Silent => {}
        }
        let acceptor = acceptor.build();
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let (said, heard) = mpsc::channel();
        std::thread::spawn(move || {
            let (accepted, _) = listener.accept().expect("a connection");
            let accepted = Uninterrupted::new(accepted, Timeout::Answer.duration());
            let answered = match acceptor.accept(accepted) {
                Ok(mut stream) => {
                    let (label, context, length) = exporting;
                    let mut out = vec![0; length];
                    stream
                        .ssl()
                        .export_keying_material(&mut out, label, Some(&context))
                        .expect("exported");
                    // Held open until the client is done with it.
                    let _ = stream.read(&mut [0; 1]);
                    Ok(out)
                }
                Err(error) => Err(atomos_error::said(&error)),
            };
            let _ = said.send(answered);
        });
        (port, heard)
    }

    /// What the server of [`served`] said.
    fn heard(heard: &mpsc::Receiver<Result<Vec<u8>, String>>) -> Result<Vec<u8>, String> {
        heard
            .recv_timeout(Timeout::Answer.duration())
            .expect("the server ends its handshake")
    }

    /// A client trusting `certificate` alone.
    fn client(certificate: &X509) -> NtsClient {
        NtsClient::trusting_only(
            &certificate.to_pem().expect("its PEM"),
            crate::tls::revocation::Authority::Project,
            crate::tls::revocation::tests::unchecked(),
        )
        .expect("a client")
    }

    /// The dates of a machine whose floor is `floor` -- its image's date,
    /// in these tests, or a later time it vouches for -- and whose clock
    /// is set, or not.
    fn dates(floor: i64, unsynchronised: bool) -> Dates {
        Dates {
            floor,
            unsynchronised,
        }
    }

    #[test]
    fn ntske_1_is_agreed_wherever_a_client_lists_it_and_never_past_a_cut_entry() {
        // Technique: partition of a client's ALPN list (RFC 7301 section
        // 3.1). Oracle: the list's encoding, each entry after its length.
        assert_eq!(super::agreed(b"\x02h2\x07ntske/1"), Some(NTS_PROTOCOL));
        assert_eq!(super::agreed(OFFERED), Some(NTS_PROTOCOL));
        assert_eq!(super::agreed(b"\x02h2\x08http/1.1"), None);
        assert_eq!(super::agreed(b"\x09ntske/1"), None);
        assert_eq!(super::agreed(b""), None);
    }

    #[test]
    fn a_server_that_agrees_ntske_is_connected_and_both_ends_export_the_same_keys() {
        let today = now();
        let (certificate, key) = certified("time.test", today - DAY, today + DAY);
        let context = vec![0, 0, 0, 15, 0];
        let (port, server) = served(
            &certificate,
            &key,
            Answer::Agreeing,
            ("EXPORTER-network-time-security", context.clone(), 32),
        );
        let (stream, validity) = client(&certificate)
            .connect("time.test", connected(port), dates(0, false))
            .expect("connected");
        assert_eq!(validity, Validity::Current);
        assert_eq!(stream.protocol(), Some(NTS_PROTOCOL));
        assert_eq!(OFFERED.split_first(), Some((&7, NTS_PROTOCOL)));
        let ours = stream
            .exported("EXPORTER-network-time-security", &context, 32)
            .expect("exported");
        assert_eq!(ours.expose_secret().len(), 32);
        // Another label, or another context, is another key.
        let other = stream
            .exported("EXPORTER-network-time-security", &[0, 0, 0, 15, 1], 32)
            .expect("exported");
        assert_ne!(other.expose_secret(), ours.expose_secret());
        let other = stream
            .exported("EXPORTER-another", &context, 32)
            .expect("exported");
        assert_ne!(other.expose_secret(), ours.expose_secret());
        // More than TLS 1.3's exporter gives -- 255 blocks of its hash --
        // is refused in OpenSSL's words.
        let said = stream
            .exported("EXPORTER-network-time-security", &context, 1 << 20)
            .map(|_| ())
            .expect_err("refused")
            .to_string();
        assert!(said.starts_with("TLS's exporter gave no keys: "), "{said}");
        stream.close();
        assert_eq!(heard(&server).expect("handshaken"), ours.expose_secret());
    }

    /// Verifies: REQ-CRYPTO-278. Technique: partition. Oracle: reference.
    ///
    /// The server's certificate naming the host among its subject alternative names, and one of the
    /// same key and root naming it in its Common Name alone, each shown by `openssl s_server`
    /// agreeing `ntske/1`, with the clock set and not, whose verdicts the dates' rule judges: the
    /// second refused (RFC 9525 section 2 and Appendix A).
    #[test]
    fn a_server_named_by_its_common_name_alone_is_refused_whether_or_not_the_clock_is_set() {
        use crate::tls::tests::{Server, certificates, common_name_only, directory};

        let temporary = directory("nts-common");
        let at = temporary.path();
        certificates(at, "time.test");
        let agreeing = ["-alpn", "ntske/1"];
        let named = Server::start(at, &agreeing);
        let common = Server::start(at, &[&agreeing[..], &common_name_only(at)].concat());
        let root = std::fs::read(at.join("root.crt")).expect("the root");
        let client = NtsClient::trusting_only(
            &root,
            crate::tls::revocation::Authority::Project,
            crate::tls::revocation::tests::unchecked(),
        )
        .expect("a client");
        for unsynchronised in [false, true] {
            client
                .connect(
                    "time.test",
                    connected(named.port()),
                    dates(0, unsynchronised),
                )
                .expect("connected by the name it carries")
                .0
                .close();
            let error = client
                .connect(
                    "time.test",
                    connected(common.port()),
                    dates(0, unsynchronised),
                )
                .map(|_| ())
                .expect_err("refused");
            assert_eq!(
                atomos_error::said(&error),
                "TLS with time.test: certificate verify failed: hostname mismatch"
            );
        }
    }

    #[test]
    fn a_server_that_agrees_no_ntske_is_refused() {
        let today = now();
        let (certificate, key) = certified("time.test", today - DAY, today + DAY);
        // OpenSSL's server told no ALPN completes the handshake and says
        // nothing of it: refused after, naming none.
        let (port, _server) = served(&certificate, &key, Answer::Silent, ("x", Vec::new(), 1));
        let error = client(&certificate)
            .connect("time.test", connected(port), dates(0, false))
            .map(|_| ())
            .expect_err("refused");
        assert_eq!(
            error.to_string(),
            "TLS with time.test: the server agreed no NTS key exchange (ALPN ntske/1, RFC 8915 \
             section 4)"
        );
        // One whose choice is a protocol the client never offered completes
        // no handshake: the choice is refused, with RFC 7301's fatal alert
        // (decision 0261).
        let (port, _server) = served(&certificate, &key, Answer::Another, ("x", Vec::new(), 1));
        let error = client(&certificate)
            .connect("time.test", connected(port), dates(0, false))
            .map(|_| ())
            .expect_err("refused");
        assert!(
            matches!(error, Error::Unmet { .. }),
            "{}",
            atomos_error::said(&error)
        );
    }

    #[test]
    fn a_certificate_that_ended_before_the_image_is_refused_whether_or_not_the_clock_is_set() {
        let today = now();
        let (certificate, key) = certified("time.test", today - 3 * DAY, today - DAY);
        for unsynchronised in [false, true] {
            let (port, _server) =
                served(&certificate, &key, Answer::Agreeing, ("x", Vec::new(), 1));
            let said = client(&certificate)
                .connect("time.test", connected(port), dates(today, unsynchronised))
                .map(|_| ())
                .expect_err("refused")
                .to_string();
            assert!(
                said.contains("certificate verify failed: certificate has expired"),
                "{said}"
            );
        }
    }

    #[test]
    fn a_certificate_that_ended_after_the_image_is_lapsed_while_the_clock_is_not_set() {
        // A clock far ahead -- a battery-backed clock that failed forward,
        // one set years ahead by hand -- finds the server's certificate
        // ended. It ended after the image's date: while the clock is not
        // set, it is taken, and said to be lapsed (the owner's rule of
        // 2026-12-22, decision 0207), for the caller to count only where a
        // second operator agrees.
        let today = now();
        let image = today - 30 * DAY;
        let (certificate, key) = certified("time.test", today - 3 * DAY, today - DAY);
        let (port, _server) = served(&certificate, &key, Answer::Agreeing, ("x", Vec::new(), 1));
        let (stream, validity) = client(&certificate)
            .connect("time.test", connected(port), dates(image, true))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let window = Window {
            begins: today - 3 * DAY,
            ends: today - DAY,
        };
        assert_eq!(validity, Validity::Lapsed { window });
        stream.close();
        // With the clock set, the same certificate has ended, and is
        // refused.
        let (port, _server) = served(&certificate, &key, Answer::Agreeing, ("x", Vec::new(), 1));
        let said = client(&certificate)
            .connect("time.test", connected(port), dates(image, false))
            .map(|_| ())
            .expect_err("refused")
            .to_string();
        assert!(said.contains("certificate has expired"), "{said}");
        // Ended on the image's day itself, it is lapsed still; a second
        // before, refused.
        let ended = today - DAY;
        for (image, taken) in [(ended, true), (ended + 1, false)] {
            let (port, _server) =
                served(&certificate, &key, Answer::Agreeing, ("x", Vec::new(), 1));
            let made =
                client(&certificate).connect("time.test", connected(port), dates(image, true));
            assert_eq!(
                made.map(|(stream, validity)| {
                    stream.close();
                    validity
                })
                .ok(),
                taken.then_some(Validity::Lapsed { window }),
                "an image of {image}, the certificate ended {ended}"
            );
        }
        // Lapsed is no excuse for another name.
        let (port, _server) = served(&certificate, &key, Answer::Agreeing, ("x", Vec::new(), 1));
        let said = client(&certificate)
            .connect("elsewhere.test", connected(port), dates(image, true))
            .map(|_| ())
            .expect_err("refused")
            .to_string();
        assert!(said.contains("certificate verify failed"), "{said}");
    }

    /// Verifies: REQ-TIME-269. Technique: boundary. Oracle: specification.
    #[test]
    fn a_key_retired_before_the_time_vouched_for_is_refused_while_the_clock_is_not_set() {
        // The residual risk of the owner's rule (decision 0207): a key
        // whose certificate ended after the image's date. The machine
        // vouched for its clock half a day ago, the time kept in its TPM:
        // that time is its floor, and the certificate, ended a day ago, is
        // refused though the clock is not set.
        let today = now();
        let image = today - 30 * DAY;
        let kept = today - DAY / 2;
        let (certificate, key) = certified("time.test", today - 3 * DAY, today - DAY);
        let (port, _server) = served(&certificate, &key, Answer::Agreeing, ("x", Vec::new(), 1));
        let said = client(&certificate)
            .connect("time.test", connected(port), dates(kept.max(image), true))
            .map(|_| ())
            .expect_err("refused")
            .to_string();
        assert!(said.contains("certificate has expired"), "{said}");
        // The breaker: the image's date alone, and the same key is taken,
        // lapsed.
        let (port, _server) = served(&certificate, &key, Answer::Agreeing, ("x", Vec::new(), 1));
        let (stream, validity) = client(&certificate)
            .connect("time.test", connected(port), dates(image, true))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        stream.close();
        assert!(matches!(validity, Validity::Lapsed { .. }), "{validity:?}");
    }

    #[test]
    fn a_lapsed_intermediate_authority_lapses_the_chain_and_an_older_one_refuses_it() {
        // The intermediate authority that issued the server's certificate
        // ended after the image's date: the chain is lapsed. One that ended
        // before the image's date refuses it, though the server's own is
        // current.
        let today = now();
        let image = today - 30 * DAY;
        let root = certified("Time Test Root", today - 900 * DAY, today + 900 * DAY);
        for (ended, taken) in [(today - DAY, true), (image - DAY, false)] {
            let intermediate = issued(
                &["Time Test Issuing"],
                (today - 400 * DAY, ended),
                (&root.0, &root.1),
                true,
            );
            let leaf = issued(
                &["time.test"],
                (today - 300 * DAY, today + 90 * DAY),
                (&intermediate.0, &intermediate.1),
                false,
            );
            let (port, _server) = served_with(
                &leaf.0,
                Some(&intermediate.0),
                &leaf.1,
                (Answer::Agreeing, ("x", Vec::new(), 1)),
            );
            let made = client(&root.0).connect("time.test", connected(port), dates(image, true));
            assert_eq!(
                made.map(|(stream, validity)| {
                    stream.close();
                    validity
                })
                .ok(),
                taken.then_some(Validity::Lapsed {
                    window: Window {
                        begins: today - 300 * DAY,
                        ends: ended
                    }
                }),
                "the authority ended {ended}, the image {image}"
            );
        }
    }

    #[test]
    fn a_chain_lapsed_twice_ended_with_its_earliest_end() {
        // The server's certificate and its issuing authority both ended
        // after the image's date, at different times: the chain ended with
        // the first of them, in whichever order they are judged.
        let today = now();
        let image = today - 30 * DAY;
        let root = certified("Time Test Root", today - 900 * DAY, today + 900 * DAY);
        for (authority_ended, own_ended) in [
            (today - 2 * DAY, today - DAY),
            (today - DAY, today - 2 * DAY),
        ] {
            let intermediate = issued(
                &["Time Test Issuing"],
                (today - 400 * DAY, authority_ended),
                (&root.0, &root.1),
                true,
            );
            let leaf = issued(
                &["time.test"],
                (today - 300 * DAY, own_ended),
                (&intermediate.0, &intermediate.1),
                false,
            );
            let (port, _server) = served_with(
                &leaf.0,
                Some(&intermediate.0),
                &leaf.1,
                (Answer::Agreeing, ("x", Vec::new(), 1)),
            );
            let made = client(&root.0).connect("time.test", connected(port), dates(image, true));
            assert_eq!(
                made.map(|(stream, validity)| {
                    stream.close();
                    validity
                })
                .ok(),
                Some(Validity::Lapsed {
                    window: Window {
                        begins: today - 300 * DAY,
                        ends: today - 2 * DAY
                    }
                }),
                "the authority ended {authority_ended}, the server's own {own_ended}"
            );
        }
    }

    #[test]
    fn a_certificate_valid_by_an_unset_clock_is_taken_only_within_its_window() {
        // Requirement: decision 0207 -- a clock not set judges a chain at a
        // moment that may not be the time: at the image's date, a
        // certificate that ended since -- whose key may have been retired
        // and come into other hands -- is valid. Technique: boundary values
        // of the window against the time. Oracle: RFC 5280 section 4.1.2.5
        // (valid from notBefore to notAfter) and the security review of
        // 14c02f2a31, finding 1: such a chain was Current, and its server
        // counted for any time it said.
        let today = now();
        let image = today - 30 * DAY;
        let (certificate, key) = certified("time.test", today - 60 * DAY, today - DAY);
        let (port, _server) = served(&certificate, &key, Answer::Agreeing, ("x", Vec::new(), 1));
        let (stream, validity) = client(&certificate)
            .connect_at("time.test", connected(port), dates(image, true), image)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        stream.close();
        let window = Window {
            begins: today - 60 * DAY,
            ends: today - DAY,
        };
        assert_eq!(validity, Validity::Within { window });
        assert_eq!(validity.window(), Some(window));
        #[expect(
            clippy::cast_precision_loss,
            reason = "seconds since 1970 are exact in a double for 285 million years"
        )]
        let at = |seconds: i64| seconds as f64;
        // Today lies past its end: no time a key of it may vouch for.
        assert!(!window.holds(at(today)));
        assert!(window.holds(at(today - DAY) - 0.5));
        assert!(!window.holds(at(today - DAY)));
        assert!(window.holds(at(today - 60 * DAY)));
        assert!(!window.holds(at(today - 60 * DAY) - 0.5));
        // By a clock that is set, the same chain is current, and has no
        // window.
        assert_eq!(Validity::Current.window(), None);
    }

    #[test]
    fn a_certificate_not_valid_yet_is_taken_only_while_the_clock_is_not_set() {
        let today = now();
        let (certificate, key) = certified("time.test", today + DAY, today + 3 * DAY);
        let (port, _server) = served(&certificate, &key, Answer::Agreeing, ("x", Vec::new(), 1));
        let said = client(&certificate)
            .connect("time.test", connected(port), dates(0, false))
            .map(|_| ())
            .expect_err("refused")
            .to_string();
        assert!(
            said.contains("certificate verify failed: certificate is not yet valid"),
            "{said}"
        );

        let (port, _server) = served(&certificate, &key, Answer::Agreeing, ("x", Vec::new(), 1));
        let (stream, validity) = client(&certificate)
            .connect("time.test", connected(port), dates(0, true))
            .expect("connected");
        // Not valid yet is no lapse: the certificate is valid within its
        // window.
        assert_eq!(
            validity,
            Validity::Within {
                window: Window {
                    begins: today + DAY,
                    ends: today + 3 * DAY
                }
            }
        );
        stream.close();
        // Taken where the clock is not set, but never for another name.
        let (port, _server) = served(&certificate, &key, Answer::Agreeing, ("x", Vec::new(), 1));
        let said = client(&certificate)
            .connect("elsewhere.test", connected(port), dates(0, true))
            .map(|_| ())
            .expect_err("refused")
            .to_string();
        assert!(said.contains("certificate verify failed"), "{said}");
    }

    #[test]
    fn a_dead_battery_s_first_key_exchange_takes_certificates_issued_since_the_image() {
        // A machine whose battery is flat boots with its clock at 1970, from
        // an image of 400 days ago; its servers present the chain a public
        // authority issues -- their certificate, issued yesterday by an
        // intermediate authority itself issued yesterday, as authorities
        // rotate theirs, under a root of years ago that the image trusts.
        // Judged at the image's date, the two newer are not valid yet,
        // which an unsynchronised clock takes: the first key exchange
        // succeeds, and with it the step to the present (decision 0207, the
        // first boot with a dead clock). A root newer than the image is in
        // no store of the image's at any date, and is no case of the clock.
        let today = now();
        let dead = 0;
        let image = today - 400 * DAY;
        let root = certified(
            "Time Test Root",
            today - 3 * 365 * DAY,
            today + 10 * 365 * DAY,
        );
        let intermediate = issued(
            &["Time Test Issuing"],
            (today - DAY, today + 365 * DAY),
            (&root.0, &root.1),
            true,
        );
        let leaf = issued(
            &["time.test"],
            (today - DAY, today + 90 * DAY),
            (&intermediate.0, &intermediate.1),
            false,
        );
        let serve = || {
            served_with(
                &leaf.0,
                Some(&intermediate.0),
                &leaf.1,
                (Answer::Agreeing, ("x", Vec::new(), 1)),
            )
        };
        let (port, _server) = serve();
        let (stream, validity) = client(&root.0)
            .connect_at("time.test", connected(port), dates(image, true), dead)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        // Within the chain's window: the latest start, the authority's and
        // the server's, to the earliest end, the server's.
        assert_eq!(
            validity,
            Validity::Within {
                window: Window {
                    begins: today - DAY,
                    ends: today + 90 * DAY
                }
            }
        );
        stream.close();
        // The excuse is what makes it: with the clock taken as set, the
        // same chain is refused at the image's date.
        let (port, _server) = serve();
        let said = client(&root.0)
            .connect_at("time.test", connected(port), dates(image, false), dead)
            .map(|_| ())
            .expect_err("not valid yet")
            .to_string();
        assert!(said.contains("certificate is not yet valid"), "{said}");
    }

    #[test]
    fn a_chain_is_judged_at_the_floor_where_the_clock_is_behind_it() {
        // A clock a day behind a certificate's start, which an image a day
        // newer says is impossible: judged at the image's date, the
        // certificate is valid, and no tolerance was asked for.
        let today = now();
        let (certificate, key) = certified("time.test", today + DAY, today + 3 * DAY);
        let (port, _server) = served(&certificate, &key, Answer::Agreeing, ("x", Vec::new(), 1));
        let (stream, _) = client(&certificate)
            .connect_at(
                "time.test",
                connected(port),
                dates(today + 2 * DAY, false),
                today,
            )
            .expect("connected");
        stream.close();
        // And one that ended before the floor stays ended, however far
        // behind the clock, while it is not set too.
        let (certificate, key) = certified("time.test", today - 3 * DAY, today - DAY);
        let (port, _server) = served(&certificate, &key, Answer::Agreeing, ("x", Vec::new(), 1));
        let said = client(&certificate)
            .connect_at(
                "time.test",
                connected(port),
                dates(today, true),
                today - 2 * DAY,
            )
            .map(|_| ())
            .expect_err("refused")
            .to_string();
        assert!(said.contains("certificate has expired"), "{said}");
        assert_eq!(dates(10, false).moment(5), 10);
        assert_eq!(dates(10, false).moment(15), 15);
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_server_of_tls_1_2_alone_is_refused() {
        let today = now();
        let (certificate, key) = certified("time.test", today - DAY, today + DAY);
        // The modern acceptor narrowed to TLS 1.2 and ECDHE, as a server
        // that must speak TLS 1.2 is made (decision 0261).
        let mut acceptor = SslAcceptor::mozilla_modern_v5(SslMethod::tls_server()).expect("made");
        acceptor
            .set_min_proto_version(Some(SslVersion::TLS1_2))
            .expect("TLS 1.2");
        acceptor
            .set_max_proto_version(Some(SslVersion::TLS1_2))
            .expect("TLS 1.2");
        acceptor.set_cipher_list("ECDHE+AESGCM").expect("ECDHE");
        acceptor
            .set_certificate(&certificate)
            .expect("its certificate");
        acceptor.set_private_key(&key).expect("its key");
        let acceptor = acceptor.build();
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("a port");
        let port = listener.local_addr().expect("its address").port();
        std::thread::spawn(move || {
            let (accepted, _) = listener.accept().expect("a connection");
            let _ = acceptor.accept(Uninterrupted::new(accepted, Timeout::Answer.duration()));
        });
        let said = client(&certificate)
            .connect("time.test", connected(port), dates(0, false))
            .map(|_| ())
            .expect_err("refused")
            .to_string();
        // NTS's key exchange is TLS 1.3's alone: no exception is named.
        assert_eq!(
            said,
            "TLS with time.test: it speaks TLS 1.2 or older alone, and NTS's key exchange is TLS \
             1.3's alone (RFC 8915 section 3): no declared exception lets it in"
        );
    }

    #[test]
    fn the_machine_s_client_trusts_its_store_and_nothing_else() {
        // The store a test hands in yields the world's authority: its server
        // is taken; a store of another authority's refuses it, and a store
        // that yields no root makes no client.
        let today = now();
        let (world, key) = certified("time.test", today - DAY, today + DAY);
        let (other, _) = certified("other.test", today - DAY, today + DAY);
        let temporary = crate::tls::tests::directory("nts-store");
        let store = trust::Store {
            file: Some(trust::Place {
                path: temporary.path().join("roots.pem"),
                named_by: Some(trust::FILE_VARIABLE),
            }),
            directories: Vec::new(),
        };
        std::fs::write(
            temporary.path().join("roots.pem"),
            world.to_pem().expect("its PEM"),
        )
        .expect("a store");
        let client = NtsClient::trusting(
            || Ok(store.clone()),
            crate::tls::revocation::tests::unchecked(),
        )
        .expect("a client");
        assert_eq!(format!("{client:?}"), "NtsClient { .. }");
        let (port, _server) = served(&world, &key, Answer::Agreeing, ("x", Vec::new(), 1));
        client
            .connect("time.test", connected(port), dates(0, false))
            .expect("connected")
            .0
            .close();
        std::fs::write(
            temporary.path().join("roots.pem"),
            other.to_pem().expect("its PEM"),
        )
        .expect("a store");
        let client = NtsClient::trusting(
            || Ok(store.clone()),
            crate::tls::revocation::tests::unchecked(),
        )
        .expect("a client");
        let (port, _server) = served(&world, &key, Answer::Agreeing, ("x", Vec::new(), 1));
        let said = client
            .connect("time.test", connected(port), dates(0, false))
            .map(|_| ())
            .expect_err("refused")
            .to_string();
        assert!(said.contains("certificate verify failed"), "{said}");
        std::fs::write(temporary.path().join("roots.pem"), "").expect("emptied");
        let error = NtsClient::trusting(
            || Ok(store.clone()),
            crate::tls::revocation::tests::unchecked(),
        )
        .map(|_| ())
        .expect_err("refused");
        assert!(
            matches!(error, Error::Untrusted(_)),
            "{}",
            atomos_error::said(&error)
        );
        assert!(NtsClient::machine(crate::tls::revocation::tests::unchecked()).is_ok());
    }

    #[test]
    fn roots_that_do_not_read_are_refused_in_openssl_s_words() {
        let error = NtsClient::trusting_only(
            b"-----BEGIN CERTIFICATE-----\nAAAA\n",
            crate::tls::revocation::Authority::Project,
            crate::tls::revocation::tests::unchecked(),
        )
        .map(|_| ())
        .expect_err("refused");
        assert!(
            error.to_string().starts_with("OpenSSL's TLS client: "),
            "{}",
            atomos_error::said(&error)
        );
        let error = NtsClient::trusting_only(
            b"",
            crate::tls::revocation::Authority::Project,
            crate::tls::revocation::tests::unchecked(),
        )
        .map(|_| ())
        .expect_err("refused");
        assert!(matches!(error, Error::Rootless));
        // The machine's clock, read as the moment a chain is judged at.
        assert!(now() > 1_700_000_000);
    }

    /// A root, and a certificate for `time.test` an intermediate authority
    /// under it issued: the root's PEM, the server's chain -- its own, then
    /// the intermediate's -- and its key's.
    pub(crate) fn chain() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        chain_for(&["time.test"])
    }

    /// [`chain`], the server's certificate for `names`.
    fn chain_for(names: &[&str]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let today = now();
        let root = certified("Time Test Root", today - DAY, today + DAY);
        let intermediate = issued(
            &["Time Test Issuing"],
            (today - DAY, today + DAY),
            (&root.0, &root.1),
            true,
        );
        let leaf = issued(
            names,
            (today - DAY, today + DAY),
            (&intermediate.0, &intermediate.1),
            false,
        );
        let mut presented = leaf.0.to_pem().expect("its PEM");
        presented.extend(intermediate.0.to_pem().expect("its PEM"));
        (
            root.0.to_pem().expect("its PEM"),
            presented,
            leaf.1
                .private_key_to_pem_pkcs8()
                .expect("its PEM")
                .expose_secret()
                .to_vec(),
        )
    }

    /// `server` taking one connection on a port of the loopback's, bound to
    /// port 0 and held (§5d rule 37): the keys it exported under RFC 8915's
    /// label and the context of C2S of AES-SIV-CMAC-256, or why its
    /// handshake failed.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn serving_nts(server: NtsServer) -> (u16, mpsc::Receiver<Result<Vec<u8>, String>>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let (said, heard) = mpsc::channel();
        std::thread::spawn(move || {
            let (accepted, _) = listener.accept().expect("a connection");
            let accepted = Uninterrupted::new(accepted, Timeout::Answer.duration());
            let answered = server.accept(accepted).map_or_else(
                |error| Err(atomos_error::said(&error)),
                |stream| {
                    let keys = stream
                        .exported("EXPORTER-network-time-security", &[0, 0, 0, 15, 0], 32)
                        .expect("exported");
                    stream.close();
                    Ok(keys.expose_secret().to_vec())
                },
            );
            let _ = said.send(answered);
        });
        (port, heard)
    }

    /// The declared exception for the site `name` that `allows`, where it
    /// does.
    fn for_site(name: &str, allows: Option<Allowance>) -> Exceptions {
        let declared: Vec<_> = allows
            .map(|allows| DeclaredException {
                named: Named::Site(name.to_owned()),
                allows,
            })
            .into_iter()
            .collect();
        Exceptions::of(&declared)
    }

    /// OpenSSL's own client of TLS 1.3, `configure`d, asking the NTS server
    /// of [`chain`], for `time.test`, serving as the declared exception for
    /// its site `allows`: the group the session agreed, or why the client
    /// was refused -- and the server's word on it.
    fn asked_by_openssl(
        allows: Option<Allowance>,
        configure: impl FnOnce(&mut SslConnectorBuilder),
    ) -> (Result<String, String>, Result<Vec<u8>, String>) {
        asked_excepting(&for_site("time.test", allows), configure)
    }

    /// [`asked_by_openssl`], the server applying `exceptions`.
    fn asked_excepting(
        exceptions: &Exceptions,
        configure: impl FnOnce(&mut SslConnectorBuilder),
    ) -> (Result<String, String>, Result<Vec<u8>, String>) {
        asked_of(("time.test", &["time.test"]), exceptions, configure)
    }

    /// [`asked_excepting`], asking for `host` a server whose certificate is
    /// for `names`.
    fn asked_of(
        (host, names): (&str, &[&str]),
        exceptions: &Exceptions,
        configure: impl FnOnce(&mut SslConnectorBuilder),
    ) -> (Result<String, String>, Result<Vec<u8>, String>) {
        let (_, presented, key) = chain_for(names);
        let (port, server) = serving_nts(
            NtsServer::presenting_excepting(&presented, &key, exceptions).expect("a server"),
        );
        let mut builder = SslConnector::builder(SslMethod::tls_client()).expect("a client");
        builder.set_verify(SslVerifyMode::NONE);
        configure(&mut builder);
        let client = builder
            .build()
            .connect(host, connected(port))
            .map_err(crate::tls::unmet)
            .map(|mut tls| {
                // The server's close, or its refusal after the handshake.
                let _ = tls.read(&mut [0; 1]);
                tls.ssl().group_name().unwrap_or_default().to_owned()
            });
        (client, heard(&server))
    }

    /// OpenSSL's own client offering `groups` and `ntske/1`, asking the NTS
    /// server serving as `allows` says.
    fn grouped(
        allows: Option<Allowance>,
        groups: &str,
    ) -> (Result<String, String>, Result<Vec<u8>, String>) {
        asked_by_openssl(allows, |builder| {
            builder.set_alpn_protos(OFFERED).expect("ALPN");
            builder.set_groups_list(groups).expect("groups");
        })
    }

    #[test]
    fn the_nts_client_agrees_keys_with_the_nts_server_in_the_hybrid_group() {
        let (root, presented, key) = chain();
        let server = NtsServer::presenting(&presented, &key).expect("a server");
        assert_eq!(format!("{server:?}"), "NtsServer { .. }");
        let (port, listening) = serving_nts(server);
        let (stream, validity) = NtsClient::trusting_only(
            &root,
            crate::tls::revocation::Authority::Project,
            crate::tls::revocation::tests::unchecked(),
        )
        .expect("a client")
        .connect("time.test", connected(port), dates(0, false))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        // The chain was shown whole: the client trusts the root alone.
        assert_eq!(validity, Validity::Current);
        assert_eq!(stream.protocol(), Some(NTS_PROTOCOL));
        let ours = stream
            .exported("EXPORTER-network-time-security", &[0, 0, 0, 15, 0], 32)
            .expect("exported");
        // The group the session agreed, as OpenSSL names it.
        assert_eq!(stream.0.ssl().group_name(), Some("X25519MLKEM768"));
        stream.close();
        assert_eq!(heard(&listening).expect("handshaken"), ours.expose_secret());
    }

    /// Requirement: `atomos-time serve` serves the devices of a network as
    /// every server to the outside does (D-20261227-1555-8): the highest
    /// post-quantum exchange to a client that asks for it, the middle one
    /// to a client that sent its share alone -- never asked again for
    /// another -- and a classical client refused, saying the site and the
    /// exception that would serve it, which serves it then; TLS 1.2 never,
    /// as RFC 8915 section 3 has it. Technique: OpenSSL's own client, one
    /// offer each, with and without the site's exception. Oracle: the group
    /// OpenSSL says the session agreed, and the server's refusal.
    #[test]
    fn a_visitor_agrees_the_highest_it_asks_the_middle_it_shared_and_nothing_classical() {
        // Both shares sent, the highest first or the middle first: the
        // highest, the server's preference within its one tuple.
        for groups in [
            "*SecP384r1MLKEM1024:*X25519MLKEM768",
            "*X25519MLKEM768:*SecP384r1MLKEM1024",
        ] {
            assert_eq!(
                grouped(None, groups).0.as_deref(),
                Ok("SecP384r1MLKEM1024"),
                "{groups}"
            );
        }
        // The highest listed, a classical share sent: asked again for the
        // highest.
        assert_eq!(
            grouped(None, "SecP384r1MLKEM1024:*X25519").0.as_deref(),
            Ok("SecP384r1MLKEM1024")
        );
        // The middle level's share alone, the highest listed or not: served
        // with the middle level -- browsers' and OpenSSL's own offer.
        for groups in [
            "X25519MLKEM768:SecP384r1MLKEM1024:X25519",
            "SecP384r1MLKEM1024:*X25519MLKEM768",
            "X25519MLKEM768:X25519",
        ] {
            assert_eq!(
                grouped(None, groups).0.as_deref(),
                Ok("X25519MLKEM768"),
                "{groups}"
            );
        }
        // A classical client is refused, and the server says whom and what
        // to write; by the site's exception it is served.
        for groups in ["X25519", "P-384:P-256"] {
            let (client, server) = grouped(None, groups);
            assert!(client.is_err(), "{groups}: {client:?}");
            let why = server.expect_err("refused");
            assert!(
                why.starts_with(
                    "TLS with a visitor of time.test: it offered none of the key exchanges \
                     served"
                ) && why.contains("[{served: time.test, allows: classical_key_agreement}]"),
                "{groups}: {why}"
            );
            for allows in [Allowance::ClassicalKeyAgreement, Allowance::Tls12] {
                let (client, server) = grouped(Some(allows), groups);
                assert!(client.is_ok(), "{groups} {allows:?}: {client:?}");
                assert!(server.is_ok(), "{groups} {allows:?}: {server:?}");
            }
        }
        // An exception for another site serves this one no better.
        let (client, _) = asked_excepting(
            &for_site("other.test", Some(Allowance::ClassicalKeyAgreement)),
            |builder| {
                builder.set_alpn_protos(OFFERED).expect("ALPN");
                builder.set_groups_list("X25519").expect("groups");
            },
        );
        assert!(client.is_err(), "{client:?}");
        // An exception's classical groups come after the hybrids: a client
        // that has the hybrid still agrees it.
        assert_eq!(
            grouped(
                Some(Allowance::ClassicalKeyAgreement),
                "X25519:X25519MLKEM768"
            )
            .0
            .as_deref(),
            Ok("X25519MLKEM768")
        );
        // TLS 1.2 is no NTS (RFC 8915 section 3), whatever is excepted.
        for allows in [None, Some(Allowance::Tls12)] {
            let (client, server) = asked_by_openssl(allows, |builder| {
                builder.set_alpn_protos(OFFERED).expect("ALPN");
                builder
                    .set_max_proto_version(Some(SslVersion::TLS1_2))
                    .expect("TLS 1.2");
            });
            assert!(client.expect_err("refused").contains("protocol version"));
            let why = server.expect_err("refused");
            assert!(
                why.starts_with(
                    "TLS with a visitor of time.test: it speaks TLS 1.2 or older alone, and NTS's"
                ) && why.ends_with("no declared exception lets it in"),
                "{allows:?}: {why}"
            );
        }
    }

    /// Requirement: the clock of a machine of the project is asked as
    /// atomos's machines ask each other -- the highest post-quantum exchange
    /// alone -- and one that offers less is refused, while a server of the
    /// world's is asked with the middle level's share (D-20261227-1555-8).
    /// Technique: the client's two ways against `atomos-time serve` and
    /// against a server of the middle level alone. Oracle: the group OpenSSL
    /// says the session agreed.
    #[test]
    fn the_clock_of_a_machine_of_the_project_is_asked_in_the_highest_exchange_alone() {
        let (root, presented, key) = chain();
        let client = NtsClient::trusting_only(
            &root,
            crate::tls::revocation::Authority::Project,
            crate::tls::revocation::tests::unchecked(),
        )
        .expect("a client");
        let (port, listening) =
            serving_nts(NtsServer::presenting(&presented, &key).expect("a server"));
        let (stream, _) = client
            .connect_own("time.test", connected(port), dates(0, false))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(stream.0.ssl().group_name(), Some("SecP384r1MLKEM1024"));
        stream.close();
        assert!(heard(&listening).is_ok());
        // A server of the middle level alone: the world's client agrees it,
        // the project's refuses it.
        let middle = || serving_in(crate::policy::MIDDLE, &presented, &key);
        let (port, _listening) = middle();
        let (stream, _) = client
            .connect("time.test", connected(port), dates(0, false))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(stream.0.ssl().group_name(), Some("X25519MLKEM768"));
        stream.close();
        let (port, _listening) = middle();
        let refused = client
            .connect_own("time.test", connected(port), dates(0, false))
            .map(|_| ())
            .expect_err("refused");
        // No exception changes how a machine of the project is asked.
        assert!(
            matches!(
                refused,
                Error::Unexceptable {
                    offered: Offered::OlderExchange,
                    because: crate::tls::BETWEEN_MACHINES,
                    ..
                }
            ),
            "{refused:?}"
        );
    }

    /// Requirement: a server of the world's is asked at its category's
    /// minimum -- the post-quantum groups first, the classical after --
    /// with no declared exception: a server of X25519 alone, as every
    /// public time server atomos recommends was measured, agrees it, and
    /// one with a post-quantum group agrees that (the owner's answer of
    /// 2026-12-29 to he-1). Technique: NTS servers of X25519 alone, of the
    /// middle level alone and of P-521 alone, which the minimum does not
    /// name, asked by the machine's client. Oracle: the group OpenSSL says
    /// the session agreed, and the refusal's words.
    #[test]
    fn a_public_time_server_is_asked_at_its_category_s_minimum_and_no_exception() {
        let (root, presented, key) = chain();
        let client = NtsClient::trusting_only(
            &root,
            crate::tls::revocation::Authority::Project,
            crate::tls::revocation::tests::unchecked(),
        )
        .expect("a client");
        assert_eq!(
            FOREIGN,
            Peer::Foreign(Some(Allowance::ClassicalKeyAgreement))
        );
        for (groups, agreed) in [("X25519", "x25519"), ("X25519MLKEM768", "X25519MLKEM768")] {
            let (port, _) = serving_in(groups, &presented, &key);
            let (stream, _) = client
                .connect("time.test", connected(port), dates(0, false))
                .unwrap_or_else(|error| panic!("{groups}: {}", atomos_error::said(&error)));
            assert_eq!(stream.group(), Some(agreed), "{groups}");
            stream.close();
        }
        let (port, _) = serving_in("P-521", &presented, &key);
        let refused = client
            .connect("time.test", connected(port), dates(0, false))
            .map(|_| ())
            .expect_err("refused");
        let why = atomos_error::said(&refused);
        assert!(!why.contains("cryptographic_exceptions"), "{why}");
        // The machine's client is made without reading an exception.
        assert!(NtsClient::machine(crate::tls::revocation::tests::unchecked()).is_ok());
    }

    /// An NTS server of [`chain`]'s certificate for `time.test` agreeing
    /// `groups` alone, as a server of the world's may, taking one
    /// connection as [`serving_nts`] does.
    fn serving_in(
        groups: &str,
        presented: &[u8],
        key: &[u8],
    ) -> (u16, mpsc::Receiver<Result<Vec<u8>, String>>) {
        let certificate = X509::from_pem(presented).expect("its certificate");
        let mut acceptor = server::acceptor(
            &certificate,
            &PKey::private_key_from_pem(key).expect("its key"),
            Peer::Visitor(None),
        )
        .expect("an acceptor");
        for above in X509::stack_from_pem(presented)
            .expect("its chain")
            .into_iter()
            .skip(1)
        {
            acceptor.add_extra_chain_cert(above).expect("its chain");
        }
        acceptor.set_groups_list(groups).expect("its groups");
        acceptor.set_alpn_select_callback(|_, offered| {
            super::agreed(offered).ok_or(Unagreed::ALERT_FATAL)
        });
        serving_nts(NtsServer {
            acceptor: acceptor.build(),
            greeted: greeted_index().expect("a slot"),
        })
    }

    /// Requirement: a server whose certificate is for the sites of several
    /// networks serves each visitor as the declared exception for the site
    /// it asks for allows, and a refusal names that site -- never the
    /// certificate's first alone (review of 2026-12-28, finding 3;
    /// D-20261227-2253-12). Technique: one certificate for two sites, an exception for
    /// the second, a classical client asking for each, and a hybrid one.
    /// Oracle: the group OpenSSL says the session agreed, and the server's
    /// refusal.
    #[test]
    fn each_site_of_one_certificate_is_served_as_its_own_exception_allows() {
        let names: &[&str] = &["time.test", "time.second.test"];
        let second = for_site("time.second.test", Some(Allowance::ClassicalKeyAgreement));
        let classical = |builder: &mut SslConnectorBuilder| {
            builder.set_alpn_protos(OFFERED).expect("ALPN");
            builder.set_groups_list("X25519").expect("groups");
        };
        // The second site's visitor: served by its exception.
        let (client, server) = asked_of(("time.second.test", names), &second, classical);
        assert_eq!(client.as_deref(), Ok("x25519"), "{server:?}");
        assert!(server.is_ok(), "{server:?}");
        // The first site's: refused, and told of the first site.
        let (client, server) = asked_of(("Time.Test", names), &second, classical);
        assert!(client.is_err(), "{client:?}");
        let why = server.expect_err("refused");
        assert!(
            why.starts_with("TLS with a visitor of time.test:")
                && why.contains("[{served: time.test, allows: classical_key_agreement}]"),
            "{why}"
        );
        // The second site's without an exception: refused, and told of the
        // second site.
        let (_, server) = asked_of(
            ("time.second.test", names),
            &Exceptions::default(),
            classical,
        );
        let why = server.expect_err("refused");
        assert!(
            why.contains("[{served: time.second.test, allows: classical_key_agreement}]"),
            "{why}"
        );
        // A hybrid visitor of the excepted site still agrees the hybrid.
        let (client, _) = asked_of(("time.second.test", names), &second, |builder| {
            builder.set_alpn_protos(OFFERED).expect("ALPN");
            builder
                .set_groups_list("X25519:X25519MLKEM768")
                .expect("groups");
        });
        assert_eq!(client.as_deref(), Ok("X25519MLKEM768"));
    }

    /// Requirement: the site a visitor is a visitor of is the name of the
    /// certificate's its hello asks for, in any case; else -- none asked,
    /// or a name the certificate is not for -- the certificate's first;
    /// and what it is served is that site's exception, within TLS 1.3.
    /// Technique: partition (a name of the certificate's, another, none; no
    /// names at all). Oracle: the review's remedy.
    #[test]
    fn a_visitor_s_site_is_the_name_it_asks_for_or_the_certificate_s_first() {
        let sites = ["a.test".to_owned(), "b.test".to_owned()];
        let exceptions = Exceptions::of(&[DeclaredException {
            named: Named::Site("b.test".to_owned()),
            allows: Allowance::Tls12,
        }]);
        let greeted = |asked| Greeted::of(&sites, &exceptions, asked);
        assert_eq!(
            greeted(Some("B.test")),
            Greeted {
                site: Some("b.test".to_owned()),
                served: Some(Allowance::ClassicalKeyAgreement),
            }
        );
        for asked in [Some("a.test"), Some("c.test"), None] {
            assert_eq!(
                greeted(asked),
                Greeted {
                    site: Some("a.test".to_owned()),
                    served: None,
                },
                "{asked:?}"
            );
        }
        assert_eq!(
            Greeted::of(&[], &exceptions, Some("b.test")),
            Greeted {
                site: None,
                served: None,
            }
        );
    }

    #[test]
    fn a_client_that_offers_no_ntske_is_refused_with_no_application_protocol() {
        // Another protocol offered: the fatal alert, in the handshake (RFC
        // 7301 section 3.2).
        let (client, server) = asked_by_openssl(None, |builder| {
            builder.set_alpn_protos(b"\x08http/1.1").expect("ALPN");
        });
        let why = client.expect_err("refused");
        assert!(why.contains("no application protocol"), "{why}");
        assert!(
            server
                .expect_err("refused")
                .starts_with("TLS with a client: ")
        );
        // None offered: the handshake completes, as RFC 7301 has it, and the
        // server closes at once.
        let (client, server) = asked_by_openssl(None, |_| {});
        assert!(client.is_ok(), "{client:?}");
        assert_eq!(
            server,
            Err(
                "TLS with a client: it asked for no NTS key exchange (ALPN ntske/1, RFC 8915 \
                 section 4)"
                    .to_owned()
            )
        );
    }

    #[test]
    fn a_server_self_certified_is_trusted_by_a_client_told_its_certificate() {
        let (certificate, key) = NtsServer::self_certified("time.test").expect("credentials");
        let server = NtsServer::presenting(certificate.as_bytes(), key.expose_secret().as_bytes())
            .expect("a server");
        let (port, listening) = serving_nts(server);
        let (stream, _) = NtsClient::trusting_only(
            certificate.as_bytes(),
            crate::tls::revocation::Authority::Project,
            crate::tls::revocation::tests::unchecked(),
        )
        .expect("a client")
        .connect("time.test", connected(port), dates(0, false))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        stream.close();
        assert!(heard(&listening).is_ok());
        // A common name is 64 characters at most (RFC 5280, ub-common-name).
        let error = NtsServer::self_certified(&format!("{}.test", "a".repeat(60)))
            .map(drop)
            .expect_err("no such name");
        assert!(matches!(error, Error::Unmade { .. }));
    }

    #[test]
    fn a_certificate_or_key_that_does_not_read_or_match_makes_no_server() {
        let (_, presented, key) = chain();
        let (_, _, other) = chain();
        for (certificate, key) in [
            (&b"no certificate"[..], &key[..]),
            (&presented[..], &b"no key"[..]),
            (&presented[..], &other[..]),
        ] {
            let error = NtsServer::presenting(certificate, key)
                .map(drop)
                .expect_err("refused");
            assert!(
                matches!(error, Error::Unmade { .. }),
                "{}",
                atomos_error::said(&error)
            );
        }
    }

    // A look at a router's front for DNS over TLS (decision 0392,
    // REQ-TIME-287, REQ-TIME-288): the chain a router's keyring gives its
    // front -- its own certificate and the issuing intermediate above it --
    // read for its ends where it is taken, and a refusal of its dates told
    // apart from every other refusal.

    /// A router's front for `named` on a port of the loopback's, taking one
    /// connection: presenting its own certificate, valid `own`, and the
    /// issuing intermediate above it, valid `issuing`, which `root` issued
    /// -- each from and until, in seconds since 1970. Its port.
    fn router_front(
        root: &(X509, PKey<Private>),
        named: &str,
        own: (i64, i64),
        issuing: (i64, i64),
    ) -> u16 {
        let intermediate = issued(&["ca-issuing-gw.test"], issuing, (&root.0, &root.1), true);
        let (leaf, key) = issued(&[named], own, (&intermediate.0, &intermediate.1), false);
        let mut chain = leaf.to_pem().expect("its PEM");
        chain.extend(intermediate.0.to_pem().expect("its PEM"));
        let front = ResolverServer::presenting(
            &chain,
            key.private_key_to_pem_pkcs8()
                .expect("its PEM")
                .expose_secret(),
        )
        .expect("a front");
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("a port");
        let port = listener.local_addr().expect("its address").port();
        std::thread::spawn(move || {
            if let Ok(mut stream) = front.accept(accepted(&listener)) {
                // Held open until the client is done with it.
                let _ = stream.read(&mut [0; 1]);
            }
        });
        port
    }

    /// What a client trusting `root` alone found looking at `port` for
    /// `gw.test`, its clock set and reading `today`.
    fn looked_at(root: &X509, port: u16, today: i64) -> Result<Ends, Error> {
        let set = Dates {
            floor: today - 30 * DAY,
            unsynchronised: false,
        };
        ResolverClient::trusting_only(&root.to_pem().expect("its PEM"))
            .expect("a client")
            .look_at("gw.test", connected(port), set, today)
    }

    /// Verifies: REQ-TIME-287. Technique: partition. Oracle: specification.
    ///
    /// A look at a front whose chain is taken reads its own certificate's
    /// end and its issuing intermediate's, each its own, and the earlier of
    /// the two. The breaker: the root's end read as the issuer's, or the
    /// front's own read as both.
    #[test]
    fn a_look_reads_the_end_of_the_front_s_certificate_and_of_its_intermediate() {
        let today = now();
        let root = certified("Project Test Root", today - 900 * DAY, today + 900 * DAY);
        let port = router_front(
            &root,
            "gw.test",
            (today - DAY, today + 29 * DAY),
            (today - 60 * DAY, today + 30 * DAY),
        );
        let ends = looked_at(&root.0, port, today)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            ends,
            Ends {
                own: today + 29 * DAY,
                issuer: today + 30 * DAY,
            }
        );
        assert_eq!(ends.earliest(), today + 29 * DAY);
    }

    /// Verifies: REQ-TIME-288. Technique: boundary, partition. Oracle:
    /// specification.
    ///
    /// A front whose issuing intermediate ended a day ago is refused for it
    /// -- the intermediate, one up the chain, its dates and the moment it
    /// was judged at -- and one whose own certificate starts tomorrow is
    /// refused as not valid yet; each says OpenSSL's verdict as before. The
    /// breaker: a refusal of the dates said as any refusal, which the time
    /// service could not tell from a front of another name.
    #[test]
    fn a_front_out_of_its_time_is_refused_with_the_dates_of_the_certificate() {
        let today = now();
        let root = certified("Project Test Root", today - 900 * DAY, today + 900 * DAY);
        let ended = router_front(
            &root,
            "gw.test",
            (today - 30 * DAY, today + DAY),
            (today - 91 * DAY, today - DAY),
        );
        match looked_at(&root.0, ended, today) {
            Err(Error::OutOfTime {
                why, certificate, ..
            }) => {
                assert!(why.contains("certificate has expired"), "{why}");
                assert_eq!(
                    certificate,
                    Untimely {
                        depth: 1,
                        ended: true,
                        begins: today - 91 * DAY,
                        ends: today - DAY,
                        judged: today,
                    }
                );
            }
            Ok(ends) => panic!("refused for its end, not taken ending {ends:?}"),
            Err(error) => panic!("refused for its end, not: {}", atomos_error::said(&error)),
        }
        let early = router_front(
            &root,
            "gw.test",
            (today + DAY, today + 30 * DAY),
            (today - 60 * DAY, today + 30 * DAY),
        );
        match looked_at(&root.0, early, today) {
            Err(Error::OutOfTime { certificate, .. }) => {
                assert_eq!((certificate.depth, certificate.ended), (0, false));
                assert_eq!(certificate.begins, today + DAY);
            }
            Ok(ends) => panic!("refused for its start, not taken ending {ends:?}"),
            Err(error) => panic!("refused for its start, not: {}", atomos_error::said(&error)),
        }
    }

    /// Verifies: REQ-TIME-288. Technique: partition. Oracle: specification.
    ///
    /// A front in its time that names another machine is refused as
    /// before, and never as out of its time: no end is claimed of a
    /// refusal that is not one of the dates. The breaker: every refusal
    /// taken as out of its time.
    #[test]
    fn a_front_of_another_name_is_refused_and_not_out_of_its_time() {
        let today = now();
        let root = certified("Project Test Root", today - 900 * DAY, today + 900 * DAY);
        let other = router_front(
            &root,
            "other.test",
            (today - DAY, today + 29 * DAY),
            (today - 60 * DAY, today + 30 * DAY),
        );
        let error = looked_at(&root.0, other, today).expect_err("another name");
        assert!(
            matches!(error, Error::Unmet { .. }),
            "{}",
            atomos_error::said(&error)
        );
    }
}
