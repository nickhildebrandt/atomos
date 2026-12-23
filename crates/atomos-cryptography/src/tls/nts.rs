// SPDX-License-Identifier: Apache-2.0

//! The client of NTS's key exchange (RFC 8915 section 4): TLS 1.3 alone
//! ([`policy::NTS`]), the key agreed in every client's [`GROUPS`] -- the
//! hybrid first -- the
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
//! serve`'s: TLS 1.3 alone, [`policy::NTS`]'s server groups -- the hybrids
//! first, the classical for a client that has none (EX-8) -- under the
//! server profile's suites, and `ntske/1` required: a client that offers
//! other protocols by ALPN gets the fatal `no_application_protocol` alert
//! (RFC 7301 section 3.2), and one that offers none, which OpenSSL's server
//! completes the handshake with as RFC 7301 says, is closed at once.

use std::fmt;
use std::io::{Read, Write};
use std::sync::Arc;
use std::sync::atomic::{self, AtomicBool, AtomicI64};
use std::time::{SystemTime, UNIX_EPOCH};

use atomos_openssl::asn1::{Asn1Time, Asn1TimeRef};
use atomos_openssl::ec::{EcGroup, EcKey};
use atomos_openssl::nid::Nid;
use atomos_openssl::pkey::PKey;
use atomos_openssl::ssl::{
    AlpnError, SslAcceptor, SslConnector, SslConnectorBuilder, SslMethod, SslVerifyMode, SslVersion,
};
use atomos_openssl::x509::{X509, X509StoreContextRef};
use atomos_secret::SecretString;

use super::{Error, GROUPS, Stream, server, trust, unmade, unmet};
use crate::policy::{self, TlsVersion};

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

/// The oldest version the key exchange speaks: the policy's, TLS 1.3, as
/// RFC 8915 section 3 requires.
const OLDEST: SslVersion = match policy::NTS.oldest {
    TlsVersion::Tls12 => SslVersion::TLS1_2,
    TlsVersion::Tls13 => SslVersion::TLS1_3,
};

/// The time a server's certificate is judged at, and how, for a clock that
/// may not be set yet (Q-244, decision 0207): the chain is verified at the
/// later of the machine's clock and `epoch`, the image's date, before which
/// no clock of it can be right. While the clock is `unsynchronised`, two
/// verdicts of the date are not final:
///
/// - a certificate not valid yet is taken -- a clock far behind at boot
///   finds every certificate so, and would never be set;
/// - a certificate that ended *after the image's date* is taken as
///   [`Validity::Lapsed`] -- a clock far ahead, a battery-backed clock that
///   failed forward or one set years ahead by hand, finds every certificate
///   ended, and would never be set either (the owner's rule of 2026-12-22).
///   The caller counts a server so admitted only where a second,
///   independent operator agrees with it.
///
/// Whatever the verdict, a chain judged while the clock is not set was
/// judged at a moment that may not be the time: a certificate valid at
/// the image's date may have ended since. So every such chain carries its
/// [`Window`], the times all of its certificates are valid at, and the
/// caller counts its server only for a time it gives inside it -- a time
/// past a certificate's end is one no key of it may vouch for (the
/// coordinator's narrowing of 2026-12-22) -- and asks it again once the
/// clock is set.
///
/// A certificate that ended before the image's date is refused whatever
/// the clock says: no clock of the image's was ever at a time it was
/// valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dates {
    /// The image's date, in seconds since 1970: the earliest time it can
    /// be.
    pub epoch: i64,
    /// Whether the machine's clock is not set yet.
    pub unsynchronised: bool,
}

impl Dates {
    /// The moment a chain is verified at: the later of `now` and the epoch.
    fn moment(self, now: i64) -> i64 {
        now.max(self.epoch)
    }

    /// Whether OpenSSL's verdict on the certificate `context` stands at,
    /// by these dates, while the clock is not set -- the one time this is
    /// asked: a verdict that passed stands, and so does one of a
    /// certificate not valid yet, and one of a certificate that ended after
    /// the image's date, which `judged` keeps as lapsed; nothing else does.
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
                let taken = self.ended_since_the_image(context).is_some();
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
    /// where that is no earlier than the image's date.
    fn ended_since_the_image(self, context: &X509StoreContextRef) -> Option<i64> {
        context
            .current_cert()
            .and_then(|certificate| unix_seconds(certificate.not_after()))
            .filter(|&ended| ended >= self.epoch)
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
    /// -- a certificate valid at the image's date may have ended since --
    /// and asks it again once the clock is set (decision 0207).
    Within {
        /// The times the chain is valid at.
        window: Window,
    },
    /// Judged while the clock is not set, ended at the moment it was
    /// judged at, after the image's date, and taken for it ([`Dates`]):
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

/// What the verdicts on a chain judged while the clock is not set kept:
/// the chain's latest start and earliest end, and whether one of its
/// certificates was taken as lapsed.
#[derive(Debug)]
struct Judged {
    /// The latest `notBefore` seen.
    begins: AtomicI64,
    /// The earliest `notAfter` seen.
    ends: AtomicI64,
    /// Whether a certificate was taken as lapsed.
    lapsed: AtomicBool,
}

impl Judged {
    /// Nothing seen yet.
    const fn new() -> Self {
        Self {
            begins: AtomicI64::new(i64::MIN),
            ends: AtomicI64::new(i64::MAX),
            lapsed: AtomicBool::new(false),
        }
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
    connector: SslConnector,
}

impl fmt::Debug for NtsClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("NtsClient").finish_non_exhaustive()
    }
}

impl NtsClient {
    /// A client trusting the machine's store as [`trust`] finds it --
    /// `SSL_CERT_FILE` and `SSL_CERT_DIR` where they are set, as a test
    /// image's world names its own authority, the distribution's otherwise.
    ///
    /// # Errors
    ///
    /// [`Error::Untrusted`] where the machine has no store or it yields no
    /// root; [`Error::Unmade`] where OpenSSL would not make the client.
    pub fn machine() -> Result<Self, Error> {
        Self::trusting(trust::machine)
    }

    /// [`NtsClient::machine`], with the machine's store as `machine` finds
    /// it.
    fn trusting(
        machine: impl FnOnce() -> Result<trust::Store, trust::Error>,
    ) -> Result<Self, Error> {
        Ok(Self {
            connector: super::machine_connector(builder()?, machine)?,
        })
    }

    /// A client that trusts the roots `pem` holds, and only them: for a
    /// world a test stands up itself.
    ///
    /// # Errors
    ///
    /// [`Error::Rootless`] where `pem` holds no certificate, and
    /// [`Error::Unmade`] where OpenSSL cannot read it, or would not make
    /// the client.
    pub fn trusting_only(pem: &[u8]) -> Result<Self, Error> {
        let store = super::roots(pem)?;
        let mut builder = builder()?;
        builder.set_verify_cert_store(store).map_err(unmade)?;
        Ok(Self {
            connector: builder.build(),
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
        let mut configured = self.connector.configure().map_err(unmade)?;
        configured.param_mut().set_time(dates.moment(now));
        let judged = Arc::new(Judged::new());
        if dates.unsynchronised {
            // Every verdict OpenSSL reaches is handed here, one a
            // certificate of the chain at least, and judged by the dates'
            // rule.
            let told = Arc::clone(&judged);
            configured.set_verify_callback(SslVerifyMode::PEER, move |verified, context| {
                dates.stands(verified, context, &told)
            });
        }
        let stream = configured
            .connect(host, stream)
            .map(Stream)
            .map_err(|error| Error::Unmet {
                host: host.to_owned(),
                why: unmet(error),
            })?;
        // OpenSSL's client refuses a protocol it did not offer, so what
        // is left is a server that agreed none.
        if stream.protocol() != Some(NTS_PROTOCOL) {
            return Err(Error::Unagreed {
                host: host.to_owned(),
            });
        }
        let validity = if dates.unsynchronised {
            judged.validity()
        } else {
            Validity::Current
        };
        Ok((stream, validity))
    }
}

/// A server of NTS's key exchange, showing one certificate and its chain.
pub struct NtsServer {
    acceptor: SslAcceptor,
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
    /// [`Error::Unmade`] where OpenSSL reads no certificate or key, or the
    /// key is not the certificate's.
    pub fn presenting(certificate: &[u8], key: &[u8]) -> Result<Self, Error> {
        let made = (|| {
            let own = X509::from_pem(certificate)?;
            let key = PKey::private_key_from_pem(key)?;
            let mut acceptor = server::acceptor(&own, &key)?;
            // The NTS server's groups in place of every server's: the
            // classical after the hybrids, for a network's clients that
            // have none (EX-8).
            acceptor.set_groups_list(policy::NTS.server_groups)?;
            for above in X509::stack_from_pem(certificate)?.into_iter().skip(1) {
                acceptor.add_extra_chain_cert(above)?;
            }
            acceptor.set_alpn_select_callback(|_, offered| {
                agreed(offered).ok_or(AlpnError::ALERT_FATAL)
            });
            Ok(Self {
                acceptor: acceptor.build(),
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
    /// certificate -- a `name` with a NUL in it, which no certificate can
    /// name, among them.
    pub fn self_certified(name: &str) -> Result<(String, SecretString), Error> {
        let made = (|| {
            let curve = EcGroup::from_curve_name(Nid::SECP384R1)?;
            let key = PKey::from_ec_key(EcKey::generate(&curve)?)?;
            let certificate = server::certified(name, &key)?.to_pem()?;
            let key = key.private_key_to_pem_pkcs8()?;
            // PEM is ASCII alone: read as text, nothing is lost.
            Ok((
                String::from_utf8_lossy(&certificate).into_owned(),
                SecretString::from(String::from_utf8_lossy(&key).into_owned()),
            ))
        })();
        made.map_err(unmade)
    }

    /// The handshake of a client over `stream`: the connection, once
    /// `ntske/1` is agreed, or why there is none. How long each step may
    /// take is the stream's to say.
    ///
    /// # Errors
    ///
    /// [`Error::Unaccepted`] where the handshake failed -- a client that
    /// offered other protocols than `ntske/1` among them -- and
    /// [`Error::Unasked`] where it completed with a client that offered no
    /// protocol, which is then closed.
    pub fn accept<S: Read + Write>(&self, stream: S) -> Result<Stream<S>, Error> {
        let stream = self
            .acceptor
            .accept(stream)
            .map(Stream)
            .map_err(|error| Error::Unaccepted { why: unmet(error) })?;
        if stream.protocol() != Some(NTS_PROTOCOL) {
            stream.close();
            return Err(Error::Unasked);
        }
        Ok(stream)
    }
}

/// [`NTS_PROTOCOL`] among the protocols a client `offered` by ALPN, as its
/// list writes them (RFC 7301 section 3.1), each after the byte of its
/// length: the entry in the list, or none where it is not there -- nor
/// after an entry the list cuts short, where reading ends.
fn agreed(offered: &[u8]) -> Option<&[u8]> {
    let mut rest = offered;
    while let Some((&length, after)) = rest.split_first() {
        let (protocol, next) = after.split_at_checked(usize::from(length))?;
        if protocol == NTS_PROTOCOL {
            return Some(protocol);
        }
        rest = next;
    }
    None
}

/// The machine's clock, in seconds since 1970: nought for a clock before
/// it, which no clock of a machine that runs is.
fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        })
}

/// OpenSSL's client for the key exchange: the policy's oldest version,
/// every client's [`GROUPS`], and [`NTS_PROTOCOL`] offered.
fn builder() -> Result<SslConnectorBuilder, Error> {
    let made = (|| {
        let mut builder = SslConnector::builder(SslMethod::tls_client())?;
        builder.set_min_proto_version(Some(OLDEST))?;
        builder.set_groups_list(GROUPS)?;
        builder.set_alpn_protos(OFFERED)?;
        Ok(builder)
    })();
    made.map_err(unmade)
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::mpsc;

    use atomos_openssl::asn1::Asn1Time;
    use atomos_openssl::bn::BigNum;
    use atomos_openssl::ec::{EcGroup, EcKey};
    use atomos_openssl::hash::MessageDigest;
    use atomos_openssl::nid::Nid;
    use atomos_openssl::pkey::{PKey, Private};
    use atomos_openssl::ssl::{
        AlpnError, SslAcceptor, SslConnector, SslConnectorBuilder, SslMethod, SslVerifyMode,
        SslVersion,
    };
    use atomos_openssl::x509::extension::{BasicConstraints, SubjectAlternativeName};
    use atomos_openssl::x509::{X509, X509NameBuilder};
    use atomos_testkit::timeout::Timeout;

    use super::{Dates, NTS_PROTOCOL, NtsClient, NtsServer, OFFERED, Validity, Window, now};
    use crate::tls::tests::connected;
    use crate::tls::{Error, Uninterrupted, hello, trust};

    /// A day, in seconds.
    const DAY: i64 = 86_400;

    /// A key of P-256 and a certificate it signs itself for `name`, valid
    /// from `from` to `until`, seconds since 1970: its own root.
    fn certified(name: &str, from: i64, until: i64) -> (X509, PKey<Private>) {
        let curve = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("P-256");
        let key = PKey::from_ec_key(EcKey::generate(&curve).expect("a key")).expect("a key");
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
        builder.sign(&key, MessageDigest::sha256()).expect("signed");
        (builder.build(), key)
    }

    /// A key of P-256 and a certificate for `name`, valid from `from` to
    /// `until`, issued by `authority`: a server's, as a public authority
    /// issues it under its root -- or, where `issuing`, an intermediate
    /// authority's, which issues servers' in turn.
    fn issued(
        name: &str,
        (from, until): (i64, i64),
        authority: (&X509, &PKey<Private>),
        issuing: bool,
    ) -> (X509, PKey<Private>) {
        let (own, key) = certified(name, from, until);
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
        let names = SubjectAlternativeName::new()
            .dns(name)
            .build()
            .expect("its names");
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
            .sign(authority.1, MessageDigest::sha256())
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
                super::agreed(offered).ok_or(AlpnError::ALERT_FATAL)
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
        NtsClient::trusting_only(&certificate.to_pem().expect("its PEM")).expect("a client")
    }

    /// The dates of a machine whose image is `epoch` and whose clock is
    /// set, or not.
    fn dates(epoch: i64, unsynchronised: bool) -> Dates {
        Dates {
            epoch,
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
                "Time Test Issuing",
                (today - 400 * DAY, ended),
                (&root.0, &root.1),
                true,
            );
            let leaf = issued(
                "time.test",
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
                "Time Test Issuing",
                (today - 400 * DAY, authority_ended),
                (&root.0, &root.1),
                true,
            );
            let leaf = issued(
                "time.test",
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
            "Time Test Issuing",
            (today - DAY, today + 365 * DAY),
            (&root.0, &root.1),
            true,
        );
        let leaf = issued(
            "time.test",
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
    fn a_chain_is_judged_at_the_epoch_where_the_clock_is_behind_it() {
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
        // And one that ended before the epoch stays ended, however far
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
        assert!(said.contains("protocol version"), "{said}");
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
        let client = NtsClient::trusting(|| Ok(store.clone())).expect("a client");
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
        let client = NtsClient::trusting(|| Ok(store.clone())).expect("a client");
        let (port, _server) = served(&world, &key, Answer::Agreeing, ("x", Vec::new(), 1));
        let said = client
            .connect("time.test", connected(port), dates(0, false))
            .map(|_| ())
            .expect_err("refused")
            .to_string();
        assert!(said.contains("certificate verify failed"), "{said}");
        std::fs::write(temporary.path().join("roots.pem"), "").expect("emptied");
        let error = NtsClient::trusting(|| Ok(store))
            .map(|_| ())
            .expect_err("refused");
        assert!(
            matches!(error, Error::Untrusted(_)),
            "{}",
            atomos_error::said(&error)
        );
        assert!(NtsClient::machine().is_ok());
    }

    #[test]
    fn roots_that_do_not_read_are_refused_in_openssl_s_words() {
        let error = NtsClient::trusting_only(b"-----BEGIN CERTIFICATE-----\nAAAA\n")
            .map(|_| ())
            .expect_err("refused");
        assert!(
            error.to_string().starts_with("OpenSSL's TLS client: "),
            "{}",
            atomos_error::said(&error)
        );
        let error = NtsClient::trusting_only(b"")
            .map(|_| ())
            .expect_err("refused");
        assert!(matches!(error, Error::Rootless));
        // The machine's clock, read as the moment a chain is judged at.
        assert!(now() > 1_700_000_000);
    }

    /// A stream whose every byte read is kept: what the server sent, from
    /// its hello on, for [`hello::read`] to say the group it agreed.
    struct Recorded {
        stream: Uninterrupted<TcpStream>,
        heard: Vec<u8>,
    }

    impl Read for Recorded {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            let read = self.stream.read(buffer)?;
            self.heard.extend_from_slice(&buffer[..read]);
            Ok(read)
        }
    }

    impl Write for Recorded {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.stream.write(bytes)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.stream.flush()
        }
    }

    /// A root, and a certificate for `time.test` an intermediate authority
    /// under it issued: the root's PEM, the server's chain -- its own, then
    /// the intermediate's -- and its key's.
    fn chain() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let today = now();
        let root = certified("Time Test Root", today - DAY, today + DAY);
        let intermediate = issued(
            "Time Test Issuing",
            (today - DAY, today + DAY),
            (&root.0, &root.1),
            true,
        );
        let leaf = issued(
            "time.test",
            (today - DAY, today + DAY),
            (&intermediate.0, &intermediate.1),
            false,
        );
        let mut presented = leaf.0.to_pem().expect("its PEM");
        presented.extend(intermediate.0.to_pem().expect("its PEM"));
        (
            root.0.to_pem().expect("its PEM"),
            presented,
            leaf.1.private_key_to_pem_pkcs8().expect("its PEM"),
        )
    }

    /// `server` taking one connection on a port of the loopback's, bound to
    /// port 0 and held (§5d rule 37): the keys it exported under RFC 8915's
    /// label and the context of C2S of AES-SIV-CMAC-256, or why its
    /// handshake failed.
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

    /// OpenSSL's own client of TLS 1.3, `configure`d, asking the NTS server
    /// of [`chain`]: the group the server's hello agreed, or why the client
    /// was refused -- and the server's word on it.
    fn asked_by_openssl(
        configure: impl FnOnce(&mut SslConnectorBuilder),
    ) -> (Result<String, String>, Result<Vec<u8>, String>) {
        let (_, presented, key) = chain();
        let (port, server) =
            serving_nts(NtsServer::presenting(&presented, &key).expect("a server"));
        let mut builder = SslConnector::builder(SslMethod::tls_client()).expect("a client");
        builder.set_verify(SslVerifyMode::NONE);
        configure(&mut builder);
        let recorded = Recorded {
            stream: connected(port),
            heard: Vec::new(),
        };
        let client = builder
            .build()
            .connect("time.test", recorded)
            .map_err(crate::tls::unmet)
            .map(|mut tls| {
                // The server's close, or its refusal after the handshake.
                let _ = tls.read(&mut [0; 1]);
                hello::read(&tls.get_ref().heard)
                    .expect("a server's hello")
                    .map_or_else(String::new, |group| group.to_string())
            });
        (client, heard(&server))
    }

    #[test]
    fn the_nts_client_agrees_keys_with_the_nts_server_in_the_hybrid_group() {
        let (root, presented, key) = chain();
        let server = NtsServer::presenting(&presented, &key).expect("a server");
        assert_eq!(format!("{server:?}"), "NtsServer { .. }");
        let (port, listening) = serving_nts(server);
        let recorded = Recorded {
            stream: connected(port),
            heard: Vec::new(),
        };
        let (stream, validity) = NtsClient::trusting_only(&root)
            .expect("a client")
            .connect("time.test", recorded, dates(0, false))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        // The chain was shown whole: the client trusts the root alone.
        assert_eq!(validity, Validity::Current);
        assert_eq!(stream.protocol(), Some(NTS_PROTOCOL));
        let ours = stream
            .exported("EXPORTER-network-time-security", &[0, 0, 0, 15, 0], 32)
            .expect("exported");
        let group = hello::read(&stream.0.get_ref().heard).expect("a server's hello");
        assert_eq!(
            group.map(|group| group.to_string()).as_deref(),
            Some("X25519MLKEM768")
        );
        stream.close();
        assert_eq!(heard(&listening).expect("handshaken"), ours.expose_secret());
    }

    #[test]
    fn a_client_of_classical_groups_alone_is_served_and_the_hybrids_are_preferred() {
        // decision 0066's rule for every NTS port: a client of X25519
        // alone -- a device whose TLS library has no hybrid -- is served.
        let (client, server) = asked_by_openssl(|builder| {
            builder.set_alpn_protos(OFFERED).expect("ALPN");
            builder.set_groups_list("X25519").expect("groups");
        });
        assert_eq!(client.as_deref(), Ok("x25519"));
        assert!(server.is_ok(), "{server:?}");
        // One offering both hybrids is agreed the server's first.
        let (client, _) = asked_by_openssl(|builder| {
            builder.set_alpn_protos(OFFERED).expect("ALPN");
            builder
                .set_groups_list("X25519MLKEM768:SecP384r1MLKEM1024:X25519")
                .expect("groups");
        });
        assert_eq!(client.as_deref(), Ok("SecP384r1MLKEM1024"));
        // TLS 1.2 is no NTS (RFC 8915 section 3).
        let (client, server) = asked_by_openssl(|builder| {
            builder.set_alpn_protos(OFFERED).expect("ALPN");
            builder
                .set_max_proto_version(Some(SslVersion::TLS1_2))
                .expect("TLS 1.2");
        });
        assert!(client.expect_err("refused").contains("protocol version"));
        assert!(server.is_err());
    }

    #[test]
    fn a_client_that_offers_no_ntske_is_refused_with_no_application_protocol() {
        // Another protocol offered: the fatal alert, in the handshake (RFC
        // 7301 section 3.2).
        let (client, server) = asked_by_openssl(|builder| {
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
        let (client, server) = asked_by_openssl(|_| {});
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
        let (stream, _) = NtsClient::trusting_only(certificate.as_bytes())
            .expect("a client")
            .connect("time.test", connected(port), dates(0, false))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        stream.close();
        assert!(heard(&listening).is_ok());
        // A common name is 64 characters at most (RFC 5280, ub-common-name).
        let error = NtsServer::self_certified(&"a".repeat(65))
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
}
