// SPDX-License-Identifier: Apache-2.0

//! The client of NTS's key exchange (RFC 8915 section 4): TLS 1.3 alone
//! ([`policy::NTS`]), the key agreed in every client's [`GROUPS`] -- the
//! hybrid first -- the
//! protocol `ntske/1` asked for by ALPN and refused where the server does
//! not agree it, and a server's certificate checked against the machine's
//! trust store and its host name, its dates by the rule of [`Dates`].
//!
//! Its connection is a [`Stream`], whose [`Stream::exported`] is the
//! exporter NTS's keys come from (RFC 8915 section 5.1).

use std::fmt;
use std::io::{Read, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use openssl::ssl::{SslConnector, SslConnectorBuilder, SslMethod, SslVerifyMode, SslVersion};

use super::{Error, GROUPS, Stream, trust, unmade, unmet};
use crate::policy::{self, TlsVersion};

/// `X509_V_ERR_CERT_NOT_YET_VALID`, OpenSSL's verdict on a certificate
/// whose start is after the moment it is judged at, which the `openssl`
/// crate names no constant for: held to it by the test that takes such a
/// certificate while the clock is not set.
const NOT_YET_VALID: i32 = 9;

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
/// may not be set yet (Q-244): the chain is verified at the later of the
/// machine's clock and `epoch`, the image's date, before which no clock of
/// it can be right; and while the clock is `unsynchronised` a certificate
/// not valid yet is taken -- a clock far behind at boot finds every
/// certificate so, and would never be set -- and nothing else is. A
/// certificate that has expired is refused whatever the clock says: an
/// expired one cannot be made right by a clock that is behind, as the
/// epoch is a time the clock is at least at.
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
    /// A client trusting the machine's store as [`trust`] finds it, and
    /// the roots `also` holds beside it where it is given some -- PEM: the
    /// authority a test image's world certifies its time servers by, which
    /// no machine that ships is given.
    ///
    /// # Errors
    ///
    /// [`Error::Untrusted`] where the machine has no store or it yields no
    /// root; [`Error::Rootless`] where `also` holds no certificate;
    /// [`Error::Unmade`] where OpenSSL would not make the client.
    pub fn machine(also: Option<&[u8]>) -> Result<Self, Error> {
        Self::trusting(trust::machine, also)
    }

    /// [`NtsClient::machine`], with the machine's store as `machine` finds
    /// it.
    fn trusting(
        machine: impl FnOnce() -> Result<trust::Store, trust::Error>,
        also: Option<&[u8]>,
    ) -> Result<Self, Error> {
        let also = also.map(super::certificates).transpose()?;
        Ok(Self {
            connector: super::machine_connector(builder()?, machine, also.unwrap_or_default())?,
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
    /// agreed [`NTS_PROTOCOL`], or why there is none. How long each step may
    /// take is the stream's to say.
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
    ) -> Result<Stream<S>, Error> {
        self.connect_at(host, stream, dates, now())
    }

    /// [`NtsClient::connect`], the machine's clock reading `now`.
    fn connect_at<S: Read + Write>(
        &self,
        host: &str,
        stream: S,
        dates: Dates,
        now: i64,
    ) -> Result<Stream<S>, Error> {
        let mut configured = self.connector.configure().map_err(unmade)?;
        configured.param_mut().set_time(dates.moment(now));
        if dates.unsynchronised {
            // Every verdict OpenSSL reaches is handed here, and every one
            // stands but a date not reached yet.
            configured.set_verify_callback(SslVerifyMode::PEER, |verified, context| {
                verified || context.error().as_raw() == NOT_YET_VALID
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
        Ok(stream)
    }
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
    use std::io::Read as _;
    use std::net::TcpListener;
    use std::sync::mpsc;

    use atomos_testkit::timeout::Timeout;
    use openssl::asn1::Asn1Time;
    use openssl::bn::BigNum;
    use openssl::ec::{EcGroup, EcKey};
    use openssl::hash::MessageDigest;
    use openssl::nid::Nid;
    use openssl::pkey::{PKey, Private};
    use openssl::ssl::{AlpnError, SslAcceptor, SslMethod, SslVersion};
    use openssl::x509::extension::{BasicConstraints, SubjectAlternativeName};
    use openssl::x509::{X509, X509NameBuilder};
    use secrecy::ExposeSecret as _;

    use super::{Dates, NTS_PROTOCOL, NtsClient, OFFERED, now};
    use crate::tls::tests::connected;
    use crate::tls::{Error, Uninterrupted, trust};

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
        let subject = subject.build();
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
            .build(&builder.x509v3_context(None, None))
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
            .build(&builder.x509v3_context(Some(authority.0), None))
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
                openssl::ssl::select_next_proto(b"\x07ntske/1", offered).ok_or(AlpnError::NOACK)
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
                Err(error) => Err(atomos_journal::said(&error)),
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
        let stream = client(&certificate)
            .connect("time.test", connected(port), dates(0, false))
            .expect("connected");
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
        // One that agrees a protocol the client never offered is refused
        // by OpenSSL's client in the handshake itself.
        let (port, _server) = served(&certificate, &key, Answer::Another, ("x", Vec::new(), 1));
        let error = client(&certificate)
            .connect("time.test", connected(port), dates(0, false))
            .map(|_| ())
            .expect_err("refused");
        assert!(
            matches!(error, Error::Unmet { .. }),
            "{}",
            atomos_journal::said(&error)
        );
    }

    #[test]
    fn an_expired_certificate_is_refused_whether_or_not_the_clock_is_set() {
        let today = now();
        let (certificate, key) = certified("time.test", today - 3 * DAY, today - DAY);
        for unsynchronised in [false, true] {
            let (port, _server) =
                served(&certificate, &key, Answer::Agreeing, ("x", Vec::new(), 1));
            let said = client(&certificate)
                .connect("time.test", connected(port), dates(0, unsynchronised))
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
        let stream = client(&certificate)
            .connect("time.test", connected(port), dates(0, true))
            .expect("connected");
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
        let stream = client(&root.0)
            .connect_at("time.test", connected(port), dates(image, true), dead)
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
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
        let stream = client(&certificate)
            .connect_at(
                "time.test",
                connected(port),
                dates(today + 2 * DAY, false),
                today,
            )
            .expect("connected");
        stream.close();
        // And one that expired before the epoch stays expired, however far
        // behind the clock.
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
        let mut acceptor =
            SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).expect("made");
        acceptor
            .set_max_proto_version(Some(SslVersion::TLS1_2))
            .expect("TLS 1.2");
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
    fn the_machine_s_client_takes_the_roots_given_beside_its_store() {
        // The store a test hands in yields one root of its own; the world's
        // authority given beside it is trusted too, and nothing else.
        let today = now();
        let (world, key) = certified("time.test", today - DAY, today + DAY);
        let (other, _) = certified("other.test", today - DAY, today + DAY);
        let temporary = crate::tls::tests::directory("nts-store");
        std::fs::write(
            temporary.path().join("roots.pem"),
            other.to_pem().expect("its PEM"),
        )
        .expect("a store");
        let store = trust::Store {
            file: Some(trust::Place {
                path: temporary.path().join("roots.pem"),
                named_by: Some(trust::FILE_VARIABLE),
            }),
            directories: Vec::new(),
        };
        let pem = world.to_pem().expect("its PEM");
        let client = NtsClient::trusting(|| Ok(store.clone()), Some(&pem)).expect("a client");
        assert_eq!(format!("{client:?}"), "NtsClient { .. }");
        let (port, _server) = served(&world, &key, Answer::Agreeing, ("x", Vec::new(), 1));
        client
            .connect("time.test", connected(port), dates(0, false))
            .expect("connected")
            .close();
        // Without it, the world's server is refused.
        let client = NtsClient::trusting(|| Ok(store.clone()), None).expect("a client");
        let (port, _server) = served(&world, &key, Answer::Agreeing, ("x", Vec::new(), 1));
        let said = client
            .connect("time.test", connected(port), dates(0, false))
            .map(|_| ())
            .expect_err("refused")
            .to_string();
        assert!(said.contains("certificate verify failed"), "{said}");
        // Roots given that hold none, and a store that yields none.
        let error = NtsClient::trusting(|| Ok(store.clone()), Some(b""))
            .map(|_| ())
            .expect_err("refused");
        assert!(matches!(error, Error::Rootless));
        std::fs::write(temporary.path().join("roots.pem"), "").expect("emptied");
        let error = NtsClient::trusting(|| Ok(store), None)
            .map(|_| ())
            .expect_err("refused");
        assert!(
            matches!(error, Error::Untrusted(_)),
            "{}",
            atomos_journal::said(&error)
        );
        assert!(NtsClient::machine(None).is_ok());
    }

    #[test]
    fn roots_that_do_not_read_are_refused_in_openssl_s_words() {
        let error = NtsClient::trusting_only(b"-----BEGIN CERTIFICATE-----\nAAAA\n")
            .map(|_| ())
            .expect_err("refused");
        assert!(
            error.to_string().starts_with("OpenSSL's TLS client: "),
            "{}",
            atomos_journal::said(&error)
        );
        let error = NtsClient::trusting_only(b"")
            .map(|_| ())
            .expect_err("refused");
        assert!(matches!(error, Error::Rootless));
        // The machine's clock, read as the moment a chain is judged at.
        assert!(now() > 1_700_000_000);
    }
}
