// SPDX-License-Identifier: Apache-2.0

//! The server of DNS over TLS (RFC 7858), `atomos-resolver-tls`'s: TLS 1.3
//! alone under the profile atomos's servers speak to the outside
//! ([`policy::TLS_SERVING`]) -- its groups and its suites, in the server's
//! order -- showing one certificate and the chain above it, as the keyring
//! issues `dns.pem`, and saying the times at which every certificate it
//! shows is valid ([`ResolverServer::window`]), read once as it is made,
//! by which its front presents none outside them.
//! ALPN's `dot` (RFC 7858 section 3.1's registration, the IANA's TLS
//! Application-Layer Protocol Negotiation registry) is agreed with a
//! client that offers it; a client that offers other protocols alone gets
//! the fatal `no_application_protocol` alert (RFC 7301 section 3.2), and
//! one that offers none -- Unbound's own client offers none -- is served
//! as RFC 7301 has it, without a protocol.
//!
//! And its client, [`ResolverClient`], the time service's (decision 0207,
//! "names over TLS"): TLS 1.3 alone under the suites of atomos's clients
//! towards a server ([`policy::TLS_FOREIGN`]), `dot` offered, the server's
//! certificate checked against the roots it is given alone -- the
//! project's, never the machine's store -- and the name asked for, its
//! dates judged by the rule of [`Dates`] as an [`super::NtsClient`]'s are.

use std::fmt;
use std::io::{Read, Write};

use atomos_openssl::asn1::{Asn1Time, Asn1TimeRef};
use atomos_openssl::error::ErrorStack;
use atomos_openssl::pkey::PKey;
use atomos_openssl::ssl::{
    SslAcceptor, SslConnector, SslConnectorBuilder, SslMethod, SslVersion, Unagreed,
    select_next_proto,
};
use atomos_openssl::x509::{X509, X509Ref};

use super::{
    Dates, Error, GROUPS, Stream, Validity, Window, failed, nts, roots, server, unmade, unmet,
};
use crate::policy::{self, Peer};

/// The protocol DNS over TLS is asked for by ALPN.
pub const DOT_PROTOCOL: &[u8] = b"dot";

/// [`DOT_PROTOCOL`] as ALPN's list writes it, after the byte of its
/// length (RFC 7301 section 3.1): what the server agrees among a client's
/// offer.
const AGREED: &[u8] = b"\x03dot";

/// A server of DNS over TLS, showing one certificate and its chain.
pub struct ResolverServer {
    acceptor: SslAcceptor,
    /// The times at which every certificate it shows is valid.
    window: Window,
}

impl fmt::Debug for ResolverServer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResolverServer")
            .finish_non_exhaustive()
    }
}

impl ResolverServer {
    /// A server showing `certificate` -- PEM, its own first and the chain
    /// above it after, as `dns.pem` holds it -- under `key`, PEM.
    ///
    /// It serves the visitor's profile of the profiles by peer
    /// ([`Peer::Visitor`], D-20261227-1555-8), never the one between the
    /// project's machines alone ([`Peer::Own`]): a router's networks have
    /// other devices than the project's machines -- a person's phone on a
    /// guest network -- and each is served as a visitor is
    /// (D-20261231-0725-3). [`Peer::Own`] is for a network the plan says
    /// only the project's machines join, and no plan says so today.
    ///
    /// Its certificate's dates, and those of each certificate of the chain
    /// above it, are read once, as it is made: its window
    /// ([`ResolverServer::window`]). It shows them whatever the clock says
    /// -- OpenSSL's server judges no date of its own -- and its front judges
    /// whether to present them at all.
    ///
    /// # Errors
    ///
    /// [`Error::Unmade`] where OpenSSL reads no certificate or key, the key
    /// is not the certificate's, or a certificate's dates cannot be counted
    /// in seconds since 1970.
    pub fn presenting(certificate: &[u8], key: &[u8]) -> Result<Self, Error> {
        Self::presenting_to(certificate, key, Peer::Visitor(None))
    }

    /// [`ResolverServer::presenting`], speaking the profile of `peer`.
    fn presenting_to(certificate: &[u8], key: &[u8], peer: Peer) -> Result<Self, Error> {
        let made = (|| {
            let own = X509::from_pem(certificate)?;
            let key = PKey::private_key_from_pem(key)?;
            let mut acceptor = server::acceptor(&own, &key, peer)?;
            let mut window = dated(&own)?;
            for above in X509::stack_from_pem(certificate)?.into_iter().skip(1) {
                let its = dated(&above)?;
                window = Window {
                    begins: window.begins.max(its.begins),
                    ends: window.ends.min(its.ends),
                };
                acceptor.add_extra_chain_cert(above)?;
            }
            acceptor.set_alpn_select_callback(|_, offered| {
                agreed(offered).ok_or(Unagreed::ALERT_FATAL)
            });
            Ok(Self {
                acceptor: acceptor.build(),
                window,
            })
        })();
        made.map_err(unmade)
    }

    /// The times at which every certificate it shows is valid, in seconds
    /// since 1970: from the latest `notBefore` of its certificate and the
    /// chain above it to the earliest `notAfter`, read once as it was made.
    /// A time outside it is one at which a client that checks the dates by
    /// a clock that is set refuses the chain.
    #[must_use]
    pub const fn window(&self) -> Window {
        self.window
    }

    /// The handshake of a client over `stream`: the connection, or why
    /// there is none. How long each step may take is the stream's to say.
    ///
    /// # Errors
    ///
    /// [`Error::Unaccepted`] where the handshake failed -- a client that
    /// offered other protocols than `dot` alone among them.
    pub fn accept<S: Read + Write>(&self, stream: S) -> Result<Stream<S>, Error> {
        self.acceptor
            .accept(stream)
            .map(Stream::unjudged)
            .map_err(|error| Error::Unaccepted { why: unmet(error) })
    }
}

/// The times `certificate` is valid at, its own `notBefore` and `notAfter`
/// in seconds since 1970.
fn dated(certificate: &X509Ref) -> Result<Window, ErrorStack> {
    Ok(Window {
        begins: seconds(certificate.not_before())?,
        ends: seconds(certificate.not_after())?,
    })
}

/// `time` in seconds since 1970.
fn seconds(time: &Asn1TimeRef) -> Result<i64, ErrorStack> {
    let since = Asn1Time::from_unix(0)?.diff(time)?;
    Ok(i64::from(since.days) * 86_400 + i64::from(since.secs))
}

/// [`DOT_PROTOCOL`] among the protocols a client `offered` by ALPN, as its
/// list writes them: the entry in the list, or none where it is not there
/// -- nor after an entry the list cuts short.
fn agreed(offered: &[u8]) -> Option<&[u8]> {
    select_next_proto(AGREED, offered)
}

/// A client of DNS over TLS (RFC 7858): TLS 1.3 alone under the server
/// profile's 256-bit suites -- what [`ResolverServer`] speaks, and what
/// Unbound asks the project's resolvers with -- the key agreed in every
/// client's [`GROUPS`], [`DOT_PROTOCOL`] offered by ALPN, and the server's
/// certificate checked against the roots it was made with alone and the
/// name it is asked for, its dates by the rule of [`Dates`] (decision 0207,
/// "names over TLS").
pub struct ResolverClient {
    connector: SslConnector,
}

impl fmt::Debug for ResolverClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResolverClient")
            .finish_non_exhaustive()
    }
}

impl ResolverClient {
    /// A client that trusts the roots `pem` holds, and only them: the
    /// project's root, which alone certifies its resolvers -- never the
    /// machine's store of the world's authorities.
    ///
    /// # Errors
    ///
    /// [`Error::Rootless`] where `pem` holds no certificate, and
    /// [`Error::Unmade`] where OpenSSL cannot read it, or would not make
    /// the client.
    pub fn trusting_only(pem: &[u8]) -> Result<Self, Error> {
        let store = roots(pem)?;
        let mut builder = builder()?;
        builder.set_verify_cert_store(store).map_err(unmade)?;
        Ok(Self {
            connector: builder.build(),
        })
    }

    /// The handshake for the resolver `host` over `stream`, its certificate
    /// judged by `dates`: the connection, and how its certificate was
    /// taken -- or why there is none. How long each step may take is the
    /// stream's to say.
    ///
    /// # Errors
    ///
    /// [`Error::Unmade`] where OpenSSL would not configure the connection,
    /// [`Error::Transport`] where the stream failed inside the handshake,
    /// and [`Error::Unmet`] where the handshake was refused -- the
    /// certificate's verdict among them.
    pub fn connect<S: Read + Write>(
        &self,
        host: &str,
        stream: S,
        dates: Dates,
    ) -> Result<(Stream<S>, Validity), Error> {
        self.connect_at(host, stream, dates, nts::now())
    }

    /// [`ResolverClient::connect`], the machine's clock reading `now`.
    fn connect_at<S: Read + Write>(
        &self,
        host: &str,
        stream: S,
        dates: Dates,
        now: i64,
    ) -> Result<(Stream<S>, Validity), Error> {
        self.presented_at(host, stream, dates, now)
            .map(|(stream, validity, _)| (stream, validity))
    }

    /// A look at the resolver `host`'s front over `stream`, its chain
    /// judged by `dates` as [`ResolverClient::connect`] judges it: the
    /// handshake alone, nothing asked, the connection closed as TLS closes
    /// one -- and when the chain it presented ends, its own certificate and
    /// the one that issued it, on a router's front its issuing
    /// intermediate (decision 0392). What the time service looks at every
    /// day of each of the project's resolvers (REQ-TIME-287).
    ///
    /// # Errors
    ///
    /// As [`ResolverClient::connect`], and [`Error::OutOfTime`] where the
    /// handshake was refused for a certificate's dates -- ended, or not
    /// valid yet -- with those dates (REQ-TIME-288).
    pub fn look<S: Read + Write>(
        &self,
        host: &str,
        stream: S,
        dates: Dates,
    ) -> Result<nts::Ends, Error> {
        self.look_at(host, stream, dates, nts::now())
    }

    /// [`ResolverClient::look`], the machine's clock reading `now`.
    pub(super) fn look_at<S: Read + Write>(
        &self,
        host: &str,
        stream: S,
        dates: Dates,
        now: i64,
    ) -> Result<nts::Ends, Error> {
        let (stream, _, ends) = self.presented_at(host, stream, dates, now)?;
        stream.close();
        Ok(ends)
    }

    /// The handshake of [`ResolverClient::connect`], the machine's clock
    /// reading `now`: the connection, how its chain was taken and when it
    /// ends -- or why there is none, a refusal for a certificate's dates
    /// told apart from every other ([`refused_in_time`]).
    fn presented_at<S: Read + Write>(
        &self,
        host: &str,
        stream: S,
        dates: Dates,
        now: i64,
    ) -> Result<(Stream<S>, Validity, nts::Ends), Error> {
        nts::dated(
            &self.connector,
            (host, stream),
            (dates, now),
            // No revocation source yet: the front's chain ends in the
            // project's own root, whose lists 05-privaterevocation reads
            // (decision 0415, M4.296), and gives this client its `Checked`.
            None,
            |error, untimely| refused_in_time(host, error, untimely),
        )
    }
}

/// Why a handshake with the resolver `host` did not come to a connection,
/// as [`failed`] says it -- but [`Error::OutOfTime`] where the verdict that
/// refused it was a certificate's dates, `untimely`: so that the time
/// service tells a router whose certificate ended, which nobody updated
/// for ninety days, apart from every other refusal (REQ-TIME-288).
fn refused_in_time<S>(
    host: &str,
    error: atomos_openssl::ssl::Unfinished<S>,
    untimely: Option<nts::Untimely>,
) -> Error {
    match (failed(host, error), untimely) {
        (Error::Unmet { host, why }, Some(certificate)) => Error::OutOfTime {
            host,
            why,
            certificate,
        },
        (error, _) => error,
    }
}

/// OpenSSL's client of DNS over TLS: TLS 1.3 alone, [`policy::TLS_FOREIGN`]'s
/// suites, every client's [`GROUPS`], and [`DOT_PROTOCOL`] offered.
fn builder() -> Result<SslConnectorBuilder, Error> {
    let made = (|| {
        let mut builder = SslConnector::builder(SslMethod::tls_client())?;
        builder.set_min_proto_version(Some(SslVersion::TLS1_3))?;
        builder.set_ciphersuites(policy::TLS_FOREIGN.tls13_suites)?;
        builder.set_groups_list(GROUPS)?;
        builder.set_alpn_protos(AGREED)?;
        Ok(builder)
    })();
    made.map_err(unmade)
}

#[cfg(test)]
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
mod tests {
    //! The server held to RFC 7858 and RFC 7301 by OpenSSL's own client of
    //! TLS 1.3 (technique: equivalence partitioning over what a client
    //! offers by ALPN -- `dot`, another protocol alone, none -- and over the
    //! credentials -- read and matching, unread, of another key).

    use std::io::Read as _;
    use std::net::TcpListener;
    use std::sync::mpsc;

    use atomos_openssl::pkey::{PKey, Private};
    use atomos_openssl::ssl::{SslConnector, SslConnectorBuilder, SslMethod, SslVerifyMode};
    use atomos_openssl::x509::X509;
    use atomos_testkit::timeout::Timeout;

    use super::{AGREED, DOT_PROTOCOL, ResolverClient, ResolverServer, agreed};
    use crate::key::{Kind, PrivateKey};
    use crate::policy::Peer;
    use crate::tls::nts::tests::{DAY, certified, issued};
    use crate::tls::server::tests::accepted;
    use crate::tls::tests::{again, connected, directory};
    use crate::tls::{Dates, Error, Validity, Window, nts, server, system};

    /// A certificate for `gw.test` its own P-384 key signs, and the key,
    /// both PEM.
    fn credentials() -> (Vec<u8>, Vec<u8>) {
        let key = PrivateKey::generated(Kind::EcdsaP384).expect("a key");
        let certificate = server::certified("gw.test", &key).expect("a certificate");
        (
            certificate.x509.to_pem().expect("its PEM"),
            key.key
                .private_key_to_pem_pkcs8()
                .expect("its PEM")
                .expose_secret()
                .to_vec(),
        )
    }

    /// What the server said of a handshake: the protocol it agreed, where
    /// it agreed one, or why the handshake failed.
    type Served = Result<Option<Vec<u8>>, String>;

    /// What the client said of it: the group and the version the session
    /// agreed, or why it was refused.
    type Met = Result<(String, String), String>;

    /// `server` taking one connection on a port of the loopback's, bound to
    /// port 0 and held (§5d rule 37), and saying what it made of it.
    fn serving(server: ResolverServer) -> (u16, mpsc::Receiver<Served>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let (said, heard) = mpsc::channel();
        std::thread::spawn(move || {
            let answered = server.accept(accepted(&listener)).map_or_else(
                |error| Err(atomos_error::said(&error)),
                |stream| {
                    let agreed = stream.protocol().map(<[u8]>::to_vec);
                    stream.close();
                    Ok(agreed)
                },
            );
            let _ = said.send(answered);
        });
        (port, heard)
    }

    /// OpenSSL's own client of TLS 1.3, `configure`d, asking a server of
    /// [`credentials`]: the group and the version the session agreed, or
    /// why the client was refused -- and the server's word on it.
    fn asked(configure: impl FnOnce(&mut SslConnectorBuilder)) -> (Met, Served) {
        let (certificate, key) = credentials();
        asked_of(
            ResolverServer::presenting(&certificate, &key).expect("a server"),
            configure,
        )
    }

    /// [`asked`], of a server of [`credentials`] speaking the profile of
    /// `peer`.
    fn asked_as(peer: Peer, configure: impl FnOnce(&mut SslConnectorBuilder)) -> (Met, Served) {
        let (certificate, key) = credentials();
        asked_of(
            ResolverServer::presenting_to(&certificate, &key, peer).expect("a server"),
            configure,
        )
    }

    /// [`asked`], of `server`.
    fn asked_of(
        server: ResolverServer,
        configure: impl FnOnce(&mut SslConnectorBuilder),
    ) -> (Met, Served) {
        let (port, server) = serving(server);
        let mut builder = SslConnector::builder(SslMethod::tls_client()).expect("a client");
        builder.set_verify(SslVerifyMode::NONE);
        configure(&mut builder);
        let client = builder
            .build()
            .connect("gw.test", connected(port))
            .map_err(crate::tls::unmet)
            .map(|mut tls| {
                let _ = tls.read(&mut [0; 1]);
                (
                    tls.ssl().group_name().unwrap_or_default().to_owned(),
                    tls.ssl().version_str().to_owned(),
                )
            });
        let heard = server
            .recv_timeout(Timeout::Answer.duration())
            .expect("the server's word");
        (client, heard)
    }

    #[test]
    fn a_client_offering_dot_is_agreed_it_over_tls_1_3_in_the_hybrid_group() {
        let (client, server) = asked(|builder| {
            builder.set_alpn_protos(AGREED).expect("ALPN");
        });
        assert_eq!(
            client,
            Ok(("X25519MLKEM768".to_owned(), "TLSv1.3".to_owned()))
        );
        assert_eq!(server, Ok(Some(DOT_PROTOCOL.to_vec())));
    }

    #[test]
    fn a_client_offering_no_protocol_is_served_without_one() {
        // Unbound's client of DNS over TLS offers none (RFC 7301: served
        // all the same).
        let (client, server) = asked(|_| {});
        assert!(client.is_ok(), "{client:?}");
        assert_eq!(server, Ok(None));
    }

    #[test]
    fn a_client_offering_another_protocol_alone_is_refused_with_no_application_protocol() {
        let (client, server) = asked(|builder| {
            builder.set_alpn_protos(b"\x02h2").expect("ALPN");
        });
        let why = client.expect_err("refused");
        assert!(why.contains("no application protocol"), "{why}");
        assert!(
            server
                .expect_err("refused")
                .starts_with("TLS with a client: "),
        );
    }

    #[test]
    fn a_client_of_tls_1_2_or_of_classical_groups_alone_is_refused() {
        let (client, server) = asked(|builder| {
            builder
                .set_max_proto_version(Some(atomos_openssl::ssl::SslVersion::TLS1_2))
                .expect("TLS 1.2");
        });
        assert!(client.is_err(), "{client:?}");
        assert!(server.is_err(), "{server:?}");
        let (client, server) = asked(|builder| {
            builder.set_groups_list("X25519").expect("groups");
        });
        assert!(client.is_err(), "{client:?}");
        assert!(server.is_err(), "{server:?}");
    }

    /// Set in a test run again under the machine's `openssl.cnf`.
    const MACHINE: &str = "ATOMOS_CRYPTOGRAPHY_TEST_RESOLVER_MACHINE";

    /// The groups a device that is not one of the project's machines
    /// offers -- a person's phone on a guest network, as phones and
    /// browsers list them: the middle level's hybrid, its share sent, then
    /// classical groups; never the highest level, which atomos's machines
    /// alone ask for.
    const A_DEVICE_S_GROUPS: &str = "X25519MLKEM768:X25519:secp256r1:secp384r1";

    /// Whether this is the run under the machine's `openssl.cnf`
    /// ([`system::configuration`]); where it is not, this module's test
    /// `name` is run again under it, and this says no.
    fn under_the_machine_s_file(name: &str) -> bool {
        if std::env::var_os(MACHINE).is_some() {
            return true;
        }
        let temporary = directory("resolver-machine");
        let file = temporary.path().join("openssl.cnf");
        std::fs::write(&file, system::configuration()).expect("written");
        again(
            &format!("tls::resolver::tests::{name}"),
            &[(MACHINE, "1".as_ref()), ("OPENSSL_CONF", file.as_os_str())],
            &[],
        );
        false
    }

    /// Verifies: REQ-NET-528, REQ-CRYPTO-132. Technique: partition. Oracle: specification.
    ///
    /// Under the machine's `openssl.cnf`, the resolver serves a device that
    /// is not one of the project's machines -- the middle level's hybrid
    /// and classical groups offered, never the highest level -- in
    /// X25519MLKEM768 over TLS 1.3, `dot` agreed: the visitor's profile
    /// (D-20261231-0725-3). A program that says nothing of its own, and so
    /// offers the machine's groups, agrees the same, the share it sent
    /// taken.
    #[test]
    fn a_device_off_the_project_agrees_the_middle_hybrid() {
        if !under_the_machine_s_file("a_device_off_the_project_agrees_the_middle_hybrid") {
            return;
        }
        let hybrid: Met = Ok(("X25519MLKEM768".to_owned(), "TLSv1.3".to_owned()));
        let (client, server) = asked(|builder| {
            builder.set_groups_list(A_DEVICE_S_GROUPS).expect("groups");
            builder.set_alpn_protos(AGREED).expect("ALPN");
        });
        assert_eq!(client, hybrid);
        assert_eq!(server, Ok(Some(DOT_PROTOCOL.to_vec())));
        let (client, server) = asked(|_| {});
        assert_eq!(client, hybrid);
        assert_eq!(server, Ok(None));
    }

    /// Verifies: REQ-NET-528, REQ-CRYPTO-132. Technique: partition. Oracle: specification.
    ///
    /// The breaker of the test above: the same server made with the
    /// profile between the project's machines alone ([`Peer::Own`]) refuses
    /// that device, which offers none of its groups, under the machine's
    /// `openssl.cnf` -- while a program that says nothing of its own there,
    /// which lists the highest level, is asked again for it and served.
    #[test]
    fn a_server_for_machines_alone_refuses_a_device() {
        if !under_the_machine_s_file("a_server_for_machines_alone_refuses_a_device") {
            return;
        }
        let (client, server) = asked_as(Peer::Own, |builder| {
            builder.set_groups_list(A_DEVICE_S_GROUPS).expect("groups");
            builder.set_alpn_protos(AGREED).expect("ALPN");
        });
        assert!(client.is_err(), "{client:?}");
        assert!(server.is_err(), "{server:?}");
        let (client, server) = asked_as(Peer::Own, |_| {});
        assert_eq!(
            client,
            Ok(("SecP384r1MLKEM1024".to_owned(), "TLSv1.3".to_owned()))
        );
        assert_eq!(server, Ok(None));
    }

    #[test]
    fn a_list_that_cuts_dot_short_agrees_nothing() {
        assert_eq!(agreed(b"\x03dot"), Some(DOT_PROTOCOL));
        assert_eq!(agreed(b"\x02h2\x03dot"), Some(DOT_PROTOCOL));
        assert_eq!(agreed(b"\x03do"), None);
        assert_eq!(agreed(b"\x02h2"), None);
        assert_eq!(agreed(b""), None);
    }

    #[test]
    fn a_certificate_or_key_that_does_not_read_or_match_makes_no_server() {
        let (certificate, key) = credentials();
        let (_, other) = credentials();
        assert_eq!(
            format!(
                "{:?}",
                ResolverServer::presenting(&certificate, &key).expect("a server")
            ),
            "ResolverServer { .. }"
        );
        for (certificate, key) in [
            (&b"no certificate"[..], &key[..]),
            (&certificate[..], &b"no key"[..]),
            (&certificate[..], &other[..]),
        ] {
            let error = ResolverServer::presenting(certificate, key)
                .map(drop)
                .expect_err("refused");
            assert!(
                matches!(error, Error::Unmade { .. }),
                "{}",
                atomos_error::said(&error)
            );
        }
    }

    /// Verifies: REQ-NET-881. Technique: boundary. Oracle: specification.
    ///
    /// A server's window is its certificate's own dates where it shows
    /// that alone; shown with the chain above it, an authority that ends
    /// sooner ends the window there -- every certificate it shows valid
    /// inside it, none past it -- and one that began earlier moves nothing.
    #[test]
    fn a_server_s_window_is_where_every_certificate_it_shows_is_valid() {
        let today = nts::now();
        let root = certified("Project Test Root", today - 10 * DAY, today + 30 * DAY);
        let (leaf, key) = issued(
            &["gw.test"],
            (today - DAY, today + 90 * DAY),
            (&root.0, &root.1),
            false,
        );
        let key = key.private_key_to_pem_pkcs8().expect("its PEM");
        let own = leaf.to_pem().expect("its PEM");
        let alone = ResolverServer::presenting(&own, key.expose_secret()).expect("a server");
        assert_eq!(
            alone.window(),
            Window {
                begins: today - DAY,
                ends: today + 90 * DAY
            }
        );
        let chain = [own, root.0.to_pem().expect("its PEM")].concat();
        let chained = ResolverServer::presenting(&chain, key.expose_secret()).expect("a server");
        assert_eq!(
            chained.window(),
            Window {
                begins: today - DAY,
                ends: today + 30 * DAY
            }
        );
    }

    // The client the time service asks the router's resolver with for its
    // servers' names (decision 0207, "names over TLS"), held to the rule
    // its key exchange's chains are judged by, at a clock standing at its
    // image's date as at one that is set.

    /// The project's root, valid for years either side of `today`.
    fn project_root(today: i64) -> (X509, PKey<Private>) {
        certified("Project Test Root", today - 900 * DAY, today + 900 * DAY)
    }

    /// The resolver's front, presenting a certificate for `name` valid from
    /// `from` to `until` that `root` issued, for one connection on a port
    /// of the loopback's: the port, and the front's word on the handshake.
    fn front(
        name: &str,
        (from, until): (i64, i64),
        root: &(X509, PKey<Private>),
    ) -> (u16, mpsc::Receiver<Served>) {
        let (leaf, key) = issued(&[name], (from, until), (&root.0, &root.1), false);
        let server = ResolverServer::presenting(
            &leaf.to_pem().expect("its PEM"),
            key.private_key_to_pem_pkcs8()
                .expect("its PEM")
                .expose_secret(),
        )
        .expect("a server");
        serving(server)
    }

    /// A client trusting `root` alone.
    fn trusting(root: &X509) -> ResolverClient {
        ResolverClient::trusting_only(&root.to_pem().expect("its PEM")).expect("a client")
    }

    /// The image's date, and the two clocks a chain is judged by: one that
    /// stands at that date and is not set, and one that is set and reads
    /// `today`.
    fn clocks(image: i64, today: i64) -> [(Dates, i64); 2] {
        [
            (
                Dates {
                    floor: image,
                    unsynchronised: true,
                },
                image,
            ),
            (
                Dates {
                    floor: image,
                    unsynchronised: false,
                },
                today,
            ),
        ]
    }

    /// What a client trusting `root` made of a front for `named` with a
    /// certificate valid `valid`, issued by `issuer`, asked for `asked` by
    /// a clock `clock`: how the chain was taken, or why it was refused.
    fn judged(
        (root, issuer): (&X509, &(X509, PKey<Private>)),
        (named, valid): (&str, (i64, i64)),
        asked: &str,
        (dates, now): (Dates, i64),
    ) -> Result<Validity, String> {
        let (port, _front) = front(named, valid, issuer);
        trusting(root)
            .connect_at(asked, connected(port), dates, now)
            .map(|(stream, validity)| {
                stream.close();
                validity
            })
            .map_err(|error| atomos_error::said(&error))
    }

    /// Verifies: REQ-TIME-284. Technique: partition. Oracle: specification.
    ///
    /// A front whose certificate a root of somebody else's issued -- valid
    /// by its dates, named right -- is refused, by a clock at the image's
    /// date as by one that is set: no date rule excuses a chain that does
    /// not end in the project's root.
    #[test]
    fn a_front_certified_by_a_foreign_root_is_refused_by_either_clock() {
        let today = nts::now();
        let image = today - 30 * DAY;
        let ours = project_root(today);
        let foreign = certified("Foreign Test Root", today - 900 * DAY, today + 900 * DAY);
        for clock in clocks(image, today) {
            let why = judged(
                (&ours.0, &foreign),
                ("gw.test", (image - DAY, today + 90 * DAY)),
                "gw.test",
                clock,
            )
            .expect_err("a foreign root");
            assert!(why.contains("certificate verify failed"), "{why}");
        }
        // The same front under the project's root is taken: the root alone
        // made the difference.
        assert_eq!(
            judged(
                (&ours.0, &ours),
                ("gw.test", (image - DAY, today + 90 * DAY)),
                "gw.test",
                clocks(image, today)[1],
            ),
            Ok(Validity::Current)
        );
    }

    /// Verifies: REQ-TIME-284. Technique: partition. Oracle: specification.
    ///
    /// A front of the project's root whose certificate names another
    /// machine is refused for the router's name, by either clock.
    #[test]
    fn a_front_certified_for_another_name_is_refused_by_either_clock() {
        let today = nts::now();
        let image = today - 30 * DAY;
        let ours = project_root(today);
        for clock in clocks(image, today) {
            let why = judged(
                (&ours.0, &ours),
                ("other.test", (image - DAY, today + 90 * DAY)),
                "gw.test",
                clock,
            )
            .expect_err("another name");
            assert!(why.contains("certificate verify failed"), "{why}");
        }
    }

    /// Verifies: REQ-TIME-283. Technique: boundary. Oracle: specification.
    ///
    /// A front whose certificate ended before the image's date is refused
    /// by a clock at that date as by one that is set: no clock of the
    /// image's was ever at a time it was valid (decision 0207). Ended on
    /// the image's date itself, it is lapsed and taken by the unset clock
    /// alone.
    #[test]
    fn a_front_whose_certificate_ended_before_the_image_is_refused_by_either_clock() {
        let today = nts::now();
        let image = today - 30 * DAY;
        let ours = project_root(today);
        for clock in clocks(image, today) {
            let why = judged(
                (&ours.0, &ours),
                ("gw.test", (image - 90 * DAY, image - 1)),
                "gw.test",
                clock,
            )
            .expect_err("ended before the image");
            assert!(why.contains("certificate has expired"), "{why}");
        }
        let [unset, set] = clocks(image, today);
        let (unset_dates, _) = unset;
        assert_eq!(
            judged(
                (&ours.0, &ours),
                ("gw.test", (image - 90 * DAY, image)),
                "gw.test",
                (unset_dates, image + 1),
            ),
            Ok(Validity::Lapsed {
                window: Window {
                    begins: image - 90 * DAY,
                    ends: image
                }
            })
        );
        assert!(
            judged(
                (&ours.0, &ours),
                ("gw.test", (image - 90 * DAY, image)),
                "gw.test",
                set,
            )
            .is_err()
        );
    }

    /// Verifies: REQ-TIME-283. Technique: state-transition. Oracle: specification.
    ///
    /// The router's certificate, issued after the client's image was built
    /// and so not valid yet by a clock that stands at the image's date, is
    /// taken while that clock is not set -- within its window, for the
    /// caller to judge again once it is -- and refused by the same reading
    /// once the clock counts as set: the excuse is the unset clock's alone.
    #[test]
    fn a_front_certified_after_the_image_is_taken_while_the_clock_is_unset_and_refused_once_set() {
        let today = nts::now();
        let image = today - 30 * DAY;
        let ours = project_root(today);
        let valid = (today - DAY, today + 90 * DAY);
        let unset = Dates {
            floor: image,
            unsynchronised: true,
        };
        assert_eq!(
            judged(
                (&ours.0, &ours),
                ("gw.test", valid),
                "gw.test",
                (unset, image)
            ),
            Ok(Validity::Within {
                window: Window {
                    begins: today - DAY,
                    ends: today + 90 * DAY
                }
            })
        );
        let set = Dates {
            floor: image,
            unsynchronised: false,
        };
        let why = judged(
            (&ours.0, &ours),
            ("gw.test", valid),
            "gw.test",
            (set, image),
        )
        .expect_err("not valid yet by a clock that is set");
        assert!(why.contains("certificate is not yet valid"), "{why}");
        // By the true time it is current.
        assert_eq!(
            judged(
                (&ours.0, &ours),
                ("gw.test", valid),
                "gw.test",
                (set, today)
            ),
            Ok(Validity::Current)
        );
        // A client trusting no root is no client.
        assert!(matches!(
            ResolverClient::trusting_only(b""),
            Err(Error::Rootless)
        ));
        assert_eq!(format!("{:?}", trusting(&ours.0)), "ResolverClient { .. }");
    }
}
