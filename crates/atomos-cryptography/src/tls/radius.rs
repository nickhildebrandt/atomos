// SPDX-License-Identifier: Apache-2.0

//! RADIUS/TLS's server as atomos's RADIUS server speaks it (decision 0390):
//! RADIUS over TLS (RFC 6614; draft-ietf-radext-radiusdtls-bis-18) with
//! RADIUS/1.1 agreed (RFC 9765), and nothing else.
//!
//! - **TLS 1.3 alone**, the policy's server profile
//!   ([`crate::policy::TLS_SERVER`]): its hybrid groups and 256-bit suites,
//!   as every server atomos provides (the cryptography standard's O9 and its
//!   RADIUS row), which RFC 9765 section 3.4 asks of RADIUS/1.1 besides. No
//!   session is resumed: a resumed session shows no certificate again, and
//!   every connection is admitted anew.
//! - **`radius/1.1` agreed by ALPN, or no connection** ([`RADIUS_PROTOCOL`]):
//!   the server's version is "1.1" alone (RFC 9765 section 3.3, the setting
//!   that requires RADIUS/1.1). A client that offers other protocols is
//!   refused with the alert `no_application_protocol` in the handshake; one
//!   that offers none completes it and is closed at once, unread
//!   ([`Error::Unoffered`]), as the RFC's table has it ("Close-S").
//! - **An authenticator of the project's, and no one else.** Every client
//!   is asked for a certificate and refused without one (RFC 6614 section
//!   2.3; bis-18 section 3.3): its chain is verified by OpenSSL in the
//!   handshake as a client's -- `clientAuth` through every certificate of
//!   it -- to the project's root alone, and its leaf is held to have been
//!   issued by the project's authority for authenticators -- an
//!   intermediate of the client usage kept for switches and access points
//!   apart from the machines' clients', handed to the server -- and by no
//!   other authority of the root's ([`Error::NoAuthenticator`]): a
//!   machine's client certificate, under the clients' intermediate, is no
//!   authenticator's. The authority is held by its whole certificate, so a
//!   renewed one is the server's credential again. The judgement is made in
//!   the handshake, so that nothing a client sends is read before it held.
//!
//! What the connection carries is `atomos-radius`'s; this module makes the
//! connection, and no crate but this one chooses its versions, groups,
//! suites or the verification of its peers (decision 0074).

use std::fmt;
use std::io::{Read, Write};
use std::sync::{Arc, Mutex, PoisonError};

use atomos_openssl::pkey::PKey;
use atomos_openssl::ssl::{Ssl, SslAcceptor, SslVerifyMode, Unagreed, select_next_proto};
use atomos_openssl::x509::store::X509StoreBuilder;
use atomos_openssl::x509::{X509, X509StoreContextRef};

use super::{Error, Stream, server, unmade, unmet};
use crate::certificate::Certificate;

/// RADIUS/1.1's name in ALPN (RFC 9765 section 3.1): the one protocol a
/// [`RadiusServer`] agrees.
pub const RADIUS_PROTOCOL: &[u8] = b"radius/1.1";

/// The depth, in a verified chain, of the authority that issued the leaf.
const ISSUER: u32 = 1;

/// RADIUS/TLS's server: TLS 1.3 with `radius/1.1` agreed, admitting the
/// authenticators the project's authority for them certified.
pub struct RadiusServer {
    acceptor: SslAcceptor,
    /// The authority every client's leaf is issued by, DER.
    issuer: Arc<[u8]>,
    /// Its subject's common name, as a refusal says it.
    issuer_name: Arc<str>,
}

impl fmt::Debug for RadiusServer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RadiusServer")
            .field("issuer", &self.issuer_name)
            .finish_non_exhaustive()
    }
}

impl RadiusServer {
    /// A server showing `certificate` -- PEM, its own first and the chain
    /// above it after -- under `key`, PEM, admitting a client whose
    /// certificate `issuer` issued, under `root`: the project's root and
    /// its authority for authenticators.
    ///
    /// # Errors
    ///
    /// [`Error::Unmade`] where OpenSSL reads no certificate or key, the key
    /// is not the certificate's, or the root or the authority cannot be
    /// taken.
    pub fn new(
        certificate: &[u8],
        key: &[u8],
        root: &Certificate,
        issuer: &Certificate,
    ) -> Result<Self, Error> {
        let list = super::alpn_list(&[RADIUS_PROTOCOL]).map_err(|why| Error::Unmade { why })?;
        let made = (|| {
            let own = X509::from_pem(certificate)?;
            let key = PKey::private_key_from_pem(key)?;
            let mut acceptor = server::acceptor(&own, &key)?;
            for above in X509::stack_from_pem(certificate)?.into_iter().skip(1) {
                acceptor.add_extra_chain_cert(above)?;
            }
            // The root alone is trusted: the authority under it comes
            // from the client's chain, and is held to `issuer` below.
            let mut roots = X509StoreBuilder::new()?;
            roots.add_cert(root.x509.clone())?;
            acceptor.set_verify_cert_store(roots.build())?;
            acceptor.set_alpn_select_callback(move |_, offered| {
                select_next_proto(&list, offered).ok_or(Unagreed::ALERT_FATAL)
            });
            Ok((acceptor.build(), issuer.x509.to_der()?))
        })();
        let (acceptor, der) = made.map_err(unmade)?;
        Ok(Self {
            acceptor,
            issuer: der.into(),
            issuer_name: issuer.subject_common_name().unwrap_or_default().into(),
        })
    }

    /// The handshake of a client over `stream`: the connection, with
    /// `radius/1.1` agreed, and the authenticator's own certificate, or why
    /// there is none. Nothing the client sends after its certificate is
    /// read before the certificate held. How long each step may take is the
    /// stream's to say.
    ///
    /// # Errors
    ///
    /// [`Error::NoAuthenticator`] where the client's certificate chains to
    /// the root through another authority; [`Error::Unoffered`] where the
    /// handshake completed with a client that offered no protocol by ALPN,
    /// which is then closed; [`Error::Unaccepted`] where it failed
    /// otherwise -- no certificate, one of another root, another version
    /// than TLS 1.3, other protocols than `radius/1.1` offered -- and
    /// [`Error::Unmade`] where OpenSSL would not configure the connection.
    pub fn accept<S: Read + Write>(&self, stream: S) -> Result<(Stream<S>, Certificate), Error> {
        let found: Arc<Mutex<Option<String>>> = Arc::default();
        let mut ssl = Ssl::new(self.acceptor.context()).map_err(unmade)?;
        let (issuer, refused) = (Arc::clone(&self.issuer), Arc::clone(&found));
        ssl.set_verify_callback(
            SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT,
            move |verified, context: &mut X509StoreContextRef| {
                verified && issued_by(context, &issuer, &refused)
            },
        );
        let refusal = || found.lock().unwrap_or_else(PoisonError::into_inner).take();
        let stream = match ssl.accept(stream) {
            Ok(stream) => Stream(stream),
            Err(error) => {
                return Err(refusal().map_or_else(
                    || Error::Unaccepted { why: unmet(error) },
                    |issuer| Error::NoAuthenticator {
                        issuer,
                        authenticators: self.issuer_name.to_string(),
                    },
                ));
            }
        };
        if stream.protocol() != Some(RADIUS_PROTOCOL) {
            stream.close();
            return Err(Error::Unoffered {
                protocol: "radius/1.1",
            });
        }
        // A handshake made under FAIL_IF_NO_PEER_CERT has the client's
        // certificate: one missing is taken as none shown.
        let leaf = stream
            .0
            .ssl()
            .peer_certificate()
            .map(|x509| Certificate { x509 })
            .ok_or(Error::Unaccepted {
                why: "the client showed no certificate".to_owned(),
            })?;
        Ok((stream, leaf))
    }
}

/// Whether the certificate `context` verifies now is the one at the
/// leaf's issuer's depth and is `issuer`, or stands at another depth --
/// the leaf, the root -- which OpenSSL's checks alone judge. Where the
/// leaf's issuer is another, its common name is put into `refused`.
fn issued_by(
    context: &X509StoreContextRef,
    issuer: &[u8],
    refused: &Mutex<Option<String>>,
) -> bool {
    if context.error_depth() != ISSUER {
        return true;
    }
    let current = context.current_cert();
    if current.is_some_and(|current| current.to_der().is_ok_and(|der| der == issuer)) {
        return true;
    }
    // OpenSSL names the certificate it verifies at every depth; one it did
    // not name is refused as another authority's, of no name.
    let name = current
        .and_then(|current| {
            Certificate {
                x509: current.to_owned(),
            }
            .subject_common_name()
        })
        .unwrap_or_default();
    *refused.lock().unwrap_or_else(PoisonError::into_inner) = Some(name);
    false
}

#[cfg(test)]
#[expect(
    clippy::disallowed_methods,
    reason = "the tests' own chains, made below atomos-pki's profiles, which this crate cannot reach (decision 0346)"
)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::mpsc;

    use atomos_openssl::pkey::PKey;
    use atomos_openssl::ssl::{
        SslConnector, SslConnectorBuilder, SslMethod, SslVerifyMode, SslVersion,
    };
    use atomos_openssl::x509::X509;
    use atomos_testkit::timeout::Timeout;

    use super::{RADIUS_PROTOCOL, RadiusServer};
    use crate::certificate::{
        AlternativeName, Certificate, ExtendedKeyUsage, Issuer, Request, Role, Serial, issue,
    };
    use crate::key::{Kind, PrivateKey};
    use crate::policy::keys::KeyKind;
    use crate::tls::tests::connected;
    use crate::tls::{Certified, Client, Error, Uninterrupted, offered};

    /// What a test's server said of its one connection: the client leaf's
    /// DNS names and the bytes it echoed, or why its handshake failed.
    type ServerSaid = Result<(Vec<String>, Vec<u8>), String>;

    /// A certificate and its key.
    struct Made {
        certificate: Certificate,
        key: PrivateKey,
    }

    impl Made {
        /// Its certificate as PEM, and every certificate of `above` after it.
        fn chain(&self, above: &[&Self]) -> Vec<u8> {
            let mut pem = self.certificate.pem().expect("its PEM").into_bytes();
            for made in above {
                pem.extend(made.certificate.pem().expect("its PEM").into_bytes());
            }
            pem
        }

        /// Its key as PEM.
        fn key_pem(&self) -> Vec<u8> {
            self.key
                .pem()
                .expect("its PEM")
                .expose_secret()
                .as_bytes()
                .to_vec()
        }
    }

    /// A certificate of `role` and `usage` for `name`, issued by `issuer`,
    /// or by its own key where there is none: valid from an hour ago for a
    /// day.
    fn made(
        name: &str,
        role: Role,
        usage: Option<ExtendedKeyUsage>,
        issuer: Option<&Made>,
    ) -> Made {
        let key = PrivateKey::made(KeyKind::probe(Kind::EcdsaP384)).expect("a key");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|since| i64::try_from(since.as_secs()).expect("a time"))
            .expect("after 1970");
        let names = [AlternativeName::Dns(name)];
        let request = Request {
            subject: Some(name),
            serial: Serial::Random,
            from: now - 3600,
            until: now + 86_400,
            role,
            usage,
            names: if role == Role::Leaf { &names } else { &[] },
            permitted: None,
            cross: None,
        };
        let certificate = issue(
            &request,
            &key.public().expect("its public half"),
            issuer.map_or(Issuer::Itself(&key), |above| {
                Issuer::Authority(&above.certificate, &above.key)
            }),
        )
        .expect("a certificate");
        Made { certificate, key }
    }

    /// The project's chain as a RADIUS server sees it.
    struct Project {
        root: Made,
        /// The authority for authenticators.
        authenticators: Made,
        /// The authority for machines as clients.
        clients: Made,
        /// The authority for servers.
        servers: Made,
        /// The RADIUS server's own certificate.
        server: Made,
    }

    fn project() -> Project {
        let root = made(
            "Project root",
            Role::Authority {
                path_length: Some(1),
            },
            None,
            None,
        );
        let authority = |name, usage| {
            made(
                name,
                Role::Authority {
                    path_length: Some(0),
                },
                Some(usage),
                Some(&root),
            )
        };
        let authenticators = authority("Project authenticators", ExtendedKeyUsage::Client);
        let clients = authority("Project clients", ExtendedKeyUsage::Client);
        let servers = authority("Project servers", ExtendedKeyUsage::Server);
        let server = made(
            "radius.example.test",
            Role::Leaf,
            Some(ExtendedKeyUsage::Server),
            Some(&servers),
        );
        Project {
            root,
            authenticators,
            clients,
            servers,
            server,
        }
    }

    impl Project {
        /// The RADIUS server of this project.
        fn radius(&self) -> RadiusServer {
            RadiusServer::new(
                &self.server.chain(&[&self.servers]),
                &self.server.key_pem(),
                &self.root.certificate,
                &self.authenticators.certificate,
            )
            .expect("a server")
        }
    }

    /// `server` taking one connection on a port of the loopback's, bound to
    /// port 0 and held (§5d rule 37): the bytes it read after the
    /// handshake, up to four, with the client leaf's DNS names, or why its
    /// handshake failed.
    fn serving(server: RadiusServer) -> (u16, mpsc::Receiver<ServerSaid>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("a port");
        let port = atomos_testkit::port::Port::of_listener(&listener)
            .expect("its port")
            .address()
            .port();
        let (said, heard) = mpsc::channel();
        std::thread::spawn(move || {
            let (accepted, _) = listener.accept().expect("a connection");
            let accepted = Uninterrupted::new(accepted, Timeout::Answer.duration());
            let answered = server.accept(accepted).map_or_else(
                |error| Err(atomos_error::said(&error)),
                |(mut stream, leaf)| {
                    let mut read = [0; 4];
                    stream.read_exact(&mut read).expect("four bytes");
                    stream.write_all(&read).expect("written back");
                    stream.close();
                    Ok((leaf.dns_names(), read.to_vec()))
                },
            );
            let _ = said.send(answered);
        });
        (port, heard)
    }

    /// OpenSSL's own client, presenting `client`'s chain and key where
    /// there is one, `configure`d, asking `project`'s RADIUS server: what
    /// the server echoed of four bytes sent, or why the client was refused;
    /// and the server's word on it.
    fn asked(
        project: &Project,
        client: Option<(&Made, &Made)>,
        configure: impl FnOnce(&mut SslConnectorBuilder),
    ) -> (Result<Vec<u8>, String>, ServerSaid) {
        let (port, server) = serving(project.radius());
        let mut builder = SslConnector::builder(SslMethod::tls_client()).expect("a client");
        builder.set_verify(SslVerifyMode::NONE);
        builder.set_alpn_protos(b"\x0aradius/1.1").expect("ALPN");
        if let Some((leaf, authority)) = client {
            let chain = X509::stack_from_pem(&leaf.chain(&[authority])).expect("its chain");
            let mut chain = chain.into_iter();
            builder
                .set_certificate(&chain.next().expect("its leaf"))
                .expect("its certificate");
            for above in chain {
                builder.add_extra_chain_cert(above).expect("its chain");
            }
            let key = PKey::private_key_from_pem(&leaf.key_pem()).expect("its key");
            builder.set_private_key(&key).expect("its key");
        }
        configure(&mut builder);
        let client = builder
            .build()
            .connect("radius.example.test", connected(port))
            .map_err(crate::tls::unmet)
            .and_then(|mut tls| {
                tls.write_all(b"ping")
                    .map_err(|error| atomos_error::said(&error))?;
                let mut echoed = Vec::new();
                tls.read_to_end(&mut echoed)
                    .map_err(|error| atomos_error::said(&error))?;
                Ok(echoed)
            });
        let heard = atomos_testkit::waited::received(&server, Timeout::Answer)
            .expect("the server ends its handshake");
        (client, heard)
    }

    /// An authenticator's certificate under `project`'s authority for them.
    fn authenticator(project: &Project) -> Made {
        made(
            "switch-1.example.test",
            Role::Leaf,
            Some(ExtendedKeyUsage::Client),
            Some(&project.authenticators),
        )
    }

    /// Verifies: decision 0390 (an authenticator of the project completes
    /// RADIUS/TLS with radius/1.1 over TLS 1.3, and its certificate is
    /// handed on). Technique: state transition through the handshake;
    /// oracle: OpenSSL's own client and RFC 9765 section 3.3.
    #[test]
    fn an_authenticator_of_the_project_is_admitted_with_radius_1_1_over_tls_1_3() {
        let project = project();
        let server = project.radius();
        assert_eq!(
            format!("{server:?}"),
            "RadiusServer { issuer: \"Project authenticators\", .. }"
        );
        let leaf = authenticator(&project);
        let (client, server) = asked(&project, Some((&leaf, &project.authenticators)), |_| {});
        assert_eq!(client, Ok(b"ping".to_vec()));
        assert_eq!(
            server,
            Ok((vec!["switch-1.example.test".to_owned()], b"ping".to_vec()))
        );
    }

    /// Verifies: decision 0390 (no client but an authenticator is
    /// admitted). Technique: partition of the client's certificates;
    /// oracle: RFC 6614 section 2.3 and the profiles' usages (decision
    /// 0346).
    #[test]
    fn a_machine_s_client_certificate_of_the_same_root_is_no_authenticator_s() {
        let project = project();
        let machine = made(
            "laptop.example.test",
            Role::Leaf,
            Some(ExtendedKeyUsage::Client),
            Some(&project.clients),
        );
        let (client, server) = asked(&project, Some((&machine, &project.clients)), |_| {});
        assert!(client.is_err(), "{client:?}");
        let why = server.expect_err("refused");
        assert!(
            why.contains("issued by Project clients") && why.contains("Project authenticators"),
            "{why}"
        );
    }

    /// Verifies: decision 0390 (a certificate of another root is
    /// refused). Technique: partition; oracle: RFC 6614 section 2.3.
    #[test]
    fn a_certificate_of_a_foreign_authority_is_refused() {
        let project = project();
        let foreign = self::project();
        let leaf = authenticator(&foreign);
        let (client, server) = asked(&project, Some((&leaf, &foreign.authenticators)), |_| {});
        assert!(client.is_err(), "{client:?}");
        let why = server.expect_err("refused");
        assert!(why.contains("certificate verify failed"), "{why}");
    }

    /// Verifies: decision 0390 (no client without a certificate).
    /// Technique: boundary; oracle: RFC 6614 section 2.3.
    #[test]
    fn a_client_without_a_certificate_is_refused() {
        let project = project();
        let (client, server) = asked(&project, None, |_| {});
        assert!(client.is_err(), "{client:?}");
        assert!(server.is_err(), "{server:?}");
    }

    /// Verifies: decision 0390, the cryptography standard's O9 (TLS 1.3
    /// alone). Technique: boundary of versions; oracle: RFC 8446 and RFC
    /// 9765 section 3.4.
    #[test]
    fn a_client_of_tls_1_2_is_refused() {
        let project = project();
        let leaf = authenticator(&project);
        let (client, server) = asked(
            &project,
            Some((&leaf, &project.authenticators)),
            |builder| {
                builder
                    .set_max_proto_version(Some(SslVersion::TLS1_2))
                    .expect("TLS 1.2 at the most");
            },
        );
        assert!(client.is_err(), "{client:?}");
        let why = server.expect_err("refused");
        assert!(why.contains("unsupported protocol"), "{why}");
    }

    /// Verifies: RFC 9765 section 3.3 (the version "1.1": a client that
    /// offers RADIUS/TLS's historic protocol alone is refused with
    /// `no_application_protocol`). Technique: partition of ALPN's offers;
    /// oracle: RFC 9765's table 2, "Alert".
    #[test]
    fn a_client_offering_historic_radius_alone_is_refused_in_the_handshake() {
        let project = project();
        let leaf = authenticator(&project);
        let (client, server) = asked(
            &project,
            Some((&leaf, &project.authenticators)),
            |builder| {
                builder.set_alpn_protos(b"\x0aradius/1.0").expect("ALPN");
            },
        );
        let why = client.expect_err("refused");
        assert!(why.contains("no application protocol"), "{why}");
        assert!(server.is_err(), "{server:?}");
    }

    /// Verifies: RFC 9765 section 3.3 ("Close-S": a client that offers no
    /// protocol is closed, unread). Technique: partition of ALPN's offers;
    /// oracle: RFC 9765's table 2.
    #[test]
    fn a_client_offering_no_protocol_is_closed_unread() {
        let project = project();
        let leaf = authenticator(&project);
        let (client, server) = asked(
            &project,
            Some((&leaf, &project.authenticators)),
            |builder| {
                builder.set_alpn_protos(b"").expect("no ALPN");
            },
        );
        drop(client);
        assert_eq!(
            server,
            Err(atomos_error::said(&Error::Unoffered {
                protocol: "radius/1.1"
            }))
        );
        // RFC 9765 section 10's Identification Sequence of RADIUS/1.1.
        assert_eq!(
            RADIUS_PROTOCOL,
            [0x72, 0x61, 0x64, 0x69, 0x75, 0x73, 0x2f, 0x31, 0x2e, 0x31]
        );
    }

    /// Verifies: decision 0390 (atomos's own client, as an authenticator,
    /// offers radius/1.1 alone and is admitted, the server's chain verified
    /// to the project's root). Technique: state transition through the
    /// handshake; oracle: RFC 7301 section 3.1 and RFC 9765 section 3.1.
    #[test]
    fn atomos_s_client_speaking_radius_1_1_is_admitted_as_an_authenticator() {
        let project = project();
        let leaf = authenticator(&project);
        let certified = Certified::read(
            &leaf.chain(&[&project.authenticators]),
            &atomos_secret::bytes(&leaf.key_pem()),
        )
        .expect("its certificate");
        let client = Client::trusting_only_presenting_speaking(
            &project.root.chain(&[]),
            &certified,
            RADIUS_PROTOCOL,
        )
        .expect("a client");
        let (port, server) = serving(project.radius());
        let mut tls = client
            .connect("radius.example.test", connected(port))
            .expect("admitted");
        assert_eq!(tls.protocol(), Some(RADIUS_PROTOCOL));
        tls.write_all(b"ping").expect("written");
        let mut echoed = Vec::new();
        tls.read_to_end(&mut echoed).expect("echoed");
        assert_eq!(echoed, b"ping");
        assert_eq!(
            atomos_testkit::waited::received(&server, Timeout::Answer).expect("its word"),
            Ok((vec!["switch-1.example.test".to_owned()], b"ping".to_vec()))
        );
    }

    /// Verifies: RFC 7301 section 3.1 (a protocol's name in ALPN is of 1
    /// to 255 bytes). Technique: boundaries.
    #[test]
    fn alpn_names_a_protocol_of_one_to_two_hundred_fifty_five_bytes() {
        assert_eq!(offered(b"r").expect("one byte"), b"\x01r");
        let longest = offered(&[b'r'; 255]).expect("255 bytes");
        assert_eq!((longest.len(), longest[0]), (256, 255));
        for refused in [&[][..], &[b'r'; 256][..]] {
            let error = offered(refused).expect_err("refused");
            assert!(
                matches!(&error, Error::Unmade { why }
                    if why.to_string() == "ALPN names a protocol of 1 to 255 bytes, and no other"),
                "{}",
                atomos_error::said(&error)
            );
        }
    }
}
