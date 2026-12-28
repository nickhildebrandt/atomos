// SPDX-License-Identifier: Apache-2.0

//! The server of DNS over TLS (RFC 7858), `atomos-resolver-tls`'s: TLS 1.3
//! alone under the server profile ([`policy::TLS_SERVER`]) -- its hybrid
//! groups and its 256-bit suites, in the server's order -- showing one
//! certificate and the chain above it, as the keyring issues `dns.pem`.
//! ALPN's `dot` (RFC 7858 section 3.1's registration, the IANA's TLS
//! Application-Layer Protocol Negotiation registry) is agreed with a
//! client that offers it; a client that offers other protocols alone gets
//! the fatal `no_application_protocol` alert (RFC 7301 section 3.2), and
//! one that offers none -- Unbound's own client offers none -- is served
//! as RFC 7301 has it, without a protocol.

use std::fmt;
use std::io::{Read, Write};

use atomos_openssl::pkey::PKey;
use atomos_openssl::ssl::{SslAcceptor, Unagreed, select_next_proto};
use atomos_openssl::x509::X509;

use super::{Error, Stream, server, unmade, unmet};

/// The protocol DNS over TLS is asked for by ALPN.
pub const DOT_PROTOCOL: &[u8] = b"dot";

/// [`DOT_PROTOCOL`] as ALPN's list writes it, after the byte of its
/// length (RFC 7301 section 3.1): what the server agrees among a client's
/// offer.
const AGREED: &[u8] = b"\x03dot";

/// A server of DNS over TLS, showing one certificate and its chain.
pub struct ResolverServer {
    acceptor: SslAcceptor,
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
    /// # Errors
    ///
    /// [`Error::Unmade`] where OpenSSL reads no certificate or key, or the
    /// key is not the certificate's.
    pub fn presenting(certificate: &[u8], key: &[u8]) -> Result<Self, Error> {
        let made = (|| {
            let own = X509::from_pem(certificate)?;
            let key = PKey::private_key_from_pem(key)?;
            let mut acceptor = server::acceptor(&own, &key)?;
            for above in X509::stack_from_pem(certificate)?.into_iter().skip(1) {
                acceptor.add_extra_chain_cert(above)?;
            }
            acceptor.set_alpn_select_callback(|_, offered| {
                agreed(offered).ok_or(Unagreed::ALERT_FATAL)
            });
            Ok(Self {
                acceptor: acceptor.build(),
            })
        })();
        made.map_err(unmade)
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
            .map(Stream)
            .map_err(|error| Error::Unaccepted { why: unmet(error) })
    }
}

/// [`DOT_PROTOCOL`] among the protocols a client `offered` by ALPN, as its
/// list writes them: the entry in the list, or none where it is not there
/// -- nor after an entry the list cuts short.
fn agreed(offered: &[u8]) -> Option<&[u8]> {
    select_next_proto(AGREED, offered)
}

#[cfg(test)]
mod tests {
    //! The server held to RFC 7858 and RFC 7301 by OpenSSL's own client of
    //! TLS 1.3 (technique: equivalence partitioning over what a client
    //! offers by ALPN -- `dot`, another protocol alone, none -- and over the
    //! credentials -- read and matching, unread, of another key).

    use std::io::Read as _;
    use std::net::TcpListener;
    use std::sync::mpsc;

    use atomos_openssl::ec::{EcGroup, EcKey};
    use atomos_openssl::nid::Nid;
    use atomos_openssl::pkey::PKey;
    use atomos_openssl::ssl::{SslConnector, SslConnectorBuilder, SslMethod, SslVerifyMode};
    use atomos_testkit::timeout::Timeout;

    use super::{AGREED, DOT_PROTOCOL, ResolverServer, agreed};
    use crate::tls::tests::connected;
    use crate::tls::{Error, Uninterrupted, server};

    /// A certificate for `gw.test` its own P-384 key signs, and the key,
    /// both PEM.
    fn credentials() -> (Vec<u8>, Vec<u8>) {
        let curve = EcGroup::from_curve_name(Nid::SECP384R1).expect("P-384");
        let key = PKey::from_ec_key(EcKey::generate(&curve).expect("a key")).expect("a key");
        let certificate = server::certified("gw.test", &key).expect("a certificate");
        (
            certificate.to_pem().expect("its PEM"),
            key.private_key_to_pem_pkcs8().expect("its PEM"),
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
            let (accepted, _) = listener.accept().expect("a connection");
            let accepted = Uninterrupted::new(accepted, Timeout::Answer.duration());
            let answered = server.accept(accepted).map_or_else(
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
        let (port, server) =
            serving(ResolverServer::presenting(&certificate, &key).expect("a server"));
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
}
