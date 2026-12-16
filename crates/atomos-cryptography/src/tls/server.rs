// SPDX-License-Identifier: Apache-2.0

//! A TLS server as the policy's server profile says one speaks
//! ([`policy::TLS_SERVER`]): what a test stands up for atomos's clients to
//! ask -- a publisher of feeds, a registry -- under a certificate of its
//! own, which the client is handed to trust ([`Client::trusting_only`]) and
//! nothing else trusts.
//!
//! The product's own server, a machine's receiver of pushed versions, is
//! [`super::Receiver`], made the same way ([`acceptor`]). A test that wants
//! a server takes it from here rather than from OpenSSL, so that its server
//! speaks what atomos's servers speak, and no crate but this one chooses its
//! versions, groups and suites (decision 0074).
//!
//! [`Client::trusting_only`]: super::Client::trusting_only

use std::fmt;
use std::io::{Read, Write};

use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, PKeyRef, Private};
use openssl::ssl::{SslAcceptor, SslAcceptorBuilder, SslMethod, SslOptions, SslVersion};
use openssl::x509::extension::SubjectAlternativeName;
use openssl::x509::{X509, X509NameBuilder, X509Ref};

use super::{Error, Stream, unmade};
use crate::policy;

/// How long a [`Server`]'s certificate is valid, in days from when it is
/// made: a day, which no test outlives.
const VALID_DAYS: u32 = 1;

/// A TLS server under a certificate of its own for one name: TLS 1.3 alone,
/// the key agreed in [`policy::TLS_SERVER`]'s hybrid groups alone, under
/// its 256-bit suites, each in the server's order of preference. The
/// certificate's key is ECDSA P-384, and it signs itself with SHA-384: the
/// classical half of the standard's composite signature, which TLS's
/// certificates cannot carry yet.
pub struct Server {
    acceptor: SslAcceptor,
    certificate: String,
}

impl fmt::Debug for Server {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Server").finish_non_exhaustive()
    }
}

impl Server {
    /// A server for `name`, under a certificate its own key signs, valid for
    /// a day from now: one for a world a test stands up itself.
    ///
    /// # Errors
    ///
    /// [`Error::Unmade`] where OpenSSL would not make the key, the
    /// certificate or the server -- a `name` with a NUL in it, which no
    /// certificate can name, among them.
    pub fn self_certified(name: &str) -> Result<Self, Error> {
        let made = (|| {
            let curve = EcGroup::from_curve_name(Nid::SECP384R1)?;
            let key = PKey::from_ec_key(EcKey::generate(&curve)?)?;
            let certificate = certified(name, &key)?;
            Ok(Self {
                acceptor: acceptor(&certificate, &key)?.build(),
                certificate: String::from_utf8_lossy(&certificate.to_pem()?).into_owned(),
            })
        })();
        made.map_err(unmade)
    }

    /// Its certificate, as PEM: the one root a client of it is to trust.
    #[must_use]
    pub fn certificate(&self) -> &str {
        &self.certificate
    }

    /// The handshake of a client over `stream`: the connection, or why
    /// there is none. How long each step may take is the stream's to say.
    ///
    /// # Errors
    ///
    /// [`Error::Unaccepted`] where the handshake failed: the client offered
    /// no version, group or suite of the server's, or spoke no TLS.
    pub fn accept<S: Read + Write>(&self, stream: S) -> Result<Stream<S>, Error> {
        self.acceptor
            .accept(stream)
            .map(Stream)
            .map_err(|error| Error::Unaccepted {
                why: super::unmet(error),
            })
    }
}

/// OpenSSL's server as the policy's server profile says one speaks --
/// TLS 1.3 alone, its groups and its suites, each in the server's order --
/// showing `certificate` under `key`: Mozilla's modern profile only for
/// what the policy does not say, and every choice the policy makes said
/// over it. A [`Server`]'s, and a [`super::Receiver`]'s.
pub(super) fn acceptor(
    certificate: &X509Ref,
    key: &PKeyRef<Private>,
) -> Result<SslAcceptorBuilder, openssl::error::ErrorStack> {
    let mut acceptor = SslAcceptor::mozilla_modern_v5(SslMethod::tls_server())?;
    acceptor.set_min_proto_version(Some(SslVersion::TLS1_3))?;
    acceptor.set_ciphersuites(policy::TLS_SERVER.tls13_suites)?;
    acceptor.set_groups_list(policy::TLS_SERVER.groups)?;
    acceptor.set_options(SslOptions::CIPHER_SERVER_PREFERENCE);
    acceptor.set_certificate(certificate)?;
    acceptor.set_private_key(key)?;
    acceptor.check_private_key()?;
    Ok(acceptor)
}

/// A certificate for `name` that `key` signs, with SHA-384: version 3, its
/// subject and issuer `name`, and `name` its one DNS name, valid for
/// [`VALID_DAYS`] from now.
pub(super) fn certified(
    name: &str,
    key: &PKeyRef<Private>,
) -> Result<X509, openssl::error::ErrorStack> {
    let mut subject = X509NameBuilder::new()?;
    subject.append_entry_by_nid(Nid::COMMONNAME, name)?;
    let subject = subject.build();
    let mut builder = X509::builder()?;
    builder.set_version(2)?;
    builder.set_serial_number(BigNum::from_u32(1)?.to_asn1_integer()?.as_ref())?;
    builder.set_subject_name(&subject)?;
    builder.set_issuer_name(&subject)?;
    builder.set_pubkey(key)?;
    builder.set_not_before(Asn1Time::days_from_now(0)?.as_ref())?;
    builder.set_not_after(Asn1Time::days_from_now(VALID_DAYS)?.as_ref())?;
    let alternative = SubjectAlternativeName::new()
        .dns(name)
        .build(&builder.x509v3_context(None, None))?;
    builder.append_extension(alternative)?;
    builder.sign(key, MessageDigest::sha384())?;
    Ok(builder.build())
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::thread::JoinHandle;

    use atomos_testkit::timeout::Timeout;
    use openssl::ssl::{SslConnector, SslConnectorBuilder, SslMethod, SslVerifyMode, SslVersion};

    use super::super::{Client, Error, Uninterrupted, hello, unmet};
    use super::Server;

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

    /// `server` on a port of the loopback's, bound to port 0 and held by
    /// the listener (§5d rule 37), taking one connection: what it read up
    /// to the first line's end answered with `answer`, and closed as TLS
    /// closes one -- or why the handshake failed. The port and the thread.
    fn serving_once(
        server: Server,
        answer: &'static [u8],
    ) -> (u16, JoinHandle<Result<(), String>>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("a port of the loopback");
        let port = listener.local_addr().expect("its address").port();
        let serving = std::thread::spawn(move || {
            let (accepted, _) = listener.accept().expect("a connection");
            let mut tls = server
                .accept(Uninterrupted::new(accepted, Timeout::Answer.duration()))
                .map_err(|error| atomos_journal::said(&error))?;
            let mut asked = [0_u8; 64];
            let _ = tls.read(&mut asked);
            tls.write_all(answer)
                .map_err(|error| atomos_journal::said(&error))?;
            tls.close();
            Ok(())
        });
        (port, serving)
    }

    /// A connection to the loopback's `port`, given its time a step.
    fn connected(port: u16) -> Uninterrupted<TcpStream> {
        let stream = TcpStream::connect(("127.0.0.1", port)).expect("a connection");
        Uninterrupted::new(stream, Timeout::Answer.duration())
    }

    /// OpenSSL's own client, `configure`d, asking a [`Server`]: the group
    /// its hello agreed and the suite, or why the client was refused -- and
    /// the server's word on it.
    fn asked_by_openssl(
        configure: impl FnOnce(&mut SslConnectorBuilder),
    ) -> (Result<(String, String), String>, Result<(), String>) {
        let (port, serving) = serving_once(
            Server::self_certified("localhost").expect("a server"),
            b"ok",
        );
        let mut builder = SslConnector::builder(SslMethod::tls_client()).expect("a client");
        builder.set_verify(SslVerifyMode::NONE);
        configure(&mut builder);
        let recorded = Recorded {
            stream: connected(port),
            heard: Vec::new(),
        };
        let client = builder
            .build()
            .connect("localhost", recorded)
            .map_err(unmet)
            .and_then(|mut tls| {
                tls.write_all(b"?\n")
                    .map_err(|error| atomos_journal::said(&error))?;
                let mut answer = Vec::new();
                tls.read_to_end(&mut answer)
                    .map_err(|error| atomos_journal::said(&error))?;
                assert_eq!(answer, b"ok");
                let suite = tls
                    .ssl()
                    .current_cipher()
                    .map(|cipher| cipher.name().to_owned());
                let group = hello::read(&tls.get_ref().heard).expect("a server's hello");
                Ok((
                    group.map_or_else(String::new, |group| group.to_string()),
                    suite.unwrap_or_default(),
                ))
            });
        (client, serving.join().expect("the server's thread"))
    }

    #[test]
    fn the_server_agrees_tls_1_3_in_a_hybrid_group_under_a_256_bit_suite_and_nothing_less() {
        // OpenSSL's own defaults: the hybrid it shares a key for first.
        let (client, server) = asked_by_openssl(|_| {});
        assert_eq!(
            client,
            Ok((
                "X25519MLKEM768".to_owned(),
                "TLS_AES_256_GCM_SHA384".to_owned()
            ))
        );
        assert_eq!(server, Ok(()));
        // Both hybrids offered: the server's first, SecP384r1MLKEM1024,
        // whichever the client shared a key for and whatever its order --
        // the server's preference, at the cost of a retry.
        let (client, _) = asked_by_openssl(|builder| {
            builder
                .set_groups_list("X25519MLKEM768:SecP384r1MLKEM1024")
                .expect("groups");
        });
        assert_eq!(client.expect("answered").0, "SecP384r1MLKEM1024");
        // Every suite offered, AES-128 first: the server's first.
        let (client, _) = asked_by_openssl(|builder| {
            builder
                .set_ciphersuites(
                    "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384",
                )
                .expect("suites");
        });
        assert_eq!(client.expect("answered").1, "TLS_AES_256_GCM_SHA384");
        // A classical group alone, TLS 1.2, or a 128-bit suite alone: no
        // connection, and the server says why.
        let classical = |builder: &mut SslConnectorBuilder| {
            builder.set_groups_list("X25519:secp384r1").expect("groups");
        };
        let old = |builder: &mut SslConnectorBuilder| {
            builder
                .set_max_proto_version(Some(SslVersion::TLS1_2))
                .expect("TLS 1.2");
        };
        let weak = |builder: &mut SslConnectorBuilder| {
            builder
                .set_ciphersuites("TLS_AES_128_GCM_SHA256")
                .expect("suites");
        };
        for (configure, what) in [
            (&classical as &dyn Fn(&mut SslConnectorBuilder), "classical"),
            (&old, "TLS 1.2"),
            (&weak, "AES-128"),
        ] {
            let (client, server) = asked_by_openssl(configure);
            assert!(client.is_err(), "{what}: {client:?}");
            let why = server.expect_err("refused");
            assert!(why.starts_with("TLS with a client: "), "{what}: {why}");
        }
    }

    #[test]
    fn a_client_of_atomos_s_trusting_its_certificate_is_answered_and_told_where_it_ends() {
        let server = Server::self_certified("localhost").expect("a server");
        assert_eq!(format!("{server:?}"), "Server { .. }");
        let pem = server.certificate().to_owned();
        assert!(pem.starts_with("-----BEGIN CERTIFICATE-----\n"), "{pem}");
        let certificate = openssl::x509::X509::from_pem(pem.as_bytes()).expect("PEM");
        assert_eq!(
            certificate.signature_algorithm().object().nid(),
            openssl::nid::Nid::ECDSA_WITH_SHA384
        );
        let (port, serving) = serving_once(server, b"answered");
        let client = Client::trusting_only(pem.as_bytes()).expect("a client");
        let mut stream = client
            .connect("localhost", connected(port))
            .expect("a connection");
        stream.write_all(b"asked\n").expect("asked");
        let mut answer = Vec::new();
        // Its close_notify: the end told from a connection cut short, which
        // OpenSSL reads as an error.
        stream
            .read_to_end(&mut answer)
            .expect("closed as TLS closes");
        assert_eq!(answer, b"answered");
        serving
            .join()
            .expect("the server's thread")
            .expect("serving");
        // Asked for another name than its certificate's, or by a client
        // that trusts another root: refused by the client.
        let other = Server::self_certified("localhost").expect("a server");
        for (name, trusted) in [
            ("elsewhere.test", pem.as_str()),
            ("localhost", other.certificate()),
        ] {
            let (port, serving) =
                serving_once(Server::self_certified("localhost").expect("a server"), b"");
            let client = Client::trusting_only(trusted.as_bytes()).expect("a client");
            let refused = client
                .connect(name, connected(port))
                .expect_err("refused")
                .to_string();
            assert!(
                refused.contains("certificate verify failed"),
                "{name}: {refused}"
            );
            assert!(serving.join().expect("the server's thread").is_err());
        }
    }

    #[test]
    fn a_name_no_certificate_can_hold_makes_no_server() {
        // A common name is 64 characters at the most (RFC 5280's
        // ub-common-name).
        let refused = Server::self_certified(&"a".repeat(65))
            .map(|_| ())
            .expect_err("refused");
        assert!(
            matches!(refused, Error::Unmade { .. }),
            "{}",
            atomos_journal::said(&refused)
        );
    }
}
