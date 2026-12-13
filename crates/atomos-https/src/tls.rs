// SPDX-License-Identifier: Apache-2.0

//! A handshake offered on terms of the caller's (Q-249): the protocol
//! versions, the TLS 1.3 suites, the groups, the roots and the name -- and
//! what was met: the version and the suite agreed, the chain the server
//! showed, and whether it verified. The basics a TLS checker is built on;
//! what counts as safe is the checker's to say, not this crate's.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;

use openssl::ssl::{SslConnector, SslMethod, SslStream, SslVerifyMode, SslVersion};
use openssl::x509::X509;

/// Why there was no handshake, or no answer over one.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// OpenSSL's client would not take what is offered.
    #[error("OpenSSL's client: {why}")]
    Unoffered {
        /// What OpenSSL said.
        why: openssl::error::ErrorStack,
    },
    /// A protocol's name longer than the byte its length is written in.
    #[error("{protocol:?} is too long a protocol's name")]
    LongProtocol {
        /// The name.
        protocol: String,
    },
    /// The handshake could not be begun.
    #[error("no handshake: {why}")]
    Unbegun {
        /// What OpenSSL said.
        why: openssl::error::ErrorStack,
    },
    /// The server refused the handshake, or broke it off.
    #[error("no handshake: {why}")]
    Unmet {
        /// What OpenSSL said.
        why: openssl::ssl::Error,
    },
    /// The request could not be written.
    #[error("asking for /: {why}")]
    Unasked {
        /// What the system said.
        why: std::io::Error,
    },
    /// The answer could not be read.
    #[error("reading the answer to /: {why}")]
    Unanswered {
        /// What the system said.
        why: std::io::Error,
    },
    /// What was read is no HTTP answer.
    #[error("no answer to / that is HTTP")]
    NotHttp,
}

/// What a handshake offers.
#[derive(Debug, Clone, Copy)]
pub struct Offer<'a> {
    /// The oldest protocol version offered, and the newest.
    pub versions: (SslVersion, SslVersion),
    /// The TLS 1.3 suites offered, by OpenSSL's names apart by colons;
    /// OpenSSL's own where none are said.
    pub suites: Option<&'a str>,
    /// The groups a key is agreed in, the same way.
    pub groups: Option<&'a str>,
    /// The roots a certificate is checked against, and nothing the machine
    /// trusts besides; none, where none are given, and the chain is then not
    /// verified.
    pub roots: Option<&'a Path>,
    /// The protocol the handshake names (ALPN, RFC 7301), where one is
    /// asked for: `postgresql`, which PostgreSQL takes TLS at once for.
    pub protocol: Option<&'a str>,
    /// The certificate the client shows, and its key, by their files --
    /// none where it shows none.
    pub identity: Option<(&'a Path, &'a Path)>,
}

impl Offer<'_> {
    /// TLS 1.3 alone, as OpenSSL offers it, trusting nothing.
    #[must_use]
    pub fn tls13() -> Self {
        Self {
            versions: (SslVersion::TLS1_3, SslVersion::TLS1_3),
            suites: None,
            groups: None,
            roots: None,
            protocol: None,
            identity: None,
        }
    }
}

/// What a completed handshake met.
#[derive(Debug)]
pub struct Met {
    /// The version agreed, as OpenSSL names it: `TLSv1.3`.
    pub version: &'static str,
    /// The suite agreed, as OpenSSL names it: `TLS_AES_256_GCM_SHA384`.
    pub suite: String,
    /// The server's certificate, then what it showed with it.
    pub chain: Vec<X509>,
    /// Whether the chain verified to one of the roots for the name, within
    /// its lifetime -- and if not, why; `None` where no roots were given.
    pub verified: Option<Result<(), String>>,
    /// The connection, for what is asked over it.
    pub stream: SslStream<TcpStream>,
}

/// A handshake over `stream` for `name`, on the terms `offer` says: what it
/// met, or why there was none. A certificate that does not verify is no
/// reason for none -- what the server showed is reported, with why it did
/// not verify. How long each step may take is the stream's to say.
///
/// # Errors
///
/// [`Error`]: a handshake the client could not offer, or that the server
/// refused or broke off.
pub fn handshake(stream: TcpStream, name: &str, offer: &Offer<'_>) -> Result<Met, Error> {
    let refused = |why| Error::Unoffered { why };
    let mut builder = SslConnector::builder(SslMethod::tls_client()).map_err(refused)?;
    let (oldest, newest) = offer.versions;
    builder
        .set_min_proto_version(Some(oldest))
        .map_err(refused)?;
    builder
        .set_max_proto_version(Some(newest))
        .map_err(refused)?;
    // Whatever the caller offers is offered, and whatever the server shows is
    // met: a server is asked whether it still takes what is weak, and what
    // it shows is the caller's to judge -- OpenSSL's own level would refuse
    // both before either is seen.
    builder.set_security_level(0);
    builder
        .set_cipher_list("ALL:@SECLEVEL=0")
        .map_err(refused)?;
    if let Some(suites) = offer.suites {
        builder.set_ciphersuites(suites).map_err(refused)?;
    }
    if let Some(groups) = offer.groups {
        builder.set_groups_list(groups).map_err(refused)?;
    }
    if let Some(roots) = offer.roots {
        // Those roots and no others: `SslConnector` begins from where OpenSSL
        // looks by default, which would verify a certificate the machine
        // trusts as though the roots given did.
        let fresh = openssl::x509::store::X509StoreBuilder::new().map_err(refused)?;
        builder.set_cert_store(fresh.build());
        builder.set_ca_file(roots).map_err(refused)?;
    }
    // Verified afterwards rather than refused here: what a server shows that
    // does not verify is a finding, and not the end of the handshake.
    builder.set_verify(SslVerifyMode::NONE);
    if let Some((certificate, key)) = offer.identity {
        builder
            .set_certificate_chain_file(certificate)
            .map_err(refused)?;
        builder
            .set_private_key_file(key, openssl::ssl::SslFiletype::PEM)
            .map_err(refused)?;
    }
    if let Some(protocol) = offer.protocol {
        // On the wire, each name after its length in a byte.
        let named = u8::try_from(protocol.len()).map_err(|_| Error::LongProtocol {
            protocol: protocol.to_owned(),
        })?;
        let mut wire = vec![named];
        wire.extend_from_slice(protocol.as_bytes());
        builder.set_alpn_protos(&wire).map_err(refused)?;
    }
    let connector = builder.build();
    let mut configured = connector.configure().map_err(refused)?;
    configured.set_verify_hostname(offer.roots.is_some());
    let stream = configured.connect(name, stream).map_err(unmet)?;
    let ssl = stream.ssl();
    let verified = offer.roots.map(|_| match ssl.verify_result() {
        openssl::x509::X509VerifyResult::OK => Ok(()),
        failed => Err(failed.error_string().to_owned()),
    });
    // The server's own certificate, and what it showed with it.
    let chain: Vec<X509> = ssl
        .peer_certificate()
        .into_iter()
        .chain(
            ssl.peer_cert_chain()
                .into_iter()
                .flat_map(|shown| shown.iter().skip(1).map(ToOwned::to_owned)),
        )
        .collect();
    Ok(Met {
        version: ssl.version_str(),
        suite: ssl
            .current_cipher()
            .map_or_default(|cipher| cipher.name().to_owned()),
        chain,
        verified,
        stream,
    })
}

/// What OpenSSL said of a handshake that did not come about.
fn unmet<S>(error: openssl::ssl::HandshakeError<S>) -> Error {
    use openssl::ssl::HandshakeError;
    match error {
        HandshakeError::SetupFailure(why) => Error::Unbegun { why },
        HandshakeError::Failure(mid) | HandshakeError::WouldBlock(mid) => Error::Unmet {
            why: mid.into_error(),
        },
    }
}

/// The headers `name` answers `/` with over `stream`, asked once with the
/// connection closed after: their lines, the status line first.
///
/// # Errors
///
/// [`Error`]: the request cannot be written, or no answer is read.
pub fn headers(stream: &mut SslStream<TcpStream>, name: &str) -> Result<String, Error> {
    let request = format!("GET / HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .map_err(|why| Error::Unasked { why })?;
    let mut read = Vec::new();
    let mut buffer = [0_u8; 4096];
    // Looked for in what each read added, and the three bytes before it,
    // where the end can begin: not in the whole answer again every time.
    let mut looked = 0;
    while !read[looked..].windows(4).any(|end| end == b"\r\n\r\n") && read.len() < 65536 {
        looked = read.len().saturating_sub(3);
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => read.extend_from_slice(&buffer[..count]),
            Err(why) => return Err(Error::Unanswered { why }),
        }
    }
    head(&read)
}

/// The head of an HTTP answer -- the status line and the headers, each line
/// ending in a newline alone -- from what was read of it. Public for the
/// fuzz target `read_https_head`: the server under test may send anything.
///
/// # Errors
///
/// [`Error::NotHttp`]: what was read is no HTTP answer.
pub fn head(read: &[u8]) -> Result<String, Error> {
    let text = String::from_utf8_lossy(read);
    let head = text.split("\r\n\r\n").next().unwrap_or_default();
    if head.starts_with("HTTP/") {
        Ok(head.replace("\r\n", "\n"))
    } else {
        Err(Error::NotHttp)
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpStream;

    use atomos_testkit::timeout::Timeout;
    use openssl::ssl::SslVersion;

    use super::{Offer, handshake, headers};
    use crate::tests::{Server, certificates, directory};

    /// A connection to the loopback's `port`, given ten seconds a step.
    fn connected(port: u16) -> TcpStream {
        let stream = TcpStream::connect(("127.0.0.1", port)).expect("a connection");
        stream
            .set_read_timeout(Some(Timeout::Answer.duration()))
            .expect("a timeout");
        stream
    }

    #[test]
    fn what_a_server_agrees_to_and_shows_is_met_and_its_chain_verified_where_roots_are_given() {
        let temporary = directory("met");
        let at = temporary.path();
        certificates(at, "site.test");
        let server = Server::start(at, &[]);
        let port = server.port;
        let root = at.join("root.crt");
        let mut met = handshake(
            connected(port),
            "site.test",
            &Offer {
                roots: Some(&root),
                ..Offer::tls13()
            },
        )
        .expect("a handshake");
        assert_eq!(met.version, "TLSv1.3");
        assert!(met.suite.starts_with("TLS_"), "{}", met.suite);
        assert_eq!(met.chain.len(), 1);
        assert_eq!(met.verified, Some(Ok(())));
        let head = headers(&mut met.stream, "site.test").expect("an answer");
        assert!(head.starts_with("HTTP/1."), "{head}");
        // The server answers one connection at a time.
        drop(met);
        // Another name: met all the same, and said not to verify.
        let other = handshake(
            connected(port),
            "other.test",
            &Offer {
                roots: Some(&root),
                ..Offer::tls13()
            },
        )
        .expect("a handshake");
        assert!(
            matches!(other.verified, Some(Err(_))),
            "{:?}",
            other.verified
        );
        drop(other);
        // No roots: nothing is verified, and what is shown is met.
        let unrooted = handshake(connected(port), "site.test", &Offer::tls13()).expect("met");
        assert_eq!(unrooted.verified, None);
        assert_eq!(unrooted.chain.len(), 1);
    }

    /// Set in the test run again, for the part of it that runs there.
    const AGAIN: &str = "ATOMOS_HTTPS_TEST_TLS_AGAIN";

    #[test]
    fn a_chain_is_verified_against_the_roots_given_and_nothing_the_machine_trusts() {
        // The server's root is one the machine trusts -- `SSL_CERT_FILE`
        // names it, in a run of its own -- and not among the roots given: not
        // verified, as a certificate of a public authority is not one of the
        // instance's (§12f).
        if let Some(port) = std::env::var_os(AGAIN) {
            let port = port.to_string_lossy().parse().expect("a port");
            let other = directory("other");
            certificates(other.path(), "site.test");
            let given = other.path().join("root.crt");
            let met = handshake(
                connected(port),
                "site.test",
                &Offer {
                    roots: Some(&given),
                    ..Offer::tls13()
                },
            )
            .expect("a handshake");
            assert!(matches!(met.verified, Some(Err(_))), "{:?}", met.verified);
            return;
        }
        let temporary = directory("machine");
        let at = temporary.path();
        certificates(at, "site.test");
        let server = Server::start(at, &[]);
        let port = server.port.to_string();
        let root = at.join("root.crt");
        crate::tests::again(
            "tls::tests::a_chain_is_verified_against_the_roots_given_and_nothing_the_machine_trusts",
            &[(AGAIN, port.as_ref()), ("SSL_CERT_FILE", root.as_os_str())],
            &["SSL_CERT_DIR"],
        );
    }

    #[test]
    fn the_protocol_asked_for_is_named_in_the_handshake() {
        // As PostgreSQL's direct TLS asks (Q-264): the server agrees to the
        // protocol the client names.
        let temporary = directory("named");
        let at = temporary.path();
        certificates(at, "site.test");
        let server = Server::start(at, &["-alpn", "postgresql"]);
        let met = handshake(
            connected(server.port),
            "site.test",
            &Offer {
                protocol: Some("postgresql"),
                ..Offer::tls13()
            },
        )
        .expect("a handshake");
        assert_eq!(
            met.stream.ssl().selected_alpn_protocol(),
            Some(&b"postgresql"[..])
        );
        let long = "p".repeat(256);
        let refused = handshake(
            connected(server.port),
            "site.test",
            &Offer {
                protocol: Some(&long),
                ..Offer::tls13()
            },
        );
        assert!(refused.is_err_and(|error| error.to_string().contains("too long")));
    }

    #[test]
    fn a_client_shows_the_certificate_it_is_given() {
        // As a client of PostgreSQL's shows one (Q-264): a server that
        // requires one answers a client that shows it, and refuses one that
        // shows none at the first request.
        let temporary = directory("identity");
        let at = temporary.path();
        certificates(at, "site.test");
        let server = Server::start(at, &["-tls1_3", "-Verify", "1", "-CAfile", "root.crt"]);
        let (certificate, key) = (at.join("server.crt"), at.join("server.key"));
        let mut shown = handshake(
            connected(server.port),
            "site.test",
            &Offer {
                identity: Some((&certificate, &key)),
                ..Offer::tls13()
            },
        )
        .expect("a handshake");
        let head = headers(&mut shown.stream, "site.test").expect("an answer");
        assert!(head.starts_with("HTTP/1."), "{head}");
        drop(shown);
        let mut none =
            handshake(connected(server.port), "site.test", &Offer::tls13()).expect("a handshake");
        assert!(headers(&mut none.stream, "site.test").is_err());
        drop(none);
        // A key that is not there is said before anything is sent.
        let missing = at.join("missing.key");
        let refused = handshake(
            connected(server.port),
            "site.test",
            &Offer {
                identity: Some((&certificate, &missing)),
                ..Offer::tls13()
            },
        );
        assert!(refused.is_err_and(|error| error.to_string().starts_with("OpenSSL's client: ")));
    }

    #[test]
    fn what_a_server_does_not_take_is_no_handshake() {
        let temporary = directory("refused");
        let at = temporary.path();
        certificates(at, "site.test");
        let server = Server::start(at, &["-tls1_3", "-ciphersuites", "TLS_AES_256_GCM_SHA384"]);
        let port = server.port;
        let offered = |offer: &Offer<'_>| handshake(connected(port), "site.test", offer);
        let older = offered(&Offer {
            versions: (SslVersion::TLS1_2, SslVersion::TLS1_2),
            ..Offer::tls13()
        });
        assert!(older.is_err_and(|error| error.to_string().starts_with("no handshake: ")));
        assert!(
            offered(&Offer {
                suites: Some("TLS_CHACHA20_POLY1305_SHA256"),
                ..Offer::tls13()
            })
            .is_err()
        );
        let agreed = offered(&Offer {
            suites: Some("TLS_AES_256_GCM_SHA384"),
            groups: Some("X25519"),
            ..Offer::tls13()
        })
        .expect("a handshake");
        assert_eq!(agreed.suite, "TLS_AES_256_GCM_SHA384");
        // A suite or a group the client cannot offer at all: no handshake
        // either, and said why.
        assert!(
            offered(&Offer {
                groups: Some("no-such-group"),
                ..Offer::tls13()
            })
            .is_err_and(|error| error.to_string().starts_with("OpenSSL's client: "))
        );
    }

    #[test]
    fn the_head_of_an_answer_is_read_and_what_is_no_http_refused() {
        assert_eq!(
            super::head(b"HTTP/1.1 204 No Content\r\nServer: x\r\n\r\nbody")
                .map_err(|error| error.to_string()),
            Ok("HTTP/1.1 204 No Content\nServer: x".to_owned())
        );
        assert_eq!(
            super::head(b"SSH-2.0-OpenSSH_9.9\r\n").map_err(|error| error.to_string()),
            Err("no answer to / that is HTTP".to_owned())
        );
    }

    proptest::proptest! {
        /// Whatever a server answers -- it is the one under test -- the head
        /// is read or refused, and what is read is HTTP's.
        #[test]
        fn any_answer_is_read_or_refused(
            answer in proptest::collection::vec(proptest::num::u8::ANY, 0..200),
            http in proptest::bool::ANY,
        ) {
            let answer = if http { [b"HTTP/1.1 200 OK\r\n".as_slice(), &answer].concat() } else { answer };
            if let Ok(head) = super::head(&answer) {
                proptest::prop_assert!(head.starts_with("HTTP/"));
            }
        }
    }
}
