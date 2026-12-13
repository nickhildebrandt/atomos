// SPDX-License-Identifier: Apache-2.0

//! A handshake offered on terms of the caller's (Q-249): the protocol
//! versions, the TLS 1.3 suites, the groups, the roots and the name -- and
//! what was met: the version, the suite and the group agreed, the chain the
//! server showed, and whether it verified. The basics a TLS checker is built
//! on; what counts as safe is the checker's to say, not this crate's.
//!
//! And the groups every client of atomos's offers ([`GROUPS`], decision
//! 0066): the hybrid of X25519 and ML-KEM-768 first.

pub mod hello;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;

use openssl::ssl::{SslConnector, SslMethod, SslStream, SslVerifyMode, SslVersion};
use openssl::x509::X509;

/// The groups a client of atomos's agrees a key in, as OpenSSL's list says
/// them, most wanted first (decision 0066): X25519MLKEM768, the hybrid of
/// X25519 and ML-KEM-768 that a key recorded today cannot be read back from
/// by a quantum computer tomorrow -- and X25519 for the server that has no
/// hybrid, a share of each sent at once (`*`), so that a server with either
/// answers without asking again; then P-384 and P-256, the stronger first,
/// for the server that has neither -- PostgreSQL 17 among them, which
/// agrees one curve alone -- at the cost of one more round trip. Nothing
/// under 128 bits: no `ffdhe2048`, which OpenSSL's own list holds.
pub const GROUPS: &str = "*X25519MLKEM768:*X25519:secp384r1:secp256r1";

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
    /// TLS 1.3 alone, in OpenSSL's suites and [`GROUPS`], as atomos's
    /// clients offer them, trusting nothing.
    #[must_use]
    pub fn tls13() -> Self {
        Self {
            versions: (SslVersion::TLS1_3, SslVersion::TLS1_3),
            suites: None,
            groups: Some(GROUPS),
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
    /// The group the key was agreed in, as the server's hello names it --
    /// none where TLS 1.2 or older was agreed, whose hello names none and
    /// is not read -- or why the hello was not read ([`hello::read`]). The
    /// handshake is OpenSSL's to agree: a hello this crate cannot read is
    /// said here, and never turns one agreed into one refused.
    pub group: Result<Option<hello::Group>, hello::Error>,
    /// The server's certificate, then what it showed with it.
    pub chain: Vec<X509>,
    /// Whether the chain verified to one of the roots for the name, within
    /// its lifetime -- and if not, why; `None` where no roots were given.
    pub verified: Option<Result<(), String>>,
    /// The connection, for what is asked over it.
    pub stream: SslStream<Recorded>,
}

/// The connection a handshake is made over: what the server sends is kept
/// until the handshake is over, for its hello to be read from -- the first
/// 64 KiB of it, in which the hello always is.
#[derive(Debug)]
pub struct Recorded {
    /// The connection.
    stream: TcpStream,
    /// What was read from it so far, while it is kept.
    heard: Option<Vec<u8>>,
}

/// How much of what a server sends is kept for its hello: the hello, a
/// retry before it and a hybrid's share of a key are a few kilobytes.
const HEARD_AT_MOST: usize = 64 * 1024;

impl Recorded {
    /// What was kept, and no more kept from now on.
    fn heard(&mut self) -> Vec<u8> {
        self.heard.take().unwrap_or_default()
    }
}

impl Read for Recorded {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let count = self.stream.read(buffer)?;
        if let Some(heard) = &mut self.heard {
            let room = HEARD_AT_MOST.saturating_sub(heard.len());
            heard.extend_from_slice(&buffer[..count.min(room)]);
        }
        Ok(count)
    }
}

impl Write for Recorded {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.stream.write(buffer)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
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
    let recorded = Recorded {
        stream,
        heard: Some(Vec::new()),
    };
    let mut stream = configured.connect(name, recorded).map_err(unmet)?;
    let heard = stream.get_mut().heard();
    let ssl = stream.ssl();
    let group = if ssl.version2() == Some(SslVersion::TLS1_3) {
        hello::read(&heard)
    } else {
        Ok(None)
    };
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
        group,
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
pub fn headers(stream: &mut SslStream<Recorded>, name: &str) -> Result<String, Error> {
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
    fn the_group_a_key_is_agreed_in_is_read_from_the_server_s_hello() {
        let temporary = directory("group");
        let at = temporary.path();
        certificates(at, "site.test");
        let met = |more: &[&str], versions: (SslVersion, SslVersion)| {
            let server = Server::start(at, more);
            let met = handshake(
                connected(server.port),
                "site.test",
                &Offer {
                    versions,
                    ..Offer::tls13()
                },
            )
            .expect("a handshake");
            met.group
                .expect("the hello read")
                .map(|group| group.to_string())
        };
        let tls13 = (SslVersion::TLS1_3, SslVersion::TLS1_3);
        // OpenSSL's own server, which prefers the hybrid; and one that has
        // only X25519.
        assert_eq!(met(&[], tls13).as_deref(), Some("X25519MLKEM768"));
        assert_eq!(
            met(&["-groups", "X25519"], tls13).as_deref(),
            Some("x25519")
        );
        // One with P-256 alone, as PostgreSQL 17: no share of it was sent,
        // so it asks again, and the hello after its retry is read.
        assert_eq!(
            met(&["-groups", "P-256"], tls13).as_deref(),
            Some("secp256r1")
        );
        // TLS 1.2: its hello names no group.
        assert_eq!(
            met(&["-tls1_2"], (SslVersion::TLS1_2, SslVersion::TLS1_2)),
            None
        );
    }

    #[test]
    fn what_openssl_passes_over_before_a_hello_is_no_refusal_and_no_blind_spot() {
        use atomos_testkit::prefaced::Prefaced;

        use super::hello;

        let temporary = directory("prefaced");
        let at = temporary.path();
        certificates(at, "site.test");
        let tls12 = (SslVersion::TLS1_2, SslVersion::TLS1_2);
        let tls13 = (SslVersion::TLS1_3, SslVersion::TLS1_3);
        // OpenSSL's own server, of TLS 1.2 and 1.3, behind a relay that
        // sends its preface first.
        let met = |preface: &[u8], versions| {
            let server = Server::start(at, &[]);
            let relay = Prefaced::start(server.port, preface.to_vec());
            handshake(
                connected(relay.port()),
                "site.test",
                &Offer {
                    versions,
                    ..Offer::tls13()
                },
            )
            .map(|met| (met.version, met.group))
        };
        // A warning, `unrecognized_name`, as a server of TLS 1.2 may send
        // before its hello; and an empty `HelloRequest`.
        let warning = [21, 3, 3, 0, 2, 1, 112];
        let request = [22, 3, 3, 0, 4, 0, 0, 0, 0];
        for preface in [&warning[..], &request] {
            // TLS 1.2 agreed is TLS 1.2 agreed: its hello is not read.
            assert!(
                matches!(met(preface, tls12), Ok(("TLSv1.2", Ok(None)))),
                "{preface:?}"
            );
            // And under TLS 1.3, OpenSSL's client passes over the same
            // before its hello -- so does the reader.
            assert!(
                matches!(
                    met(preface, tls13),
                    Ok(("TLSv1.3", Ok(Some(hello::Group(0x11ec)))))
                ),
                "{preface:?}"
            );
        }
        // The hello behind more than the reader keeps -- five records of
        // `HelloRequest`s, 80 KiB, which OpenSSL passes over -- is agreed all
        // the same, and said to be unread.
        let flood = [&[22, 3, 3, 0x40, 0][..], &[0; 0x4000]].concat().repeat(5);
        assert!(matches!(
            met(&flood, tls13),
            Ok(("TLSv1.3", Err(hello::Error::Cut)))
        ));
        // Five warnings in a row are more than OpenSSL takes: no handshake.
        assert!(met(&warning.repeat(5), tls13).is_err());
    }

    #[test]
    fn what_was_heard_is_kept_up_to_its_bound_and_then_no_more() {
        use std::io::{Read as _, Write as _};

        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let sent = vec![7_u8; super::HEARD_AT_MOST + 10];
        let sending = sent.clone();
        let server = std::thread::spawn(move || {
            let (mut accepted, _) = listener.accept().expect("a connection");
            accepted.write_all(&sending).expect("written");
            let mut echoed = [0_u8; 2];
            accepted.read_exact(&mut echoed).expect("read");
            echoed
        });
        let mut recorded = super::Recorded {
            stream: connected(port),
            heard: Some(Vec::new()),
        };
        let mut read = Vec::new();
        let mut buffer = [0_u8; 4096];
        while read.len() < sent.len() {
            let count = recorded.read(&mut buffer).expect("read");
            read.extend_from_slice(&buffer[..count]);
        }
        recorded.write_all(b"ok").expect("written");
        recorded.flush().expect("flushed");
        assert_eq!(server.join().expect("the server"), *b"ok");
        assert_eq!(recorded.heard().len(), super::HEARD_AT_MOST);
        // Once taken, nothing more is kept.
        assert_eq!(recorded.heard(), Vec::<u8>::new());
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
        // The server answers one connection at a time.
        drop(agreed);
        // No groups said: OpenSSL's own are offered, the hybrid among them.
        let own = offered(&Offer {
            groups: None,
            ..Offer::tls13()
        })
        .expect("a handshake");
        assert_eq!(
            own.group
                .as_ref()
                .expect("the hello read")
                .map(|group| group.to_string())
                .as_deref(),
            Some("X25519MLKEM768")
        );
        drop(own);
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
