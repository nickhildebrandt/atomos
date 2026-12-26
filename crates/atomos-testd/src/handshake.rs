// SPDX-License-Identifier: Apache-2.0

//! A handshake offered on terms of the caller's (Q-249): the protocol
//! versions, the TLS 1.3 suites, the groups, the roots and the name -- and
//! what was met: the version and the group agreed, the chain the
//! server showed, and whether it verified. The basics a TLS checker is built
//! on; what counts as safe is the checker's to say, not this module's.
//!
//! The one place atomos offers what its policy refuses, OpenSSL's security
//! level at nought, so that a server can be asked whether it still takes
//! what is weak: an audit, never a connection anything is sent over but
//! the question. It lives in the test daemon, which no crate can depend on
//! -- a program with no library -- so that nothing that ships for a
//! connection can name it (decision 0074; the standard's section 5.1: "a
//! type production code cannot name").

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;

use atomos_cryptography::tls::{GROUPS, Uninterrupted, hello};
use openssl::ssl::{SslConnector, SslMethod, SslStream, SslVerifyMode, SslVersion};
use openssl::x509::X509;

/// Why there was no handshake, or no answer over one.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    /// OpenSSL's client would not take what is offered.
    #[error("OpenSSL's client: {why}")]
    Unoffered {
        /// What OpenSSL said.
        why: openssl::error::ErrorStack,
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
    NotHttp(#[from] atomos_testd::head::NotHttp),
}

/// What a handshake offers.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Offer<'a> {
    /// The oldest protocol version offered, and the newest.
    pub(crate) versions: (SslVersion, SslVersion),
    /// The TLS 1.3 suites offered, by OpenSSL's names apart by colons;
    /// OpenSSL's own where none are said.
    pub(crate) suites: Option<&'a str>,
    /// The groups a key is agreed in, the same way.
    pub(crate) groups: Option<&'a str>,
    /// The roots a certificate is checked against, and nothing the machine
    /// trusts besides; none, where none are given, and the chain is then not
    /// verified.
    pub(crate) roots: Option<&'a Path>,
}

impl Offer<'_> {
    /// TLS 1.3 alone, in OpenSSL's suites and [`GROUPS`], as atomos's
    /// clients offer them, trusting nothing.
    #[must_use]
    pub(crate) fn tls13() -> Self {
        Self {
            versions: (SslVersion::TLS1_3, SslVersion::TLS1_3),
            suites: None,
            groups: Some(GROUPS),
            roots: None,
        }
    }
}

/// What a completed handshake met.
#[derive(Debug)]
pub(crate) struct Met {
    /// The version agreed, as OpenSSL names it: `TLSv1.3`.
    pub(crate) version: &'static str,
    /// The group the key was agreed in, as the server's hello names it --
    /// none where TLS 1.2 or older was agreed, whose hello names none and
    /// is not read -- or why the hello was not read ([`hello::read`]). The
    /// handshake is OpenSSL's to agree: a hello this crate cannot read is
    /// said here, and never turns one agreed into one refused.
    pub(crate) group: Result<Option<hello::Group>, hello::Error>,
    /// The server's certificate, then what it showed with it.
    pub(crate) chain: Vec<X509>,
    /// Whether the chain verified to one of the roots for the name, within
    /// its lifetime -- and if not, why; `None` where no roots were given.
    pub(crate) verified: Option<Result<(), String>>,
    /// The connection, for what is asked over it.
    pub(crate) stream: SslStream<Recorded>,
}

/// The connection a handshake is made over: what the server sends is kept
/// until the handshake is over, for its hello to be read from -- the first
/// 64 KiB of it, in which the hello always is.
#[derive(Debug)]
pub(crate) struct Recorded {
    /// The connection, read and written within the checker's bound, which
    /// no signal ends sooner (CONTRIBUTING.md §5d rule 38).
    stream: Uninterrupted<TcpStream>,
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
pub(crate) fn handshake(
    stream: Uninterrupted<TcpStream>,
    name: &str,
    offer: &Offer<'_>,
) -> Result<Met, Error> {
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
pub(crate) fn headers(stream: &mut SslStream<Recorded>, name: &str) -> Result<String, Error> {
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
    Ok(atomos_testd::head::read(&read)?)
}

#[cfg(test)]
mod tests {
    use std::io::BufRead as _;
    use std::net::TcpStream;
    use std::path::Path;
    use std::process::{Child, Command, Stdio};

    use atomos_cryptography::tls::Uninterrupted;
    use atomos_testkit::timeout::Timeout;
    use openssl::ssl::SslVersion;

    use super::{Offer, handshake, headers};

    // A TLS server for a test to ask, from OpenSSL's own command: a root and
    // a server certificate it signs, made by `openssl req` and `openssl
    // x509`, and `openssl s_server` showing it -- the reference the
    // handshake is held to. Each panics where the command fails: a test
    // that cannot make its fixture has nothing to say.

    /// `openssl` with `arguments`, in `at`, which has to succeed.
    fn openssl(at: &Path, arguments: &[&str]) {
        let done = Command::new("openssl")
            .args(arguments)
            .current_dir(at)
            .output()
            .expect("openssl runs");
        assert!(
            done.status.success(),
            "openssl {arguments:?}: {}",
            String::from_utf8_lossy(&done.stderr)
        );
    }

    /// A root, and a server certificate it signs for `name`, in `at`:
    /// `root.crt` and its `root.key`, `server.crt` and `server.key`, each of
    /// a P-256 key.
    fn certificates(at: &Path, name: &str) {
        let p256 = [
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
        ];
        let root = ["req", "-x509", "-keyout", "root.key", "-out", "root.crt"];
        openssl(
            at,
            &[
                &root[..],
                &p256,
                &["-days", "2", "-subj", "/CN=a test's root"],
            ]
            .concat(),
        );
        let subject = format!("/CN={name}");
        let request = [
            "req",
            "-keyout",
            "server.key",
            "-out",
            "server.csr",
            "-subj",
            &subject,
        ];
        openssl(at, &[&request[..], &p256].concat());
        std::fs::write(at.join("names.ext"), format!("subjectAltName=DNS:{name}\n"))
            .expect("written");
        openssl(
            at,
            &[
                "x509",
                "-req",
                "-in",
                "server.csr",
                "-CA",
                "root.crt",
                "-CAkey",
                "root.key",
                "-CAcreateserial",
                "-out",
                "server.crt",
                "-days",
                "2",
                "-extfile",
                "names.ext",
            ],
        );
    }

    /// `openssl s_server` with `server.crt`, answering a page, with what
    /// more it is told, on the port it says it listens on -- killed when it
    /// goes.
    struct Server(Child, u16);

    impl Server {
        fn start(at: &Path, more: &[&str]) -> Self {
            let mut child = Command::new("openssl")
                .args(["s_server", "-accept", "127.0.0.1:0"])
                .args(["-cert", "server.crt", "-key", "server.key", "-www"])
                .args(more)
                .current_dir(at)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .expect("openssl s_server");
            let output = child.stdout.take().expect("its output");
            let (said, heard) = std::sync::mpsc::channel();
            // Read on once its port is said, so that it never waits on a
            // pipe nobody empties.
            std::thread::spawn(move || {
                for line in std::io::BufReader::new(output)
                    .lines()
                    .map_while(Result::ok)
                {
                    if let Some(address) = line.strip_prefix("ACCEPT ") {
                        let _ = said.send(address.to_owned());
                    }
                }
            });
            let port = heard
                .recv_timeout(Timeout::Start.duration())
                .ok()
                .and_then(|address| address.rsplit_once(':')?.1.parse().ok())
                .expect("s_server says where it listens within thirty seconds");
            Self(child, port)
        }

        fn port(&self) -> u16 {
            self.1
        }
    }

    impl Drop for Server {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// A directory of the test's own, gone when the test is.
    fn directory(name: &str) -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix(&format!("atomos-testd-handshake-{name}-"))
            .tempdir()
            .expect("a directory of the test's own")
    }

    /// A connection to the loopback's `port`, given ten seconds a step.
    fn connected(port: u16) -> Uninterrupted<TcpStream> {
        let stream = TcpStream::connect(("127.0.0.1", port)).expect("a connection");
        Uninterrupted::new(stream, Timeout::Answer.duration())
    }

    /// The test `name` run again, with `set` set and `removed` unset in its
    /// environment, its end awaited for a minute: passed, and as the one
    /// test it names -- a filter that matched nothing would pass too.
    fn again(name: &str, set: &[(&str, &std::ffi::OsStr)], removed: &[&str]) {
        let mut command = Command::new(std::env::current_exe().expect("this test"));
        command
            .args(["--exact", name, "--test-threads=1"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (variable, value) in set {
            command.env(variable, value);
        }
        for variable in removed {
            command.env_remove(variable);
        }
        let child = command.spawn().expect("the test again");
        let (said, heard) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = said.send(child.wait_with_output());
        });
        let ran = heard
            .recv_timeout(Timeout::Start.duration())
            .expect("the test run again ends within a minute")
            .expect("its output");
        let stdout = String::from_utf8_lossy(&ran.stdout);
        assert!(
            ran.status.success() && stdout.contains("1 passed"),
            "{stdout}{}",
            String::from_utf8_lossy(&ran.stderr)
        );
    }

    #[test]
    fn what_a_server_agrees_to_and_shows_is_met_and_its_chain_verified_where_roots_are_given() {
        let temporary = directory("met");
        let at = temporary.path();
        certificates(at, "site.test");
        let server = Server::start(at, &[]);
        let port = server.port();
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
        let suite = met
            .stream
            .ssl()
            .current_cipher()
            .map(openssl::ssl::SslCipherRef::name);
        assert!(
            suite.is_some_and(|name| name.starts_with("TLS_")),
            "{suite:?}"
        );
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

    #[test]
    fn an_answer_refused_after_the_handshake_is_said_not_read() {
        // A server that requires a certificate of its clients meets the
        // handshake in TLS 1.3 and refuses at the first request of a client
        // that showed none: what `headers` reads is the refusal, said.
        let temporary = directory("refused");
        let at = temporary.path();
        certificates(at, "site.test");
        let server = Server::start(at, &["-tls1_3", "-Verify", "1", "-CAfile", "root.crt"]);
        let mut met =
            handshake(connected(server.port()), "site.test", &Offer::tls13()).expect("a handshake");
        let refused = headers(&mut met.stream, "site.test").expect_err("refused");
        assert!(
            matches!(refused, super::Error::Unanswered { .. }),
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// Set in the test run again, for the part of it that runs there.
    const AGAIN: &str = "ATOMOS_TESTD_TEST_HANDSHAKE_AGAIN";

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
        let port = server.port().to_string();
        let root = at.join("root.crt");
        again(
            "handshake::tests::a_chain_is_verified_against_the_roots_given_and_nothing_the_machine_trusts",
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
                connected(server.port()),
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
        // One with P-256 alone: no share of it was sent, so it asks again,
        // and the hello after its retry is read.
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
        use atomos_cryptography::tls::hello;
        use atomos_testkit::prefaced::Prefaced;

        let temporary = directory("prefaced");
        let at = temporary.path();
        certificates(at, "site.test");
        let tls12 = (SslVersion::TLS1_2, SslVersion::TLS1_2);
        let tls13 = (SslVersion::TLS1_3, SslVersion::TLS1_3);
        // OpenSSL's own server, of TLS 1.2 and 1.3, behind a relay that
        // sends its preface first.
        let met = |preface: &[u8], versions| {
            let server = Server::start(at, &[]);
            let relay = Prefaced::start(server.port(), preface.to_vec());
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

    /// atomos's own TLS server over `server.crt` and `server.key` in `at`,
    /// taking one connection on a port of the test's own and doing with it
    /// what `then` says, on a thread: the port.
    fn one_connection(
        at: &Path,
        then: impl FnOnce(atomos_cryptography::tls::Stream<TcpStream>) + Send + 'static,
    ) -> u16 {
        let read = |name: &str| std::fs::read(at.join(name)).expect("written");
        let server =
            atomos_cryptography::tls::Server::presenting(&read("server.crt"), &read("server.key"))
                .expect("a server");
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("a port");
        let port = listener.local_addr().expect("its address").port();
        std::thread::spawn(move || {
            let (accepted, _) = listener.accept().expect("a connection");
            then(server.accept(accepted).expect("a handshake"));
        });
        port
    }

    /// Technique: boundary. Oracle: specification.
    ///
    /// What a server ends a connection with before an answer is no answer (`headers`, "no
    /// answer is read").
    ///
    /// The cases: a server that reads the request and closes with nothing said.
    ///
    /// Decided by: `head::read`'s refusal of what is no HTTP.
    #[test]
    fn a_server_that_closes_without_answering_is_said_to_have_given_no_http() {
        use std::io::Read as _;

        let temporary = directory("closed");
        let at = temporary.path();
        certificates(at, "site.test");
        let port = one_connection(at, |mut stream| {
            let mut asked = Vec::new();
            let mut byte = [0_u8; 1];
            while !asked.ends_with(b"\r\n\r\n") && stream.read(&mut byte).expect("read") == 1 {
                asked.push(byte[0]);
            }
            stream.close();
        });
        let mut met =
            handshake(connected(port), "site.test", &Offer::tls13()).expect("a handshake");
        let unanswered = headers(&mut met.stream, "site.test").expect_err("nothing answered");
        assert!(
            matches!(unanswered, super::Error::NotHttp(_)),
            "{}",
            atomos_error::said(&unanswered)
        );
    }

    /// Technique: fault-injection. Oracle: specification.
    ///
    /// A request that cannot be written is said as such (`headers`'s errors).
    ///
    /// The cases: the connection's sending side shut before the request.
    ///
    /// Decided by: the error is `Unasked`, "asking for /".
    #[test]
    fn a_request_that_cannot_be_sent_is_said_unasked() {
        let temporary = directory("unasked");
        let at = temporary.path();
        certificates(at, "site.test");
        let port = one_connection(at, |mut stream| {
            let _ = std::io::copy(&mut stream, &mut std::io::sink());
        });
        let mut met =
            handshake(connected(port), "site.test", &Offer::tls13()).expect("a handshake");
        met.stream
            .get_ref()
            .stream
            .get_ref()
            .shutdown(std::net::Shutdown::Write)
            .expect("shut");
        let unasked = headers(&mut met.stream, "site.test").expect_err("not sent");
        assert!(
            matches!(unasked, super::Error::Unasked { .. }),
            "{}",
            atomos_error::said(&unasked)
        );
        assert!(
            unasked.to_string().starts_with("asking for /: "),
            "{}",
            atomos_error::said(&unasked)
        );
    }

    /// Technique: boundary. Oracle: specification.
    ///
    /// A handshake that cannot be begun is said apart from one a server refused
    /// (`Error::Unbegun`).
    ///
    /// The cases: a name of 256 bytes, one past what TLS's server name extension carries (RFC
    /// 6066 section 3).
    ///
    /// Decided by: OpenSSL refuses to begin; the error is `Unbegun`, and nothing reached the
    /// server.
    #[test]
    fn a_name_longer_than_tls_carries_begins_no_handshake() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let name = format!("{}.test", "a".repeat(251));
        assert_eq!(name.len(), 256);
        let unbegun = handshake(connected(port), &name, &Offer::tls13()).expect_err("too long");
        assert!(
            matches!(unbegun, super::Error::Unbegun { .. }),
            "{}",
            atomos_error::said(&unbegun)
        );
        drop(listener);
    }

    #[test]
    fn what_a_server_does_not_take_is_no_handshake() {
        let temporary = directory("refused");
        let at = temporary.path();
        certificates(at, "site.test");
        let server = Server::start(at, &["-tls1_3", "-ciphersuites", "TLS_AES_256_GCM_SHA384"]);
        let port = server.port();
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
        assert_eq!(
            agreed
                .stream
                .ssl()
                .current_cipher()
                .map(openssl::ssl::SslCipherRef::name),
            Some("TLS_AES_256_GCM_SHA384")
        );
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
}
