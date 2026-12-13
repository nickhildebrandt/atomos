// SPDX-License-Identifier: Apache-2.0

//! One HTTPS client, on OpenSSL (Q-237, decision 0040): `ureq` for HTTP, and
//! a TLS step of this crate's own in its chain of connectors -- the OpenSSL
//! the program links, Debian's libssl or one compiled in, the machine's own
//! trust store wherever its distribution keeps it (its `trust` finds it), the
//! host name checked, TLS 1.2 at the least, the key agreed in the hybrid
//! X25519MLKEM768 wherever the server has it ([`tls::GROUPS`], decision
//! 0066). No list of roots is compiled in: a second trust store ages on its
//! own schedule, and the operator's is the one every other tool on the
//! machine honours.
//!
//! Both sides use it -- `atomos-oci` asking registries and the archive on the
//! build machine, `atomos-dyndns` asking its provider on the machine built --
//! so it depends on `openssl` and `ureq` alone (§5).
//!
//! The machine's resolver is asked again, a few times, where it says its
//! failure is temporary ([`Patient`]): a router that loses a question now and
//! then is not a registry that is gone.
//!
//! And the handshake the test daemon's TLS checker is built on ([`tls`],
//! Q-249): offered on the caller's terms, with what the server agreed to and
//! showed -- the basics, the judging the checker's.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod tls;
mod trust;

use std::fmt;
use std::io::{Read as _, Write as _};
use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;

use openssl::ssl::{ConnectConfiguration, SslConnector, SslMethod, SslStream, SslVersion};
use ureq::unversioned::resolver::{DefaultResolver, Resolver};
use ureq::unversioned::transport::{
    Buffers, ConnectionDetails, Connector, Either, LazyBuffers, NextTimeout, TcpConnector,
    Transport, TransportAdapter,
};

/// An agent with `config`, asking the machine's resolver -- again where it
/// says its failure is temporary -- its connections over OpenSSL where the
/// address is `https`.
#[must_use]
pub fn agent(config: ureq::config::Config) -> ureq::Agent {
    agent_resolving(config, Patient::default())
}

/// How many times a name is asked where the answer is that the failure is
/// temporary, and how long is waited before the second time; twice that
/// before the third.
const ASKED: u32 = 3;
const FIRST_PAUSE: Duration = Duration::from_secs(1);

/// What the C library's resolver says where it could not ask now
/// (`EAI_AGAIN`), as `getaddrinfo` puts it in words, which is all the
/// standard library hands on.
const TEMPORARY: &str = "Temporary failure in name resolution";

/// A resolver -- the machine's, where nothing says -- asked again where it
/// says its failure is temporary: three times at most, a second and then two
/// between. Seen on a build machine whose router loses
/// a question now and then: four of one night's gate runs failed on a name
/// that answered when it was asked again. A name that is not there, or any
/// other failure, is said at once.
#[derive(Debug)]
pub struct Patient<R = DefaultResolver> {
    asked: R,
    pause: Duration,
}

impl Default for Patient {
    fn default() -> Self {
        Self {
            asked: DefaultResolver::default(),
            pause: FIRST_PAUSE,
        }
    }
}

impl<R: Resolver> Resolver for Patient<R> {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: NextTimeout,
    ) -> Result<ureq::unversioned::resolver::ResolvedSocketAddrs, ureq::Error> {
        let mut pause = self.pause;
        let mut asked = 1;
        loop {
            match self.asked.resolve(uri, config, timeout) {
                Err(error) if asked < ASKED && temporary(&error) => {
                    std::thread::sleep(pause);
                    pause *= 2;
                    asked += 1;
                }
                answered => return answered,
            }
        }
    }
}

/// Whether `error` is the resolver saying it could not ask now.
fn temporary(error: &ureq::Error) -> bool {
    matches!(error, ureq::Error::Io(error) if error.to_string().contains(TEMPORARY))
}

/// [`agent`], asking `resolver` for addresses.
#[must_use]
pub fn agent_resolving(config: ureq::config::Config, resolver: impl Resolver) -> ureq::Agent {
    ureq::Agent::with_parts(
        config,
        TcpConnector::default().chain(OpenSsl::default()),
        resolver,
    )
}

/// An agent that trusts the roots `pem` holds, and only them -- not the
/// machine's store: for a world a test stands up itself, whose servers are
/// certified by an authority of its own and by nothing else.
///
/// # Errors
///
/// Where `pem` holds no certificate OpenSSL reads.
pub fn agent_trusting_only(
    config: ureq::config::Config,
    pem: &str,
) -> Result<ureq::Agent, openssl::error::ErrorStack> {
    let roots = openssl::x509::X509::stack_from_pem(pem.as_bytes())?;
    Ok(ureq::Agent::with_parts(
        config,
        TcpConnector::default().chain(OpenSsl {
            roots: Some(roots),
            ..OpenSsl::default()
        }),
        Patient::default(),
    ))
}

/// The TLS step: a connection to an `https` address, wrapped in OpenSSL's
/// TLS once it is open; any other passed on as it is.
#[derive(Default)]
pub struct OpenSsl {
    /// Made once, at the first connection that needs it.
    connector: OnceLock<SslConnector>,
    /// The roots trusted in place of the machine's store, where they are
    /// given ([`agent_trusting_only`]).
    roots: Option<Vec<openssl::x509::X509>>,
}

impl fmt::Debug for OpenSsl {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("OpenSsl").finish_non_exhaustive()
    }
}

/// The suites of TLS 1.2 the agent agrees, as OpenSSL's list says them
/// (decision 0066): a key agreed by ECDHE -- in [`tls::GROUPS`], so X25519,
/// P-384 or P-256 -- under AES-GCM or ChaCha20-Poly1305. Not OpenSSL's own
/// list, which still holds a key carried under the server's RSA key, with
/// no forward secrecy, and finite-field DHE, whose group the server
/// chooses, 2048 bits and 112 bits of strength among them. TLS 1.3's suites
/// are another list, and OpenSSL's own.
const TLS12_SUITES: &str = "ECDHE+AESGCM:ECDHE+CHACHA20";

impl OpenSsl {
    /// OpenSSL's client, as this crate asks with it: the roots of
    /// [`OpenSsl::made`], TLS 1.2 at the least and its suites
    /// [`TLS12_SUITES`], the key agreed in [`tls::GROUPS`] -- the hybrid
    /// X25519MLKEM768 first -- the server's certificate checked against both
    /// -- which `SslConnector` does, with the host name, by default --
    /// configured for one connection.
    fn configured(&self) -> Result<ConnectConfiguration, ureq::Error> {
        let connector = if let Some(made) = self.connector.get() {
            made
        } else {
            let made = self.made()?;
            self.connector.get_or_init(|| made)
        };
        connector.configure().map_err(|error| refused(&error))
    }

    /// The client [`OpenSsl::configured`] keeps, made: trusting the roots
    /// given, or else the machine's store as [`trust`] finds it -- never
    /// where OpenSSL was built to look, and never nothing.
    fn made(&self) -> Result<SslConnector, ureq::Error> {
        self.trusting(trust::machine)
    }

    /// [`OpenSsl::made`], with the machine's store as `machine` finds it.
    fn trusting(
        &self,
        machine: impl FnOnce() -> Result<trust::Store, trust::Error>,
    ) -> Result<SslConnector, ureq::Error> {
        let untrusted = |error: trust::Error| ureq::Error::Other(Box::new(error));
        let mut builder = self.builder().map_err(|error| refused(&error))?;
        if self.roots.is_some() {
            return Ok(builder.build());
        }
        let store = machine().map_err(untrusted)?;
        loaded(&mut builder, &store).map_err(untrusted)?;
        let connector = builder.build();
        if store.file.is_some()
            && connector
                .context()
                .cert_store()
                .all_certificates()
                .is_empty()
        {
            return Err(untrusted(trust::Error::Unread {
                store,
                why: "its file holds no certificate".to_owned(),
            }));
        }
        Ok(connector)
    }

    /// OpenSSL's client, TLS 1.2 at the least with [`TLS12_SUITES`], the key
    /// agreed in [`tls::GROUPS`], trusting the roots this client was given
    /// where it was given some.
    fn builder(&self) -> Result<openssl::ssl::SslConnectorBuilder, openssl::error::ErrorStack> {
        let mut builder = SslConnector::builder(SslMethod::tls_client())?;
        builder.set_min_proto_version(Some(SslVersion::TLS1_2))?;
        builder.set_cipher_list(TLS12_SUITES)?;
        // Said here rather than left to OpenSSL's default, which holds
        // ffdhe2048 and may change with a release (decision 0066).
        builder.set_groups_list(tls::GROUPS)?;
        if let Some(roots) = &self.roots {
            let mut store = openssl::x509::store::X509StoreBuilder::new()?;
            for root in roots {
                store.add_cert(root.clone())?;
            }
            builder.set_verify_cert_store(store.build())?;
        }
        Ok(builder)
    }
}

/// `builder` trusting `store` and nothing else: `SslConnector` begins from
/// where OpenSSL was built to look, and that store is replaced. Its file is
/// read whole, its directories looked in when a root is needed.
///
/// # Errors
///
/// [`trust::Error::Unread`] where OpenSSL could not read the store.
fn loaded(
    builder: &mut openssl::ssl::SslConnectorBuilder,
    store: &trust::Store,
) -> Result<(), trust::Error> {
    let unread = |why: String| trust::Error::Unread {
        store: store.clone(),
        why,
    };
    let fresh =
        openssl::x509::store::X509StoreBuilder::new().map_err(|error| unread(error.to_string()))?;
    builder.set_cert_store(fresh.build());
    let directories = store.lookup_path();
    builder
        .load_verify_locations(
            store.file.as_ref().map(|file| file.path.as_path()),
            directories.as_deref().map(Path::new),
        )
        .map_err(|error| unread(error.to_string()))
}

impl<In: Transport> Connector<In> for OpenSsl {
    type Out = Either<In, Tls>;

    fn connect(
        &self,
        details: &ConnectionDetails,
        chained: Option<In>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        let Some(transport) = chained else {
            return Err(ureq::Error::Tls("TLS needs a connection to be made over"));
        };
        if !details.needs_tls() || transport.is_tls() {
            return Ok(Some(Either::A(transport)));
        }
        let host = details
            .uri
            .host()
            .ok_or(ureq::Error::Tls("an https address with no host"))?;
        let mut socket = TransportAdapter::new(transport.boxed());
        socket.set_timeout(details.timeout);
        let stream = self
            .configured()?
            .connect(host, socket)
            .map_err(|error| handshake(host, error))?;
        Ok(Some(Either::B(Tls {
            buffers: LazyBuffers::new(
                details.config.input_buffer_size(),
                details.config.output_buffer_size(),
            ),
            stream,
        })))
    }
}

/// A connection over TLS.
pub struct Tls {
    buffers: LazyBuffers,
    stream: SslStream<TransportAdapter>,
}

impl fmt::Debug for Tls {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Tls").finish_non_exhaustive()
    }
}

impl Transport for Tls {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        self.stream.get_mut().set_timeout(timeout);
        let output = &self.buffers.output()[..amount];
        self.stream.write_all(output)?;
        Ok(())
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        self.stream.get_mut().set_timeout(timeout);
        let input = self.buffers.input_append_buf();
        let amount = self.stream.read(input)?;
        self.buffers.input_appended(amount);
        Ok(amount > 0)
    }

    fn is_open(&mut self) -> bool {
        self.stream.get_mut().get_mut().is_open()
    }

    fn is_tls(&self) -> bool {
        true
    }
}

/// A handshake that did not come to a connection, said with why: the
/// certificate's verdict where that refused it, else OpenSSL's.
fn handshake<S>(host: &str, error: openssl::ssl::HandshakeError<S>) -> ureq::Error {
    use openssl::ssl::HandshakeError;
    use openssl::x509::X509VerifyResult;
    let why = match error {
        HandshakeError::SetupFailure(stack) => stack.to_string(),
        HandshakeError::Failure(midway) | HandshakeError::WouldBlock(midway) => {
            match midway.ssl().verify_result() {
                X509VerifyResult::OK => midway.error().to_string(),
                verdict => format!("certificate verify failed: {}", verdict.error_string()),
            }
        }
    };
    ureq::Error::Io(std::io::Error::other(format!("TLS with {host}: {why}")))
}

/// OpenSSL's refusal to make the client, as `ureq` says an error.
fn refused(error: &openssl::error::ErrorStack) -> ureq::Error {
    ureq::Error::Io(std::io::Error::other(format!(
        "OpenSSL's TLS client: {error}"
    )))
}

#[cfg(test)]
pub(crate) mod tests {
    use std::path::Path;
    use std::process::{Child, Command, Stdio};
    use std::time::Duration;

    use atomos_testkit::timeout::Timeout;
    use openssl::ssl::SslConnector;

    use super::OpenSsl;

    /// A directory of the test's own, gone when the test is.
    pub(crate) fn directory(name: &str) -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix(&format!("atomos-https-{name}-"))
            .tempdir()
            .expect("a directory of the test's own")
    }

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
    /// `root.crt`, `server.crt` and `server.key`.
    pub(crate) fn certificates(at: &Path, name: &str) {
        openssl(
            at,
            &[
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-nodes",
                "-keyout",
                "root.key",
                "-out",
                "root.crt",
                "-days",
                "2",
                "-subj",
                "/CN=a test's root",
            ],
        );
        openssl(
            at,
            &[
                "req",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-nodes",
                "-keyout",
                "server.key",
                "-out",
                "server.csr",
                "-subj",
                &format!("/CN={name}"),
            ],
        );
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

    /// A second server certificate for `name` in `at`, of an RSA key, which
    /// the root of [`certificates`] signs: what `openssl s_server` is told
    /// to show beside its own, for the suites of TLS 1.2 that need one.
    fn rsa_certificate(at: &Path, name: &str) -> [&'static str; 4] {
        openssl(
            at,
            &[
                "req",
                "-newkey",
                "rsa:3072",
                "-nodes",
                "-keyout",
                "rsa.key",
                "-out",
                "rsa.csr",
                "-subj",
                &format!("/CN={name}"),
            ],
        );
        openssl(
            at,
            &[
                "x509",
                "-req",
                "-in",
                "rsa.csr",
                "-CA",
                "root.crt",
                "-CAkey",
                "root.key",
                "-CAcreateserial",
                "-out",
                "rsa.crt",
                "-days",
                "2",
                "-extfile",
                "names.ext",
            ],
        );
        ["-dcert", "rsa.crt", "-dkey", "rsa.key"]
    }

    /// `openssl s_server` with `server.crt`, answering a page, with `more`
    /// said to it, on a port of its own choosing -- killed when it goes.
    ///
    /// The port is the one it says it listens on, once it does: one picked
    /// beforehand and handed to it was taken in between, under a test run
    /// that binds many, and the test asked somebody else's server.
    pub(crate) struct Server {
        child: Child,
        pub(crate) port: u16,
    }

    impl Server {
        pub(crate) fn start(at: &Path, more: &[&str]) -> Self {
            use std::io::BufRead as _;
            let mut child = Command::new("openssl")
                .args([
                    "s_server",
                    "-accept",
                    "127.0.0.1:0",
                    "-cert",
                    "server.crt",
                    "-key",
                    "server.key",
                    "-www",
                ])
                .args(more)
                .current_dir(at)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .expect("openssl s_server");
            let output = child.stdout.take().expect("its output");
            let (said, heard) = std::sync::mpsc::channel();
            // What it says after its port is read on, so that it never waits
            // on a pipe nobody empties.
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
            let address = heard
                .recv_timeout(Duration::from_secs(30))
                .expect("s_server says where it listens within thirty seconds");
            let port = address
                .rsplit_once(':')
                .and_then(|(_, port)| port.parse().ok())
                .expect("a port");
            Self { child, port }
        }
    }

    impl Drop for Server {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    /// An agent that trusts `root` in place of the machine's store, or the
    /// store where it is given none, asking for `name` at the loopback: the
    /// answer's status.
    fn asked(root: Option<&Path>, name: &str, port: u16) -> Result<u16, String> {
        answered(root, name, port).map(|(status, _)| status)
    }

    /// The same, the answer's status and its page.
    fn answered(root: Option<&Path>, name: &str, port: u16) -> Result<(u16, String), String> {
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(10)))
            .http_status_as_error(false)
            .build();
        let roots = root.map(|root| {
            openssl::x509::X509::stack_from_pem(&std::fs::read(root).expect("the root"))
                .expect("a certificate")
        });
        let connector = ureq::unversioned::transport::Connector::chain(
            ureq::unversioned::transport::TcpConnector::default(),
            OpenSsl {
                roots,
                ..OpenSsl::default()
            },
        );
        let agent = ureq::Agent::with_parts(config, connector, Loopback);
        let mut answer = agent
            .get(&format!("https://{name}:{port}/"))
            .call()
            .map_err(|error| error.to_string())?;
        let page = answer
            .body_mut()
            .read_to_string()
            .map_err(|error| error.to_string())?;
        Ok((answer.status().as_u16(), page))
    }

    /// Every name at the loopback.
    #[derive(Debug)]
    struct Loopback;

    impl ureq::unversioned::resolver::Resolver for Loopback {
        fn resolve(
            &self,
            uri: &ureq::http::Uri,
            _config: &ureq::config::Config,
            _timeout: ureq::unversioned::transport::NextTimeout,
        ) -> Result<ureq::unversioned::resolver::ResolvedSocketAddrs, ureq::Error> {
            let port = uri.port_u16().unwrap_or(443);
            let mut addresses = self.empty();
            addresses.push(std::net::SocketAddr::from(([127, 0, 0, 1], port)));
            Ok(addresses)
        }
    }

    #[test]
    fn a_server_whose_root_is_trusted_is_asked_and_any_other_refused() {
        let temporary = directory("trusted");
        let at = temporary.path();
        certificates(at, "registry.test");
        let server = Server::start(at, &[]);
        let port = server.port;
        assert_eq!(
            asked(Some(&at.join("root.crt")), "registry.test", port),
            Ok(200)
        );
        // Its root not trusted: the machine's store holds no root of a
        // test's.
        let refused = asked(None, "registry.test", port).expect_err("refused");
        assert!(refused.contains("certificate verify failed"), "{refused}");
        // Another name than the certificate's.
        let refused =
            asked(Some(&at.join("root.crt")), "elsewhere.test", port).expect_err("refused");
        assert!(refused.contains("certificate verify failed"), "{refused}");
    }

    #[test]
    fn a_server_that_speaks_nothing_newer_than_tls_1_1_is_refused() {
        let temporary = directory("old");
        let at = temporary.path();
        certificates(at, "registry.test");
        let server = Server::start(at, &["-tls1_1", "-cipher", "DEFAULT@SECLEVEL=0"]);
        let port = server.port;
        let refused =
            asked(Some(&at.join("root.crt")), "registry.test", port).expect_err("refused");
        assert!(
            refused.contains("TLS with registry.test") && refused.contains("protocol version"),
            "{refused}"
        );
    }

    #[test]
    fn the_key_is_agreed_in_the_hybrid_where_the_server_has_it_and_classically_where_not() {
        let temporary = directory("groups");
        let at = temporary.path();
        certificates(at, "registry.test");
        let root = at.join("root.crt");
        // A server of the hybrid alone answers: the client offered it. Its
        // page says what the client offered, in the client's order.
        let hybrid = Server::start(at, &["-groups", "X25519MLKEM768"]);
        let (status, page) = answered(Some(&root), "registry.test", hybrid.port).expect("asked");
        assert_eq!(status, 200);
        assert!(
            page.contains("Supported groups: X25519MLKEM768:x25519:secp384r1:secp256r1\n"),
            "{page}"
        );
        assert!(page.contains("Shared groups: X25519MLKEM768\n"), "{page}");
        drop(hybrid);
        // A server without it: X25519, or the curves of NIST -- PostgreSQL
        // 17 agrees P-256 alone -- and TLS 1.2's.
        for groups in [
            &["-groups", "X25519"][..],
            &["-groups", "P-256"],
            &["-groups", "P-384"],
            &["-tls1_2", "-groups", "P-256"],
        ] {
            let server = Server::start(at, groups);
            assert_eq!(
                asked(Some(&root), "registry.test", server.port),
                Ok(200),
                "{groups:?}"
            );
        }
        // TLS 1.2 without ECDHE -- the key carried under the server's RSA
        // key, or agreed in a finite field the server chooses -- is not
        // offered at all; with it, it is.
        let rsa = rsa_certificate(at, "registry.test");
        for (suite, agreed) in [
            ("AES128-GCM-SHA256", false),
            ("DHE-RSA-AES128-GCM-SHA256", false),
            ("ECDHE-RSA-AES128-GCM-SHA256", true),
        ] {
            let server = Server::start(at, &[&rsa[..], &["-tls1_2", "-cipher", suite]].concat());
            let answer = asked(Some(&root), "registry.test", server.port);
            assert_eq!(answer.is_ok(), agreed, "{suite}: {answer:?}");
        }
        // A group under 128 bits is not offered at all.
        let weak = Server::start(at, &["-groups", "ffdhe2048"]);
        let refused = asked(Some(&root), "registry.test", weak.port).expect_err("refused");
        assert!(refused.contains("TLS with registry.test"), "{refused}");
    }

    /// A resolver that says the same failure each time, and counts how
    /// often it was asked.
    #[derive(Debug)]
    struct Failing {
        said: &'static str,
        asked: std::sync::atomic::AtomicU32,
    }

    impl ureq::unversioned::resolver::Resolver for Failing {
        fn resolve(
            &self,
            _: &ureq::http::Uri,
            _: &ureq::config::Config,
            _: ureq::unversioned::transport::NextTimeout,
        ) -> Result<ureq::unversioned::resolver::ResolvedSocketAddrs, ureq::Error> {
            self.asked
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Err(ureq::Error::Io(std::io::Error::other(format!(
                "failed to lookup address information: {}",
                self.said
            ))))
        }
    }

    #[test]
    fn a_name_is_asked_again_only_where_its_failure_is_temporary() {
        use ureq::unversioned::resolver::Resolver as _;

        for (said, times) in [
            ("Temporary failure in name resolution", super::ASKED),
            ("Name or service not known", 1),
        ] {
            let patient = super::Patient {
                asked: Failing {
                    said,
                    asked: std::sync::atomic::AtomicU32::new(0),
                },
                pause: Duration::ZERO,
            };
            let answered = patient.resolve(
                &"https://registry.example/".parse().expect("a URI"),
                &ureq::config::Config::default(),
                ureq::unversioned::transport::NextTimeout {
                    after: ureq::unversioned::transport::time::Duration::NotHappening,
                    reason: ureq::Timeout::Global,
                },
            );
            assert!(
                answered.is_err_and(|error| error.to_string().contains(said)),
                "{said}"
            );
            assert_eq!(
                patient
                    .asked
                    .asked
                    .load(std::sync::atomic::Ordering::Relaxed),
                times,
                "{said}"
            );
        }
    }

    #[test]
    fn the_client_says_nothing_of_itself_and_openssl_s_refusal_is_said_as_its() {
        assert_eq!(format!("{:?}", OpenSsl::default()), "OpenSsl { .. }");
        let said = super::refused(&openssl::error::ErrorStack::get()).to_string();
        assert!(said.contains("OpenSSL's TLS client: "), "{said}");
    }

    #[test]
    fn the_machine_s_own_agent_trusts_the_machine_s_store_alone() {
        // A server whose root is a test's: refused by the agent every caller
        // makes, which knows no root the machine's store does not hold.
        let temporary = directory("store");
        let at = temporary.path();
        certificates(at, "127.0.0.1");
        let server = Server::start(at, &[]);
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(10)))
            .build();
        let refused = super::agent(config)
            .get(&format!("https://127.0.0.1:{}/", server.port))
            .call()
            .expect_err("refused")
            .to_string();
        assert!(refused.contains("certificate verify failed"), "{refused}");
    }

    /// The roots `connector` holds in its store, read whole: a directory's
    /// are looked up when needed, and are not among them.
    fn held(connector: &SslConnector) -> usize {
        connector.context().cert_store().all_certificates().len()
    }

    /// A file of roots: the test's own root, made in `at`.
    fn rooted(at: &Path) -> super::trust::Store {
        certificates(at, "registry.test");
        super::trust::Store {
            file: Some(super::trust::Place {
                path: at.join("root.crt"),
                named_by: Some(super::trust::FILE_VARIABLE),
            }),
            directories: Vec::new(),
        }
    }

    #[test]
    fn the_store_found_is_the_only_one_trusted() {
        // One root in the file, one root held: nothing of where OpenSSL was
        // built to look -- Debian's `/usr/lib/ssl/cert.pem` holds the whole
        // bundle -- beside it.
        let temporary = directory("only");
        let mut store = rooted(temporary.path());
        let connector = OpenSsl::default()
            .trusting(|| Ok(store.clone()))
            .expect("a client");
        assert_eq!(held(&connector), 1);
        // A directory beside it is looked in, not read.
        store.directories.push(super::trust::Place {
            path: temporary.path().to_path_buf(),
            named_by: None,
        });
        let connector = OpenSsl::default().trusting(|| Ok(store)).expect("a client");
        assert_eq!(held(&connector), 1);
    }

    #[test]
    fn a_store_that_yields_no_root_is_refused_naming_it() {
        let temporary = directory("yields");
        let at = temporary.path();
        let refused = |contents: &str| {
            std::fs::write(at.join("roots.pem"), contents).expect("a file");
            let store = super::trust::Store {
                file: Some(super::trust::Place {
                    path: at.join("roots.pem"),
                    named_by: Some(super::trust::FILE_VARIABLE),
                }),
                directories: Vec::new(),
            };
            OpenSsl::default()
                .trusting(|| Ok(store))
                .map(|_| ())
                .expect_err("refused")
                .to_string()
        };
        let named = format!(
            "the trust store, the file {} (named by SSL_CERT_FILE), yields no root: ",
            at.join("roots.pem").display()
        );
        // Empty, and no certificate at all: OpenSSL reads nothing.
        for contents in ["", "no certificate\n"] {
            let said = refused(contents);
            assert!(said.contains(&named), "{said}");
        }
        // A revocation list alone, which OpenSSL reads without complaint,
        // and no root in it.
        certificates(at, "registry.test");
        std::fs::write(at.join("index.txt"), "").expect("the authority's database");
        std::fs::write(at.join("crlnumber"), "01\n").expect("its number");
        std::fs::write(
            at.join("ca.cnf"),
            "[ca]\ndefault_ca = here\n[here]\ndatabase = index.txt\ncrlnumber = crlnumber\n\
             default_md = sha256\ndefault_crl_days = 1\n",
        )
        .expect("the authority's configuration");
        openssl(
            at,
            &[
                "ca", "-gencrl", "-config", "ca.cnf", "-keyfile", "root.key", "-cert", "root.crt",
                "-out", "list.pem",
            ],
        );
        let list = std::fs::read_to_string(at.join("list.pem")).expect("the list");
        assert_eq!(
            refused(&list),
            format!("other: {named}its file holds no certificate")
        );
    }

    #[test]
    fn a_machine_with_no_store_is_refused_rather_than_trusted_with_nothing() {
        let said = OpenSsl::default()
            .trusting(|| {
                Err(super::trust::Error::Nowhere {
                    read: "neither SSL_CERT_FILE nor SSL_CERT_DIR is set, ",
                })
            })
            .map(|_| ())
            .expect_err("refused")
            .to_string();
        assert!(said.contains("no trust store on this machine"), "{said}");
    }

    #[test]
    fn roots_given_are_trusted_and_the_machine_is_not_asked() {
        let temporary = directory("given");
        let at = temporary.path();
        certificates(at, "registry.test");
        let server = Server::start(at, &[]);
        let roots = openssl::x509::X509::stack_from_pem(
            &std::fs::read(at.join("root.crt")).expect("the root"),
        )
        .expect("a certificate");
        let given = OpenSsl {
            roots: Some(roots),
            ..OpenSsl::default()
        };
        let connector = given
            .trusting(|| {
                Err(super::trust::Error::Nowhere {
                    read: "not asked, ",
                })
            })
            .expect("a client of the roots given alone");
        let stream = std::net::TcpStream::connect(("127.0.0.1", server.port)).expect("connected");
        stream
            .set_read_timeout(Some(Timeout::Answer.duration()))
            .expect("a timeout");
        connector
            .connect("registry.test", stream)
            .expect("a handshake verified against the root given");
    }

    /// The test `name` run again, with `set` set and `removed` unset in its
    /// environment, its end awaited for a minute: passed, and as the one
    /// test it names -- a filter that matched nothing would pass too.
    pub(crate) fn again(name: &str, set: &[(&str, &std::ffi::OsStr)], removed: &[&str]) {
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

    /// Set in a test run again, for the part of it that runs there.
    const AGAIN: &str = "ATOMOS_HTTPS_TEST_AGAIN";

    #[test]
    fn the_machine_s_bundle_is_trusted_wherever_openssl_was_built_to_look() {
        // With neither variable set, the machine's bundle is read into the
        // store whole, and nothing else: a compiled-in OpenSSL would look
        // under its own `/usr/local/ssl`, which no distribution has
        // (decision 0045). The variables are the process's own, which a test
        // does not change in place (`set_var` is unsafe): the test runs
        // itself again with neither set.
        if std::env::var_os(AGAIN).is_some() {
            let store = super::trust::machine().expect("the machine's store");
            let bundle = store.file.as_ref().expect("a bundle on a build machine");
            let pem = std::fs::read_to_string(&bundle.path).expect("the bundle");
            let connector = OpenSsl::default().made().expect("a client");
            assert_eq!(
                held(&connector),
                pem.matches("-----BEGIN CERTIFICATE-----").count()
            );
            return;
        }
        again(
            "tests::the_machine_s_bundle_is_trusted_wherever_openssl_was_built_to_look",
            &[(AGAIN, "1".as_ref())],
            &[
                super::trust::FILE_VARIABLE,
                super::trust::DIRECTORY_VARIABLE,
            ],
        );
    }

    #[test]
    fn the_machine_s_agent_trusts_the_roots_ssl_cert_file_names_and_no_others() {
        // The roots are where `SSL_CERT_FILE` says, in place of the bundle,
        // in every build: one root in the file, one root held, and a server
        // it certifies asked.
        if let Some(port) = std::env::var_os(AGAIN) {
            let connector = OpenSsl::default().made().expect("a client");
            assert_eq!(held(&connector), 1);
            let port = port.to_string_lossy().parse().expect("a port");
            assert_eq!(asked(None, "registry.test", port), Ok(200));
            return;
        }
        let temporary = directory("variable");
        let at = temporary.path();
        certificates(at, "registry.test");
        let server = Server::start(at, &[]);
        let port = server.port.to_string();
        let root = at.join("root.crt");
        again(
            "tests::the_machine_s_agent_trusts_the_roots_ssl_cert_file_names_and_no_others",
            &[
                (AGAIN, port.as_ref()),
                (super::trust::FILE_VARIABLE, root.as_os_str()),
            ],
            &[super::trust::DIRECTORY_VARIABLE],
        );
    }

    #[test]
    fn what_the_variables_name_that_holds_no_root_is_refused() {
        // A file that is not there, or a directory that is not: refused by
        // the variable's name, not a client that trusts nothing.
        if let Some(expected) = std::env::var_os(AGAIN) {
            let said = OpenSsl::default()
                .made()
                .map(|_| ())
                .expect_err("refused")
                .to_string();
            assert!(said.contains(&*expected.to_string_lossy()), "{said}");
            return;
        }
        let name = "tests::what_the_variables_name_that_holds_no_root_is_refused";
        again(
            name,
            &[
                (
                    AGAIN,
                    "/nonexistent.pem (named by SSL_CERT_FILE) is not there".as_ref(),
                ),
                (super::trust::FILE_VARIABLE, "/nonexistent.pem".as_ref()),
            ],
            &[super::trust::DIRECTORY_VARIABLE],
        );
        again(
            name,
            &[
                (
                    AGAIN,
                    "/nonexistent (named by SSL_CERT_DIR) holds no hashed certificate".as_ref(),
                ),
                (super::trust::DIRECTORY_VARIABLE, "/nonexistent".as_ref()),
            ],
            &[super::trust::FILE_VARIABLE],
        );
    }
}
