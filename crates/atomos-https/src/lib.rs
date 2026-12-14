// SPDX-License-Identifier: Apache-2.0

//! One HTTPS client (Q-237): `ureq` for HTTP, and a TLS step of this crate's
//! own in its chain of connectors over the one TLS client atomos has,
//! [`atomos_cryptography::tls::Client`] -- the machine's own trust store
//! wherever its distribution keeps it, the host name checked, TLS 1.2 at the
//! least, the key agreed in the hybrid X25519MLKEM768 wherever the server has
//! it (decision 0066). No list of roots is compiled in: a second trust store
//! ages on its own schedule, and the operator's is the one every other tool
//! on the machine honours.
//!
//! Both sides use it -- `atomos-oci` asking registries and the archive on the
//! build machine, `atomos-dyndns` asking its provider on the machine built --
//! so it depends on `atomos-cryptography` and `ureq` alone (section 5).
//!
//! The machine's resolver is asked again, a few times, where it says its
//! failure is temporary ([`Patient`]): a router that loses a question now and
//! then is not a registry that is gone.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::fmt;
use std::io::{Read as _, Write as _};
use std::sync::OnceLock;
use std::time::Duration;

use atomos_cryptography::tls;
use ureq::unversioned::resolver::{DefaultResolver, Resolver};
use ureq::unversioned::transport::{
    Buffers, ConnectionDetails, Connector, Either, LazyBuffers, NextTimeout, TcpConnector,
    Transport, TransportAdapter,
};

/// An agent with `config`, asking the machine's resolver -- again where it
/// says its failure is temporary -- its connections over TLS where the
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
        TcpConnector::default().chain(TlsConnector::default()),
        resolver,
    )
}

/// An agent that trusts the roots `pem` holds, and only them -- not the
/// machine's store: for a world a test stands up itself, whose servers are
/// certified by an authority of its own and by nothing else.
///
/// # Errors
///
/// [`tls::Error`] where `pem` holds no certificate OpenSSL reads.
pub fn agent_trusting_only(
    config: ureq::config::Config,
    pem: &str,
) -> Result<ureq::Agent, tls::Error> {
    let client = tls::Client::trusting_only(pem.as_bytes())?;
    Ok(ureq::Agent::with_parts(
        config,
        TcpConnector::default().chain(TlsConnector {
            client: OnceLock::from(client),
        }),
        Patient::default(),
    ))
}

/// The TLS step: a connection to an `https` address, wrapped in TLS as
/// atomos's clients speak it ([`tls::Client`]) once it is open; any other
/// passed on as it is.
#[derive(Debug, Default)]
pub struct TlsConnector {
    /// Made once, at the first connection that needs it, trusting the
    /// machine's store -- or given, trusting the roots given.
    client: OnceLock<tls::Client>,
}

impl TlsConnector {
    /// The client this step connects with, made at its first use.
    fn client(&self) -> Result<&tls::Client, ureq::Error> {
        if let Some(made) = self.client.get() {
            return Ok(made);
        }
        let made = tls::Client::machine().map_err(said)?;
        Ok(self.client.get_or_init(|| made))
    }
}

impl<In: Transport> Connector<In> for TlsConnector {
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
        let stream = self.client()?.connect(host, socket).map_err(said)?;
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
    stream: tls::Stream<TransportAdapter>,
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

/// What TLS said, as `ureq` says an error: a trust store that is not there,
/// or yields no root, as the error itself; any other in its words.
fn said(error: tls::Error) -> ureq::Error {
    match error {
        tls::Error::Untrusted(_) => ureq::Error::Other(Box::new(error)),
        other => ureq::Error::Io(std::io::Error::other(other.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use std::io::BufRead as _;
    use std::path::Path;
    use std::process::{Child, Command, Stdio};
    use std::sync::{OnceLock, mpsc};
    use std::time::Duration;

    use atomos_cryptography::tls;
    use atomos_testkit::timeout::Timeout;

    use super::TlsConnector;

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

    /// A root, and a server certificate it signs for `name`, in `at`, by
    /// OpenSSL's own command: the reference the agent is held to, as
    /// atomos-cryptography's tests hold its client.
    fn certificates(at: &Path, name: &str) {
        let key = [
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
        ];
        let root = ["-keyout", "root.key", "-out", "root.crt", "-days", "2"];
        openssl(
            at,
            &[
                &["req", "-x509"][..],
                &key,
                &root,
                &["-subj", "/CN=a test's root"],
            ]
            .concat(),
        );
        let subject = format!("/CN={name}");
        let request = [
            "-keyout",
            "server.key",
            "-out",
            "server.csr",
            "-subj",
            &subject,
        ];
        openssl(at, &[&["req"][..], &key, &request].concat());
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

    /// `openssl s_server` with `server.crt`, answering a page, on the port it
    /// says it listens on -- killed when it goes.
    struct Server {
        child: Child,
        port: u16,
    }

    impl Server {
        fn start(at: &Path) -> Self {
            let mut child = Command::new("openssl")
                .args(["s_server", "-accept", "127.0.0.1:0", "-cert", "server.crt"])
                .args(["-key", "server.key", "-www"])
                .current_dir(at)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .expect("openssl s_server");
            let output = child.stdout.take().expect("its output");
            let (said, heard) = mpsc::channel();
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
                .recv_timeout(Timeout::Start.duration())
                .expect("s_server says where it listens");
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

    /// A directory of the test's own, gone when the test is.
    fn directory(name: &str) -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix(&format!("atomos-https-{name}-"))
            .tempdir()
            .expect("a directory of the test's own")
    }

    /// An agent that trusts `root` in place of the machine's store, or the
    /// store where it is given none, asking for `name` at the loopback: the
    /// answer's status.
    fn asked(root: Option<&Path>, name: &str, port: u16) -> Result<u16, String> {
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(Timeout::Answer.duration()))
            .http_status_as_error(false)
            .build();
        let client = OnceLock::new();
        if let Some(root) = root {
            let given = tls::Client::trusting_only(&std::fs::read(root).expect("the root"))
                .expect("a client");
            let _ = client.set(given);
        }
        let connector = ureq::unversioned::transport::Connector::chain(
            ureq::unversioned::transport::TcpConnector::default(),
            TlsConnector { client },
        );
        let agent = ureq::Agent::with_parts(config, connector, Loopback);
        let answer = agent
            .get(&format!("https://{name}:{port}/"))
            .call()
            .map_err(|error| error.to_string())?;
        Ok(answer.status().as_u16())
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
        let server = Server::start(at);
        let port = server.port;
        assert_eq!(
            asked(Some(&at.join("root.crt")), "registry.test", port),
            Ok(200)
        );
        // Its root not trusted: the machine's store holds no root of a
        // test's.
        let refused = asked(None, "registry.test", port).expect_err("refused");
        assert!(
            refused.contains("TLS with registry.test: certificate verify failed"),
            "{refused}"
        );
        // Another name than the certificate's.
        let refused =
            asked(Some(&at.join("root.crt")), "elsewhere.test", port).expect_err("refused");
        assert!(refused.contains("certificate verify failed"), "{refused}");
        // And the agent a test's world is asked with, its roots given.
        let pem = std::fs::read_to_string(at.join("root.crt")).expect("the root");
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(Timeout::Answer.duration()))
            .build();
        let refused = super::agent_trusting_only(config.clone(), "")
            .map(|_| ())
            .expect_err("no root");
        assert_eq!(refused.to_string(), "the roots given hold no certificate");
        let answer = super::agent_trusting_only(config, &pem)
            .expect("an agent")
            .get(&format!("https://127.0.0.1:{port}/"))
            .call()
            .expect_err("its certificate is for another name")
            .to_string();
        assert!(answer.contains("certificate verify failed"), "{answer}");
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
    fn the_step_says_nothing_of_itself_and_tls_s_refusal_is_said_as_its() {
        assert_eq!(
            format!("{:?}", TlsConnector::default()),
            "TlsConnector { client: OnceLock(<uninit>) }"
        );
        // A trust store that is not there is the error itself; any other is
        // said in its words.
        let untrusted = super::said(tls::Error::Untrusted(tls::trust::Error::Nowhere {
            read: "neither is set, ",
        }));
        assert!(matches!(untrusted, ureq::Error::Other(_)), "{untrusted:?}");
        assert!(
            untrusted
                .to_string()
                .contains("no trust store on this machine: neither is set, "),
            "{untrusted}"
        );
        let unmet = super::said(tls::Error::Unmet {
            host: "registry.test".to_owned(),
            why: "refused".to_owned(),
        });
        assert!(matches!(unmet, ureq::Error::Io(_)), "{unmet:?}");
        assert!(
            unmet
                .to_string()
                .contains("TLS with registry.test: refused"),
            "{unmet}"
        );
    }

    #[test]
    fn the_machine_s_own_agent_trusts_the_machine_s_store_alone() {
        // A server whose root is a test's: refused by the agent every caller
        // makes, which knows no root the machine's store does not hold.
        let temporary = directory("store");
        let at = temporary.path();
        certificates(at, "127.0.0.1");
        let server = Server::start(at);
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(Timeout::Answer.duration()))
            .build();
        let refused = super::agent(config)
            .get(&format!("https://127.0.0.1:{}/", server.port))
            .call()
            .expect_err("refused")
            .to_string();
        assert!(refused.contains("certificate verify failed"), "{refused}");
    }
}
