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
//! then is not a registry that is gone. The connection under it is this
//! crate's own `TcpConnector`'s, whose reads and writes a signal never ends
//! (CONTRIBUTING.md §5d rule 38).
//!
//! Every timeout `ureq` names holds to the end of what it bounds, TLS's
//! included: a handshake, and each read or write over TLS, ends by one
//! deadline however many reads of the socket it takes, so that a server
//! sending a byte just inside each read's bound cannot hold a connection
//! past it. `ureq`'s own adapter gave each read of a handshake the whole
//! timeout afresh.
//!
//! No proxy is taken -- not the environment's `HTTPS_PROXY`, `HTTP_PROXY`
//! or `ALL_PROXY`, which `ureq` reads by default: atomos sets its own
//! network path, and a variable a build or a unit happens to inherit must
//! not send its pulls and fetches elsewhere. Every agent is made here, from
//! a configuration this crate finishes ([`agent`]); no other crate builds
//! one (CONTRIBUTING.md §5d rule 38).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod tcp;

use std::fmt;
use std::io::{Read as _, Write as _};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use atomos_cryptography::tls;
use ureq::unversioned::resolver::{DefaultResolver, Resolver};
use ureq::unversioned::transport::{
    Buffers, ConnectionDetails, Connector, Either, LazyBuffers, NextTimeout, Transport, time,
};

use tcp::{TcpConnector, deadline};

/// What an agent is configured with: `ureq`'s builder, which this crate
/// finishes -- [`ureq::Agent::config_builder`] begins one.
pub type Configuration = ureq::config::ConfigBuilder<ureq::typestate::AgentScope>;

/// An agent with `config`, asking the machine's resolver -- again where it
/// says its failure is temporary -- its connections over TLS where the
/// address is `https`, and through no proxy.
#[must_use]
pub fn agent(config: Configuration) -> ureq::Agent {
    agent_resolving(config, Patient::default())
}

/// `config` finished: no proxy, the environment's least of all.
fn finished(config: Configuration) -> ureq::config::Config {
    config.proxy(None).build()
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
pub fn agent_resolving(config: Configuration, resolver: impl Resolver) -> ureq::Agent {
    ureq::Agent::with_parts(
        finished(config),
        TcpConnector.chain(TlsConnector::default()),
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
pub fn agent_trusting_only(config: Configuration, pem: &str) -> Result<ureq::Agent, tls::Error> {
    let client = tls::Client::trusting_only(pem.as_bytes())?;
    Ok(ureq::Agent::with_parts(
        finished(config),
        TcpConnector.chain(TlsConnector {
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
        // The handshake ends by the time to connect, reckoned from when
        // `ureq` named it, before the TCP step took its part.
        let socket = Deadlined::new(
            transport.boxed(),
            deadline(reckoned(details.now), details.timeout),
            details.timeout.reason,
        );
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

/// `now`, as `ureq` gives it, on the standard library's clock: the moment
/// itself, or this one where it names none.
fn reckoned(now: time::Instant) -> Instant {
    match now {
        time::Instant::Exact(now) => now,
        time::Instant::AlreadyHappened | time::Instant::NotHappening => Instant::now(),
    }
}

/// The transport under TLS, read and written as a stream by OpenSSL: each
/// read and write of one TLS operation -- a handshake, one read, one write
/// -- given what is left of one deadline, set when the operation begins,
/// and failed as `ureq`'s timeout once none is. `ureq`'s own adapter gave
/// each of them the operation's whole timeout afresh.
struct Deadlined {
    transport: Box<dyn Transport>,
    deadline: Option<Instant>,
    reason: ureq::Timeout,
}

impl Deadlined {
    fn new(
        transport: Box<dyn Transport>,
        deadline: Option<Instant>,
        reason: ureq::Timeout,
    ) -> Self {
        Self {
            transport,
            deadline,
            reason,
        }
    }

    /// The next operation ending by `timeout`, from now.
    fn until(&mut self, timeout: NextTimeout) {
        self.deadline = deadline(Instant::now(), timeout);
        self.reason = timeout.reason;
    }

    /// What is left of the deadline, as `ureq` names a timeout.
    fn left(&self) -> std::io::Result<NextTimeout> {
        let after = match self.deadline {
            None => time::Duration::NotHappening,
            Some(deadline) => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(ureq::Error::Timeout(self.reason).into_io());
                }
                time::Duration::Exact(left)
            }
        };
        Ok(NextTimeout {
            after,
            reason: self.reason,
        })
    }
}

impl std::io::Read for Deadlined {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let left = self.left()?;
        self.transport
            .maybe_await_input(left)
            .map_err(ureq::Error::into_io)?;
        let input = self.transport.buffers().input();
        let amount = buffer.len().min(input.len());
        buffer[..amount].copy_from_slice(&input[..amount]);
        self.transport.buffers().input_consume(amount);
        Ok(amount)
    }
}

impl std::io::Write for Deadlined {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let left = self.left()?;
        let output = self.transport.buffers().output();
        let amount = bytes.len().min(output.len());
        output[..amount].copy_from_slice(&bytes[..amount]);
        self.transport
            .transmit_output(amount, left)
            .map_err(ureq::Error::into_io)?;
        Ok(amount)
    }

    /// Nothing is held back: each write is sent as it is made.
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A connection over TLS.
pub struct Tls {
    buffers: LazyBuffers,
    stream: tls::Stream<Deadlined>,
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
        self.stream.get_mut().until(timeout);
        let output = &self.buffers.output()[..amount];
        self.stream.write_all(output)?;
        Ok(())
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        self.stream.get_mut().until(timeout);
        let input = self.buffers.input_append_buf();
        let amount = self.stream.read(input)?;
        self.buffers.input_appended(amount);
        Ok(amount > 0)
    }

    fn is_open(&mut self) -> bool {
        self.stream.get_mut().transport.is_open()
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
    use ureq::unversioned::transport::{Buffers, LazyBuffers, NextTimeout, Transport, time};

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

    /// What the tests' agents are configured with: an answer's patience.
    fn config() -> super::Configuration {
        ureq::Agent::config_builder().timeout_global(Some(Timeout::Answer.duration()))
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
        let config = super::finished(config().http_status_as_error(false));
        let client = OnceLock::new();
        if let Some(root) = root {
            let given = tls::Client::trusting_only(&std::fs::read(root).expect("the root"))
                .expect("a client");
            let _ = client.set(given);
        }
        let connector = ureq::unversioned::transport::Connector::chain(
            super::TcpConnector,
            TlsConnector { client },
        );
        let agent = ureq::Agent::with_parts(config, connector, Loopback);
        let answer = agent
            .get(&format!("https://{name}:{port}/"))
            .call()
            .map_err(|error| atomos_journal::said(&error))?;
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
            _timeout: NextTimeout,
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
        let why = asked(None, "registry.test", port).expect_err("refused");
        assert!(
            why.contains("TLS with registry.test: certificate verify failed"),
            "{why}"
        );
        // Another name than the certificate's.
        let why = asked(Some(&at.join("root.crt")), "elsewhere.test", port).expect_err("refused");
        assert!(why.contains("certificate verify failed"), "{why}");
        // And the agent a test's world is asked with, its roots given.
        let pem = std::fs::read_to_string(at.join("root.crt")).expect("the root");
        let why = super::agent_trusting_only(config(), "")
            .map(|_| ())
            .expect_err("no root");
        assert_eq!(why.to_string(), "the roots given hold no certificate");
        let answer = super::agent_trusting_only(config(), &pem)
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
            _: NextTimeout,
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
                NextTimeout {
                    after: time::Duration::NotHappening,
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
        let refused = super::agent(config())
            .get(&format!("https://127.0.0.1:{}/", server.port))
            .call()
            .expect_err("refused")
            .to_string();
        assert!(refused.contains("certificate verify failed"), "{refused}");
    }

    #[test]
    fn no_agent_takes_a_proxy_whatever_its_configuration_names() {
        // `ureq` writes the environment's HTTPS_PROXY, HTTP_PROXY or
        // ALL_PROXY into this very field when a configuration is begun
        // (`Config::default`); a builder that names one is the same case.
        let proxied = || {
            ureq::Agent::config_builder().proxy(Some(
                ureq::Proxy::new("http://proxy.invalid:3128").expect("a proxy"),
            ))
        };
        assert!(proxied().build().proxy().is_some(), "ureq would take it");
        assert!(super::finished(proxied()).proxy().is_none());
        assert!(super::agent(proxied()).config().proxy().is_none());
        assert!(
            super::agent_resolving(proxied(), Loopback)
                .config()
                .proxy()
                .is_none()
        );
        let temporary = directory("proxy");
        certificates(temporary.path(), "registry.test");
        let pem = std::fs::read_to_string(temporary.path().join("root.crt")).expect("the root");
        let agent = super::agent_trusting_only(proxied(), &pem).expect("an agent");
        assert!(agent.config().proxy().is_none());
    }

    /// A transport whose peer gives a byte, or takes what is sent, every
    /// `pause`: noting the timeout each wait is given.
    #[derive(Debug)]
    struct Dripping {
        buffers: LazyBuffers,
        pause: Duration,
        given: std::sync::Arc<std::sync::Mutex<Vec<NextTimeout>>>,
    }

    impl Dripping {
        fn new(pause: Duration) -> Self {
            Self {
                buffers: LazyBuffers::new(64, 64),
                pause,
                given: std::sync::Arc::default(),
            }
        }
    }

    impl Transport for Dripping {
        fn buffers(&mut self) -> &mut dyn Buffers {
            &mut self.buffers
        }

        fn transmit_output(&mut self, _: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
            self.given.lock().expect("the notes").push(timeout);
            std::thread::sleep(self.pause);
            Ok(())
        }

        fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
            self.given.lock().expect("the notes").push(timeout);
            std::thread::sleep(self.pause);
            self.buffers.input_append_buf()[0] = b'x';
            self.buffers.input_appended(1);
            Ok(true)
        }

        fn is_open(&mut self) -> bool {
            true
        }
    }

    #[test]
    fn every_read_and_write_of_one_tls_operation_ends_by_one_deadline() {
        use std::io::{Read as _, Write as _};

        let dripping = Dripping::new(Duration::from_millis(20));
        let given = std::sync::Arc::clone(&dripping.given);
        let bound = Duration::from_millis(50);
        let mut socket = super::Deadlined::new(Box::new(dripping), None, ureq::Timeout::Global);
        let operation = NextTimeout {
            after: time::Duration::Exact(bound),
            reason: ureq::Timeout::RecvBody,
        };
        // A byte every 20 ms, each well inside the operation's 50: read
        // byte by byte, as OpenSSL reads a record that trickles in, the
        // operation still ends by its deadline, as the timeout `ureq` named.
        socket.until(operation);
        let mut read = 0;
        let ended = loop {
            match socket.read(&mut [0; 1]) {
                Ok(amount) => read += amount,
                Err(error) => break ureq::Error::from(error),
            }
        };
        assert!(
            matches!(ended, ureq::Error::Timeout(ureq::Timeout::RecvBody)),
            "{ended:?}"
        );
        assert!(read <= 3, "{read} bytes read before the deadline");
        for timeout in given.lock().expect("the notes").drain(..) {
            assert!(*timeout.after <= bound, "{timeout:?}");
            assert_eq!(timeout.reason, ureq::Timeout::RecvBody);
        }
        // A write the same way; nothing is held back to flush.
        socket.until(operation);
        let mut written = 0;
        let ended = loop {
            match socket.write(b"y") {
                Ok(amount) => written += amount,
                Err(error) => break ureq::Error::from(error),
            }
        };
        assert!(
            matches!(ended, ureq::Error::Timeout(ureq::Timeout::RecvBody)),
            "{ended:?}"
        );
        assert!(written <= 3, "{written} bytes written before the deadline");
        socket.flush().expect("nothing to flush");
        // An operation `ureq` bounds by nothing waits as long as it takes.
        socket.until(NextTimeout {
            after: time::Duration::NotHappening,
            reason: ureq::Timeout::Global,
        });
        socket.read_exact(&mut [0; 2]).expect("read on");
        assert_eq!(
            given
                .lock()
                .expect("the notes")
                .last()
                .map(|timeout| timeout.after),
            Some(time::Duration::NotHappening)
        );
    }

    #[test]
    fn the_moment_ureq_names_is_read_on_the_standard_library_s_clock() {
        let then = std::time::Instant::now();
        assert_eq!(super::reckoned(time::Instant::Exact(then)), then);
        for unnamed in [time::Instant::AlreadyHappened, time::Instant::NotHappening] {
            let before = std::time::Instant::now();
            let reckoned = super::reckoned(unnamed);
            assert!(reckoned >= before && reckoned <= std::time::Instant::now());
        }
    }

    #[test]
    fn a_server_that_drips_its_hello_is_given_up_on_when_the_time_to_connect_is_over() {
        // A server that answers a hello with a TLS record's header for
        // 16 KiB and then a byte every 20 ms: each read of the handshake
        // gets a byte well inside its bound. The handshake ends all the
        // same once the agent's 300 ms are over -- not 16 384 bytes later.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let dripping = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("a connection");
            let started = std::time::Instant::now();
            let mut sent = 0_usize;
            let header = [0x16_u8, 0x03, 0x03, 0x40, 0x00];
            while started.elapsed() < Timeout::Answer.duration() {
                let byte = header.get(sent).copied().unwrap_or(0);
                if std::io::Write::write_all(&mut stream, &[byte]).is_err() {
                    break;
                }
                sent += 1;
                std::thread::sleep(Duration::from_millis(20));
            }
            sent
        });
        let bound = Duration::from_millis(300);
        let started = std::time::Instant::now();
        let failed = super::agent(config().timeout_global(Some(bound)))
            .get(&format!("https://127.0.0.1:{port}/"))
            .call()
            .expect_err("never made");
        let took = started.elapsed();
        assert!(
            failed.to_string().contains("timeout: global"),
            "{}",
            atomos_journal::said(&failed)
        );
        assert!(took >= bound, "{took:?}");
        assert!(took < Timeout::Answer.duration() / 2, "held for {took:?}");
        // The server stopped dripping once the client had gone.
        let sent = dripping.join().expect("the server");
        assert!(sent < 16_384, "{sent} bytes dripped");
    }
}
