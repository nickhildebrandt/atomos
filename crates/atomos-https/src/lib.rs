// SPDX-License-Identifier: Apache-2.0

//! One HTTPS client (Q-237): a [`Client`] of this crate's own, over an
//! HTTP library this crate alone depends on and a TLS step of its own in
//! its chain of connectors over the one TLS client atomos has,
//! [`atomos_cryptography::tls::Client`] -- the machine's own trust store
//! wherever its distribution keeps it, the host name checked, TLS 1.2 at the
//! least, the key agreed in the hybrid X25519MLKEM768 wherever the server has
//! it (decision 0066). No list of roots is compiled in: a second trust store
//! ages on its own schedule, and the operator's is the one every other tool
//! on the machine honours.
//!
//! Both sides use it -- `atomos-oci` asking registries and the archive on the
//! build machine, `atomos-dyndns` asking its provider on the machine built --
//! so it depends on `atomos-cryptography`, `atomos-secret` and `ureq` alone
//! (section 5). No type of the HTTP library's is part of what this crate
//! offers: a caller holds a [`Client`], made from a [`Configuration`], asks
//! with a [`Request`], reads a [`Response`] -- its body never past the most
//! it says -- and is told why a request failed by an [`Error`], one kind for
//! each distinction a caller acts on, never with the address, which may
//! carry a key in its path or its query (CONTRIBUTING.md §6). `ureq` is
//! this crate's alone: the owner table wraps it to this crate, and
//! cargo-deny refuses it to any other (dependency audit D9).
//!
//! Every client names itself as the system does, `atomos/<version>`
//! ([`USER_AGENT`]), whatever its configuration: the one identity
//! `os-release` says, never a library's.
//!
//! The machine's resolver is asked again, a few times, where it says its
//! failure is temporary: a router that loses a question now and then is not
//! a registry that is gone. A caller that finds addresses itself hands a
//! [`Resolver`], which may ask the machine's ([`Lookup::machine`]). The
//! connection under it is this crate's own `TcpConnector`'s, whose reads and
//! writes a signal never ends (CONTRIBUTING.md §5d rule 38).
//!
//! Every timeout a [`Configuration`] names holds to the end of what it
//! bounds, TLS's included: a handshake, and each read or write over TLS,
//! ends by one deadline however many reads of the socket it takes, so that
//! a server sending a byte just inside each read's bound cannot hold a
//! connection past it. The HTTP library's own adapter gave each read of a
//! handshake the whole timeout afresh.
//!
//! No proxy is taken that the client was not handed -- not the
//! environment's `HTTPS_PROXY`, `HTTP_PROXY` or `ALL_PROXY`, which `ureq`
//! reads by default: a variable a unit happens to inherit must not send its
//! fetches elsewhere. The proxies the operator gives are handed in by
//! whoever read them where the operator says them ([`Client::through`],
//! [`Proxies`]), and each request goes through its own scheme's, a
//! redirect's included, no name it takes looked up on the machine: an
//! `https` address is asked through a tunnel, its TLS end to end and the
//! origin's certificate verified; a plain-HTTP one of the proxy itself,
//! each request in absolute form. Every client is made here, from a
//! configuration this crate finishes; no other crate can make one
//! (CONTRIBUTING.md §5d rule 38).
//!
//! A server that answers 429 or 503 may ask, in its `Retry-After`, to be
//! left alone for a while; [`retry_after`] reads it for the clients that
//! honour one -- the threat feeds' fetcher and the build's fetch scheduler.
//! An HTTP date read anywhere else -- an `Expires`, a `Date`, a
//! `Last-Modified` -- is read by the same reader, [`http_date`].
//! The clients themselves wait for nothing: a request is made when it is
//! asked for.
//!
//! A device that carries HTTP over links of its own, one exchange at a
//! time -- a scanner's interfaces of IPP over USB (decision 0305) -- is
//! asked by a client over them ([`Client::over`], [`Links`]): one more
//! connector of the one client, each request over a free link, and a
//! response abandoned half-read read to its end ([`framing`]) or its link
//! reset before the link carries another.
//!
//! A service that admits its clients by a certificate -- mutual TLS -- is
//! asked by a client presenting one ([`Client::trusting_only_presenting`]): a
//! [`tls::Certified`] certificate and key an authority of the operator's
//! issued, shown to every server that asks for it.

#![forbid(unsafe_code)]

mod address;
mod client;
mod closure;
mod error;
pub mod framing;
mod link;
mod proxy;
mod request;
mod resolver;
mod response;
mod retry;
mod tcp;

use std::fmt;
use std::io::{Read as _, Write as _};
use std::sync::OnceLock;
use std::time::Instant;

use atomos_cryptography::tls;
use ureq::unversioned::transport::{
    Buffers, ConnectionDetails, Connector, Either, LazyBuffers, NextTimeout, Transport, time,
};

use closure::Closure;
use tcp::deadline;

pub use address::{Address, Unaddressed};
pub use client::{Client, Configuration, Family, Timeouts};
pub use closure::Incomplete;
pub use error::{Error, Step, Unframed};
pub use link::{DRAINED_WITHIN, Link, Links, MADE_READY_WITHIN};
pub use proxy::{Malformed, Proxies, Proxy, Unforwarded, Unreadable, Untunnelled};
pub use request::Request;
pub use resolver::{Lookup, Resolver};
pub use response::{Reader, Response};
pub use retry::{days_since_1970, http_date, retry_after};

/// How an HTTP client of atomos's names itself (RFC 9110, 10.1.5): one
/// product, the system's name and its release, as its `os-release` says them
/// (M24.56) -- nothing of the machine or of a person. The release is the
/// workspace's version, the one every program says (decision 0068), as Cargo
/// states it to this crate: `atomos-version`'s build script runs again on
/// every commit, and this library, below every client, would with it.
pub const USER_AGENT: &str = concat!("atomos/", env!("CARGO_PKG_VERSION"));

/// `config` finished: no proxy, the environment's least of all, and the
/// system's own name for a user agent, [`USER_AGENT`]
/// (`atomos/<version>`, M24.56) -- not `ureq`'s, which names a library, and
/// not one of each client's making. A request whose service asks, in its
/// terms, to be told the program says its own in its header
/// ([`Request::header`]), which is sent in place of this one.
#[expect(
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
)]
pub(crate) fn finished(
    config: ureq::config::ConfigBuilder<ureq::typestate::AgentScope>,
) -> ureq::config::Config {
    config.proxy(None).user_agent(USER_AGENT).build()
}

/// The TLS step: a connection to an `https` address, wrapped in TLS as
/// atomos's clients speak it ([`tls::Client`]) once it is open; any other
/// passed on as it is.
#[derive(Debug, Default)]
pub(crate) struct TlsConnector {
    /// Made once, at the first connection that needs it, trusting the
    /// machine's store -- or given, trusting the roots given.
    pub(crate) client: OnceLock<tls::Client>,
    /// For a client of one device: the TLS client that takes a device by its
    /// key, made at its first connection, and the key confirmed for it --
    /// in place of `client`.
    pub(crate) device: Option<(OnceLock<tls::Device>, Option<tls::Fingerprint>)>,
    /// Whose servers the connections reach, as the client's constructor
    /// says by the trust it gives them: how a connection's end is read.
    pub(crate) servers: Servers,
}

/// Whose servers a client's TLS connections reach, which its constructor
/// decides by the kind of trust it gives -- no caller chooses -- and which
/// says how the end of a connection is read (decision 0261, amended
/// 2026-12-23; the coordinator's ruling of 22:42).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Servers {
    /// The world's, trusted by the machine's store, or a device's, taken by
    /// its key: an end without TLS's closure is taken where the response
    /// came whole by its framing (RFC 9112 section 9.8).
    #[default]
    Others,
    /// atomos's own, trusted by roots atomos holds -- its own authority's,
    /// a test world's: the closure alone ends a response.
    Own,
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

    /// The TLS client a device's client connects with, made at its first use.
    fn device(made: &OnceLock<tls::Device>) -> Result<&tls::Device, ureq::Error> {
        if let Some(made) = made.get() {
            return Ok(made);
        }
        let device = tls::Device::new().map_err(said)?;
        Ok(made.get_or_init(|| device))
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
        let stream = match &self.device {
            Some((device, confirmed)) => Self::device(device)?.connect(host, socket, *confirmed),
            None => self.client()?.connect(host, socket),
        }
        .map_err(said)?;
        Ok(Some(Either::B(Tls {
            buffers: LazyBuffers::new(
                details.config.input_buffer_size(),
                details.config.output_buffer_size(),
            ),
            stream,
            response: match self.servers {
                Servers::Others => Closure::lenient(),
                Servers::Own => Closure::strict(),
            },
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
    fn left(&self) -> Result<NextTimeout, std::io::Error> {
        tcp::left(self.deadline, self.reason).map_err(ureq::Error::into_io)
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

/// A connection over TLS, its responses followed to where an end of it
/// without TLS's closure may end one, and else is [`Incomplete`].
pub(crate) struct Tls {
    buffers: LazyBuffers,
    stream: tls::Stream<Deadlined>,
    response: Closure,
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
        self.response.sent(output);
        self.stream.write_all(output)?;
        Ok(())
    }

    /// What came, or the end of the connection: its closure, or -- from
    /// the world's and devices' servers alone -- an end without it where
    /// the response came whole by its framing (RFC 9112 section 9.8);
    /// otherwise [`Incomplete`].
    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        self.stream.get_mut().until(timeout);
        let input = self.buffers.input_append_buf();
        let amount = self
            .stream
            .read(input)
            .map_err(|error| self.response.failed(error))?;
        self.response.received(&input[..amount]);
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
/// or yields no root, and a device's key refused, as the error itself --
/// which [`Error::device_refusal`] finds again; any other in its words.
fn said(error: tls::Error) -> ureq::Error {
    match error {
        tls::Error::Untrusted(_) | tls::Error::Unconfirmed { .. } | tls::Error::Changed { .. } => {
            ureq::Error::Other(Box::new(error))
        }
        other => ureq::Error::Io(std::io::Error::other(other.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use std::io::BufRead as _;
    use std::net::SocketAddr;
    use std::path::Path;
    use std::process::{Child, Stdio};
    use std::sync::{Arc, OnceLock, mpsc};
    use std::time::Duration;

    use atomos_cryptography::tls::{self, Uninterrupted};
    use atomos_http::{Head as _, Limits, Request};
    use atomos_testkit::http::{self, Answer, Asked, Greeting, Origin, Settings};
    use atomos_testkit::timeout::Timeout;
    use ureq::unversioned::transport::{Buffers, LazyBuffers, NextTimeout, Transport, time};

    use super::resolver::Asking;
    use super::{Error, Lookup, Resolver, Step, TlsConnector, Untunnelled};

    /// `openssl` with `arguments`, in `at`, which has to succeed.
    fn openssl(at: &Path, arguments: &[&str]) {
        let done = atomos_testkit::run::command("openssl")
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
    /// OpenSSL's own command: the reference the client is held to, as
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
            Self::started(at, &[])
        }

        /// The same, with `more` arguments.
        fn started(at: &Path, more: &[&str]) -> Self {
            let mut child = atomos_testkit::run::command("openssl")
                .args(["s_server", "-accept", "127.0.0.1:0", "-cert", "server.crt"])
                .args(["-key", "server.key", "-www"])
                .args(more)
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

    /// What the tests' agents of the HTTP library's own are configured
    /// with: an answer's patience.
    fn config() -> ureq::config::ConfigBuilder<ureq::typestate::AgentScope> {
        ureq::Agent::config_builder().timeout_global(Some(Timeout::Answer.duration()))
    }

    /// What the tests' clients are configured with: an answer's patience.
    fn configuration() -> super::Configuration {
        within(Timeout::Answer.duration())
    }

    /// A client's configuration, the whole of a request given `whole`.
    fn within(whole: Duration) -> super::Configuration {
        super::Configuration {
            timeouts: super::Timeouts {
                whole: Some(whole),
                ..super::Timeouts::default()
            },
            ..super::Configuration::default()
        }
    }

    /// A directory of the test's own, gone when the test is.
    fn directory(name: &str) -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix(&format!("atomos-https-{name}-"))
            .tempdir()
            .expect("a directory of the test's own")
    }

    /// A `ureq` agent that trusts `root` in place of the machine's store, or the
    /// store where it is given none, asking for `name` at the loopback: the
    /// answer's status.
    #[expect(
        clippy::disallowed_methods,
        reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
    )]
    fn asked(root: Option<&Path>, name: &str, port: u16) -> Result<u16, String> {
        let config = super::finished(config().http_status_as_error(false));
        let client = OnceLock::new();
        if let Some(root) = root {
            let given = tls::Client::trusting_only(&std::fs::read(root).expect("the root"))
                .expect("a client");
            let _ = client.set(given);
        }
        let connector = ureq::unversioned::transport::Connector::chain(
            super::tcp::TcpConnector::default(),
            TlsConnector {
                client,
                device: None,
                ..TlsConnector::default()
            },
        );
        let agent = ureq::Agent::with_parts(config, connector, Asking(Loopback));
        let answer = agent
            .get(&format!("https://{name}:{port}/"))
            .call()
            .map_err(|error| atomos_error::said(&error))?;
        Ok(answer.status().as_u16())
    }

    /// Every name at the loopback.
    #[derive(Debug)]
    struct Loopback;

    impl Resolver for Loopback {
        fn resolve(&self, lookup: &Lookup<'_>) -> Result<Vec<SocketAddr>, Error> {
            Ok(vec![SocketAddr::from(([127, 0, 0, 1], lookup.port()))])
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
        // And the client a test's world is asked with, its roots given.
        let pem = std::fs::read_to_string(at.join("root.crt")).expect("the root");
        let why = super::Client::trusting_only(configuration(), "")
            .map(|_| ())
            .expect_err("no root");
        assert_eq!(why.to_string(), "the roots given hold no certificate");
        let answer = super::Client::trusting_only(configuration(), &pem)
            .expect("a client")
            .get(&format!("https://127.0.0.1:{port}/"))
            .call()
            .expect_err("its certificate is for another name");
        let answer = atomos_error::said(&answer);
        assert!(answer.contains("certificate verify failed"), "{answer}");
    }

    /// A resolver that says the same failure each time.
    #[derive(Debug)]
    struct Failing {
        said: &'static str,
    }

    impl Resolver for Failing {
        fn resolve(&self, _: &Lookup<'_>) -> Result<Vec<SocketAddr>, Error> {
            Err(Error::Io(std::io::Error::other(format!(
                "failed to lookup address information: {}",
                self.said
            ))))
        }
    }

    /// A step that makes no connection.
    #[derive(Debug)]
    struct Nothing;

    impl ureq::unversioned::transport::Connector for Nothing {
        type Out = super::tcp::TcpTransport;

        fn connect(
            &self,
            _: &ureq::unversioned::transport::ConnectionDetails,
            _: Option<()>,
        ) -> Result<Option<Self::Out>, ureq::Error> {
            Ok(None)
        }
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
    )]
    fn the_tls_step_with_no_connection_under_it_says_so() {
        let connector =
            ureq::unversioned::transport::Connector::chain(Nothing, TlsConnector::default());
        let failed =
            ureq::Agent::with_parts(super::finished(config()), connector, Asking(Loopback))
                .get("https://registry.test/")
                .call()
                .expect_err("no connection");
        assert!(
            matches!(
                failed,
                ureq::Error::Tls("TLS needs a connection to be made over")
            ),
            "{failed:?}"
        );
    }

    /// A step after the TLS step that notes what it was handed -- as it
    /// says itself, and whether it is open -- and passes it on.
    #[derive(Debug, Default)]
    struct Noting {
        noted: std::sync::Arc<std::sync::Mutex<Vec<(String, bool)>>>,
    }

    impl<In: Transport> ureq::unversioned::transport::Connector<In> for Noting {
        type Out = In;

        fn connect(
            &self,
            _: &ureq::unversioned::transport::ConnectionDetails,
            chained: Option<In>,
        ) -> Result<Option<In>, ureq::Error> {
            let mut chained = chained;
            if let Some(transport) = &mut chained {
                let open = transport.is_open();
                self.noted
                    .lock()
                    .expect("the notes")
                    .push((format!("{transport:?}"), open));
            }
            Ok(chained)
        }
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
    )]
    fn a_connection_over_tls_says_nothing_of_itself_and_is_open_while_its_socket_is() {
        let temporary = directory("noted");
        let at = temporary.path();
        certificates(at, "registry.test");
        // No session tickets: nothing waits on the connection once its
        // handshake is made, until the request is sent.
        let server = Server::started(at, &["-num_tickets", "0"]);
        let root = std::fs::read(at.join("root.crt")).expect("the root");
        let noting = Noting::default();
        let noted = std::sync::Arc::clone(&noting.noted);
        let connector = ureq::unversioned::transport::Connector::chain(
            ureq::unversioned::transport::Connector::chain(
                super::tcp::TcpConnector::default(),
                TlsConnector {
                    client: OnceLock::from(tls::Client::trusting_only(&root).expect("a client")),
                    device: None,
                    ..TlsConnector::default()
                },
            ),
            noting,
        );
        let answer =
            ureq::Agent::with_parts(super::finished(config()), connector, Asking(Loopback))
                .get(&format!("https://registry.test:{}/", server.port))
                .call()
                .expect("answered");
        assert_eq!(answer.status(), 200);
        let noted = noted.lock().expect("the notes");
        assert_eq!(noted.len(), 1, "{noted:?}");
        assert_eq!(noted[0].0, "B(Tls { .. })");
        assert!(noted[0].1, "a connection nothing waits on is open");
    }

    #[test]
    fn the_step_says_nothing_of_itself_and_tls_s_refusal_is_said_as_its() {
        assert_eq!(
            format!("{:?}", TlsConnector::default()),
            "TlsConnector { client: OnceLock(<uninit>), device: None, servers: Others }"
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

    /// A device of the local network that certifies itself: TLS as its
    /// `tls::Server` speaks it, and every request answered with `ok`.
    struct Device(Arc<tls::Server>);

    impl Origin for Device {
        fn greeting(&self) -> Greeting {
            Greeting::Tls(Arc::clone(&self.0))
        }

        fn answer(&self, _: &Asked<'_>) -> Answer {
            Answer::new(200).with_body(b"ok".to_vec())
        }
    }

    /// `server` as a device on a port of its own.
    fn device(server: tls::Server) -> http::Server<Device> {
        http::Server::start(Device(Arc::new(server)), Settings::closing("the device"))
    }

    /// How a test's server ends its one connection after its response.
    #[derive(Debug, Clone, Copy)]
    enum Ending {
        /// With TLS's closure, `close_notify`.
        Closed,
        /// Without it: the connection dropped.
        Cut,
    }

    /// What a client read over one connection to a server over TLS that
    /// answers each request it reads with the next of `responses`, written
    /// whole, and then ends the connection as `ending` says: for each
    /// request of `methods` in turn, the body, or the error its reading
    /// ended with.
    fn exchanged(
        methods: &[&str],
        responses: Vec<&'static [u8]>,
        ending: Ending,
    ) -> Vec<Result<String, Error>> {
        exchanged_with(Peer::Device, methods, responses, ending)
    }

    /// Who asks in [`exchanged_with`]: a client of a device, which takes it
    /// by its key, or of one of atomos's own servers, which trusts its root.
    #[derive(Debug, Clone, Copy)]
    enum Peer {
        Device,
        Own,
    }

    /// [`exchanged`], asked by `asking`'s client.
    fn exchanged_with(
        asking: Peer,
        methods: &[&str],
        responses: Vec<&'static [u8]>,
        ending: Ending,
    ) -> Vec<Result<String, Error>> {
        let server = tls::Server::self_certified("localhost").expect("a server");
        let confirmed = server.fingerprint();
        let pem = server.certificate().to_owned();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let thread = std::thread::spawn(move || {
            let (socket, _) = listener.accept().expect("a connection");
            let socket = Uninterrupted::new(socket, Timeout::Answer.duration());
            let stream = server.accept(socket).expect("the handshake");
            let mut reader = std::io::BufReader::new(stream);
            for response in responses {
                let mut line = String::new();
                while reader.read_line(&mut line).is_ok_and(|read| read > 2) {
                    line.clear();
                }
                std::io::Write::write_all(reader.get_mut(), response).expect("the response");
            }
            let stream = reader.into_inner();
            match ending {
                Ending::Closed => stream.close(),
                Ending::Cut => drop(stream),
            }
        });
        let (client, address) = match asking {
            Peer::Device => (
                super::Client::for_device(configuration(), Some(confirmed)),
                format!("https://127.0.0.1:{port}/eSCL/ScannerStatus"),
            ),
            Peer::Own => (
                super::Client::trusting_only(configuration(), &pem).expect("a client"),
                format!("https://localhost:{port}/"),
            ),
        };
        let read = methods
            .iter()
            .map(|method| {
                let asked = match *method {
                    "HEAD" => client.head(&address).call(),
                    _ => client.get(&address).call(),
                };
                asked.and_then(|mut answer| answer.text(u64::MAX))
            })
            .collect();
        thread.join().expect("the server ended");
        read
    }

    /// What a client read of `response`, written whole by a server over TLS
    /// that then ends its connection as `ending` says.
    fn read_through(response: &'static [u8], ending: Ending) -> Result<String, Error> {
        exchanged(&["GET"], vec![response], ending)
            .pop()
            .expect("one answer")
    }

    /// Whether `error` is the incomplete close of RFC 9112 section 9.8.
    fn incomplete(error: &Error) -> bool {
        matches!(error, Error::Incomplete(_))
    }

    /// RFC 9112 section 9.8, the oracle, at its boundaries: a response
    /// whose connection ends without TLS's closure is complete where it
    /// brought as much as its `Content-Length` said, or its terminal chunk;
    /// one byte short of either, or a body without a length, is not. A
    /// boundary-value table over a server of this crate's TLS.
    #[test]
    fn a_response_cut_without_the_closure_is_complete_only_where_its_framing_says_so() {
        let rows: [(&'static [u8], Option<&str>, &str); 7] = [
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
                Some("hello"),
                "the body exactly at its Content-Length",
            ),
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nhello",
                None,
                "one byte short of its Content-Length",
            ),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
                Some("hello"),
                "chunked, with its last chunk and the trailer's end",
            ),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n",
                Some("hello"),
                "chunked, with its last chunk, the trailer cut",
            ),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nExpires: ne",
                Some("hello"),
                "chunked, with its last chunk, the trailer cut inside a line",
            ),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n",
                None,
                "chunked, without its last chunk",
            ),
            (
                b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nhello",
                None,
                "without a length or chunks",
            ),
        ];
        for (response, whole, row) in rows {
            let read = read_through(response, Ending::Cut);
            if let Some(body) = whole {
                assert_eq!(read.expect(row), body, "{row}");
            } else {
                let error = read.expect_err(row);
                assert!(incomplete(&error), "{row}: {}", atomos_error::said(&error));
                assert_eq!(
                    error.to_string(),
                    "the server ended the connection before its response was whole, \
                     without TLS's close_notify (RFC 9112 section 9.8)",
                    "{row}"
                );
            }
        }
    }

    /// State transition over one connection: each request's response is
    /// followed from its own first byte -- after a response read whole,
    /// and after a `HEAD`'s, which has no body whatever its length says --
    /// so that a body without a length that a cut ends is incomplete (RFC
    /// 9112 section 9.8) however the connection was used before.
    #[test]
    fn each_response_on_a_connection_is_followed_from_its_own_beginning() {
        let cut = |read: &Result<String, Error>| read.as_ref().is_err_and(incomplete);
        let unframed: &[u8] = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nhello";
        let read = exchanged(
            &["GET", "GET"],
            vec![
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello".as_slice(),
                unframed,
            ],
            Ending::Cut,
        );
        assert_eq!(read[0].as_deref().ok(), Some("hello"), "{read:?}");
        assert!(cut(&read[1]), "{read:?}");
        let read = exchanged(
            &["HEAD", "GET"],
            vec![
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n".as_slice(),
                unframed,
            ],
            Ending::Cut,
        );
        assert_eq!(read[0].as_deref().ok(), Some(""), "{read:?}");
        assert!(cut(&read[1]), "{read:?}");
    }

    /// The coordinator's ruling of 2026-12-23 22:42 (decision 0261 as
    /// amended): a client of atomos's own servers takes no end without
    /// TLS's closure -- a response whose framing a device's client takes
    /// as whole at such an end is incomplete to it -- and with the closure
    /// takes what the framing allows. A pairwise table over the two kinds
    /// of trust and the two ends, oracle the ruling and RFC 9112 section
    /// 9.8.
    #[test]
    fn a_client_of_atomos_s_own_servers_takes_no_end_without_the_closure() {
        let trailer_cut: &'static [u8] =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n";
        let unframed: &'static [u8] = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nhello";
        let once = |asking, response, ending| {
            exchanged_with(asking, &["GET"], vec![response], ending)
                .pop()
                .expect("one answer")
        };
        // Cut: the device's client takes the chunked response whole by its
        // framing; the own client does not.
        assert_eq!(
            once(Peer::Device, trailer_cut, Ending::Cut).expect("whole by its framing"),
            "hello"
        );
        for response in [trailer_cut, unframed] {
            let error = once(Peer::Own, response, Ending::Cut).expect_err("cut");
            assert!(incomplete(&error), "{}", atomos_error::said(&error));
        }
        // Closed: both take the response, the unframed one at the closure.
        for response in [trailer_cut, unframed] {
            assert_eq!(
                once(Peer::Own, response, Ending::Closed).expect("closed"),
                "hello"
            );
        }
    }

    /// With TLS's closure, a body without a length is complete at it (RFC
    /// 9112 section 9.8), and one short of its `Content-Length` is still
    /// cut short, by HTTP's own framing.
    #[test]
    fn a_response_ended_by_the_closure_is_complete_where_its_framing_allows() {
        let read = read_through(
            b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nhello",
            Ending::Closed,
        );
        assert_eq!(read.expect("the closure ends it"), "hello");
        let short = read_through(
            b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nhello",
            Ending::Closed,
        );
        let error = short.expect_err("one byte short");
        assert!(
            matches!(&error, Error::Io(cut) if cut.kind() == std::io::ErrorKind::UnexpectedEof),
            "{}",
            atomos_error::said(&error)
        );
        assert!(error.cut_short(), "{}", atomos_error::said(&error));
    }

    #[test]
    fn a_device_client_asks_a_device_by_the_key_confirmed_for_it() {
        let server = tls::Server::self_certified("scanner").expect("a device");
        let confirmed = server.fingerprint();
        let device = device(server);
        let port = device.address().port();
        let client = super::Client::for_device(configuration(), Some(confirmed));
        // Twice, each answer closing its connection: the second made by
        // the client the first made.
        for _ in 0..2 {
            let answer = client
                .get(&format!("https://127.0.0.1:{port}/eSCL/ScannerStatus"))
                .call()
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            assert_eq!(answer.status(), 200);
        }
        assert_eq!(
            device.record(|record| (record.accepted, record.exchanges.len())),
            (2, 2)
        );
        // A plain address is refused before anything is sent.
        let plain = client
            .get(&format!("http://127.0.0.1:{port}/eSCL/ScannerStatus"))
            .call()
            .expect_err("no plain HTTP");
        assert!(matches!(plain, Error::HttpsRequired), "{plain:?}");
        // However it is configured.
        let plain = super::Client::for_device(
            super::Configuration {
                https_only: false,
                ..configuration()
            },
            None,
        )
        .get("http://127.0.0.1:9/eSCL/ScannerStatus")
        .call()
        .expect_err("no plain HTTP");
        assert!(matches!(plain, Error::HttpsRequired), "{plain:?}");
    }

    #[test]
    fn a_device_client_refuses_an_unconfirmed_or_changed_key_and_says_which() {
        let server = tls::Server::self_certified("scanner").expect("a device");
        let shown = server.fingerprint().to_string();
        let device = device(server);
        let port = device.address().port();
        let address = format!("https://127.0.0.1:{port}/eSCL/ScannerStatus");
        let unconfirmed = super::Client::for_device(configuration(), None)
            .get(&address)
            .call()
            .expect_err("no key confirmed");
        match unconfirmed.device_refusal() {
            Some(tls::Error::Unconfirmed { presented, .. }) => {
                assert_eq!(presented.key.to_string(), shown);
            }
            other => panic!("not unconfirmed: {other:?}"),
        }
        let elsewhere = tls::Fingerprint::of(b"another key");
        let changed = super::Client::for_device(configuration(), Some(elsewhere))
            .get(&address)
            .call()
            .expect_err("another key confirmed");
        match changed.device_refusal() {
            Some(tls::Error::Changed {
                presented,
                confirmed,
                ..
            }) => {
                assert_eq!(presented.key.to_string(), shown);
                assert_eq!(confirmed, &elsewhere.to_string());
            }
            other => panic!("not changed: {other:?}"),
        }
        // Both connections taken, and neither came to a request: the
        // handshake is where each agent refused.
        assert_eq!(
            device.record(|record| (record.accepted, record.exchanges.len())),
            (2, 0)
        );
    }

    #[test]
    fn a_failure_that_is_no_device_s_refusal_is_none() {
        let untrusted = Error::of(super::said(tls::Error::Untrusted(
            tls::trust::Error::Nowhere {
                read: "neither is set, ",
            },
        )));
        assert!(untrusted.device_refusal().is_none());
        let unmet = Error::of(super::said(tls::Error::Unmet {
            host: "scanner".to_owned(),
            why: "refused".to_owned(),
        }));
        assert!(unmet.device_refusal().is_none());
    }

    #[test]
    fn the_machine_s_own_client_trusts_the_machine_s_store_alone() {
        // A server whose root is a test's: refused by the client every caller
        // makes, which knows no root the machine's store does not hold.
        let temporary = directory("store");
        let at = temporary.path();
        certificates(at, "127.0.0.1");
        let server = Server::start(at);
        let refused = super::Client::new(configuration())
            .get(&format!("https://127.0.0.1:{}/", server.port))
            .call()
            .expect_err("refused");
        let refused = atomos_error::said(&refused);
        assert!(refused.contains("certificate verify failed"), "{refused}");
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
    )]
    fn no_client_takes_a_proxy_whatever_its_configuration_names() {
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
        // Every client is made of a configuration finished so: none names
        // a proxy of the library's own, the environment's or any other.
        let temporary = directory("proxy");
        certificates(temporary.path(), "registry.test");
        let pem = std::fs::read_to_string(temporary.path().join("root.crt")).expect("the root");
        let certified = client_certificate(temporary.path());
        for client in [
            super::Client::new(configuration()),
            super::Client::resolving(configuration(), Loopback),
            super::Client::through(configuration(), Loopback, super::Proxies::default()),
            super::Client::trusting_only(configuration(), &pem).expect("a client"),
            super::Client::trusting_only_presenting(configuration(), &pem, &certified)
                .expect("a client"),
            super::Client::for_device(configuration(), None),
        ] {
            assert!(client.agent.config().proxy().is_none(), "{client:?}");
        }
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
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/pauses.tsv): a dripping transport's peer gives or takes a \
                          byte at a slow peer's pace, so that the deadline passes on the clock the \
                          code reads; the event it should wait on instead: a clock the test moves, \
                          handed to the code under test"
            )]
            std::thread::sleep(self.pause);
            Ok(())
        }

        fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
            self.given.lock().expect("the notes").push(timeout);
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/pauses.tsv): a dripping transport's peer gives or takes a \
                          byte at a slow peer's pace, so that the deadline passes on the clock the \
                          code reads; the event it should wait on instead: a clock the test moves, \
                          handed to the code under test"
            )]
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
        // same once the client's 300 ms are over -- not 16 384 bytes later.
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
                #[expect(
                    clippy::disallowed_methods,
                    reason = "debt (ci/pauses.tsv): the server drips its hello a byte every 20 ms, \
                              so that each read is within its bound and the time to connect passes; the \
                              event it should wait on instead: a clock the test moves, handed to the agent"
                )]
                std::thread::sleep(Duration::from_millis(20));
            }
            sent
        });
        let bound = Duration::from_millis(300);
        let started = std::time::Instant::now();
        let failed = super::Client::new(within(bound))
            .get(&format!("https://127.0.0.1:{port}/"))
            .call()
            .expect_err("never made");
        let took = started.elapsed();
        // A handshake out of time is TLS's failure, which says the bound
        // it ran out of in its words.
        let said = atomos_error::said(&failed);
        assert!(
            matches!(failed, Error::Io(_)) && said.contains("timeout: global"),
            "{said}"
        );
        assert!(took >= bound, "{took:?}");
        assert!(took < Timeout::Answer.duration() / 2, "held for {took:?}");
        // The server stopped dripping once the client had gone.
        let sent = dripping.join().expect("the server");
        assert!(sent < 16_384, "{sent} bytes dripped");
    }

    /// A server of plain HTTP that answers every request with `ok`.
    fn answering() -> http::Server<impl Origin> {
        http::Server::start(
            |_: &Asked<'_>| Answer::new(200).with_body(b"ok".to_vec()),
            Settings::closing("the target"),
        )
    }

    /// The test's own request, sent to a proxy to learn whether the agent's
    /// connection was the one before it: a whole head, as a proxy reads it.
    const PROBE: &str = "GET /probe HTTP/1.1\r\n\r\n";

    /// The head `stream` sends next, as the one reader of heads reads it
    /// and writes it again; nothing where none comes whole.
    fn head_of(stream: &mut impl std::io::Read) -> String {
        atomos_http::receive::<Request>(stream, &Limits::STANDARD)
            .ok()
            .flatten()
            .map_or_default(|request| String::from_utf8_lossy(&request.written()).into_owned())
    }

    /// A proxy of the test's own, for one connection: the head it was sent,
    /// answered with `answer` -- and, where that is a `200`, the client
    /// joined to the target its `CONNECT` names, at the loopback.
    fn tunnelling(answer: &'static str) -> (u16, std::thread::JoinHandle<String>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let thread = std::thread::spawn(move || {
            let (client, _) = listener.accept().expect("a connection");
            let within = Timeout::Answer.duration();
            let mut from_client = Uninterrupted::new(client.try_clone().expect("a clone"), within);
            let head = head_of(&mut from_client);
            let mut to_client = Uninterrupted::new(client, within);
            std::io::Write::write_all(&mut to_client, answer.as_bytes()).expect("answered");
            if answer.starts_with("HTTP/1.1 200") {
                let target_port = head
                    .split_whitespace()
                    .nth(1)
                    .and_then(|target| target.rsplit_once(':'))
                    .and_then(|(_, port)| port.parse::<u16>().ok())
                    .expect("a target");
                let target =
                    std::net::TcpStream::connect(("127.0.0.1", target_port)).expect("the target");
                let mut to_target =
                    Uninterrupted::new(target.try_clone().expect("a clone"), within);
                let mut from_target = Uninterrupted::new(target, within);
                // The client's end passed on as the target's: a client that
                // hangs up is not waited on by a target that waits for it.
                let onward = std::thread::spawn(move || {
                    let _ = std::io::copy(&mut from_client, &mut to_target);
                    let _ = to_target.get_ref().shutdown(std::net::Shutdown::Write);
                });
                let _ = std::io::copy(&mut from_target, &mut to_client);
                let _ = to_client.get_ref().shutdown(std::net::Shutdown::Both);
                let _ = onward.join();
            }
            head
        });
        (port, thread)
    }

    /// An answer of `ok`, its connection closed after it.
    const OK: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";

    /// A server of the test's own, for one connection: the head it was
    /// sent, answered with `answer`.
    fn heard_once(answer: &'static str) -> (u16, std::thread::JoinHandle<String>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let thread = std::thread::spawn(move || {
            let (client, _) = listener.accept().expect("a connection");
            let mut client = Uninterrupted::new(client, Timeout::Answer.duration());
            let head = head_of(&mut client);
            let _ = std::io::Write::write_all(&mut client, answer.as_bytes());
            head
        });
        (port, thread)
    }

    /// A forward proxy of the test's own: the heads of the `requests` its
    /// first connection carries, each answered `ok` and the connection
    /// kept; then the head its next connection sends.
    fn forwarding(requests: usize) -> (u16, std::thread::JoinHandle<(Vec<String>, String)>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let thread = std::thread::spawn(move || {
            let within = Timeout::Answer.duration();
            let (client, _) = listener.accept().expect("a connection");
            let mut client = Uninterrupted::new(client, within);
            let heads = (0..requests)
                .map(|_| {
                    let head = head_of(&mut client);
                    std::io::Write::write_all(
                        &mut client,
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
                    )
                    .expect("answered");
                    head
                })
                .collect();
            let (next, _) = listener.accept().expect("a second connection");
            let next = head_of(&mut Uninterrupted::new(next, within));
            (heads, next)
        });
        (port, thread)
    }

    #[test]
    fn a_plain_address_is_asked_of_a_forward_proxy_in_absolute_form_with_its_credentials() {
        let answering = answering();
        let target = answering.address().port();
        let (port, proxy) = forwarding(2);
        // `p@ss`, percent-encoded as a URL's credentials are; and the
        // archive's host spared on the port the test's own server is at.
        let through = super::Proxy::read(&format!("http://user:p%40ss@proxy.test:{port}"))
            .expect("a proxy")
            .sparing(&format!("archive.test:{target}"))
            .expect("reads");
        let client = super::Client::through(configuration(), Loopback, both(through));
        let paths = ["/pool/a.deb", "/dists/trixie/InRelease?by-hash=1"];
        for path in paths {
            let body = client
                .get(&format!("http://archive.test:8080{path}"))
                .call()
                .expect("answered by the proxy")
                .text(u64::MAX)
                .expect("a body");
            assert_eq!(body, "ok");
        }
        // The same host on the port no_proxy names is asked directly.
        let body = client
            .get(&format!("http://archive.test:{target}/"))
            .call()
            .expect("answered directly")
            .text(u64::MAX)
            .expect("a body");
        assert_eq!(body, "ok");
        let mut probe = std::net::TcpStream::connect(("127.0.0.1", port)).expect("the proxy");
        std::io::Write::write_all(&mut probe, PROBE.as_bytes()).expect("written");
        let (heads, next) = proxy.join().expect("the proxy");
        // Both requests over the one connection, each in absolute form
        // with the credentials, the target's own Host kept; no `CONNECT`.
        assert_eq!(heads.len(), paths.len());
        for (head, path) in heads.iter().zip(paths) {
            assert!(
                head.starts_with(&format!(
                    "GET http://archive.test:8080{path} HTTP/1.1\r\n\
                     Proxy-Authorization: Basic dXNlcjpwQHNz\r\n"
                )),
                "{head}"
            );
            assert!(
                head.to_ascii_lowercase()
                    .contains("\r\nhost: archive.test:8080\r\n"),
                "{head}"
            );
            assert!(!head.contains("CONNECT"), "{head}");
        }
        // The next connection the proxy took is the test's own: the client
        // asked the spared host without it.
        assert_eq!(next, PROBE);
    }

    /// `proxy` for addresses of both schemes.
    fn both(proxy: super::Proxy) -> super::Proxies {
        super::Proxies {
            http: Some(proxy.clone()),
            https: Some(proxy),
        }
    }

    /// The proxies' names and `inside.test` at the loopback, and every
    /// other refused: the resolver of a network whose machines know their
    /// own names alone and reach every other through a proxy.
    #[derive(Debug)]
    struct Inside;

    impl Resolver for Inside {
        fn resolve(&self, lookup: &Lookup<'_>) -> Result<Vec<SocketAddr>, Error> {
            match lookup.host() {
                "proxy.test" | "plain-proxy.test" | "inside.test" => Loopback.resolve(lookup),
                _ => Err(Error::HostNotFound),
            }
        }
    }

    /// The head a request of `client` to a server of the test's own sends,
    /// with `named` as its own `User-Agent` header where it gives one.
    fn head_sent(client: &super::Client, named: Option<&str>) -> String {
        let (port, server) = heard_once(OK);
        let request = client.get(&format!("http://127.0.0.1:{port}/"));
        let request = match named {
            Some(named) => request.header("User-Agent", named),
            None => request,
        };
        let answered = request.call().map(|answer| answer.status());
        let head = server.join().expect("the server");
        assert_eq!(answered.ok(), Some(200), "{head}");
        // A field's name is the same in any case (RFC 9110 5.1).
        head.to_ascii_lowercase()
    }

    /// Requirement: M24.56, the client's name is one product, the system's
    /// name and the workspace's version said apart. Technique:
    /// specification check. Oracle: RFC 9110 10.1.5's `product = token
    /// ["/" product-version]`, its token RFC 9110 5.6.2's characters.
    #[test]
    fn the_user_agent_is_one_product_the_name_and_the_version() {
        let token = |text: &str| {
            !text.is_empty()
                && text
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
        };
        let (name, version) = super::USER_AGENT
            .split_once('/')
            .expect("a product version");
        assert_eq!((name, version), ("atomos", env!("CARGO_PKG_VERSION")));
        assert!(token(name) && token(version), "{}", super::USER_AGENT);
    }

    /// Requirement: M24.56, every client names the system as its
    /// `os-release` does, and a service's terms may ask for the program.
    /// Technique: one request of a client, which no configuration names
    /// otherwise, and one that names its program. Oracle: the head the
    /// server received (RFC 9110 10.1.5).
    #[test]
    fn every_client_names_the_system_unless_its_request_names_the_program() {
        let named = format!("\r\nuser-agent: {}\r\n", super::USER_AGENT);
        let head = head_sent(&super::Client::resolving(configuration(), Loopback), None);
        assert!(head.contains(&named), "{head}");
        assert_eq!(head.matches("user-agent:").count(), 1, "{head}");
        // A request that names its program, as MET's terms ask.
        let head = head_sent(
            &super::Client::resolving(configuration(), Loopback),
            Some("atomos-forecasts/1"),
        );
        assert!(
            head.contains("\r\nuser-agent: atomos-forecasts/1\r\n"),
            "{head}"
        );
        assert_eq!(head.matches("user-agent:").count(), 1, "{head}");
    }

    #[test]
    fn with_a_proxy_no_name_it_takes_is_looked_up_on_the_machine() {
        // A plain-HTTP address, asked of the forward proxy: answered,
        // though the machine's resolver knows no `archive.test`.
        let (port, forward) = heard_once(OK);
        let through = super::Proxy::read(&format!("http://proxy.test:{port}")).expect("a proxy");
        let body = super::Client::through(configuration(), Inside, both(through))
            .get("http://archive.test/pool/a.deb")
            .call()
            .map_err(|error| atomos_error::said(&error))
            .and_then(|mut answer| {
                answer
                    .text(u64::MAX)
                    .map_err(|error| atomos_error::said(&error))
            });
        if body.is_err() {
            // The client never came by: the proxy's one connection is the
            // test's own, so that it ends.
            let mut probe = std::net::TcpStream::connect(("127.0.0.1", port)).expect("the proxy");
            std::io::Write::write_all(&mut probe, PROBE.as_bytes()).expect("written");
        }
        let head = forward.join().expect("the proxy");
        assert_eq!(body.as_deref(), Ok("ok"));
        assert!(
            head.starts_with("GET http://archive.test/pool/a.deb HTTP/1.1\r\n"),
            "{head}"
        );
        // An `https` address, tunnelled: the proxy is asked, and its
        // refusal is what the client says -- not a name it could not find.
        let (port, tunnel) = tunnelling("HTTP/1.1 403 Forbidden\r\n\r\n");
        let through = super::Proxy::read(&format!("http://proxy.test:{port}")).expect("a proxy");
        let refused = super::Client::through(configuration(), Inside, both(through))
            .get("https://registry.test/v2/")
            .call()
            .expect_err("refused by the proxy");
        let said = atomos_error::said(&refused);
        if !said.contains("refused the tunnel") {
            let mut probe = std::net::TcpStream::connect(("127.0.0.1", port)).expect("the proxy");
            std::io::Write::write_all(&mut probe, PROBE.as_bytes()).expect("written");
        }
        let head = tunnel.join().expect("the proxy");
        assert!(said.contains("refused the tunnel"), "{said}");
        assert!(
            head.starts_with("CONNECT registry.test:443 HTTP/1.1\r\n"),
            "{head}"
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
    )]
    fn a_secure_address_is_tunnelled_and_its_tls_made_with_the_origin_by_its_name() {
        let temporary = directory("tunnel");
        let at = temporary.path();
        certificates(at, "registry.test");
        let server = Server::start(at);
        let root = std::fs::read(at.join("root.crt")).expect("the root");
        // Asking `name` at the server through a tunnelling proxy of the
        // test's own named `proxy.test`: the answer's status, and what the
        // proxy was sent.
        let through_to = |name: &str| {
            let (port, proxy) = tunnelling("HTTP/1.1 200 Connection established\r\n\r\n");
            let answer = {
                let through = super::Proxy::read(&format!("http://user:secret@proxy.test:{port}"))
                    .expect("a proxy");
                let client = OnceLock::from(tls::Client::trusting_only(&root).expect("a client"));
                let connector = ureq::unversioned::transport::Connector::chain(
                    super::tcp::TcpConnector {
                        through: Some(super::tcp::Through {
                            proxies: both(through),
                            resolver: std::sync::Arc::new(Asking(Loopback)),
                        }),
                    },
                    TlsConnector {
                        client,
                        device: None,
                        ..TlsConnector::default()
                    },
                );
                ureq::Agent::with_parts(super::finished(config()), connector, Asking(Loopback))
                    .get(&format!("https://{name}:{}/", server.port))
                    .call()
                    .map(|answer| answer.status().as_u16())
                    .map_err(|error| atomos_error::said(&error))
            };
            (answer, proxy.join().expect("the proxy"))
        };
        let (answer, head) = through_to("registry.test");
        assert_eq!(answer, Ok(200));
        assert!(
            head.starts_with(&format!(
                "CONNECT registry.test:{0} HTTP/1.1\r\nHost: registry.test:{0}\r\n",
                server.port
            )),
            "{head}"
        );
        // `user:secret` in base64, as RFC 7617 sends it.
        assert!(
            head.contains("\r\nProxy-Authorization: Basic dXNlcjpzZWNyZXQ=\r\n"),
            "{head}"
        );
        // The certificate is checked for the name asked for, not the
        // proxy's: another name than the certificate's is refused.
        let (answer, _) = through_to("elsewhere.test");
        let why = answer.expect_err("refused");
        assert!(
            why.contains("TLS with elsewhere.test: certificate verify failed"),
            "{why}"
        );
    }

    #[test]
    fn a_proxy_that_refuses_the_tunnel_is_said_with_its_status_line() {
        let (port, proxy) = tunnelling("HTTP/1.1 403 Forbidden\r\n\r\n");
        let through = super::Proxy::read(&format!("proxy.test:{port}")).expect("a proxy");
        let refused = super::Client::through(configuration(), Loopback, both(through))
            .get("https://archive.test:443/")
            .call()
            .expect_err("refused");
        let said = atomos_error::said(&refused);
        assert!(
            said.contains(&format!(
                "the proxy http://proxy.test:{port} refused the tunnel: HTTP/1.1 403 Forbidden"
            )),
            "{said}"
        );
        let head = proxy.join().expect("the proxy");
        assert!(!head.contains("Proxy-Authorization"), "{head}");
    }

    #[test]
    fn a_host_no_proxy_names_is_asked_directly_and_never_through_it() {
        let answering = answering();
        let target = answering.address().port();
        let (port, proxy) = tunnelling("HTTP/1.1 403 Forbidden\r\n\r\n");
        let through = super::Proxy::read(&format!("http://proxy.test:{port}"))
            .expect("a proxy")
            .sparing("elsewhere.test, .archive.test")
            .expect("reads");
        let body = super::Client::through(configuration(), Loopback, both(through))
            .get(&format!("http://mirror.archive.test:{target}/"))
            .call()
            .expect("answered directly")
            .text(u64::MAX)
            .expect("a body");
        assert_eq!(body, "ok");
        // The first connection the proxy took is the test's own, after the
        // client's request: the client never came by.
        let mut probe = std::net::TcpStream::connect(("127.0.0.1", port)).expect("the proxy");
        std::io::Write::write_all(&mut probe, PROBE.as_bytes()).expect("written");
        assert_eq!(proxy.join().expect("the proxy"), PROBE);
    }

    /// What asking `url` through the proxy at `port` failed with, said whole.
    fn untunnelled(port: u16, url: &str, config: super::Configuration) -> String {
        let through = super::Proxy::read(&format!("proxy.test:{port}")).expect("a proxy");
        let failed = super::Client::through(config, Loopback, both(through))
            .get(url)
            .call()
            .expect_err("no tunnel");
        atomos_error::said(&failed)
    }

    #[test]
    fn a_tunnel_to_a_secure_address_without_a_port_is_asked_for_port_443() {
        let (port, proxy) = tunnelling("HTTP/1.1 403 Forbidden\r\n\r\n");
        let said = untunnelled(port, "https://archive.test/", configuration());
        assert!(said.contains("refused the tunnel"), "{said}");
        let head = proxy.join().expect("the proxy");
        assert!(
            head.starts_with("CONNECT archive.test:443 HTTP/1.1\r\n"),
            "{head}"
        );
    }

    #[test]
    fn a_proxy_that_refuses_the_connection_is_said_as_the_refusal() {
        let (_held, at) = atomos_testkit::listening::refusing();
        let through = super::Proxy::read(&format!("proxy.test:{}", at.port())).expect("a proxy");
        let failed = super::Client::through(configuration(), Loopback, both(through))
            .get("http://archive.test/")
            .call()
            .expect_err("refused");
        assert!(
            matches!(&failed, Error::Tunnel(Untunnelled::Unreached { why, .. })
                if why.contains("Connection refused")),
            "{}",
            atomos_error::said(&failed)
        );
    }

    #[test]
    fn a_proxy_whose_name_is_no_address_is_said_as_such_and_nothing_is_asked() {
        let through = super::Proxy::read("http://proxy{test:3128").expect("read as written");
        let failed = super::Client::through(configuration(), Loopback, both(through))
            .get("http://archive.test:80/")
            .call()
            .expect_err("no address");
        let said = atomos_error::said(&failed);
        assert!(
            said.contains("the proxy http://proxy{test:3128 is no address"),
            "{said}"
        );
    }

    #[test]
    fn a_proxy_that_closes_or_never_ends_its_answer_opens_no_tunnel() {
        let (port, proxy) = tunnelling("");
        let said = untunnelled(port, "https://archive.test:443/", configuration());
        assert!(
            said.contains(&format!(
                "the proxy http://proxy.test:{port} closed the connection"
            )),
            "{said}"
        );
        proxy.join().expect("the proxy");

        // A line that never ends, and a head past 16 KiB of lines that do:
        // each refused at its limit, by the one reader of heads.
        let endless: &'static str = Box::leak("x".repeat(17 << 10).into_boxed_str());
        // Lines each within 8 KiB, together past 16 KiB, under a status that
        // opens no tunnel were it read.
        let field = format!("X: {}\r\n", "y".repeat(4 << 10));
        let large: &'static str = Box::leak(
            format!(
                "HTTP/1.1 407 Proxy Authentication Required\r\n{}\r\n",
                field.repeat(5)
            )
            .into_boxed_str(),
        );
        for (answer, why) in [
            (endless, "line 1 is longer than 8192 bytes"),
            (large, "the head is longer than 16384 bytes"),
        ] {
            let (port, proxy) = tunnelling(answer);
            let said = untunnelled(port, "https://archive.test:443/", configuration());
            assert!(
                said.contains(&format!(
                    "the proxy http://proxy.test:{port} answered no HTTP head: {why}"
                )),
                "{said}"
            );
            proxy.join().expect("the proxy");
        }
    }

    #[test]
    fn a_proxy_that_does_not_answer_in_time_is_the_requests_timeout() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let silent = std::thread::spawn(move || {
            let (client, _) = listener.accept().expect("a connection");
            let mut client = Uninterrupted::new(client, Timeout::Answer.duration());
            let head = head_of(&mut client);
            // Silent until the client gives up and hangs up.
            let _ = std::io::Read::read(&mut client, &mut [0_u8]);
            head
        });
        let said = untunnelled(
            port,
            "https://archive.test:443/",
            within(Duration::from_millis(300)),
        );
        assert!(
            said.contains("the whole request took longer than it was given"),
            "{said}"
        );
        assert!(
            silent
                .join()
                .expect("the proxy")
                .starts_with("CONNECT archive.test:443 ")
        );
    }

    /// What asking `url` with `proxies` comes to, said whole where it
    /// fails; and the head each of `servers`, ports of the test's own
    /// that take one connection, was sent -- each given a connection of
    /// the test's own where the client made none, so that it ends.
    fn asked_through(
        proxies: super::Proxies,
        url: &str,
        servers: Vec<(u16, std::thread::JoinHandle<String>)>,
    ) -> (Result<String, Error>, Vec<String>) {
        let answer = super::Client::through(configuration(), Inside, proxies)
            .get(url)
            .call()
            .and_then(|mut answer| answer.text(u64::MAX));
        let heads = servers
            .into_iter()
            .map(|(port, server)| {
                if !server.is_finished() {
                    // Either the client's connection is under way, and this
                    // one waits behind it, or this one ends the server.
                    if let Ok(mut probe) = std::net::TcpStream::connect(("127.0.0.1", port)) {
                        let _ = std::io::Write::write_all(&mut probe, PROBE.as_bytes());
                    }
                }
                server.join().expect("the server")
            })
            .collect();
        (answer, heads)
    }

    #[test]
    fn each_request_goes_through_the_proxy_of_its_own_scheme_a_redirect_s_included() {
        const ONWARD: &str = "HTTP/1.1 301 Moved Permanently\r\n\
                              Location: https://registry.test/v2/\r\n\
                              Content-Length: 0\r\nConnection: close\r\n\r\n";
        let secure = |port: u16| {
            Some(super::Proxy::read(&format!("http://proxy.test:{port}")).expect("a proxy"))
        };
        // Only `https_proxy` given: a plain-HTTP address of the inside is
        // asked directly, and its redirect to `https` goes through the
        // proxy -- not around it.
        let origin = heard_once(ONWARD);
        let tunnel = heard_once("HTTP/1.1 403 Forbidden\r\n\r\n");
        let (port, origin_port) = (tunnel.0, origin.0);
        let (answer, heads) = asked_through(
            super::Proxies {
                http: None,
                https: secure(port),
            },
            &format!("http://inside.test:{origin_port}/"),
            vec![origin, tunnel],
        );
        let said = answer.map_err(|error| atomos_error::said(&error));
        assert!(
            said.as_ref().is_err_and(|said| said.contains(&format!(
                "the proxy http://proxy.test:{port} refused the tunnel"
            ))),
            "{said:?}"
        );
        assert!(heads[0].starts_with("GET / HTTP/1.1\r\n"), "{heads:?}");
        assert!(
            heads[1].starts_with("CONNECT registry.test:443 HTTP/1.1\r\n"),
            "{heads:?}"
        );
        // Both given, apart: the plain-HTTP address goes to the forward
        // proxy, its redirect to `https` through the other one.
        let forward = heard_once(ONWARD);
        let tunnel = heard_once("HTTP/1.1 403 Forbidden\r\n\r\n");
        let (port, forward_port) = (tunnel.0, forward.0);
        let plain = super::Proxy::read(&format!("http://plain-proxy.test:{forward_port}"))
            .expect("a proxy");
        let (answer, heads) = asked_through(
            super::Proxies {
                http: Some(plain),
                https: secure(port),
            },
            "http://archive.test/dists/",
            vec![forward, tunnel],
        );
        let said = answer.map_err(|error| atomos_error::said(&error));
        assert!(
            said.as_ref().is_err_and(|said| said.contains(&format!(
                "the proxy http://proxy.test:{port} refused the tunnel"
            ))),
            "{said:?}"
        );
        assert!(
            heads[0].starts_with("GET http://archive.test/dists/ HTTP/1.1\r\n"),
            "{heads:?}"
        );
        assert!(
            heads[1].starts_with("CONNECT registry.test:443 HTTP/1.1\r\n"),
            "{heads:?}"
        );
    }

    #[test]
    fn a_forward_proxy_s_407_ends_the_request_naming_the_proxy_and_never_its_credentials() {
        let proxy = heard_once(
            "HTTP/1.1 407 Proxy Authentication Required\r\n\
             Proxy-Authenticate: Basic realm=\"inside\"\r\nContent-Length: 0\r\n\r\n",
        );
        let port = proxy.0;
        let through =
            super::Proxy::read(&format!("http://user:secret@proxy.test:{port}")).expect("a proxy");
        let (answer, heads) =
            asked_through(both(through), "http://archive.test/pool/a.deb", vec![proxy]);
        let refused = answer.expect_err("refused by the proxy");
        assert!(
            matches!(
                &refused,
                Error::Forwarding(super::Unforwarded::Unauthorised { .. })
            ),
            "{refused:?}"
        );
        assert!(refused.refused_by_proxy());
        let said = atomos_error::said(&refused);
        assert!(
            said.contains(&format!(
                "the proxy http://proxy.test:{port} asks for credentials, or refused those it \
                 was given: HTTP/1.1 407 Proxy Authentication Required"
            )),
            "{said}"
        );
        assert!(
            !said.contains("secret") && !said.contains("c2VjcmV0"),
            "{said}"
        );
        assert!(
            heads[0].contains("\r\nProxy-Authorization: Basic dXNlcjpzZWNyZXQ=\r\n"),
            "{heads:?}"
        );
    }

    #[test]
    fn a_proxy_s_own_refusal_is_final_and_its_failure_to_reach_the_target_is_not() {
        for (answer, lasting) in [
            ("HTTP/1.1 403 Forbidden\r\n\r\n", true),
            ("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n", true),
            ("HTTP/1.1 2000 OK\r\n\r\n", true),
            ("HTTP/1.1 502 Bad Gateway\r\n\r\n", false),
            ("", false),
        ] {
            let proxy = heard_once(answer);
            let port = proxy.0;
            let (failed, _) = asked_through(
                both(super::Proxy::read(&format!("proxy.test:{port}")).expect("a proxy")),
                "https://registry.test/v2/",
                vec![proxy],
            );
            let failed = failed.expect_err("no tunnel");
            assert_eq!(
                failed.refused_by_proxy(),
                lasting,
                "{answer:?}: {}",
                atomos_error::said(&failed)
            );
        }
        // No error of a proxy's at all.
        for other in [
            Error::Timeout(Step::Connect),
            Error::Io(std::io::Error::from(std::io::ErrorKind::ConnectionRefused)),
            Error::Io(std::io::Error::other("refused")),
        ] {
            assert!(!other.refused_by_proxy(), "{other:?}");
        }
        assert!(Error::Forwarding(super::Unforwarded::Lineless).refused_by_proxy());
    }

    #[test]
    fn a_proxy_that_ends_its_lines_with_a_bare_line_feed_is_refused_at_once() {
        // Where a head ended only at CRLF CRLF, the agent waited for the
        // rest until its time was over; a line feed alone ends no line of a
        // head (RFC 9112 section 2.2), so the answer is refused as it comes.
        let proxy = heard_once("HTTP/1.1 403 Forbidden\n\n");
        let port = proxy.0;
        let started = std::time::Instant::now();
        let (failed, _) = asked_through(
            both(super::Proxy::read(&format!("proxy.test:{port}")).expect("a proxy")),
            "https://registry.test/v2/",
            vec![proxy],
        );
        let said = atomos_error::said(&failed.expect_err("refused"));
        assert!(
            said.contains(&format!(
                "the proxy http://proxy.test:{port} answered no HTTP head: \
                 line 1 ends in a line feed alone"
            )),
            "{said}"
        );
        assert!(started.elapsed() < Timeout::Answer.duration() / 2);
    }

    /// The proxy's name at the loopback, found after `pause` -- slower than
    /// the time to connect -- and every other refused.
    #[derive(Debug)]
    struct Slow {
        pause: Duration,
    }

    impl Resolver for Slow {
        fn resolve(&self, lookup: &Lookup<'_>) -> Result<Vec<SocketAddr>, Error> {
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/pauses.tsv): a resolver slower than the time to connect, so \
                          that the lookup spends it on the clock the code reads; the event it should \
                          wait on instead: a clock the test moves, handed to the client"
            )]
            std::thread::sleep(self.pause);
            Inside.resolve(lookup)
        }
    }

    #[test]
    fn the_proxy_s_lookup_connection_and_tunnel_share_one_time_to_connect() {
        // The proxy's name takes longer to look up than the time to
        // connect: nothing is left to connect to it in, where each of the
        // three was given the whole time once.
        let bound = Duration::from_millis(300);
        let proxy = heard_once("HTTP/1.1 200 Connection established\r\n\r\n");
        let port = proxy.0;
        let through = super::Proxy::read(&format!("proxy.test:{port}")).expect("a proxy");
        let failed = super::Client::through(
            super::Configuration {
                timeouts: super::Timeouts {
                    connect: Some(bound),
                    ..configuration().timeouts
                },
                ..configuration()
            },
            Slow { pause: bound * 2 },
            both(through),
        )
        .get("https://registry.test/v2/")
        .call()
        .expect_err("out of time");
        assert!(
            matches!(failed, Error::Timeout(Step::Connect)),
            "{}",
            atomos_error::said(&failed)
        );
        // The proxy was never connected to: its one connection is the
        // test's.
        let mut probe = std::net::TcpStream::connect(("127.0.0.1", port)).expect("the proxy");
        std::io::Write::write_all(&mut probe, PROBE.as_bytes()).expect("written");
        assert_eq!(proxy.1.join().expect("the proxy"), PROBE);
    }
    /// A resolver that runs out of time.
    #[derive(Debug)]
    struct Late;

    impl Resolver for Late {
        fn resolve(&self, _: &Lookup<'_>) -> Result<Vec<SocketAddr>, Error> {
            Err(Error::Timeout(Step::Resolve))
        }
    }

    #[test]
    fn a_proxy_that_cannot_be_reached_is_named_and_its_failure_said() {
        fn asked(resolver: impl Resolver, proxy: &str) -> Error {
            let through = super::Proxy::read(proxy).expect("a proxy");
            super::Client::through(configuration(), resolver, both(through))
                .get("https://archive.test/dists/trixie/InRelease")
                .call()
                .expect_err("no proxy reached")
        }
        fn named(failed: &Error, proxy: &str, why: &str) {
            assert!(!failed.refused_by_proxy(), "asked again");
            let said = atomos_error::said(failed);
            assert!(
                said.contains(&format!("the proxy {proxy} cannot be reached: {why}")),
                "{said}"
            );
        }
        let proxy = "http://typo.test:3128";
        named(&asked(Inside, proxy), proxy, "its name has no address");
        let proxy = "http://proxy.test:3128";
        let failing = Failing {
            said: "Name or service not known",
        };
        named(
            &asked(failing, proxy),
            proxy,
            "failed to lookup address information: Name or service not known",
        );
        // A port held bound and never listened on: its connection refused.
        let (_held, closed) = atomos_testkit::listening::refusing();
        let proxy = format!("http://proxy.test:{}", closed.port());
        named(&asked(Loopback, &proxy), &proxy, "Connection refused");
        // Out of time is said as out of time.
        let failed = asked(Late, "http://proxy.test:3128");
        assert!(
            matches!(failed, Error::Timeout(Step::Resolve)),
            "{failed:?}"
        );
    }

    /// A client certificate for `shipper`, of a P-256 key, which the root
    /// of [`certificates`] in `at` issues for TLS's clients alone, read as
    /// a client presents it.
    fn client_certificate(at: &Path) -> tls::Certified {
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
                "client.key",
                "-out",
                "client.csr",
                "-subj",
                "/CN=shipper",
            ],
        );
        std::fs::write(at.join("client.ext"), "extendedKeyUsage=clientAuth\n").expect("written");
        openssl(
            at,
            &[
                "x509",
                "-req",
                "-in",
                "client.csr",
                "-CA",
                "root.crt",
                "-CAkey",
                "root.key",
                "-CAcreateserial",
                "-out",
                "client.crt",
                "-days",
                "2",
                "-extfile",
                "client.ext",
            ],
        );
        tls::Certified::read(
            &std::fs::read(at.join("client.crt")).expect("the certificate"),
            &atomos_secret::bytes(&std::fs::read(at.join("client.key")).expect("the key")),
        )
        .expect("read")
    }

    /// A server of the test's own over TLS, for one connection, showing
    /// `server.crt` in `at` and asking every client for a certificate its
    /// `root.crt` issued: the request it was sent, head and body, answered
    /// with [`OK`] -- or why it made no connection.
    fn asking_once(at: &Path) -> (u16, std::thread::JoinHandle<Result<String, String>>) {
        let read = |name: &str| std::fs::read(at.join(name)).expect("a fixture");
        let server = tls::Server::presenting_and_asking(
            &read("server.crt"),
            &read("server.key"),
            &read("root.crt"),
        )
        .expect("a server");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let thread = std::thread::spawn(move || {
            let (client, _) = listener.accept().expect("a connection");
            let mut stream = server
                .accept(Uninterrupted::new(client, Timeout::Answer.duration()))
                .map_err(|error| atomos_error::said(&error))?;
            let head: Request = atomos_http::receive(&mut stream, &Limits::STANDARD)
                .map_err(|error| atomos_error::said(&error))?
                .ok_or("no head")?;
            let length = head
                .fields()
                .text("content-length")
                .and_then(|length| length.parse::<usize>().ok())
                .unwrap_or(0);
            let mut body = vec![0; length];
            std::io::Read::read_exact(&mut stream, &mut body)
                .map_err(|error| atomos_error::said(&error))?;
            std::io::Write::write_all(&mut stream, OK.as_bytes())
                .map_err(|error| atomos_error::said(&error))?;
            stream.close();
            Ok(format!(
                "{}{}",
                String::from_utf8_lossy(&head.written()),
                String::from_utf8_lossy(&body)
            ))
        });
        (port, thread)
    }

    #[test]
    fn a_client_presenting_a_certificate_posts_to_a_server_that_asks_for_one() {
        let temporary = directory("presenting");
        let at = temporary.path();
        certificates(at, "localhost");
        let certified = client_certificate(at);
        let root = std::fs::read_to_string(at.join("root.crt")).expect("the root");
        let (port, serving) = asking_once(at);
        let mut answer =
            super::Client::trusting_only_presenting(configuration(), &root, &certified)
                .expect("a client")
                .post(&format!("https://localhost:{port}/v1/logs"))
                .send(b"a record")
                .expect("answered");
        assert_eq!(answer.status(), 200);
        assert_eq!(answer.text(u64::MAX).expect("its body"), "ok");
        let heard = serving
            .join()
            .expect("the server's thread")
            .expect("the client admitted");
        assert!(heard.starts_with("POST /v1/logs HTTP/1.1\r\n"), "{heard}");
        assert!(heard.ends_with("\r\n\r\na record"), "{heard}");
        // A client presenting it that trusts another root than the
        // server's: the server is refused before anything is presented.
        let elsewhere = directory("presenting-elsewhere");
        certificates(elsewhere.path(), "localhost");
        let other = std::fs::read_to_string(elsewhere.path().join("root.crt")).expect("a root");
        let (port, serving) = asking_once(at);
        let refused = super::Client::trusting_only_presenting(configuration(), &other, &certified)
            .expect("a client")
            .post(&format!("https://localhost:{port}/v1/logs"))
            .send(b"a record")
            .expect_err("refused");
        let refused = atomos_error::said(&refused);
        assert!(
            refused.contains("TLS with localhost: certificate verify failed"),
            "{refused}"
        );
        assert!(serving.join().expect("the server's thread").is_err());
        // No root given: no client.
        let none = super::Client::trusting_only_presenting(configuration(), "", &certified)
            .map(|_| ())
            .expect_err("no root");
        assert_eq!(none.to_string(), "the roots given hold no certificate");
    }

    #[test]
    fn a_server_asking_for_a_certificate_refuses_a_client_presenting_none() {
        let temporary = directory("unpresented");
        let at = temporary.path();
        certificates(at, "localhost");
        let root = std::fs::read_to_string(at.join("root.crt")).expect("the root");
        let (port, serving) = asking_once(at);
        let refused = super::Client::trusting_only(configuration(), &root)
            .expect("a client")
            .post(&format!("https://localhost:{port}/v1/logs"))
            .send(b"a record");
        // TLS 1.3: the client's handshake ends before the server judged it,
        // and the server has closed the connection by the time the request
        // is written: the refusal is the server's to say.
        assert!(refused.is_err(), "{refused:?}");
        let why = serving
            .join()
            .expect("the server's thread")
            .expect_err("refused");
        assert!(
            why.starts_with("TLS with a client: ")
                && why.contains("peer did not return a certificate"),
            "{why}"
        );
    }
}
