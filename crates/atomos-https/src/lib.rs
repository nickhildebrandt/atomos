// SPDX-License-Identifier: Apache-2.0

//! One HTTPS client (Q-237): the one client's driver, [`atomos_http_agent`]
//! -- atomos-http's client machine for HTTP/1.1 (decision 0395) -- over
//! this crate's connections: its own TCP step, and its TLS step over the
//! one TLS client atomos has, [`atomos_cryptography::tls::Client`] -- the
//! machine's own trust store wherever its distribution keeps it, the host
//! name checked, TLS 1.3 alone and the key agreed post-quantum, as the
//! policy's profile for a server that is not atomos's says (decision 0066;
//! D-20261222-2056-2) -- less only for a server atomos approves below it or
//! one a declared exception names (D-20261227-2253-12) -- `http/1.1`
//! offered by ALPN and the protocol agreed read here, the one place it is. No list of roots is compiled in: a second
//! trust store ages on its own schedule, and the operator's is the one
//! every other tool on the machine honours.
//!
//! The driver holds no TLS and no network of its own, so that a program
//! that relays HTTP over a device's links -- IPP over USB -- asks through
//! it alone and links no OpenSSL; this crate adds the trust and the
//! network on it (decision 0405), and its [`Client`] is the driver's
//! client made with them. Both sides use it -- `atomos-oci` asking
//! registries and the archive on the build machine, `atomos-dyndns` asking
//! its provider on the machine built -- so it depends on
//! `atomos-cryptography`, `atomos-http`, `atomos-http-agent`,
//! `atomos-secret`, `atomos-syscall` and `thiserror` alone (section 5) --
//! `atomos-syscall` for the machine's resolver and the socket options that
//! watch a device's connection for its network gone. There is no HTTP
//! library under it but atomos's own (D-20261225-0902).
//!
//! A program asks through a [`Client`] made for its
//! [`atomos_http_agent::policy::Policy`], answered as an
//! [`atomos_http_agent::Answer`] or failed as an
//! [`atomos_http_agent::Failure`]: its requests, answers, bounds and
//! failures are the driver's, and named by the driver's crate alone
//! (CONTRIBUTING.md §5d rule 11).
//!
//! The machine's resolver is asked again, a few times, where it says its
//! failure is temporary: a router that loses a question now and then is
//! not a registry that is gone. The connection under it is read and
//! written through atomos-cryptography's `Uninterrupted`, which a signal
//! never ends (CONTRIBUTING.md §5d rule 38).
//!
//! Every time holds to the end of what it bounds, TLS's included: a
//! handshake, and each read or write over TLS, ends by one deadline however
//! many reads of the socket it takes, so that a server sending a byte just
//! inside each read's bound cannot hold a connection past it.
//!
//! No proxy is taken that the client was not handed -- not the
//! environment's `HTTPS_PROXY`, `HTTP_PROXY` or `ALL_PROXY`: a variable a
//! unit happens to inherit must not send its fetches elsewhere. The proxies
//! the operator gives are handed in by whoever read them where the operator
//! says them ([`Client::through`], [`Proxies`]), and each request goes
//! through its own scheme's, a redirect's included, no name it takes looked
//! up on the machine: an `https` address is asked through a tunnel, its TLS
//! end to end and the origin's certificate verified; a plain-HTTP one of
//! the proxy itself, each request in absolute form.
//!
//! A device that certifies itself -- a scanner, a printer -- is asked by a
//! client for it ([`Client::for_device`]), by the key confirmed for it; its
//! refusal is read by [`device_refusal`].
//!
//! A service that admits its clients by a certificate -- mutual TLS -- is
//! asked by a client presenting one ([`Client::trusting_only_presenting`]): a
//! [`tls::Certified`] certificate and key an authority of the operator's
//! issued, shown to every server that asks for it.

#![forbid(unsafe_code)]

mod client;
mod network;
mod proxy;
mod resolver;
mod tcp;

use atomos_cryptography::tls;
use atomos_http_agent::Failure;

pub use client::Client;
pub use proxy::{Malformed, Proxies, Proxy, Unforwarded, Unreadable, Untunnelled};
pub use resolver::{Overdue, Remembering, socket_addresses};

/// The refusal of a device a client for one device made no request to
/// ([`Client::for_device`]): the key it showed was not confirmed for it
/// ([`tls::Error::Unconfirmed`]), or was another than the one confirmed
/// ([`tls::Error::Changed`]). Any other failure is none.
#[must_use]
pub fn device_refusal(failure: &Failure) -> Option<&tls::Error> {
    let Failure::Refused { cause: refusal, .. } = failure else {
        return None;
    };
    refusal
        .get_ref()?
        .downcast_ref::<tls::Error>()
        .filter(|refusal| {
            matches!(
                refusal,
                tls::Error::Unconfirmed { .. } | tls::Error::Changed { .. }
            )
        })
}

/// Whether a proxy refused in a way a request made again meets again, so
/// that asking again is pointless: a tunnel it refused with a `4xx` -- a
/// `407` among them -- or an answer that is no HTTP; a forward proxy's
/// `407`; its address no address; a request it is not asked
/// ([`Untunnelled::lasting`], [`Unforwarded`]). A `5xx` of the proxy's,
/// which says it could not reach the target, and a connection it closed
/// are no such refusal.
#[must_use]
pub fn refused_by_proxy(failure: &Failure) -> bool {
    let Failure::Proxy(error) = failure else {
        return false;
    };
    let Some(inner) = error.get_ref() else {
        return false;
    };
    match inner.downcast_ref::<Untunnelled>() {
        Some(untunnelled) => untunnelled.lasting(),
        None => inner.is::<Unforwarded>(),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead as _, Read as _};
    use std::net::SocketAddr;
    use std::path::Path;
    use std::process::{Child, Stdio};
    use std::sync::{Arc, OnceLock, mpsc};
    use std::time::{Duration, Instant};

    use atomos_cryptography::tls::revocation::{Checked, Unchecked};
    use atomos_cryptography::tls::{self, Uninterrupted};
    use atomos_http::{Head as _, Limits, Request};
    use atomos_http_agent::policy::{self, Family, Policy};
    use atomos_http_agent::{Bound, Failure, Step, Unread};
    use atomos_testkit::decision_table::{Condition, judge};
    use atomos_testkit::timeout::Timeout;
    use atomos_testkit_servers::http::{self, Answer, Asked, Greeting, Origin, Settings};

    use crate::network::{Network, OFFERED, Trust};
    use crate::resolver::{Addressing, Resolve};
    use crate::{Client, Proxies, Proxy};

    /// The policy a test's client asks by: any host, plain HTTP for a
    /// test's server on the loopback, within the harness's bound.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's servers on the loopback, asked over plain HTTP within the harness's bound (CONTRIBUTING.md §5d rule 38)"
    )]
    pub(crate) fn policy() -> Policy {
        policy::REGISTRY
            .plain("a test's server on the loopback")
            .within(Timeout::Answer.duration())
    }

    /// Nothing judged by revocation: each test's servers are of its own
    /// world, under a root no list names.
    pub(crate) fn unchecked() -> Checked {
        Checked::Not(Unchecked::TestAuthority)
    }

    /// What every answer of these tests is read within.
    pub(crate) fn bound() -> Bound {
        Bound::new(1 << 20, Timeout::Answer.duration())
    }

    /// Every name at the loopback, on the port asked for.
    #[derive(Debug)]
    struct Loopback;

    impl Resolve for Loopback {
        fn resolve(
            &self,
            _: &str,
            port: u16,
            _: Option<Duration>,
        ) -> std::io::Result<Vec<SocketAddr>> {
            Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))])
        }
    }

    /// The proxies' names and `inside.test` at the loopback, and every
    /// other unknown: the resolver of a network whose machines know their
    /// own names alone and reach every other through a proxy.
    #[derive(Debug)]
    struct Inside;

    impl Resolve for Inside {
        fn resolve(
            &self,
            host: &str,
            port: u16,
            within: Option<Duration>,
        ) -> std::io::Result<Vec<SocketAddr>> {
            match host {
                "proxy.test" | "plain-proxy.test" | "inside.test" => {
                    Loopback.resolve(host, port, within)
                }
                _ => Ok(Vec::new()),
            }
        }
    }

    /// A client of [`policy`] over `network`: every name looked up by
    /// `resolver`, its TLS trusting `trust`, through `proxies`.
    fn client(resolver: impl Resolve, trust: Trust, proxies: Proxies) -> Client {
        let policy = policy();
        let network = Network {
            lookup: Addressing::over(&policy, Box::new(resolver)),
            proxies,
            ..Network::of(&policy, trust)
        };
        Client::over_network(policy, network, None)
    }

    /// A client trusting the roots `pem` holds, every name at the
    /// loopback.
    fn trusting(pem: &[u8]) -> Client {
        let roots = tls::Client::trusting_only(
            pem,
            atomos_cryptography::tls::revocation::Authority::Project,
            unchecked(),
        )
        .and_then(|client| client.offering(OFFERED))
        .expect("a client");
        client(Loopback, Trust::Roots(roots), Proxies::default())
    }

    /// `proxy` for addresses of both schemes.
    fn both(proxy: Proxy) -> Proxies {
        Proxies {
            http: Some(proxy.clone()),
            https: Some(proxy),
        }
    }

    /// A client through `proxies`, every name looked up by `resolver`.
    fn through(resolver: impl Resolve, proxies: Proxies) -> Client {
        client(resolver, Trust::machine(&policy(), unchecked()), proxies)
    }

    /// The body of a `GET` of `address`, or what it failed with, said.
    fn got(client: &Client, address: &str) -> Result<String, String> {
        let answer = client
            .get(address)
            .call(bound())
            .map_err(|failure| atomos_error::said(&failure))?;
        let body = answer
            .read()
            .map_err(|unread| atomos_error::said(&unread))?;
        Ok(String::from_utf8_lossy(&body).into_owned())
    }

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

    /// `openssl s_server` with `server.crt`, answering `GET /page` with
    /// [`PAGE`] -- its `-HTTP` mode sends a file as a whole answer, as its
    /// `-www` mode's own answer is HTTP/1.0, which the client refuses --
    /// on the port it says it listens on; killed when it goes.
    /// The answer [`Server`] sends.
    const PAGE: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";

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
            std::fs::write(at.join("page"), PAGE).expect("the page");
            let mut child = atomos_testkit::run::command("openssl")
                .args(["s_server", "-accept", "127.0.0.1:0", "-cert", "server.crt"])
                .args(["-key", "server.key", "-HTTP"])
                // The groups a server of atomos's serves: OpenSSL's
                // defaults lack the highest level, which a client trusting
                // one root alone asks for, as atomos's machines ask each
                // other (D-20261227-1555-8); `more` may say others.
                .args(["-groups", atomos_cryptography::policy::TLS_SERVING.groups])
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

    /// A directory of the test's own, gone when the test is.
    fn directory(name: &str) -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix(&format!("atomos-https-{name}-"))
            .tempdir()
            .expect("a directory of the test's own")
    }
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
    /// and writes it again; nothing where none comes whole. What follows
    /// the head stays in `stream`'s buffer for whoever reads on.
    pub(crate) fn head_of(stream: &mut impl std::io::BufRead) -> String {
        atomos_http::receive::<Request>(stream, &Limits::STANDARD)
            .ok()
            .flatten()
            .map_or_default(|request| String::from_utf8_lossy(&request.written()).into_owned())
    }

    /// A server on the loopback that answers each of `asked` connections
    /// with `answer` -- then holds it open until the client lets it go,
    /// where `holding` --; its port.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    pub(crate) fn serving(answer: &'static [u8], asked: usize, holding: bool) -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        std::thread::spawn(move || {
            for _ in 0..asked {
                let (client, _) = listener.accept().expect("a connection");
                // Buffered: the head is read off its buffer, as a server
                // reads it.
                let mut client =
                    std::io::BufReader::new(Uninterrupted::new(client, Timeout::Answer.duration()));
                let _ = head_of(&mut client);
                let _ = std::io::Write::write_all(client.get_mut(), answer);
                if holding {
                    let _ = std::io::Read::read(&mut client, &mut [0_u8; 16]);
                }
            }
        });
        port
    }

    /// A proxy of the test's own, for one connection: the head it was sent,
    /// answered with `answer` -- and, where that is a `200`, the client
    /// joined to the target its `CONNECT` names, at the loopback.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn tunnelling(answer: &'static str) -> (u16, std::thread::JoinHandle<String>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let thread = std::thread::spawn(move || {
            let (client, _) = listener.accept().expect("a connection");
            let within = Timeout::Answer.duration();
            // Buffered for its life: what the client sends after its head
            // is passed on to the target from the buffer.
            let mut from_client = std::io::BufReader::new(Uninterrupted::new(
                client.try_clone().expect("a clone"),
                within,
            ));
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
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn heard_once(answer: &'static str) -> (u16, std::thread::JoinHandle<String>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let thread = std::thread::spawn(move || {
            let (client, _) = listener.accept().expect("a connection");
            let mut client =
                std::io::BufReader::new(Uninterrupted::new(client, Timeout::Answer.duration()));
            let head = head_of(&mut client);
            let _ = std::io::Write::write_all(client.get_mut(), answer.as_bytes());
            head
        });
        (port, thread)
    }

    /// A forward proxy of the test's own: the heads of the `requests` its
    /// first connection carries, each answered `ok` and the connection
    /// kept; then the head its next connection sends.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn forwarding(requests: usize) -> (u16, std::thread::JoinHandle<(Vec<String>, String)>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let thread = std::thread::spawn(move || {
            let within = Timeout::Answer.duration();
            let (client, _) = listener.accept().expect("a connection");
            let mut client = std::io::BufReader::new(Uninterrupted::new(client, within));
            let heads = (0..requests)
                .map(|_| {
                    let head = head_of(&mut client);
                    std::io::Write::write_all(
                        client.get_mut(),
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
                    )
                    .expect("answered");
                    head
                })
                .collect();
            let (next, _) = listener.accept().expect("a second connection");
            let next = head_of(&mut std::io::BufReader::new(Uninterrupted::new(
                next, within,
            )));
            (heads, next)
        });
        (port, thread)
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
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn asking_once(at: &Path) -> (u16, std::thread::JoinHandle<Result<String, String>>) {
        let read = |name: &str| std::fs::read(at.join(name)).expect("a fixture");
        let server = tls::Server::presenting_and_asking(
            &read("server.crt"),
            &read("server.key"),
            &read("root.crt"),
            unchecked(),
        )
        .expect("a server");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let thread = std::thread::spawn(move || {
            let (client, _) = listener.accept().expect("a connection");
            // Buffered for its life: the body is read from the buffer the
            // head was taken through.
            let mut stream = std::io::BufReader::new(
                server
                    .accept(Uninterrupted::new(client, Timeout::Answer.duration()))
                    .map_err(|error| atomos_error::said(&error))?,
            );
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
            std::io::Write::write_all(stream.get_mut(), OK.as_bytes())
                .map_err(|error| atomos_error::said(&error))?;
            stream.into_inner().close();
            Ok(format!(
                "{}{}",
                String::from_utf8_lossy(&head.written()),
                String::from_utf8_lossy(&body)
            ))
        });
        (port, thread)
    }

    // Requirement: Q-237 and decision 0066 -- a server is taken by the
    // roots a client trusts and by the name asked for. Technique:
    // partition (its root trusted, the machine's store alone, another
    // name, no root at all). Oracle: OpenSSL's own `s_server`.
    #[test]
    fn a_server_whose_root_is_trusted_is_asked_and_any_other_refused() {
        let temporary = directory("trusted");
        let at = temporary.path();
        certificates(at, "registry.test");
        let server = Server::start(at);
        let root = std::fs::read(at.join("root.crt")).expect("the root");
        let address = format!("https://registry.test:{}/page", server.port);
        let asked = trusting(&root)
            .get(&address)
            .call(bound())
            .expect("answered");
        assert_eq!(asked.status(), 200);
        // `s_server` serves one connection at a time: this one ended.
        drop(asked);
        // Its root not trusted: the machine's store holds no root of a
        // test's.
        let machine = client(
            Loopback,
            Trust::machine(&policy(), unchecked()),
            Proxies::default(),
        );
        let why = got(&machine, &address).expect_err("refused");
        assert!(
            why.contains("TLS with registry.test: certificate verify failed"),
            "{why}"
        );
        // Another name than the certificate's.
        let why = got(
            &trusting(&root),
            &format!("https://elsewhere.test:{}/page", server.port),
        )
        .expect_err("refused");
        assert!(why.contains("certificate verify failed"), "{why}");
        // A client a test's world is asked with, its roots given: none
        // where they hold no certificate.
        let none = Client::trusting_only(
            policy(),
            "",
            atomos_cryptography::tls::revocation::Authority::Project,
            unchecked(),
        )
        .expect_err("no root");
        assert_eq!(none.to_string(), "the roots given hold no certificate");
        let pem = String::from_utf8(root).expect("a PEM");
        let named = Client::trusting_only(
            policy(),
            &pem,
            atomos_cryptography::tls::revocation::Authority::Project,
            unchecked(),
        )
        .expect("a client");
        let why = got(&named, &format!("https://127.0.0.1:{}/page", server.port))
            .expect_err("its certificate is for another name");
        assert!(why.contains("certificate verify failed"), "{why}");
    }

    // Requirement: item 3 of the brief httpsclient -- every TLS connection
    // offers HTTP/1.1 by ALPN and speaks it where the server agreed it or
    // agreed nothing; a server that speaks none of what was offered ends
    // the handshake with its alert, said as TLS's refusal (RFC 7301
    // section 3.2). Technique: a server that agrees `http/1.1`, one
    // without ALPN, one that speaks `h2` alone. Oracle: OpenSSL's
    // `s_server -alpn`.
    #[test]
    fn a_connection_over_tls_offers_http_1_1_and_is_asked_where_it_is_agreed() {
        let temporary = directory("alpn");
        let at = temporary.path();
        certificates(at, "registry.test");
        let root = std::fs::read(at.join("root.crt")).expect("the root");
        for more in [&["-alpn", "http/1.1"][..], &[]] {
            let server = Server::started(at, more);
            let asked = trusting(&root)
                .get(&format!("https://registry.test:{}/page", server.port))
                .call(bound())
                .expect("answered");
            assert_eq!(asked.status(), 200, "{more:?}");
        }
        let h2 = Server::started(at, &["-alpn", "h2"]);
        let why = got(
            &trusting(&root),
            &format!("https://registry.test:{}/page", h2.port),
        )
        .expect_err("no protocol in common");
        assert!(why.contains("no application protocol"), "{why}");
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

    /// How a test's server ends its one connection after its responses.
    #[derive(Debug, Clone, Copy)]
    enum Ending {
        /// With TLS's closure, `close_notify`.
        Closed,
        /// Without it: the connection dropped.
        Cut,
    }

    /// Who asks in [`exchanged`]: a client of a device, which takes it by
    /// its key and keeps no connection for the next request; one of the
    /// world's servers, which reads an end as a device's client does but
    /// keeps its connections for the next request -- the server taken here
    /// by its key, as a test cannot write the machine's store; or one of
    /// atomos's own servers, which trusts its root.
    #[derive(Debug, Clone, Copy)]
    enum Asking {
        Device,
        World,
        Own,
    }

    /// What a client of `asking` read over one connection to a server over
    /// TLS that answers each request it reads with the next of
    /// `responses`, written whole, and then ends the connection as `ending`
    /// says: for each request of `methods` in turn, the body, or the
    /// failure said.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn exchanged(
        asking: Asking,
        methods: &[&str],
        responses: Vec<&'static [u8]>,
        ending: Ending,
    ) -> Vec<Result<String, String>> {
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
            Asking::Device => (
                Client::for_device(policy(), Some(confirmed)),
                format!("https://127.0.0.1:{port}/eSCL/ScannerStatus"),
            ),
            Asking::World => (
                client(
                    Loopback,
                    Trust::Device(OnceLock::new(), Some(confirmed)),
                    Proxies::default(),
                ),
                format!("https://127.0.0.1:{port}/"),
            ),
            Asking::Own => (
                Client::trusting_only(
                    policy(),
                    &pem,
                    atomos_cryptography::tls::revocation::Authority::Project,
                    unchecked(),
                )
                .expect("a client"),
                format!("https://localhost:{port}/"),
            ),
        };
        let read = methods
            .iter()
            .map(|method| {
                let asked = match *method {
                    "HEAD" => client.head(&address),
                    _ => client.get(&address),
                };
                let answer = asked
                    .call(bound())
                    .map_err(|failure| atomos_error::said(&failure))?;
                answer
                    .read()
                    .map(|body| String::from_utf8_lossy(&body).into_owned())
                    .map_err(|unread| atomos_error::said(&unread))
            })
            .collect();
        thread.join().expect("the server ended");
        read
    }

    /// What a client of `asking` read of `response`, written whole by a
    /// server over TLS that then ends its connection as `ending` says.
    fn read_through(
        asking: Asking,
        response: &'static [u8],
        ending: Ending,
    ) -> Result<String, String> {
        exchanged(asking, &["GET"], vec![response], ending)
            .pop()
            .expect("one answer")
    }

    /// Verifies: REQ-CRYPTO-103, REQ-CRYPTO-104, REQ-CRYPTO-105, REQ-CRYPTO-106, REQ-CRYPTO-279. Technique: decision-table, exhaustive. Oracle: specification.
    /// Every framing a response's body can be in where its connection ends
    /// -- whole by its length, its chunks or its status, a length short,
    /// the last chunk missing after a whole chunk, a chunk's data cut and
    /// cut before its line's end, the last chunk's line alone, the trailer
    /// section cut after it, a body to the close -- ended with TLS's
    /// closure and without it, asked by each kind of client: whole where
    /// its framing ended it before its connection, or at the closure where
    /// the body runs to the close; after the terminal chunk, whole at the
    /// closure from every server and without it only from the world's and
    /// devices' servers; cut short everywhere else, as RFC 9112 sections
    /// 6.3, 7.1 and 9.8, decision 0261 as amended 2026-12-23 and the
    /// coordinator's rulings of 2026-12-23 22:42 and 2026-12-28 say. An end without the closure taken from atomos's
    /// own servers is the class the reader took before it knew whose
    /// servers it reached.
    #[test]
    fn an_end_without_the_closure_ends_a_body_only_after_its_last_chunk_and_only_from_others_servers()
     {
        const FRAMINGS: [&[u8]; 11] = [
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 204 No Content\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nok",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\no",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\nX-Tr",
            b"HTTP/1.1 200 OK\r\n\r\nok",
        ];
        // What each framing's body holds, where it is read whole.
        const BODIES: [&str; 11] = ["ok", "", "", "ok", "", "", "", "", "ok", "ok", "ok"];
        let conditions = [
            Condition {
                name: "client",
                levels: &["device", "world", "own"],
            },
            Condition {
                name: "framing",
                levels: &[
                    "length",
                    "length zero",
                    "no content",
                    "chunks",
                    "length short",
                    "last chunk missing",
                    "chunk data cut",
                    "chunk line end missing",
                    "last chunk line alone",
                    "trailer cut",
                    "to the close",
                ],
            },
            Condition {
                name: "ending",
                levels: &["closure", "cut"],
            },
        ];
        // A body cut short is said with its server and how much of it came
        // (ownwords); the table judges the condition alone, which the words
        // before the colon say.
        let condition = |why: String| match why.split_once(" was cut short: ") {
            Some((of, _)) if of.starts_with("the answer of ") => {
                "the answer was cut short".to_owned()
            }
            _ => why,
        };
        let judged = judge(
            &conditions,
            |rule| {
                let asking = [Asking::Device, Asking::World, Asking::Own][rule[0]];
                let ending = [Ending::Closed, Ending::Cut][rule[2]];
                read_through(asking, FRAMINGS[rule[1]], ending).map_err(condition)
            },
            |rule| {
                let (own, framing, closure) = (rule[0] == 2, rule[1], rule[2] == 0);
                let whole = match framing {
                    // Ended by its framing: the connection's end is never
                    // read (REQ-CRYPTO-105).
                    0..=3 => true,
                    // The terminal chunk read, the trailer section not
                    // ended: whole at the closure (REQ-CRYPTO-279), and
                    // without it, RFC 9112 section 9.8's incomplete
                    // close, for the world's and devices' servers alone
                    // (REQ-CRYPTO-103, REQ-CRYPTO-106).
                    8 | 9 => closure || !own,
                    // A body without a length: at the closure alone
                    // (REQ-CRYPTO-104).
                    10 => closure,
                    _ => false,
                };
                if whole {
                    Ok(BODIES[framing].to_owned())
                } else {
                    Err("the answer was cut short".to_owned())
                }
            },
        )
        .unwrap_or_else(|disagreement| panic!("{}", atomos_error::said(&disagreement)));
        assert_eq!(judged.rules(), 66);
        // Every condition turns a pair of rules, in the code's answer and
        // the specification's outcome both.
        if let Err(undecided) = judged.pairs() {
            panic!("{}", atomos_error::said(&undecided));
        }
    }

    // Requirement: RFC 9112 section 9.3 -- a connection carries one
    // exchange after another, each answer read from its own beginning, a
    // `HEAD`'s with no body whatever its length says. Technique: state
    // transition over one kept connection. Oracle: the bodies read.
    #[test]
    fn each_response_on_a_connection_is_followed_from_its_own_beginning() {
        let read = exchanged(
            Asking::World,
            &["HEAD", "GET", "GET"],
            vec![
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n",
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\none\r\n0\r\n\r\n",
                b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ntwo",
            ],
            Ending::Closed,
        );
        assert_eq!(
            read,
            vec![
                Ok(String::new()),
                Ok("one".to_owned()),
                Ok("two".to_owned())
            ]
        );
    }

    // Requirement: a kept connection found closed before any answer is
    // asked again once, on a fresh connection, for an idempotent request
    // (RFC 9112 section 9.3.1; decision 0405 point 4) -- over TLS too,
    // where the server's end without its closure is said as `Incomplete`
    // (the review of httpsclient, F1). Technique: the cut placed after the
    // second request was read, so that the connection looked open when it
    // was taken. Oracle: the requests each connection carried, and the
    // answer of the second.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_get_on_a_kept_tls_connection_the_server_cut_is_asked_again_on_a_fresh_one() {
        const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        let server = tls::Server::self_certified("localhost").expect("a server");
        let confirmed = server.fingerprint();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let thread = std::thread::spawn(move || {
            let accepted = || {
                let (socket, _) = listener.accept().expect("a connection");
                let socket = Uninterrupted::new(socket, Timeout::Answer.duration());
                std::io::BufReader::new(server.accept(socket).expect("the handshake"))
            };
            let mut first = accepted();
            let asked = head_of(&mut first);
            std::io::Write::write_all(first.get_mut(), OK).expect("answered");
            // The second `GET` read, and the connection cut unanswered.
            let dropped = head_of(&mut first);
            drop(first);
            let mut again = accepted();
            let again_asked = head_of(&mut again);
            std::io::Write::write_all(again.get_mut(), OK).expect("answered");
            again.into_inner().close();
            (asked, dropped, again_asked)
        });
        let client = client(
            Loopback,
            Trust::Device(OnceLock::new(), Some(confirmed)),
            Proxies::default(),
        );
        let address = format!("https://127.0.0.1:{port}/again");
        for _ in 0..2 {
            let answer = client.get(&address).call(bound()).expect("answered");
            assert_eq!(answer.read().expect("its body"), b"ok");
        }
        let (asked, dropped, again) = thread.join().expect("the server");
        for head in [asked, dropped, again] {
            assert!(head.starts_with("GET /again "), "{head}");
        }
    }

    // Requirement: decision 0224 -- a device is asked by the key confirmed
    // for it and by nothing else, refused with what it showed where none
    // is confirmed or another was, every connection watched for its
    // network gone and none kept. Technique: partition of the key
    // (confirmed, none, another). Oracle: the device's own fingerprint.
    #[test]
    fn a_device_client_asks_a_device_by_the_key_confirmed_for_it_and_refuses_any_other() {
        let server = tls::Server::self_certified("scanner.local").expect("a server");
        let confirmed = server.fingerprint();
        let device = device(server);
        let address = format!("https://127.0.0.1:{}/eSCL", device.address().port());
        let asked = Client::for_device(policy(), Some(confirmed));
        assert_eq!(got(&asked, &address), Ok("ok".to_owned()));
        let network = crate::client::device(&policy(), Some(confirmed));
        assert_eq!(network.liveness, Some(crate::tcp::NEARBY));
        assert!(atomos_http_agent::Connect::secure_only(&network));
        let world = Network::of(&policy(), Trust::machine(&policy(), unchecked()));
        assert_eq!(world.liveness, None, "no other client is watched so");
        assert!(!atomos_http_agent::Connect::secure_only(&world));
        // Plain HTTP is refused before anything is sent.
        let plain = Client::for_device(policy(), Some(confirmed))
            .get(&format!("http://127.0.0.1:{}/", device.address().port()))
            .call(bound())
            .expect_err("plain");
        assert!(matches!(plain, Failure::Insecure { .. }), "{plain:?}");
        let unconfirmed = Client::for_device(policy(), None)
            .get(&address)
            .call(bound())
            .expect_err("unconfirmed");
        assert!(
            matches!(
                crate::device_refusal(&unconfirmed),
                Some(tls::Error::Unconfirmed { .. })
            ),
            "{unconfirmed:?}"
        );
        let other = tls::Server::self_certified("scanner.local")
            .expect("another")
            .fingerprint();
        let changed = Client::for_device(policy(), Some(other))
            .get(&address)
            .call(bound())
            .expect_err("changed");
        assert!(
            matches!(
                crate::device_refusal(&changed),
                Some(tls::Error::Changed { .. })
            ),
            "{changed:?}"
        );
        assert!(crate::device_refusal(&Failure::Unbounded).is_none());
    }

    /// A device's certificate for `scanner.local` and its key, in `at`
    /// (`device.key`), and the chain it presents (`chain.pem`), by
    /// OpenSSL's own command: its own certificate first; above it two
    /// authorities, each carrying RFC 3779's address blocks; and last one
    /// no chain could hold, no authority's, ended in 1970 and carrying a
    /// critical extension nobody knows.
    fn device_chain(at: &Path) {
        let key = [
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
        ];
        let authority = ["-addext", "basicConstraints=critical,CA:TRUE"];
        openssl(
            at,
            &[
                &["req", "-x509", "-days", "2", "-subj", "/CN=top"][..],
                &key,
                &["-keyout", "top.key", "-out", "top.crt"],
                &authority,
                &["-addext", "sbgp-ipAddrBlock=critical,IPv4:10.0.0.0/8"],
            ]
            .concat(),
        );
        openssl(
            at,
            &[
                &["req", "-x509", "-days", "2", "-subj", "/CN=middle"][..],
                &key,
                &["-keyout", "middle.key", "-out", "middle.crt"],
                &["-CA", "top.crt", "-CAkey", "top.key"],
                &authority,
                &["-addext", "sbgp-ipAddrBlock=critical,IPv4:10.1.0.0/16"],
            ]
            .concat(),
        );
        openssl(
            at,
            &[
                &["req", "-x509", "-days", "2", "-subj", "/CN=scanner.local"][..],
                &key,
                &["-keyout", "device.key", "-out", "device.crt"],
                &["-CA", "middle.crt", "-CAkey", "middle.key"],
            ]
            .concat(),
        );
        openssl(
            at,
            &[
                &["req", "-x509", "-subj", "/CN=ended"][..],
                &key,
                &["-keyout", "ended.key", "-out", "ended.crt"],
                &[
                    "-not_before",
                    "19700101000000Z",
                    "-not_after",
                    "19700102000000Z",
                ],
                &["-addext", "basicConstraints=critical,CA:FALSE"],
                &["-addext", "1.3.6.1.4.1.32473.1=critical,DER:0500"],
            ]
            .concat(),
        );
        let chain: Vec<u8> = ["device.crt", "middle.crt", "top.crt", "ended.crt"]
            .iter()
            .flat_map(|file| std::fs::read(at.join(file)).expect("a certificate"))
            .collect();
        std::fs::write(at.join("chain.pem"), chain).expect("written");
    }

    /// Verifies: REQ-PRINT-121. Technique: scenario. Oracle: specification.
    ///
    /// A device that sends certificates above its own -- authorities
    /// carrying RFC 3779's address blocks, and one no chain could hold --
    /// is asked through the device agent by the key confirmed for it, and
    /// refused as changed under another key, by its own certificate alone
    /// (archreview-r91 R91-9, CVE-2026-120664).
    #[test]
    fn a_device_client_takes_a_device_by_its_own_key_whatever_it_sends_above_it() {
        let temporary = directory("chain");
        let at = temporary.path();
        device_chain(at);
        let chain = std::fs::read(at.join("chain.pem")).expect("the chain");
        let key = std::fs::read(at.join("device.key")).expect("its key");
        let server = tls::Server::presenting(&chain, &key).expect("a device");
        let confirmed = server.fingerprint();
        let device = device(server);
        let address = format!("https://127.0.0.1:{}/eSCL", device.address().port());
        let asked = Client::for_device(policy(), Some(confirmed));
        assert_eq!(got(&asked, &address), Ok("ok".to_owned()));
        let other = tls::Server::self_certified("scanner.local")
            .expect("another")
            .fingerprint();
        let changed = Client::for_device(policy(), Some(other))
            .get(&address)
            .call(bound())
            .expect_err("changed");
        match crate::device_refusal(&changed) {
            Some(tls::Error::Changed { presented, .. }) => assert_eq!(presented.key, confirmed),
            other => panic!("not refused as changed: {other:?}"),
        }
    }

    // Requirement: §5d rule 38 -- a handshake ends by the time to connect
    // however slowly a server gives its bytes. Technique: a server that
    // drips a TLS record's header a byte every 20 ms. Oracle: the time
    // taken against the bound.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_server_that_drips_its_hello_is_given_up_on_when_the_time_to_connect_is_over() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let dripping = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("a connection");
            let started = Instant::now();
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
                              event it should wait on instead: a clock the test moves, handed to the client"
                )]
                std::thread::sleep(Duration::from_millis(20));
            }
            sent
        });
        let bound = Duration::from_millis(300);
        let started = Instant::now();
        let failed = Client::new(policy(), unchecked())
            .get(&format!("https://127.0.0.1:{port}/"))
            .within(bound)
            .call(atomos_http_agent::Bound::new(1, bound))
            .expect_err("never made");
        let took = started.elapsed();
        assert_eq!(
            atomos_error::said(&failed),
            format!(
                "no connection to 127.0.0.1:{port} was made within 300 ms, the time the whole \
                 request is given"
            )
        );
        assert!(took >= bound, "{took:?}");
        assert!(took < Timeout::Answer.duration() / 2, "held for {took:?}");
        let sent = dripping.join().expect("the server");
        assert!(sent < 16_384, "{sent} bytes dripped");
    }

    /// The head a request of `client` to a server of the test's own sends,
    /// with `named` as its own `User-Agent` header where it gives one, in
    /// lower case: a field's name is the same in any case (RFC 9110 5.1).
    fn head_sent(client: &Client, named: Option<&str>) -> String {
        let (port, server) = heard_once(OK);
        let request = client.get(&format!("http://127.0.0.1:{port}/"));
        let request = match named {
            Some(named) => request.header("User-Agent", named),
            None => request,
        };
        let answered = request.call(bound()).map(|answer| answer.status());
        let head = server.join().expect("the server");
        assert_eq!(answered.ok(), Some(200), "{head}");
        head.to_ascii_lowercase()
    }

    /// Requirement: M24.56, the agent's name is one product, the system's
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
        let (name, version) = atomos_http_agent::USER_AGENT
            .split_once('/')
            .expect("a product version");
        assert_eq!((name, version), ("atomos", env!("CARGO_PKG_VERSION")));
        assert!(
            token(name) && token(version),
            "{}",
            atomos_http_agent::USER_AGENT
        );
    }

    /// Requirement: M24.56, every client names the system as its
    /// `os-release` does, and a service's terms may ask for the program.
    /// Technique: a request without and with its own. Oracle: the head the
    /// server received (RFC 9110 10.1.5).
    #[test]
    fn every_client_names_the_system_unless_its_request_names_the_program() {
        let named = format!("\r\nuser-agent: {}\r\n", atomos_http_agent::USER_AGENT);
        let client = Client::new(policy(), unchecked());
        let head = head_sent(&client, None);
        assert!(head.contains(&named), "{head}");
        assert_eq!(head.matches("user-agent:").count(), 1, "{head}");
        assert!(head.contains("\r\naccept: */*\r\n"), "{head}");
        let head = head_sent(&client, Some("atomos-forecasts/1"));
        assert!(
            head.contains("\r\nuser-agent: atomos-forecasts/1\r\n"),
            "{head}"
        );
        assert_eq!(head.matches("user-agent:").count(), 1, "{head}");
    }

    // Requirement: RFC 9112 section 3.2.2 -- a plain-HTTP address is asked
    // of a forward proxy in absolute form with its credentials, a host
    // no_proxy spares asked directly. Technique: two requests over the
    // proxy's one kept connection, then a spared one. Oracle: the heads
    // the proxy read.
    #[test]
    fn a_plain_address_is_asked_of_a_forward_proxy_in_absolute_form_with_its_credentials() {
        let answering = answering();
        let target = answering.address().port();
        let (port, proxy) = forwarding(2);
        // `p@ss`, percent-encoded as a URL's credentials are; and the
        // archive's host spared on the port the test's own server is at.
        let proxied = Proxy::read(&format!("http://user:p%40ss@proxy.test:{port}"))
            .expect("a proxy")
            .sparing(&format!("archive.test:{target}"))
            .expect("reads");
        let client = through(Loopback, both(proxied));
        let paths = ["/pool/a.deb", "/dists/trixie/InRelease?by-hash=1"];
        for path in paths {
            assert_eq!(
                got(&client, &format!("http://archive.test:8080{path}")),
                Ok("ok".to_owned())
            );
        }
        // The same host on the port no_proxy names is asked directly.
        assert_eq!(
            got(&client, &format!("http://archive.test:{target}/")),
            Ok("ok".to_owned())
        );
        let mut probe = std::net::TcpStream::connect(("127.0.0.1", port)).expect("the proxy");
        std::io::Write::write_all(&mut probe, PROBE.as_bytes()).expect("written");
        let (heads, next) = proxy.join().expect("the proxy");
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
        }
        assert_eq!(next, PROBE);
    }

    // Requirement: RFC 9110 section 15.5.8 -- a forward proxy's `407` is
    // its own, ends the request naming the proxy, never its credentials,
    // and asking again is pointless. Oracle: the failure said.
    #[test]
    fn a_forward_proxy_s_407_ends_the_request_naming_the_proxy_and_never_its_credentials() {
        let (port, proxy) = heard_once(
            "HTTP/1.1 407 Proxy Authentication Required\r\n\
             Proxy-Authenticate: Basic realm=\"inside\"\r\nContent-Length: 0\r\n\r\n",
        );
        let proxied =
            Proxy::read(&format!("http://user:secret@proxy.test:{port}")).expect("a proxy");
        let failed = through(Loopback, both(proxied))
            .get("http://archive.test/dists/")
            .call(bound())
            .expect_err("refused");
        let said = atomos_error::said(&failed);
        assert!(crate::refused_by_proxy(&failed), "{said}");
        assert!(
            said.contains(&format!(
                "the proxy http://proxy.test:{port} asks for credentials"
            )),
            "{said}"
        );
        assert!(
            !said.contains("secret") && !said.contains("dXNlcjpzZWNyZXQ="),
            "{said}"
        );
        proxy.join().expect("the proxy");
    }

    // Requirement: §5d rule 38 -- with a proxy, no name it takes is looked
    // up on the machine. Technique: a resolver that knows the proxy's name
    // alone. Oracle: the answer through the proxy, and the `CONNECT` heard.
    #[test]
    fn with_a_proxy_no_name_it_takes_is_looked_up_on_the_machine() {
        let (port, forward) = heard_once(OK);
        let proxied = Proxy::read(&format!("http://proxy.test:{port}")).expect("a proxy");
        let body = got(
            &through(Inside, both(proxied)),
            "http://archive.test/pool/a.deb",
        );
        let head = forward.join().expect("the proxy");
        assert_eq!(body.as_deref(), Ok("ok"));
        assert!(
            head.starts_with("GET http://archive.test/pool/a.deb HTTP/1.1\r\n"),
            "{head}"
        );
        // A forward proxy that answers no HTTP head is named with why.
        let (port, forward) = heard_once("SSH-2.0-not-a-proxy\r\n\r\n");
        let proxied = Proxy::read(&format!("http://proxy.test:{port}")).expect("a proxy");
        let why = got(
            &through(Inside, both(proxied)),
            "http://archive.test/pool/a.deb",
        )
        .expect_err("no head");
        forward.join().expect("the proxy");
        assert!(
            why.contains(&format!(
                "the proxy http://proxy.test:{port} answered no HTTP head"
            )),
            "{why}"
        );
        let (port, tunnel) = tunnelling("HTTP/1.1 403 Forbidden\r\n\r\n");
        let proxied = Proxy::read(&format!("http://proxy.test:{port}")).expect("a proxy");
        let why = got(&through(Inside, both(proxied)), "https://registry.test/v2/")
            .expect_err("refused by the proxy");
        let head = tunnel.join().expect("the proxy");
        assert!(why.contains("refused the tunnel"), "{why}");
        assert!(
            head.starts_with("CONNECT registry.test:443 HTTP/1.1\r\n"),
            "{head}"
        );
    }

    // Requirement: RFC 9110 section 9.3.6 -- an `https` address is asked
    // through a tunnel, its TLS made end to end with the origin and its
    // certificate checked for the origin's name. Oracle: OpenSSL's
    // `s_server` behind the tunnel, and the `CONNECT` the proxy read.
    #[test]
    fn a_secure_address_is_tunnelled_and_its_tls_made_with_the_origin_by_its_name() {
        let temporary = directory("tunnel");
        let at = temporary.path();
        certificates(at, "registry.test");
        let server = Server::start(at);
        let root = std::fs::read(at.join("root.crt")).expect("the root");
        let through_to = |name: &str| {
            let (port, proxy) = tunnelling("HTTP/1.1 200 Connection established\r\n\r\n");
            let proxied =
                Proxy::read(&format!("http://user:secret@proxy.test:{port}")).expect("a proxy");
            let roots = tls::Client::trusting_only(
                &root,
                atomos_cryptography::tls::revocation::Authority::Project,
                unchecked(),
            )
            .and_then(|client| client.offering(OFFERED))
            .expect("a client");
            let answer = client(Loopback, Trust::Roots(roots), both(proxied))
                .get(&format!("https://{name}:{}/page", server.port))
                .call(bound())
                .map(|answer| answer.status())
                .map_err(|failure| atomos_error::said(&failure));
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
        assert!(
            head.contains("\r\nProxy-Authorization: Basic dXNlcjpzZWNyZXQ=\r\n"),
            "{head}"
        );
        let (answer, _) = through_to("elsewhere.test");
        let why = answer.expect_err("refused");
        assert!(
            why.contains("TLS with elsewhere.test: certificate verify failed"),
            "{why}"
        );
    }

    /// A proxy's answers that open a tunnel while naming a framing -- a
    /// `2xx` with `Content-Length`, `Transfer-Encoding` or both -- which a
    /// client ignores (RFC 9110 section 9.3.6, RFC 9112 section 6.3 rule
    /// 2): the proxy sends nothing after any of them but the target's.
    const FRAMED: [&str; 4] = [
        "HTTP/1.1 200 Connection established\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 200 Connection established\r\nContent-Length: 5\r\n\r\n",
        "HTTP/1.1 200 Connection established\r\nTransfer-Encoding: chunked\r\n\r\n",
        "HTTP/1.1 200 Connection established\r\nContent-Length: 5\r\n\
         Transfer-Encoding: chunked\r\n\r\n",
    ];

    /// A proxy's answer that opens a tunnel, followed by five bytes of its
    /// own before the client has sent any: the tunnel's first, which no
    /// TLS server's handshake begins with.
    const UNBIDDEN: &str = "HTTP/1.1 200 Connection established\r\nContent-Length: 5\r\n\r\nhello";

    /// The origin behind every tunnel of the framing tests: OpenSSL's
    /// `s_server` for `registry.test`, in a directory of the test's own
    /// that holds its certificate and the root that signs it.
    struct Registry {
        /// The server, ended before its directory goes.
        server: Server,
        /// Where its certificates are.
        temporary: tempfile::TempDir,
    }

    impl Registry {
        /// The server started, on a root and a certificate made for it.
        fn start() -> Self {
            let temporary = directory("framed");
            certificates(temporary.path(), "registry.test");
            let server = Server::start(temporary.path());
            Self { server, temporary }
        }

        /// The address a client asks of it through a tunnel.
        fn address(&self) -> String {
            format!("https://registry.test:{}/page", self.server.port)
        }

        /// Whether `head` is the `CONNECT` of a tunnel to it, as the proxy
        /// read it.
        fn connected(&self, head: &str) -> bool {
            head.starts_with(&format!(
                "CONNECT registry.test:{0} HTTP/1.1\r\nHost: registry.test:{0}\r\n",
                self.server.port
            ))
        }
    }

    /// Verifies: REQ-CRYPTO-289. Technique: partition. Oracle: specification.
    ///
    /// Each framed answer opens the tunnel and the TLS exchange with the
    /// origin behind it completes, the page read through it; bytes the
    /// proxy sends after its head are the tunnel's, handed to TLS, which
    /// refuses them -- never read as the answer's content, and no refusal
    /// of the proxy's. The breaker is the refusal of a framed `2xx` put
    /// back in `Proxy::opened`: the framed answers then fail here. curl
    /// reads the same answers alike
    /// (`curl_opens_the_same_tunnels_and_refuses_the_same_bytes`).
    #[test]
    fn a_proxy_s_success_opens_its_tunnel_whatever_framing_it_names() {
        let origin = Registry::start();
        let root = std::fs::read(origin.temporary.path().join("root.crt")).expect("the root");
        // This client through a proxy answering `answer`: the page, or
        // what failed said and whether the proxy refused; and the head the
        // proxy read, once the page is read and the tunnel ended.
        let ours = |answer: &'static str| {
            let (port, proxy) = tunnelling(answer);
            let proxied = Proxy::read(&format!("http://proxy.test:{port}")).expect("a proxy");
            let roots = tls::Client::trusting_only(
                &root,
                atomos_cryptography::tls::revocation::Authority::Project,
                unchecked(),
            )
            .and_then(|client| client.offering(OFFERED))
            .expect("a client");
            let page = client(Loopback, Trust::Roots(roots), both(proxied))
                .get(&origin.address())
                .call(bound())
                .map_err(|failure| {
                    (
                        atomos_error::said(&failure),
                        crate::refused_by_proxy(&failure),
                    )
                })
                .map(|got| got.read().expect("the page reads whole"));
            (page, proxy.join().expect("the proxy"))
        };
        for answer in FRAMED {
            let (page, head) = ours(answer);
            assert_eq!(page, Ok(b"ok".to_vec()), "{answer:?}");
            assert!(origin.connected(&head), "{answer:?}: {head}");
        }
        let (page, head) = ours(UNBIDDEN);
        let (why, refused) = page.expect_err("no TLS with the proxy's bytes");
        assert!(why.contains("TLS with registry.test"), "{why}");
        assert!(!refused, "{why}");
        assert!(origin.connected(&head), "{head}");
    }

    /// Verifies: REQ-CRYPTO-289. Technique: differential. Oracle: reference.
    ///
    /// curl, a second reading of RFC 9112 section 6.3, through the same
    /// stand-in proxy to the same origin: each framed answer opens its
    /// tunnel and the page is read through it, and the proxy's bytes before
    /// curl's first end its TLS handshake -- curl's code for that, 35 --
    /// as they do for this client
    /// (`a_proxy_s_success_opens_its_tunnel_whatever_framing_it_names`).
    #[test]
    #[ignore = "an oracle: needs curl and openssl, and the mechanism stage runs it"]
    fn curl_opens_the_same_tunnels_and_refuses_the_same_bytes() {
        let origin = Registry::start();
        // curl through a proxy answering `answer`: how it ended and what
        // it said, and the head the proxy read.
        let curl = |answer: &'static str| {
            let (port, proxy) = tunnelling(answer);
            let through = format!("http://127.0.0.1:{port}");
            let done = atomos_testkit::run::Run::new("curl")
                .current_dir(origin.temporary.path())
                .env_remove("no_proxy")
                .env_remove("NO_PROXY")
                .args(["-q", "--silent", "--show-error", "--cacert", "root.crt"])
                .args(["--proxy", through.as_str(), origin.address().as_str()])
                .output()
                .expect("curl runs");
            (done, proxy.join().expect("the proxy"))
        };
        for answer in FRAMED {
            let (done, head) = curl(answer);
            assert!(
                done.status.success(),
                "{answer:?}: {}",
                String::from_utf8_lossy(&done.stderr)
            );
            assert_eq!(String::from_utf8_lossy(&done.stdout), "ok", "{answer:?}");
            assert!(origin.connected(&head), "{answer:?}: {head}");
        }
        let (done, head) = curl(UNBIDDEN);
        assert_eq!(
            done.status.code(),
            Some(35),
            "{}",
            String::from_utf8_lossy(&done.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&done.stdout), "");
        assert!(origin.connected(&head), "{head}");
    }

    // Requirement: a proxy's refusals are said with the proxy and its
    // status line -- never its credentials -- and a refusal of its own
    // lasts where a failure to reach the target does not. Technique:
    // partition of the proxy's answers. Oracle: the failure said, and
    // `refused_by_proxy`.
    #[test]
    fn a_proxy_s_own_refusal_is_final_and_its_failure_to_reach_the_target_is_not() {
        for (answer, lasting, said_as) in [
            (
                "HTTP/1.1 403 Forbidden\r\n\r\n",
                true,
                "refused the tunnel: HTTP/1.1 403 Forbidden",
            ),
            (
                "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n",
                true,
                "asks for credentials",
            ),
            ("HTTP/1.1 2000 OK\r\n\r\n", true, "answered no HTTP head"),
            (
                "HTTP/1.1 403 Forbidden\n\n",
                true,
                "line 1 ends in a line feed alone",
            ),
            (
                "HTTP/1.1 502 Bad Gateway\r\n\r\n",
                false,
                "refused the tunnel: HTTP/1.1 502",
            ),
            ("", false, "closed the connection before its tunnel"),
        ] {
            let (port, proxy) = heard_once(answer);
            let proxied = Proxy::read(&format!("user:secret@proxy.test:{port}")).expect("a proxy");
            let failed = through(Loopback, both(proxied))
                .get("https://registry.test/v2/")
                .call(bound())
                .expect_err("no tunnel");
            let said = atomos_error::said(&failed);
            assert_eq!(
                crate::refused_by_proxy(&failed),
                lasting,
                "{answer:?}: {said}"
            );
            assert!(
                said.contains(&format!("the proxy http://proxy.test:{port} "))
                    && said.contains(said_as),
                "{answer:?}: {said}"
            );
            assert!(!said.contains("secret"), "{said}");
            proxy.join().expect("the proxy");
        }
        assert!(!crate::refused_by_proxy(&Failure::Unbounded));
        assert!(!crate::refused_by_proxy(&Failure::Proxy(
            std::io::Error::from(std::io::ErrorKind::BrokenPipe)
        )));
    }

    // Requirement: a proxy is taken for the hosts no_proxy does not spare,
    // per scheme, a redirect's hop included. Technique: an origin that
    // redirects to `https`, its proxy refusing. Oracle: the heads heard.
    #[test]
    fn each_request_goes_through_the_proxy_of_its_own_scheme_a_redirect_s_included() {
        const ONWARD: &str = "HTTP/1.1 301 Moved Permanently\r\n\
                              Location: https://registry.test/v2/\r\n\
                              Content-Length: 0\r\nConnection: close\r\n\r\n";
        let (origin, origin_heard) = heard_once(ONWARD);
        let (port, tunnel) = heard_once("HTTP/1.1 403 Forbidden\r\n\r\n");
        let proxies = Proxies {
            http: None,
            https: Some(Proxy::read(&format!("http://proxy.test:{port}")).expect("a proxy")),
        };
        let why = got(
            &through(Inside, proxies),
            &format!("http://inside.test:{origin}/"),
        )
        .expect_err("refused");
        assert!(
            why.contains(&format!(
                "the proxy http://proxy.test:{port} refused the tunnel"
            )),
            "{why}"
        );
        let first = origin_heard.join().expect("the origin");
        assert!(first.starts_with("GET / HTTP/1.1\r\n"), "{first}");
        let connect = tunnel.join().expect("the proxy");
        assert!(
            connect.starts_with("CONNECT registry.test:443 HTTP/1.1\r\n"),
            "{connect}"
        );
    }

    // Requirement: a host no_proxy names is asked directly. Oracle: the
    // proxy's one connection is the test's own probe.
    #[test]
    fn a_host_no_proxy_names_is_asked_directly_and_never_through_it() {
        let answering = answering();
        let target = answering.address().port();
        let (port, proxy) = tunnelling("HTTP/1.1 403 Forbidden\r\n\r\n");
        let proxied = Proxy::read(&format!("http://proxy.test:{port}"))
            .expect("a proxy")
            .sparing("elsewhere.test, .archive.test")
            .expect("reads");
        assert_eq!(
            got(
                &through(Loopback, both(proxied)),
                &format!("http://mirror.archive.test:{target}/")
            ),
            Ok("ok".to_owned())
        );
        let mut probe = std::net::TcpStream::connect(("127.0.0.1", port)).expect("the proxy");
        std::io::Write::write_all(&mut probe, PROBE.as_bytes()).expect("written");
        assert_eq!(proxy.join().expect("the proxy"), PROBE);
    }

    /// A resolver that says the same failure each time.
    #[derive(Debug)]
    struct Failing(&'static str);

    impl Resolve for Failing {
        fn resolve(
            &self,
            _: &str,
            _: u16,
            _: Option<Duration>,
        ) -> std::io::Result<Vec<SocketAddr>> {
            Err(std::io::Error::other(self.0))
        }
    }

    /// A resolver that is always late.
    #[derive(Debug)]
    struct Late;

    impl Resolve for Late {
        fn resolve(
            &self,
            _: &str,
            _: u16,
            within: Option<Duration>,
        ) -> std::io::Result<Vec<SocketAddr>> {
            let within = within.unwrap_or_default();
            Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                crate::Overdue { within },
            ))
        }
    }

    /// A resolver that answers every name by its function.
    #[derive(Debug)]
    struct Saying(fn() -> std::io::Result<Vec<SocketAddr>>);

    impl Resolve for Saying {
        fn resolve(
            &self,
            _: &str,
            _: u16,
            _: Option<Duration>,
        ) -> std::io::Result<Vec<SocketAddr>> {
            (self.0)()
        }
    }

    // Requirement: a host whose name has no address, asked directly, is
    // not found -- never a connection's failure -- so that a caller tells
    // a name nobody serves from a server that is down; a resolver that
    // could not answer is said as that, in its own words beneath; a host
    // with no address of the one family the program connects by says that
    // family (brief ownwords, clarity round 33, N33-1). Technique:
    // partition of the resolver's answers -- none, the name unknown
    // (`EAI_NONAME`), a failure, IPv6 alone for a program on IPv4, late.
    // Oracle: the sentences, written out.
    #[test]
    fn a_host_the_resolver_gives_no_address_of_is_said_by_why() {
        let said = |resolver: Box<dyn Resolve>, family: Family| {
            let policy = policy();
            let network = Network {
                lookup: Addressing::over(&policy, resolver),
                family,
                ..Network::of(&policy, Trust::machine(&policy, unchecked()))
            };
            let failed = Client::over_network(policy, network, None)
                .get("http://nowhere.test/")
                .call(bound())
                .expect_err("no address");
            atomos_error::said(&failed)
        };
        assert_eq!(
            said(Box::new(Inside), Family::Any),
            "the machine's resolver knows no address of nowhere.test"
        );
        assert_eq!(
            said(
                Box::new(Saying(|| {
                    // `EAI_NONAME`, -2 in the C library's netdb.h.
                    Err(atomos_syscall::net::netdb::Error::Resolver {
                        code: -2,
                        said: "Name or service not known".to_owned(),
                    }
                    .into())
                })),
                Family::Any
            ),
            "the machine's resolver knows no address of nowhere.test: Name or service not known"
        );
        assert_eq!(
            said(
                Box::new(Failing("Temporary failure in name resolution")),
                Family::Any
            ),
            "the machine's resolver could not look nowhere.test up: Temporary failure in name \
             resolution"
        );
        assert_eq!(
            said(
                Box::new(Saying(|| Ok(vec![SocketAddr::from((
                    std::net::Ipv6Addr::LOCALHOST,
                    80
                ))]))),
                Family::V4
            ),
            "the machine's resolver knows no IPv4 address of nowhere.test, and its program \
             connects over IPv4 alone"
        );
        let late = said(Box::new(Late), Family::Any);
        assert!(
            late.starts_with("the machine's resolver gave no address of nowhere.test within "),
            "{late}"
        );
    }

    // Requirement: a request's own step times bound its steps (decision
    // 0405 point 2): a connection with no time to be made is late, said as
    // the step's, of the host and port connected to -- a proxy's, where it
    // goes through one. Technique: the boundary, no time at all; directly
    // and through a proxy. Oracle: the failure.
    #[test]
    fn a_connection_given_no_time_of_its_own_is_late_as_its_step() {
        let failed = through(Loopback, Proxies::default())
            .get("http://late.test:9/")
            .steps(atomos_http_agent::policy::Steps {
                connect: Some(Duration::ZERO),
                ..atomos_http_agent::policy::Steps::NONE
            })
            .call(bound())
            .expect_err("no time");
        assert_eq!(
            atomos_error::said(&failed),
            "no connection to late.test:9 was made within 0 ms"
        );
        // Through a proxy, the connection is the proxy's: its host and
        // port are said.
        let proxy = Proxy::read("http://proxy.test:3128").expect("a proxy");
        let failed = through(Loopback, both(proxy))
            .get("https://late.test:9/")
            .steps(atomos_http_agent::policy::Steps {
                connect: Some(Duration::ZERO),
                ..atomos_http_agent::policy::Steps::NONE
            })
            .call(bound())
            .expect_err("no time");
        assert_eq!(
            atomos_error::said(&failed),
            "no connection to proxy.test:3128 was made within 0 ms"
        );
    }

    // Requirement: the brief ownwords (clarity round 33, N33-1) -- a plain
    // request forwarded by a proxy names the proxy in its failures, the
    // peer it was made to, never the origin it never reached. Technique: a
    // forward proxy that takes the request and never answers. Oracle: the
    // sentence, written out.
    #[test]
    fn a_forwarded_request_s_failure_names_the_proxy() {
        let silent = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = silent.local_addr().expect("its address").port();
        let proxied = Proxy::read(&format!("http://proxy.test:{port}")).expect("a proxy");
        let failed = through(Loopback, both(proxied))
            .get("http://archive.test/dists/trixie/InRelease")
            .within(Duration::from_millis(300))
            .call(bound())
            .expect_err("never answered");
        assert_eq!(
            atomos_error::said(&failed),
            format!(
                "proxy.test:{port} had not begun its answer within 300 ms, the time the whole \
                 request is given"
            )
        );
        drop(silent);
    }

    // Requirement: only `GET` and `HEAD` go through a forward proxy (the
    // proxy's forwarding, decision 0336): any other is refused before a
    // byte of it is sent. Technique: a `POST` of plain HTTP through a
    // proxy. Oracle: the failure, and the nothing the proxy heard.
    #[test]
    fn a_request_a_forward_proxy_does_not_take_is_refused_before_it_is_sent() {
        let (port, forward) = heard_once(OK);
        let proxied = Proxy::read(&format!("http://proxy.test:{port}")).expect("a proxy");
        let failed = through(Inside, both(proxied))
            .post("http://archive.test/pool/a.deb")
            .send(b"posted", bound())
            .expect_err("not forwarded");
        assert!(
            matches!(&failed, Failure::Proxy(error) if error.kind() == std::io::ErrorKind::Unsupported),
            "{failed:?}"
        );
        assert_eq!(
            atomos_error::said(&failed),
            format!(
                "a plain-HTTP address is asked through the proxy http://proxy.test:{port} with \
                 GET or HEAD alone, and this request is POST"
            )
        );
        assert_eq!(forward.join().expect("the proxy"), "");
    }

    /// A client that connects to one address asks it whatever host an
    /// address names, as curl's `--connect-to`, the address's own host in
    /// its `Host`.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's server on the loopback stands for every host, as a simulated device does (CONTRIBUTING.md §5d rule 38)"
    )]
    fn a_client_connecting_to_an_address_asks_it_for_every_host() {
        let (port, server) = heard_once("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        let client = Client::connecting_to(
            policy(),
            SocketAddr::from(([127, 0, 0, 1], port)),
            unchecked(),
        );
        client
            .get("http://scanner.invalid/eSCL")
            .call(bound())
            .expect("asked");
        let heard = server.join().expect("the server");
        assert!(heard.contains("\r\nHost: scanner.invalid\r\n"), "{heard}");
    }

    /// Each policy's family of addresses is what its client's connections
    /// look a name up for. Technique: the whole of the register. Oracle:
    /// the policy, read back.
    #[test]
    fn every_policy_s_family_is_its_network_s() {
        for policy in policy::ALL {
            assert_eq!(
                Network::of(policy, Trust::machine(policy, unchecked())).family,
                policy.family(),
                "{}",
                policy.program()
            );
        }
    }

    // Requirement: the machine's TLS client is made once for a client and
    // taken again for each connection after (decision 0261: its store
    // read once). Technique: two handshakes with a server that ends each
    // connection at once. Oracle: each said as a connection's failure,
    // the second through the client made for the first.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn the_machine_s_tls_client_is_made_once_and_taken_again() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                drop(listener.accept().expect("a connection"));
            }
        });
        let client = through(Loopback, Proxies::default());
        for _ in 0..2 {
            let failed = client
                .get(&format!("https://ending.test:{port}/"))
                .call(bound())
                .expect_err("no handshake");
            assert!(
                matches!(&failed, Failure::Connection { at, .. } if *at == format!("ending.test:{port}")),
                "{failed:?}"
            );
        }
        server.join().expect("the server");
    }

    // Requirement: a proxy that cannot be reached is named, its failure
    // said, and asking again is not pointless; one out of time is the
    // step's time. One whose name is no address is refused when it is
    // read (proxy.rs).
    // Technique: partition of the ways a proxy is not reached. Oracle: the
    // failure said.
    #[test]
    fn a_proxy_that_cannot_be_reached_is_named_and_its_failure_said() {
        let asked = |resolver: Box<dyn Resolve>, proxy: &str| {
            let proxied = Proxy::read(proxy).expect("a proxy");
            let policy = policy();
            let network = Network {
                lookup: Addressing::over(&policy, resolver),
                proxies: both(proxied),
                ..Network::of(&policy, Trust::machine(&policy, unchecked()))
            };
            Client::over_network(policy, network, None)
                .get("https://archive.test/dists/trixie/InRelease")
                .call(bound())
                .expect_err("no proxy reached")
        };
        let named = |failed: Failure, proxy: &str, why: &str| {
            let said = atomos_error::said(&failed);
            assert!(!crate::refused_by_proxy(&failed), "asked again: {said}");
            assert!(
                said.contains(&format!("the proxy {proxy} cannot be reached: {why}")),
                "{said}"
            );
        };
        let proxy = "http://typo.test:3128";
        named(
            asked(Box::new(Inside), proxy),
            proxy,
            "its name has no address",
        );
        let proxy = "http://proxy.test:3128";
        named(
            asked(Box::new(Failing("Name or service not known")), proxy),
            proxy,
            "Name or service not known",
        );
        let (_held, closed) = atomos_testkit_network::listening::refusing();
        let proxy = format!("http://proxy.test:{}", closed.port());
        let refused = asked(Box::new(Loopback), &proxy);
        assert!(
            matches!(&refused, Failure::Proxy(error)
                if error.kind() == std::io::ErrorKind::ConnectionRefused),
            "{refused:?}"
        );
        named(refused, &proxy, "Connection refused");
        let late = asked(Box::new(Late), "http://proxy.test:3128");
        assert!(
            matches!(&late, Failure::Late(late)
                if late.step == Step::Resolve && late.at == "proxy.test"),
            "{late:?}"
        );
    }

    // Requirement: a proxy's answer is read by the one reader of heads
    // within its limits, and one that never ends a line or a head opens
    // no tunnel; one that says nothing is the request's time. Oracle: the
    // failure said.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_proxy_that_closes_never_ends_or_withholds_its_answer_opens_no_tunnel() {
        let endless: &'static str = Box::leak("x".repeat(17 << 10).into_boxed_str());
        let field = format!("X: {}\r\n", "y".repeat(4 << 10));
        let large: &'static str = Box::leak(
            format!(
                "HTTP/1.1 407 Proxy Authentication Required\r\n{}\r\n",
                field.repeat(5)
            )
            .into_boxed_str(),
        );
        for (answer, expected) in [
            (endless, "line 1 is longer than 8192 bytes"),
            (large, "the head is longer than 16384 bytes"),
        ] {
            let (port, proxy) = tunnelling(answer);
            let proxied = Proxy::read(&format!("proxy.test:{port}")).expect("a proxy");
            let why = got(
                &through(Loopback, both(proxied)),
                "https://archive.test:443/",
            )
            .expect_err("no tunnel");
            assert!(
                why.contains(&format!(
                    "the proxy http://proxy.test:{port} answered no HTTP head: {expected}"
                )),
                "{why}"
            );
            proxy.join().expect("the proxy");
        }
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let silent = std::thread::spawn(move || {
            let (client, _) = listener.accept().expect("a connection");
            let mut client =
                std::io::BufReader::new(Uninterrupted::new(client, Timeout::Answer.duration()));
            let head = head_of(&mut client);
            let _ = client.read(&mut [0_u8]);
            head
        });
        let proxied = Proxy::read(&format!("proxy.test:{port}")).expect("a proxy");
        let late = through(Loopback, both(proxied))
            .get("https://archive.test:443/")
            .within(Duration::from_millis(300))
            .call(bound())
            .expect_err("no answer in time");
        // The tunnel the proxy never answered: said of the proxy.
        assert_eq!(
            atomos_error::said(&late),
            format!(
                "no connection to proxy.test:{port} was made within 300 ms, the time the whole \
                 request is given"
            )
        );
        let head = silent.join().expect("the proxy");
        assert!(
            head.starts_with("CONNECT archive.test:443 HTTP/1.1\r\n"),
            "{head}"
        );
    }

    // Requirement: decision 0122 item 7 -- a client presents its
    // certificate to a server that asks for one, and trusts its own roots
    // alone. Oracle: the request the server read.
    #[test]
    fn a_client_presenting_a_certificate_posts_to_a_server_that_asks_for_one() {
        let temporary = directory("presenting");
        let at = temporary.path();
        certificates(at, "localhost");
        let certified = client_certificate(at);
        let root = std::fs::read_to_string(at.join("root.crt")).expect("the root");
        let (port, serving) = asking_once(at);
        let answer = Client::trusting_only_presenting(
            policy(),
            &root,
            &certified,
            atomos_cryptography::tls::revocation::Authority::Project,
            unchecked(),
        )
        .expect("a client")
        .post(&format!("https://localhost:{port}/v1/logs"))
        .send(b"a record", bound())
        .expect("answered");
        assert_eq!(answer.status(), 200);
        assert_eq!(answer.read().expect("its body"), b"ok");
        let heard = serving
            .join()
            .expect("the server's thread")
            .expect("the client admitted");
        assert!(heard.starts_with("POST /v1/logs HTTP/1.1\r\n"), "{heard}");
        assert!(heard.ends_with("\r\n\r\na record"), "{heard}");
        let elsewhere = directory("presenting-elsewhere");
        certificates(elsewhere.path(), "localhost");
        let other = std::fs::read_to_string(elsewhere.path().join("root.crt")).expect("a root");
        let (port, serving) = asking_once(at);
        let refused = Client::trusting_only_presenting(
            policy(),
            &other,
            &certified,
            atomos_cryptography::tls::revocation::Authority::Project,
            unchecked(),
        )
        .expect("a client")
        .post(&format!("https://localhost:{port}/v1/logs"))
        .send(b"a record", bound())
        .expect_err("refused");
        let said = atomos_error::said(&refused);
        assert!(
            said.contains("TLS with localhost: certificate verify failed"),
            "{said}"
        );
        assert!(serving.join().expect("the server's thread").is_err());
        let none = Client::trusting_only_presenting(
            policy(),
            "",
            &certified,
            atomos_cryptography::tls::revocation::Authority::Project,
            unchecked(),
        )
        .map(|_| ())
        .expect_err("no root");
        assert_eq!(none.to_string(), "the roots given hold no certificate");
    }

    /// Requirement: a client of one server that is not atomos's, certified
    /// by the authority the project names (decision 0122), is made by the
    /// roots it is handed alone, and none where they hold no certificate.
    /// Technique: the constructor with a root and with none. Oracle:
    /// whether a client is made, and the refusal's words.
    #[test]
    fn a_client_of_an_outside_authority_is_made_by_the_roots_it_is_handed_alone() {
        let temporary = directory("outside");
        let at = temporary.path();
        certificates(at, "localhost");
        let certified = client_certificate(at);
        let root = std::fs::read_to_string(at.join("root.crt")).expect("the root");
        let none = tls::Exceptions::none();
        assert!(
            Client::trusting_authority_presenting(
                policy(),
                &root,
                &certified,
                &none,
                atomos_cryptography::tls::revocation::Authority::Project,
                unchecked()
            )
            .is_ok()
        );
        let refused = Client::trusting_authority_presenting(
            policy(),
            "",
            &certified,
            &none,
            atomos_cryptography::tls::revocation::Authority::Project,
            unchecked(),
        )
        .map(|_| ())
        .expect_err("no root");
        assert_eq!(refused.to_string(), "the roots given hold no certificate");
    }

    /// Requirement: a build's fetch -- the registry's and the archive's
    /// policy, a plain mirror's too -- refused for what its server offered
    /// is told where the machine that builds declares the exception, never
    /// the project built's file; any other program's is told the project's
    /// file (ruling 2 of 2026-12-28 on D-20261227-2253-12). Technique: a
    /// client of each policy, the machine's store, every name at the
    /// loopback, asking a server that speaks TLS 1.2 alone -- refused at its
    /// version, before its certificate is read. Oracle: the refusal's words.
    #[test]
    fn a_build_s_fetch_is_refused_with_the_place_of_the_machine_that_builds() {
        use atomos_http_agent::policy::{ARCHIVE, FEEDS, Need, PLAIN_MIRROR, REGISTRY};

        let temporary = directory("building");
        let at = temporary.path();
        certificates(at, "registry.test");
        let server = Server::started(at, &["-tls1_2"]);
        for (policy, building) in [
            (REGISTRY, true),
            (ARCHIVE, true),
            (PLAIN_MIRROR, true),
            (FEEDS, false),
        ] {
            assert_eq!(
                policy.need() == Some(Need::Build),
                building,
                "{}",
                policy.asks()
            );
            let network = Network {
                lookup: Addressing::over(&policy, Box::new(Loopback)),
                ..Network::of(&policy, Trust::machine(&policy, unchecked()))
            };
            let why = got(
                &Client::over_network(policy, network, None),
                &format!("https://registry.test:{}/", server.port),
            )
            .expect_err("refused");
            assert_eq!(
                why.contains(
                    "A build fetches as the machine it runs on, which agrees nothing older with \
                     it but by a declared exception named for it there -- the line `server \
                     registry.test tls_1_2` in its /etc/atomos/cryptographic-exceptions"
                ),
                building,
                "{why}"
            );
            assert_eq!(why.contains("the project's file"), !building, "{why}");
        }
    }

    #[test]
    fn a_server_asking_for_a_certificate_refuses_a_client_presenting_none() {
        let temporary = directory("unpresented");
        let at = temporary.path();
        certificates(at, "localhost");
        let root = std::fs::read_to_string(at.join("root.crt")).expect("the root");
        let (port, serving) = asking_once(at);
        let refused = Client::trusting_only(
            policy(),
            &root,
            atomos_cryptography::tls::revocation::Authority::Project,
            unchecked(),
        )
        .expect("a client")
        .post(&format!("https://localhost:{port}/v1/logs"))
        .send(b"a record", bound());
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

    /// A server that answers one connection with `answer` and closes it.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn answering_once(answer: Vec<u8>) -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        std::thread::spawn(move || {
            let (client, _) = listener.accept().expect("a connection");
            let mut client =
                std::io::BufReader::new(Uninterrupted::new(client, Timeout::Answer.duration()));
            let _ = head_of(&mut client);
            let _ = std::io::Write::write_all(client.get_mut(), &answer);
        });
        port
    }

    /// What the client said of `answer`: its failure's words.
    fn refused(answer: Vec<u8>) -> (String, String) {
        let port = answering_once(answer);
        let failed = Client::new(policy(), unchecked())
            .get(&format!("http://127.0.0.1:{port}/"))
            .call(bound())
            .expect_err("refused");
        assert!(matches!(failed, Failure::Malformed { .. }), "{failed:?}");
        (format!("127.0.0.1:{port}"), atomos_error::said(&failed))
    }

    /// An interface of a device that has written `bytes`, as many at a
    /// time as asked, and then nothing.
    struct Replying(Vec<u8>, usize);

    impl atomos_http_agent::Link for Replying {
        fn send(&mut self, _: &[u8], _: Option<Instant>) -> std::io::Result<()> {
            Ok(())
        }

        fn receive(&mut self, buffer: &mut [u8], _: Option<Instant>) -> std::io::Result<usize> {
            let left = self.0.get(self.1..).unwrap_or_default();
            if left.is_empty() {
                return Err(std::io::ErrorKind::TimedOut.into());
            }
            let came = left.len().min(buffer.len());
            buffer[..came].copy_from_slice(&left[..came]);
            self.1 += came;
            Ok(came)
        }

        fn reset(&mut self, _: Option<Instant>) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// What a client over a link said of `answer`: its failure's words.
    fn refused_over_a_link(answer: Vec<u8>) -> (String, String) {
        let links = atomos_http_agent::Links::new(vec![Box::new(Replying(answer, 0))], None);
        let failed = atomos_http_agent::Client::over(policy::LINKED_SCANNER, links)
            .get("http://localhost/eSCL/ScannerStatus")
            .call(bound())
            .expect_err("refused");
        assert!(matches!(failed, Failure::Malformed { .. }), "{failed:?}");
        ("localhost:80".to_owned(), atomos_error::said(&failed))
    }

    // Requirement: the brief httpsclient's breakers -- an answer framed
    // both by a length and by chunks is refused whole, over the network and
    // over a link alike, and one framed by either alone is read (RFC 9112
    // section 6.3, rule 3; API-1116). Technique: breaker and its pair.
    // Oracle: the failure's kind and words, the body read.
    #[test]
    fn an_answer_framed_twice_is_refused_and_one_framed_once_read() {
        let twice = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n";
        for refused in [refused, refused_over_a_link] {
            let (at, said) = refused(twice.to_vec());
            assert_eq!(
                said,
                format!(
                    "the answer of {at} is no HTTP/1.1: the answer's content is not framed as one \
                     reading allows: the message names both Transfer-Encoding and Content-Length \
                     (RFC 9112 section 6.3)"
                )
            );
        }
        for once in [
            &b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"[..],
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n",
        ] {
            let port = answering_once(once.to_vec());
            let body = got(
                &Client::new(policy(), unchecked()),
                &format!("http://127.0.0.1:{port}/"),
            );
            assert_eq!(body.as_deref(), Ok("ok"), "{once:?}");
        }
    }

    // Requirement: decision 0305 -- over a link that never closes, an
    // answer's end is found by its framing alone: two answers the device
    // sends back to back are two requests' answers, each whole, the second
    // never read into the first. Technique: answers of each framing, then
    // strays before the second. Oracle: the bodies read in turn.
    #[test]
    fn over_a_link_each_answer_ends_where_its_framing_says() {
        let answers = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\none\r\n0\r\n\r\n\0\0HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ntwo";
        let links =
            atomos_http_agent::Links::new(vec![Box::new(Replying(answers.to_vec(), 0))], None);
        let client = atomos_http_agent::Client::over(policy::LINKED_SCANNER, links);
        for expected in ["one", "two"] {
            let answer = client
                .get("http://localhost/eSCL/ScannerStatus")
                .call(bound())
                .expect("answered");
            assert_eq!(answer.read().as_deref().ok(), Some(expected.as_bytes()));
        }
    }

    /// The breakers of archreview-r80 R80-2: an answer with a field's name
    /// of 65,536 bytes, and one of more fields than the limit -- each
    /// refused with its reason over the network and over a link alike, the
    /// reading process ending as it should.
    fn r80_2_cases() {
        for refused in [refused, refused_over_a_link] {
            r80_2_refused_by(refused);
        }
    }

    /// The breakers of R80-2, each answer refused as `refused` says.
    fn r80_2_refused_by(refused: fn(Vec<u8>) -> (String, String)) {
        // Why, after the server's host and port, which each refusal names.
        let why = |(at, said): (String, String)| {
            let head = format!("the answer of {at} is no HTTP/1.1: ");
            assert!(said.starts_with(&head), "{said}");
            said.strip_prefix(&head).unwrap_or_default().to_owned()
        };
        let name = format!("HTTP/1.1 200 OK\r\n{}: x\r\n\r\n", "N".repeat(65_536));
        assert_eq!(
            why(refused(name.into_bytes())),
            "the answer's head does not read: line 2 is longer than 8192 bytes"
        );
        let fields = format!("HTTP/1.1 200 OK\r\n{}\r\n", "A: 1\r\n".repeat(101));
        assert_eq!(
            why(refused(fields.into_bytes())),
            "the answer's head does not read: the head holds more than 100 fields"
        );
    }

    // Requirement: archreview-r80 R80-2 (ureq-proto's remote abort, fixed
    // upstream in ureq-proto 0.7.0 by PR #44, no advisory) -- a response
    // past the reader's limits is refused, and no program on the client
    // aborts. Technique: breaker, run in a child process of this test's
    // own, so that an abort is seen as the failure it is. Oracle: the
    // child's exit status and its harness's word.
    #[test]
    fn a_response_past_the_reader_s_limits_is_refused_and_the_reading_process_lives() {
        const CHILD: &str = "ATOMOS_HTTPS_R80_2_CHILD";
        if std::env::var_os(CHILD).is_some() {
            r80_2_cases();
            return;
        }
        let ran = atomos_testkit::run::command(std::env::current_exe().expect("this test"))
            .args([
                "--exact",
                "tests::a_response_past_the_reader_s_limits_is_refused_and_the_reading_process_lives",
                "--test-threads=1",
            ])
            .env(CHILD, "1")
            .output()
            .expect("the child runs");
        let said = String::from_utf8_lossy(&ran.stdout);
        assert_eq!(
            ran.status.code(),
            Some(0),
            "{said}{}",
            String::from_utf8_lossy(&ran.stderr)
        );
        assert!(said.contains("1 passed"), "{said}");
    }

    // Requirement: §6 -- no failure says what a request carried; the
    // address's key and a header's secret are said nowhere. Oracle: the
    // words of a failure of each kind the client makes.
    #[test]
    fn a_body_the_server_breaks_is_said_without_what_the_request_carried() {
        let port =
            answering_once(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n".to_vec());
        let answer = Client::new(policy(), unchecked())
            .get(&format!("http://127.0.0.1:{port}/?key=s3cr3t"))
            .header("Authorization", "Bearer s3cr3t")
            .call(bound())
            .expect("a head");
        let broken = answer.read().expect_err("its chunks do not read");
        assert!(
            matches!(broken, Unread::Broken(Failure::Malformed { .. })),
            "{broken:?}"
        );
        let said = atomos_error::said(&broken);
        assert!(!said.contains("s3cr3t"), "{said}");
        assert!(
            said.contains("the answer's content does not read"),
            "{said}"
        );
    }

    #[test]
    fn a_wait_given_up_for_silence_is_found_however_deep_it_is_carried() {
        let stood = atomos_http_agent::StoodStill {
            after: Duration::from_secs(3),
        };
        let io = std::io::Error::new(std::io::ErrorKind::TimedOut, stood);
        let failure = Failure::Connection {
            at: "registry.test:443".to_owned(),
            cause: io,
        };
        assert_eq!(
            atomos_http_agent::stood_still(&failure),
            Some(Duration::from_secs(3))
        );
        let unread = Unread::Broken(failure);
        let wrapped = std::io::Error::other(unread);
        assert_eq!(
            atomos_http_agent::stood_still(&wrapped),
            Some(Duration::from_secs(3))
        );
        assert_eq!(atomos_http_agent::stood_still(&Failure::Unbounded), None);
    }

    // Requirement: Client::through -- a peer alive but silent is given up
    // after the silence allowed, before the request's own time. Oracle:
    // `stood_still` on the failure, and the time it took.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_peer_silent_past_the_silence_allowed_is_said_as_standing_still() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let silent = std::thread::spawn(move || {
            let (client, _) = listener.accept().expect("a connection");
            let mut client =
                std::io::BufReader::new(Uninterrupted::new(client, Timeout::Answer.duration()));
            let _ = head_of(&mut client);
            std::io::Write::write_all(
                client.get_mut(),
                b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nso",
            )
            .expect("a beginning");
            let _ = client.read(&mut [0_u8]);
        });
        let still = Duration::from_millis(200);
        let client = Client::through(policy(), Proxies::default(), (2, still), unchecked());
        let started = Instant::now();
        let answer = client
            .get(&format!("http://127.0.0.1:{port}/"))
            .call(bound())
            .expect("a head");
        let unread = answer.read().expect_err("never whole");
        assert_eq!(
            atomos_http_agent::stood_still(&unread),
            Some(still),
            "{unread:?}"
        );
        assert_eq!(
            atomos_error::said(&unread),
            format!("nothing of the answer of 127.0.0.1:{port} came for 200 ms: 2 bytes of 9 came")
        );
        assert!(started.elapsed() < Timeout::Answer.duration() / 2);
        drop(client);
        silent.join().expect("the server");
    }
}
