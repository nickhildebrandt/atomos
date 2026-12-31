// SPDX-License-Identifier: Apache-2.0

//! The one client's time per request, in every case decision 0405's
//! measurement holds it to: a `GET` of 1 KiB over a kept connection, over a
//! fresh connection each, over TLS, a body of 1 MiB in chunks of 16 KiB,
//! and over a device's link. Each server is this test's own, on the
//! loopback or in memory, answering from a buffer made once, so that the
//! client's work is what is measured.
//!
//! The same file measures the client it replaced, on the tree before it:
//! the public API it asks through is the one both have, the link's client
//! aside (`atomos_https::Client::over` there, the driver's here).
//!
//! Its allocations per request are DHAT's, from outside: the binary run
//! under `valgrind --tool=dhat` for one case at two counts of requests
//! (`ATOMOS_MEASURED_CASE`, `ATOMOS_MEASURED_ROUNDS`), the difference of
//! the totals divided by the difference of the counts -- what the harness
//! and the servers' setup allocate falls out of it, the servers' own work
//! per request (none but TLS's) stays in.

use std::net::TcpListener;
use std::sync::Arc;
use std::time::{Duration, Instant};

use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_cryptography::tls::{Server, Uninterrupted};
use atomos_http_agent::policy::{self, Policy};
use atomos_http_agent::{Bound, Client as Driven, Link, Links};
use atomos_https::Client;
use atomos_testkit::timeout::Timeout;

/// The answer's body of every case but [`Case::Chunked`].
const BODY: usize = 1 << 10;

/// [`Case::Chunked`]'s body, and the chunks it comes in.
const CHUNKED: usize = 1 << 20;
const CHUNK: usize = 16 << 10;

/// What a case is given in all, a request at a time: a server of the
/// test's own answers.
const GIVEN: Duration = Timeout::Answer.duration();

/// A case of the measurement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Case {
    /// A `GET` of 1 KiB over a kept connection.
    Kept,
    /// The same, each over a fresh connection: the server closes each.
    Fresh,
    /// The same as [`Case::Kept`], over TLS.
    Secured,
    /// A `GET` of 1 MiB in chunks of 16 KiB, over a kept connection.
    Chunked,
    /// A `GET` of 1 KiB over a device's link, in memory.
    Linked,
}

impl Case {
    /// Every case, in the order the table writes them.
    const ALL: [Self; 5] = [
        Self::Kept,
        Self::Fresh,
        Self::Secured,
        Self::Chunked,
        Self::Linked,
    ];

    /// Its name, as `ATOMOS_MEASURED_CASE` names it.
    const fn word(self) -> &'static str {
        match self {
            Self::Kept => "kept",
            Self::Fresh => "fresh",
            Self::Secured => "tls",
            Self::Chunked => "chunked",
            Self::Linked => "link",
        }
    }

    /// How many requests a run makes where nothing else says.
    const fn rounds(self) -> u32 {
        match self {
            Self::Kept | Self::Secured | Self::Linked => 20_000,
            Self::Fresh => 5_000,
            Self::Chunked => 500,
        }
    }

    /// The answer its servers give every request.
    fn answer(self) -> Vec<u8> {
        match self {
            Self::Chunked => {
                let mut answer = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
                for _ in 0..CHUNKED / CHUNK {
                    answer.extend_from_slice(format!("{CHUNK:x}\r\n").as_bytes());
                    answer.extend(std::iter::repeat_n(b'x', CHUNK));
                    answer.extend_from_slice(b"\r\n");
                }
                answer.extend_from_slice(b"0\r\n\r\n");
                answer
            }
            Self::Fresh => length_framed("Connection: close\r\n"),
            Self::Kept | Self::Secured | Self::Linked => length_framed(""),
        }
    }
}

/// An answer of [`BODY`] bytes framed by its length, `more` among its
/// fields.
fn length_framed(more: &str) -> Vec<u8> {
    let mut answer = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {BODY}\r\nContent-Type: application/octet-stream\r\n{more}\r\n"
    )
    .into_bytes();
    answer.extend(std::iter::repeat_n(b'x', BODY));
    answer
}

/// Every request read off `stream` answered with `answer`, until the
/// client goes -- or, where `closing`, after the first.
fn answering(stream: &mut (impl std::io::Read + std::io::Write), answer: &[u8], closing: bool) {
    let mut held = Vec::with_capacity(4096);
    let mut buffer = [0_u8; 4096];
    loop {
        while let Some(end) = held.windows(4).position(|window| window == b"\r\n\r\n") {
            held.drain(..end + 4);
            if stream.write_all(answer).is_err() || closing {
                return;
            }
        }
        match stream.read(&mut buffer) {
            Ok(0) | Err(_) => return,
            Ok(read) => held.extend_from_slice(&buffer[..read]),
        }
    }
}

/// A server on the loopback answering every connection as `case` says:
/// its port.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn serving(case: Case, tls: Option<Arc<Server>>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let port = listener.local_addr().expect("its address").port();
    let answer: Arc<[u8]> = case.answer().into();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else {
                return;
            };
            stream.set_nodelay(true).expect("no delay");
            let answer = Arc::clone(&answer);
            let tls = tls.clone();
            std::thread::spawn(move || {
                let mut socket = Uninterrupted::new(stream, GIVEN);
                match tls {
                    Some(server) => {
                        if let Ok(mut secured) = server.accept(socket) {
                            answering(&mut secured, &answer, false);
                        }
                    }
                    None => answering(&mut socket, &answer, case == Case::Fresh),
                }
            });
        }
    });
    port
}

/// A device's link in memory: every request it is sent answered at once
/// with the next of the answers it holds.
struct Answering {
    answer: Arc<[u8]>,
    left: usize,
}

impl Link for Answering {
    fn send(&mut self, _: &[u8], _: Option<Instant>) -> std::io::Result<()> {
        self.left = self.answer.len();
        Ok(())
    }

    fn receive(&mut self, buffer: &mut [u8], _: Option<Instant>) -> std::io::Result<usize> {
        if self.left == 0 {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        let from = self.answer.len() - self.left;
        let came = self.left.min(buffer.len());
        buffer[..came].copy_from_slice(&self.answer[from..from + came]);
        self.left -= came;
        Ok(came)
    }

    fn reset(&mut self, _: Option<Instant>) -> std::io::Result<()> {
        self.left = 0;
        Ok(())
    }
}

/// The policy the network's cases ask by: any host, plain HTTP for the
/// loopback.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's servers on the loopback, asked over plain HTTP within the harness's bound (CONTRIBUTING.md §5d rule 38)"
)]
fn plain() -> Policy {
    policy::REGISTRY
        .plain("a test's server on the loopback")
        .within(GIVEN)
}

/// One request of a case: its body's length.
type Asking = Box<dyn FnMut() -> usize>;

/// How `case` asks: a request at a time, each read whole.
fn asking(case: Case) -> Asking {
    let bound = Bound::new(2 << 20, GIVEN);
    match case {
        Case::Linked => {
            let link = Answering {
                answer: case.answer().into(),
                left: 0,
            };
            let client = Driven::over(
                policy::LINKED_SCANNER,
                Links::new(vec![Box::new(link)], None),
            );
            Box::new(move || {
                client
                    .get("http://localhost/eSCL/ScannerStatus")
                    .call(bound)
                    .expect("answered")
                    .read()
                    .expect("its body")
                    .len()
            })
        }
        Case::Secured => {
            let server = Server::self_certified("localhost").expect("a server");
            let client = Client::trusting_only(
                plain(),
                server.certificate(),
                atomos_cryptography::tls::revocation::Authority::Project,
                Checked::Not(Unchecked::TestAuthority),
            )
            .expect("a client");
            let address = format!(
                "https://localhost:{}/blob",
                serving(case, Some(Arc::new(server)))
            );
            Box::new(move || got(&client, &address, bound))
        }
        Case::Kept | Case::Fresh | Case::Chunked => {
            let client = Client::new(plain(), Checked::Not(Unchecked::TestAuthority));
            let address = format!("http://127.0.0.1:{}/blob", serving(case, None));
            Box::new(move || got(&client, &address, bound))
        }
    }
}

/// The body of a `GET` of `address` by `client`: its length.
fn got(client: &Client, address: &str, bound: Bound) -> usize {
    client
        .get(address)
        .call(bound)
        .expect("answered")
        .read()
        .expect("its body")
        .len()
}

/// The time per request of `rounds` requests of `case`, after a warm-up.
fn per_request(case: Case, rounds: u32) -> Duration {
    let mut ask = asking(case);
    let length = if case == Case::Chunked { CHUNKED } else { BODY };
    for _ in 0..rounds.min(100) {
        assert_eq!(ask(), length);
    }
    let began = Instant::now();
    for _ in 0..rounds {
        assert_eq!(ask(), length);
    }
    began.elapsed() / rounds
}

/// Decision 0405's measurement: for each case -- or the one
/// `ATOMOS_MEASURED_CASE` names -- the median of three runs' time per
/// request, each run of its own count of requests or of
/// `ATOMOS_MEASURED_ROUNDS`. Run it in the release profile, alone:
/// `cargo test --release --locked -p atomos-https --test measured --
/// --ignored --nocapture`.
#[test]
#[ignore = "a measurement: run it with --ignored when the one client's driver, its connections or atomos-http's client machine change (decision 0405)"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn the_one_client_s_time_per_request_in_every_case() {
    let named = std::env::var("ATOMOS_MEASURED_CASE").ok();
    let rounds = std::env::var("ATOMOS_MEASURED_ROUNDS")
        .ok()
        .map(|rounds| rounds.parse::<u32>().expect("a count of requests"));
    for case in Case::ALL {
        if named.as_deref().is_some_and(|named| named != case.word()) {
            continue;
        }
        let rounds = rounds.unwrap_or(case.rounds());
        let mut runs: Vec<Duration> = (0..3).map(|_| per_request(case, rounds)).collect();
        runs.sort();
        eprintln!(
            "MEASURED {}: {:.1} us per request, median of {runs:?}, {rounds} requests a run",
            case.word(),
            runs[1].as_secs_f64() * 1e6
        );
    }
}
