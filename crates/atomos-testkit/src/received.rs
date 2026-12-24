// SPDX-License-Identifier: Apache-2.0

//! A receiver of OpenTelemetry's logs and metrics, a test's: what a
//! machine's shippers send to (roadmap M7.5, M7.2), stood up by the harness
//! on the host, where a guest on QEMU's user network reaches it by the
//! receiver's name, which the test image names at the host, or by a test of
//! the shippers themselves on the loopback.
//!
//! It speaks OTLP/HTTP as far as a shipper needs: TLS with a certificate
//! the test gives it, a certificate asked of every client and checked
//! against the roots the test gives it -- a client that shows none, or one
//! no such root issued, completes no handshake, and is counted
//! ([`Received::refused`]), the count waited for as the receiver's thread
//! makes it ([`Received::refused_within`]) -- and one `POST` per
//! connection, its body kept whole and answered with the next status the
//! test set ([`Received::answering`]), 200 once none is left -- kept by the
//! path it was posted to, `/v1/logs` or `/v1/metrics`
//! ([`Received::bodies`]). It reads no body: the test reads what it kept
//! with the shipper's own reader.
//!
//! It can go away and come back on the same port ([`Received::away`],
//! [`Received::back`]): away, nothing listens there, and a connection is
//! refused as a receiver that is down refuses it. It can be told other
//! roots to ask its clients' certificates of, on the port it listens on
//! ([`Received::asking`]), as its operator changes the authority it admits
//! clients by. It stops when it is dropped.

use std::collections::VecDeque;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use atomos_cryptography::tls::{Server, Uninterrupted};

use crate::timeout::Timeout;

/// The most bytes of a request's head read.
const HEAD: usize = 64 << 10;

/// The most bytes of a request's body kept: what one request of the
/// shipper's carries at most, and some.
const BODY: usize = 16 << 20;

/// What the receiver heard and is to answer, shared with its thread, and
/// the signals its thread gives each time it counts a connection refused
/// or keeps a request it answered.
#[derive(Debug, Default)]
struct Shared {
    /// What was heard, and the statuses to answer.
    heard: Mutex<Heard>,
    /// Told each time the thread counts a connection refused.
    refusal: Condvar,
    /// Told each time the thread keeps a request it answered.
    kept: Condvar,
}

impl Shared {
    /// What was heard, locked.
    fn heard(&self) -> MutexGuard<'_, Heard> {
        self.heard.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// One more connection that completed no handshake, counted and told
    /// to whoever waits for it.
    fn refused(&self) {
        self.heard().refused += 1;
        self.refusal.notify_all();
    }

    /// A request posted to `path` and answered `status`, kept with its
    /// `body` and told to whoever waits for one.
    fn kept(&self, path: String, status: u16, body: Vec<u8>) {
        self.heard().bodies.push((path, status, body));
        self.kept.notify_all();
    }
}

/// What the receiver heard and is to answer.
#[derive(Debug, Default)]
struct Heard {
    /// The requests it answered, in order: the path each was posted to,
    /// the status it was answered, and its body.
    bodies: Vec<(String, u16, Vec<u8>)>,
    /// The statuses the next requests are answered, in order.
    answers: VecDeque<u16>,
    /// Connections that completed no handshake.
    refused: usize,
}

impl Heard {
    /// The bodies of the requests posted to `path` that it answered, in
    /// order, each with the status it was answered.
    fn posted_to(&self, path: &str) -> Vec<(u16, Vec<u8>)> {
        self.bodies
            .iter()
            .filter(|(posted, _, _)| posted == path)
            .map(|(_, status, body)| (*status, body.clone()))
            .collect()
    }
}

/// A receiver being served, until this is dropped.
#[derive(Debug)]
pub struct Received {
    address: SocketAddr,
    /// The TLS it answers with: the one the next connection is handed.
    server: Arc<Mutex<Arc<Server>>>,
    shared: Arc<Shared>,
    serving: Option<(Arc<AtomicBool>, JoinHandle<()>)>,
}

impl Received {
    /// A receiver on a port of the loopback, showing `certificate` -- PEM,
    /// its own first, then the chain above it -- with `key`, and asking
    /// every client for a certificate one of `client_roots` issued.
    ///
    /// # Panics
    ///
    /// Where the certificate, the key or the roots are none OpenSSL
    /// takes, or no port on the loopback can be had.
    #[must_use]
    pub fn start(certificate: &[u8], key: &[u8], client_roots: &[u8]) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port on the loopback");
        let address = listener.local_addr().expect("the port it was given");
        let mut received = Self {
            address,
            server: Arc::new(Mutex::new(Arc::new(server(certificate, key, client_roots)))),
            shared: Arc::default(),
            serving: None,
        };
        received.listen(listener);
        received
    }

    /// From the next connection on, showing `certificate` with `key` and
    /// asking every client for a certificate one of `client_roots` issued
    /// -- on the port it has, where it is, and once it is back where it is
    /// away. What it heard before it keeps.
    ///
    /// # Panics
    ///
    /// As [`Received::start`].
    pub fn asking(&self, certificate: &[u8], key: &[u8], client_roots: &[u8]) {
        let asking = Arc::new(server(certificate, key, client_roots));
        *self.server.lock().unwrap_or_else(PoisonError::into_inner) = asking;
    }

    /// `listener` served on a thread of its own, until [`Received::away`].
    fn listen(&mut self, listener: TcpListener) {
        let stop = Arc::new(AtomicBool::new(false));
        let thread = std::thread::spawn({
            let stop = Arc::clone(&stop);
            let server = Arc::clone(&self.server);
            let shared = Arc::clone(&self.shared);
            move || {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "a refused accept's backoff: while no descriptor is free (EMFILE) the listener stays readable, and nothing says when one is free"
                )]
                serving(
                    listener
                        .incoming()
                        .take_while(|_| !stop.load(Ordering::SeqCst)),
                    (&server, &shared),
                    std::thread::sleep,
                );
            }
        });
        self.serving = Some((stop, thread));
    }

    /// Gone: nothing listens on its port until [`Received::back`].
    pub fn away(&mut self) {
        if let Some((stop, thread)) = self.serving.take() {
            stop.store(true, Ordering::SeqCst);
            // The listener is waiting for a connection; this is the one it
            // gets, and it is not answered.
            let _ = TcpStream::connect(self.address);
            let _ = thread.join();
        }
    }

    /// Back on the port it had.
    ///
    /// # Panics
    ///
    /// Where the port was taken meanwhile.
    pub fn back(&mut self) {
        if self.serving.is_none() {
            let listener = TcpListener::bind(self.address).expect("the port it had");
            self.listen(listener);
        }
    }

    /// The next requests answered with `statuses`, in order, after any set
    /// before; 200 once they are used up.
    pub fn answering(&self, statuses: &[u16]) {
        self.shared.heard().answers.extend(statuses);
    }

    /// The bodies of the requests posted to `path` -- `/v1/logs`,
    /// `/v1/metrics` -- that it answered, in order, each with the status it
    /// was answered.
    #[must_use]
    pub fn bodies(&self, path: &str) -> Vec<(u16, Vec<u8>)> {
        self.shared.heard().posted_to(path)
    }

    /// The bodies of the requests posted to `path` that it answered, as
    /// [`Received::bodies`] gives them, once `enough` holds of them -- each
    /// waited for as the receiver's thread keeps it -- or once `patience`
    /// is over without: what it kept then, of which `enough` does not hold.
    #[must_use]
    pub fn bodies_within(
        &self,
        path: &str,
        patience: Duration,
        enough: impl Fn(&[(u16, Vec<u8>)]) -> bool,
    ) -> Vec<(u16, Vec<u8>)> {
        self.shared
            .kept
            .wait_timeout_while(self.shared.heard(), patience, |heard| {
                !enough(&heard.posted_to(path))
            })
            .unwrap_or_else(PoisonError::into_inner)
            .0
            .posted_to(path)
    }

    /// How many connections completed no handshake so far: a client
    /// without a certificate the roots issued among them.
    ///
    /// A client learns of its refusal from the receiver's alert, which the
    /// receiver's thread sends before it counts the connection: what a
    /// client was refused is read with [`Received::refused_within`].
    #[must_use]
    pub fn refused(&self) -> usize {
        self.shared.heard().refused
    }

    /// How many connections completed no handshake, once at least `least`
    /// have -- each waited for as the receiver's thread counts it -- or once
    /// `patience` is over without: the count then, fewer than `least`.
    #[must_use]
    pub fn refused_within(&self, least: usize, patience: Duration) -> usize {
        self.shared
            .refusal
            .wait_timeout_while(self.shared.heard(), patience, |heard| heard.refused < least)
            .unwrap_or_else(PoisonError::into_inner)
            .0
            .refused
    }

    /// Where it is on the host.
    #[must_use]
    pub fn address(&self) -> SocketAddr {
        self.address
    }
}

impl Drop for Received {
    fn drop(&mut self) {
        self.away();
    }
}

/// The TLS of a receiver showing `certificate` with `key`, asking every
/// client for a certificate one of `client_roots` issued.
///
/// # Panics
///
/// Where the certificate, the key or the roots are none OpenSSL takes.
fn server(certificate: &[u8], key: &[u8], client_roots: &[u8]) -> Server {
    Server::presenting_and_asking(certificate, key, client_roots)
        .expect("a server of the certificate, its key and the clients' roots")
}

/// Each of `connections` answered with the TLS `server` holds as it is
/// accepted, what it heard kept in `shared`; one that could not be accepted
/// waited for by `pause`. A test's receiver says nothing of it.
fn serving(
    connections: impl IntoIterator<Item = Result<TcpStream, std::io::Error>>,
    (server, shared): (&Mutex<Arc<Server>>, &Shared),
    pause: impl FnMut(Duration),
) {
    atomos_journal::accepting::serve(
        connections,
        "the test's receiver",
        |connection| {
            let current = Arc::clone(&server.lock().unwrap_or_else(PoisonError::into_inner));
            answered(&current, shared, connection);
        },
        pause,
        |_, _| {},
    );
}

/// One connection's request answered: its handshake, then [`answer`]. A
/// connection that completes no handshake is counted refused.
fn answered(server: &Server, shared: &Shared, connection: TcpStream) {
    let Ok(mut stream) = server.accept(Uninterrupted::new(connection, Timeout::Answer.duration()))
    else {
        shared.refused();
        return;
    };
    answer(&mut stream, shared);
    stream.close();
}

/// The request `stream` carries -- its head and its body read -- answered
/// with the next status, and its body kept where the answer was written. A
/// request that ends early, or one whose answer cannot be written, is the
/// shipper's to send again, and nothing of it is kept.
fn answer(stream: &mut (impl std::io::Read + std::io::Write), shared: &Shared) {
    let Some((path, body)) = request(stream) else {
        return;
    };
    let status = shared.heard().answers.pop_front().unwrap_or(200);
    let written = write!(
        stream,
        "HTTP/1.1 {status} {}\r\nContent-Type: application/x-protobuf\r\n\
         Content-Length: 0\r\nConnection: close\r\n\r\n",
        if status == 200 { "OK" } else { "Not OK" }
    )
    .and_then(|()| stream.flush());
    if written.is_ok() {
        shared.kept(path, status, body);
    }
}

/// A request's path, from its request line, and its body, read after its
/// head: none where the connection ends first, or the head or the body is
/// larger than is read.
fn request(stream: &mut impl std::io::Read) -> Option<(String, Vec<u8>)> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= HEAD || stream.read(&mut byte).ok()? == 0 {
            return None;
        }
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head);
    // The request line: a method, the path, the version.
    let path = head.split(' ').nth(1).unwrap_or_default().to_owned();
    let length = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())?
        })
        .unwrap_or(0);
    if length > BODY {
        return None;
    }
    let mut body = vec![0u8; length];
    stream.read_exact(&mut body).ok()?;
    Some((path, body))
}

#[cfg(test)]
mod tests {
    use std::io::{ErrorKind, Read, Write};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use super::{Received, Shared, answer, request, server, serving};
    use crate::timeout::Timeout;

    /// One connection's bytes: what the client sent, and what it was
    /// answered -- where the answer can be written at all.
    struct Exchange<'a> {
        sent: &'a [u8],
        answered: Vec<u8>,
        writable: bool,
    }

    impl Read for Exchange<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            self.sent.read(buffer)
        }
    }

    impl Write for Exchange<'_> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.writable {
                self.answered.extend_from_slice(bytes);
                Ok(bytes.len())
            } else {
                Err(std::io::Error::from(ErrorKind::BrokenPipe))
            }
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// The test world's certificate for the loopback with its key, and
    /// its authority: what a test that has no project of its own has.
    fn world() -> (String, String, String) {
        let world =
            atomos_engine::world::signed(std::time::SystemTime::now(), &["127.0.0.1".to_owned()])
                .expect("the world");
        let roots = atomos_engine::world::authority().expect("its authority");
        let at = world
            .clock
            .find("-----BEGIN PRIVATE KEY-----")
            .expect("its key");
        let (certificate, key) = world.clock.split_at(at);
        (certificate.to_owned(), key.to_owned(), roots)
    }

    #[test]
    fn a_request_is_answered_with_the_next_status_and_its_body_kept_where_the_answer_went() {
        let shared = Shared::default();
        shared.heard().answers.push_back(503);
        let sent = b"POST /v1/logs HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc";
        let mut exchange = Exchange {
            sent,
            answered: Vec::new(),
            writable: true,
        };
        answer(&mut exchange, &shared);
        assert!(
            exchange.answered.starts_with(b"HTTP/1.1 503 Not OK\r\n"),
            "{}",
            String::from_utf8_lossy(&exchange.answered)
        );
        let mut exchange = Exchange {
            sent,
            answered: Vec::new(),
            writable: true,
        };
        answer(&mut exchange, &shared);
        assert!(exchange.answered.starts_with(b"HTTP/1.1 200 OK\r\n"));
        // One that ends before its body, and one whose answer cannot be
        // written: answered never, or never heard to be -- nothing kept.
        for (sent, writable) in [(&b"POST / HTTP/1.1\r\n"[..], true), (&sent[..], false)] {
            let mut exchange = Exchange {
                sent,
                answered: Vec::new(),
                writable,
            };
            answer(&mut exchange, &shared);
            assert_eq!(exchange.answered, Vec::<u8>::new());
        }
        let heard = shared.heard.into_inner().expect("heard");
        assert_eq!(
            heard.bodies,
            [
                ("/v1/logs".to_owned(), 503, b"abc".to_vec()),
                ("/v1/logs".to_owned(), 200, b"abc".to_vec())
            ]
        );
    }

    #[test]
    fn a_connection_that_could_not_be_accepted_is_waited_out_and_never_answered() {
        let (certificate, key, roots) = world();
        let current = Mutex::new(Arc::new(server(
            certificate.as_bytes(),
            key.as_bytes(),
            roots.as_bytes(),
        )));
        let shared = Shared::default();
        let mut paused = Vec::new();
        serving(
            [Err(std::io::Error::other("no file descriptor left"))],
            (&current, &shared),
            |waited| paused.push(waited),
        );
        assert_eq!(paused.len(), 1);
        let heard = shared.heard.into_inner().expect("heard");
        assert_eq!((heard.bodies.len(), heard.refused), (0, 0));
    }

    #[test]
    fn a_request_s_body_is_read_after_its_head_by_its_length() {
        let mut sent: &[u8] = b"POST /v1/logs HTTP/1.1\r\nContent-Length: 3\r\n\r\nabcdef";
        assert_eq!(
            request(&mut sent),
            Some(("/v1/logs".to_owned(), b"abc".to_vec()))
        );
        let mut sent: &[u8] = b"POST /v1/metrics HTTP/1.1\r\n\r\n";
        assert_eq!(
            request(&mut sent),
            Some(("/v1/metrics".to_owned(), Vec::new()))
        );
    }

    #[test]
    fn a_request_that_ends_early_or_is_too_large_is_none() {
        let mut sent: &[u8] = b"POST /v1/logs HTTP/1.1\r\n";
        assert_eq!(request(&mut sent), None);
        let mut sent: &[u8] = b"POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nab";
        assert_eq!(request(&mut sent), None);
        let large = format!(
            "POST / HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
            super::BODY + 1
        );
        assert_eq!(request(&mut large.as_bytes()), None);
        let endless = vec![b'a'; super::HEAD + 1];
        assert_eq!(request(&mut endless.as_slice()), None);
    }

    #[test]
    fn a_wait_for_more_refusals_than_came_ends_with_its_patience_at_the_count() {
        // A patience of none: the count as it is, whatever is waited for.
        let (certificate, key, roots) = world();
        let received = Received::start(certificate.as_bytes(), key.as_bytes(), roots.as_bytes());
        assert_eq!(received.refused_within(1, Duration::ZERO), 0);
        drop(std::net::TcpStream::connect(received.address()).expect("it listens"));
        assert_eq!(
            received.refused_within(1, Timeout::Answer.duration()),
            1,
            "a client that shows nothing"
        );
        assert_eq!(received.refused_within(2, Duration::ZERO), 1);
        assert_eq!(received.refused(), 1);
    }

    /// The system call a thread waiting on a condition variable is in:
    /// `futex`, numbered as x86-64 numbers it.
    const FUTEX: &str = "202";

    #[test]
    fn a_refusal_counted_while_one_waits_for_it_ends_the_wait() {
        let (certificate, key, roots) = world();
        let received = Received::start(certificate.as_bytes(), key.as_bytes(), roots.as_bytes());
        let answer = told_while_waiting(
            || received.refused_within(1, Timeout::Start.duration()),
            || received.shared.refused(),
        );
        assert_eq!(answer, 1);
    }

    #[test]
    fn a_wait_for_bodies_that_never_come_ends_with_its_patience_at_what_was_kept() {
        // A patience of none: what was kept as it is, whatever is waited
        // for -- the bodies posted to the path asked for alone.
        let (certificate, key, roots) = world();
        let received = Received::start(certificate.as_bytes(), key.as_bytes(), roots.as_bytes());
        let any = |bodies: &[(u16, Vec<u8>)]| !bodies.is_empty();
        assert_eq!(
            received.bodies_within("/v1/metrics", Duration::ZERO, any),
            Vec::<(u16, Vec<u8>)>::new()
        );
        received
            .shared
            .kept("/v1/logs".to_owned(), 503, b"abc".to_vec());
        assert_eq!(
            received.bodies_within("/v1/metrics", Duration::ZERO, any),
            Vec::<(u16, Vec<u8>)>::new()
        );
        assert_eq!(
            received.bodies_within("/v1/logs", Duration::ZERO, |bodies| bodies.len() == 2),
            [(503, b"abc".to_vec())]
        );
        assert_eq!(
            received.bodies_within("/v1/logs", Timeout::Answer.duration(), any),
            [(503, b"abc".to_vec())]
        );
    }

    #[test]
    fn a_body_kept_while_one_waits_for_it_ends_the_wait() {
        let (certificate, key, roots) = world();
        let received = Received::start(certificate.as_bytes(), key.as_bytes(), roots.as_bytes());
        let answer = told_while_waiting(
            || {
                received.bodies_within("/v1/metrics", Timeout::Start.duration(), |bodies| {
                    !bodies.is_empty()
                })
            },
            || {
                received
                    .shared
                    .kept("/v1/metrics".to_owned(), 200, b"abc".to_vec());
            },
        );
        assert_eq!(answer, [(200, b"abc".to_vec())]);
    }

    /// What `wait` answers, called on a thread of its own, where `tell` is
    /// done once the thread waits: the waiter's patience is longer than
    /// this waits for its answer, so that only the signal `tell` gives ends
    /// the wait in time. `tell` is done once the kernel lists the waiter in
    /// the wait itself: a futex wait with a deadline, which only the
    /// condition variable's timed wait makes -- a lock it might block on
    /// first is waited for without one.
    fn told_while_waiting<T: Send>(wait: impl FnOnce() -> T + Send, tell: impl FnOnce()) -> T {
        std::thread::scope(|scope| {
            let (task_told, task) = std::sync::mpsc::channel();
            let (answer_told, answer) = std::sync::mpsc::channel();
            scope.spawn(move || {
                let task = std::fs::read_link("/proc/thread-self").expect("its own entry");
                task_told.send(task).expect("the test listens");
                answer_told.send(wait()).expect("the test listens");
            });
            let task = task
                .recv_timeout(Timeout::Answer.duration())
                .expect("the waiter's entry");
            let syscall = std::path::Path::new("/proc").join(task).join("syscall");
            let waits = || {
                let said = std::fs::read_to_string(&syscall).expect("its system call");
                let fields: Vec<&str> = said.split_whitespace().collect();
                // futex(2), numbered as x86-64 numbers it (the one
                // architecture atomos builds for, §5); its fourth argument
                // the deadline's address.
                fields.first() == Some(&FUTEX) && fields.get(4).is_some_and(|at| *at != "0x0")
            };
            let deadline = std::time::Instant::now() + Timeout::Answer.duration();
            while !waits() {
                assert!(
                    std::time::Instant::now() < deadline,
                    "the waiter never waited"
                );
                std::thread::yield_now();
            }
            tell();
            answer
                .recv_timeout(Timeout::Answer.duration())
                .expect("the waiter's answer")
        })
    }

    #[test]
    fn a_receiver_told_other_roots_keeps_its_port_and_what_it_heard() {
        // The world's certificate for the loopback: what a test that has no
        // project of its own has. A client that shows no certificate is
        // refused alike by both roots; what is asked here is that the port
        // stays the one a machine was built with, that the next connection
        // is answered, and that what was heard before is kept -- that the
        // new roots admit a machine is the acceptance test's to show.
        let (certificate, key, roots) = world();
        let mut received =
            Received::start(certificate.as_bytes(), key.as_bytes(), roots.as_bytes());
        let port = received.address().port();
        // A client that connects and goes, its refusal counted on the
        // receiver's thread after the client is gone: the count waited for.
        let refused = |received: &Received, least: usize| {
            drop(std::net::TcpStream::connect(received.address()).expect("it listens"));
            received.refused_within(least, Timeout::Answer.duration())
        };
        assert_eq!(refused(&received, 1), 1, "a client that shows nothing");
        received.asking(
            certificate.as_bytes(),
            key.as_bytes(),
            certificate.as_bytes(),
        );
        assert_eq!(received.address().port(), port);
        assert_eq!(refused(&received, 2), 2, "and again, by the other roots");
        assert_eq!(received.bodies("/v1/logs"), Vec::<(u16, Vec<u8>)>::new());
        // Back while it serves is no rebinding: the same listener answers
        // on the same port. Away twice is away. (Away and back again is the
        // shipper's tests' to show: a port given up may be another test's
        // before it is bound again.)
        received.back();
        assert_eq!(received.address().port(), port);
        assert_eq!(refused(&received, 3), 3, "still refusing as before");
        received.away();
        received.away();
    }
}
