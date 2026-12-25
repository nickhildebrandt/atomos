// SPDX-License-Identifier: Apache-2.0

//! A receiver of OpenTelemetry's logs, a test's: what a machine's shipper
//! sends to (roadmap M7.5), stood up by the harness on the host, where a
//! guest on QEMU's user network reaches it by the receiver's name, which
//! the test image names at the host, or by a test of the shipper itself on
//! the loopback.
//!
//! It speaks OTLP/HTTP as far as a shipper needs: TLS with a certificate
//! the test gives it, a certificate asked of every client and checked
//! against the roots the test gives it -- a client that shows none, or one
//! no such root issued, completes no handshake, and is counted
//! ([`Received::refused`]), the count waited for as the receiver's thread
//! makes it ([`Received::refused_within`]) -- and one `POST` per
//! connection, its body kept whole and answered with the next status the
//! test set ([`Received::answering`]), 200 once none is left. It reads no body: the
//! test reads what it kept with the shipper's own reader.
//!
//! It can go away and come back on the same port ([`Received::away`],
//! [`Received::back`]): away, nothing listens there, and a connection is
//! refused as a receiver that is down refuses it. It can be told other
//! roots to ask its clients' certificates of, on the port it listens on
//! ([`Received::asking`]), as its operator changes the authority it admits
//! clients by. It stops when it is dropped.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use atomos_cryptography::tls::Server;

use crate::http::{self, Answer, Asked, Greeting, Origin, Record, Settings};

/// The most bytes of a request's body kept: what one request of the
/// shipper's carries at most, and some.
const BODY: usize = 16 << 20;

/// One `POST` per connection, its body read whole.
const SETTINGS: Settings = Settings {
    largest_body: BODY,
    ..Settings::closing("the test's receiver")
};

/// A receiver being served, until this is dropped.
#[derive(Debug)]
pub struct Received {
    server: http::Server<Receiver>,
}

/// What a receiver answers with: the TLS the next connection is handed,
/// and the statuses the next requests are answered, in order.
#[derive(Debug)]
struct Receiver {
    tls: Mutex<Arc<Server>>,
    answers: Mutex<VecDeque<u16>>,
}

impl Origin for Receiver {
    fn greeting(&self) -> Greeting {
        Greeting::Tls(Arc::clone(
            &self.tls.lock().unwrap_or_else(PoisonError::into_inner),
        ))
    }

    /// The next status set, 200 once none is left; the body is kept as it
    /// came, the test reads it with the shipper's own reader.
    fn answer(&self, _asked: &Asked<'_>) -> Answer {
        let status = self
            .answers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop_front()
            .unwrap_or(200);
        Answer::new(status).with("Content-Type", "application/x-protobuf")
    }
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
        let receiver = Receiver {
            tls: Mutex::new(Arc::new(server(certificate, key, client_roots))),
            answers: Mutex::default(),
        };
        Self {
            server: http::Server::start(receiver, SETTINGS),
        }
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
        *self
            .server
            .origin()
            .tls
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = asking;
    }

    /// Gone: nothing listens on its port until [`Received::back`], and a
    /// connection it held is ended.
    pub fn away(&mut self) {
        self.server.away();
    }

    /// Back on the port it had.
    ///
    /// # Panics
    ///
    /// Where the port was taken meanwhile.
    pub fn back(&mut self) {
        self.server.back();
    }

    /// The next requests answered with `statuses`, in order, after any set
    /// before; 200 once they are used up.
    pub fn answering(&self, statuses: &[u16]) {
        self.server
            .origin()
            .answers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend(statuses);
    }

    /// The bodies of the requests it answered, in order, each with the
    /// status it was answered: once every answer's writing is over, as the
    /// serving threads mark it -- a shipper reads its answer a moment
    /// before its server marks it written ([`http::Server::record_settled`]).
    #[must_use]
    pub fn bodies(&self) -> Vec<(u16, Vec<u8>)> {
        self.server.record_settled(bodies)
    }

    /// How many connections completed no handshake so far: a client
    /// without a certificate the roots issued among them.
    ///
    /// A client learns of its refusal from the receiver's alert, which the
    /// receiver's thread sends before it counts the connection: what a
    /// client was refused is read with [`Received::refused_within`].
    #[must_use]
    pub fn refused(&self) -> usize {
        self.server.record(|record| record.refused)
    }

    /// How many connections completed no handshake, once at least `least`
    /// have -- each waited for as the receiver's thread counts it -- or once
    /// `patience` is over without: the count then, fewer than `least`.
    #[must_use]
    pub fn refused_within(&self, least: usize, patience: Duration) -> usize {
        self.server.record_when(
            |record| record.refused >= least,
            patience,
            |record| record.refused,
        )
    }

    /// Where it is on the host.
    #[must_use]
    pub fn address(&self) -> SocketAddr {
        self.server.address()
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

/// The body of each request `record` holds answered, in order, with the
/// status it was answered: where the answer was written whole. A request that
/// ended early, or one whose answer could not be written, is the shipper's
/// to send again, and nothing of it is kept.
fn bodies(record: &Record) -> Vec<(u16, Vec<u8>)> {
    record
        .exchanges
        .iter()
        .filter(|exchange| exchange.written)
        .map(|exchange| (exchange.status, exchange.body.clone()))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::io::{ErrorKind, Read, Write};
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use super::{Received, Receiver, SETTINGS, bodies, server};
    use crate::http::Serving;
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

    /// A receiver's server, showing the world's certificate, answering
    /// `statuses` first: what a request of a test's own is handed to.
    fn serving(statuses: &[u16]) -> Serving<Receiver> {
        let (certificate, key, roots) = world();
        let receiver = Receiver {
            tls: Mutex::new(Arc::new(server(
                certificate.as_bytes(),
                key.as_bytes(),
                roots.as_bytes(),
            ))),
            answers: Mutex::new(statuses.iter().copied().collect()),
        };
        Serving::new(receiver, SETTINGS)
    }

    /// What `serving` answers `sent` with, where its answer can be
    /// `writable`.
    fn answered(serving: &Serving<Receiver>, sent: &[u8], writable: bool) -> Vec<u8> {
        let mut exchange = Exchange {
            sent,
            answered: Vec::new(),
            writable,
        };
        serving.conversed(&mut exchange);
        exchange.answered
    }

    #[test]
    fn a_request_is_answered_with_the_next_status_and_its_body_kept_where_the_answer_went() {
        let serving = serving(&[503]);
        let sent = b"POST /v1/logs HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc";
        let answer = answered(&serving, sent, true);
        assert!(
            answer.starts_with(b"HTTP/1.1 503 Service Unavailable\r\n"),
            "{}",
            String::from_utf8_lossy(&answer)
        );
        let answer = answered(&serving, sent, true);
        assert!(answer.starts_with(b"HTTP/1.1 200 OK\r\n"));
        // One that ends before its body, and one whose answer cannot be
        // written: answered never, or never heard to be -- nothing kept.
        for (sent, writable) in [(&b"POST / HTTP/1.1\r\n"[..], true), (&sent[..], false)] {
            assert_eq!(answered(&serving, sent, writable), Vec::<u8>::new());
        }
        assert_eq!(
            serving.record(bodies),
            [(503, b"abc".to_vec()), (200, b"abc".to_vec())]
        );
    }

    #[test]
    fn a_connection_that_could_not_be_accepted_is_waited_out_and_never_answered() {
        let serving = serving(&[]);
        let mut paused = Vec::new();
        serving.accepting(
            [Err(std::io::Error::other("no file descriptor left"))],
            &AtomicBool::new(false),
            |waited| paused.push(waited),
        );
        assert_eq!(paused.len(), 1);
        assert_eq!(
            serving.record(|record| (bodies(record).len(), record.refused)),
            (0, 0)
        );
    }

    #[test]
    fn a_request_s_body_is_read_after_its_head_by_its_length() {
        let serving = serving(&[]);
        answered(
            &serving,
            b"POST /v1/logs HTTP/1.1\r\nContent-Length: 3\r\n\r\nabcdef",
            true,
        );
        assert_eq!(serving.record(bodies), [(200, b"abc".to_vec())]);
        answered(&serving, b"POST /v1/logs HTTP/1.1\r\n\r\n", true);
        assert_eq!(serving.record(bodies)[1], (200, Vec::new()));
    }

    #[test]
    fn a_request_that_ends_early_or_is_too_large_is_none() {
        let serving = serving(&[]);
        let large = format!(
            "POST / HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
            super::BODY + 1
        );
        let answer = answered(&serving, large.as_bytes(), true);
        assert!(
            answer.starts_with(b"HTTP/1.1 413 Content Too Large\r\n"),
            "{}",
            String::from_utf8_lossy(&answer)
        );
        let endless = vec![b'a'; atomos_http::Limits::STANDARD.head + 1];
        for sent in [
            &b"POST /v1/logs HTTP/1.1\r\n"[..],
            b"POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nab",
            endless.as_slice(),
        ] {
            answered(&serving, sent, true);
        }
        assert_eq!(serving.record(bodies), Vec::<(u16, Vec<u8>)>::new());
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

    /// Returned once the thread of `task` (its entry under `/proc`) is
    /// listed by the kernel in a futex wait with a deadline, which only a
    /// condition variable's timed wait makes -- a lock it might block on
    /// first is waited for without one.
    ///
    /// # Panics
    ///
    /// Where it never waits within an answer's patience.
    fn waits(task: &std::path::Path) {
        let syscall = std::path::Path::new("/proc").join(task).join("syscall");
        let waiting = || {
            let said = std::fs::read_to_string(&syscall).expect("its system call");
            let fields: Vec<&str> = said.split_whitespace().collect();
            // futex(2), numbered as x86-64 numbers it (the one architecture
            // atomos builds for, §5); its fourth argument the deadline's
            // address.
            fields.first() == Some(&FUTEX) && fields.get(4).is_some_and(|at| *at != "0x0")
        };
        let deadline = std::time::Instant::now() + Timeout::Answer.duration();
        while !waiting() {
            assert!(
                std::time::Instant::now() < deadline,
                "the waiter never waited"
            );
            std::thread::yield_now();
        }
    }

    /// A connection whose answer is flushed -- all of it with its client --
    /// and then held until the test lets it go: the moment before the
    /// server's thread marks it sent.
    struct Held<'a> {
        sent: &'a [u8],
        flushed: std::sync::mpsc::Sender<()>,
        go: std::sync::mpsc::Receiver<()>,
    }

    impl Read for Held<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            self.sent.read(buffer)
        }
    }

    impl Write for Held<'_> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.flushed.send(()).expect("the test listens");
            self.go
                .recv_timeout(Timeout::Start.duration())
                .expect("let go");
            Ok(())
        }
    }

    #[test]
    fn the_bodies_are_read_once_an_answer_its_client_holds_is_marked_sent() {
        // The shipper holds its answer whole the moment it is flushed; the
        // receiver's thread marks it after. A test that reads the bodies
        // in between waits for the mark, and is let go only once it waits.
        let serving = serving(&[]);
        std::thread::scope(|scope| {
            let (flushed_told, flushed) = std::sync::mpsc::channel();
            let (go_told, go) = std::sync::mpsc::channel();
            let serving = &serving;
            scope.spawn(move || {
                serving.conversed(&mut Held {
                    sent: b"POST /v1/logs HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc",
                    flushed: flushed_told,
                    go,
                });
            });
            flushed
                .recv_timeout(Timeout::Answer.duration())
                .expect("the answer flushed");
            let (task_told, task) = std::sync::mpsc::channel();
            let (answer_told, answer) = std::sync::mpsc::channel();
            scope.spawn(move || {
                let task = std::fs::read_link("/proc/thread-self").expect("its own entry");
                task_told.send(task).expect("the test listens");
                answer_told
                    .send(serving.record_settled(bodies))
                    .expect("the test listens");
            });
            let task = task
                .recv_timeout(Timeout::Answer.duration())
                .expect("the reader's entry");
            waits(&task);
            go_told.send(()).expect("the server waits");
            assert_eq!(
                answer.recv_timeout(Timeout::Answer.duration()),
                Ok(vec![(200, b"abc".to_vec())])
            );
        });
    }

    #[test]
    fn a_refusal_counted_while_one_waits_for_it_ends_the_wait() {
        // The waiter's patience is longer than the test waits for its
        // answer: only the signal the count gives ends the wait in time.
        // The refusal is made once the kernel lists the waiter in the wait
        // itself: a futex wait with a deadline, which only the condition
        // variable's timed wait makes -- a lock it might block on first is
        // waited for without one.
        let (certificate, key, roots) = world();
        let received = Received::start(certificate.as_bytes(), key.as_bytes(), roots.as_bytes());
        std::thread::scope(|scope| {
            let (task_told, task) = std::sync::mpsc::channel();
            let (answer_told, answer) = std::sync::mpsc::channel();
            let received = &received;
            scope.spawn(move || {
                let task = std::fs::read_link("/proc/thread-self").expect("its own entry");
                task_told.send(task).expect("the test listens");
                answer_told
                    .send(received.refused_within(1, Timeout::Start.duration()))
                    .expect("the test listens");
            });
            let task = task
                .recv_timeout(Timeout::Answer.duration())
                .expect("the waiter's entry");
            waits(&task);
            // A client that shows nothing, refused on the receiver's thread.
            drop(std::net::TcpStream::connect(received.address()).expect("it listens"));
            assert_eq!(answer.recv_timeout(Timeout::Answer.duration()), Ok(1));
        });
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
        assert_eq!(received.bodies(), Vec::<(u16, Vec<u8>)>::new());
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
