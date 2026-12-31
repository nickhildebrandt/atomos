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
//! test set ([`Received::answering`]), 200 once none is left, with no body
//! -- or with one of a length the test set ([`Received::answering_with`])
//! -- kept by the path it was posted to, `/v1/logs` or `/v1/metrics`
//! ([`Received::bodies`]). A body is decoded by its `Content-Encoding`, as
//! `VictoriaLogs` and `VictoriaMetrics` decode one, through atomos-http's
//! one table and atomos-archive-decoder within the most a body is kept to
//! and RFC 9659's window; one in a coding atomos does not decode, or that
//! does not decode, is answered 415 (RFC 9110 section 15.5.16) and kept as
//! it came. The stores answer such a body 400 in plain text, which the
//! shipper judges a fault of the path and passes over; a 415 it asks
//! again after its wait. The coding each body came in is kept beside it
//! ([`Received::codings`]). It reads no request itself: the test reads
//! what it kept with the shipper's own reader.
//!
//! It can go away and come back on the same port ([`Received::away`],
//! [`Received::back`]): away, nothing listens there, and a connection is
//! refused as a receiver that is down refuses it. It can be told other
//! roots to ask its clients' certificates of, on the port it listens on
//! ([`Received::asking`]), as its operator changes the authority it admits
//! clients by. It stops when it is dropped.

use std::collections::VecDeque;
use std::io::Read as _;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use atomos_cryptography::tls::Server;
use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_http::coding::{self, Accepted, Coding};

use crate::http::{self, Answer, Asked, Greeting, Origin, Record, Settings};
use crate::timeout::Timeout;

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
/// and the statuses the next requests are answered, in order, each with
/// the length of its body.
#[derive(Debug)]
struct Receiver {
    tls: Mutex<Arc<Server>>,
    answers: Mutex<VecDeque<(u16, usize)>>,
}

impl Origin for Receiver {
    fn greeting(&self) -> Greeting {
        Greeting::Tls(Arc::clone(
            &self.tls.lock().unwrap_or_else(PoisonError::into_inner),
        ))
    }

    /// The next status set, with a body of the length set -- each byte an
    /// `x` -- 200 with none once none is left; the body asked with is kept
    /// as it came, the test reads it decoded with the shipper's own reader.
    /// A body that does not decode is answered 415 (RFC 9110 section
    /// 15.5.16), before any status set is used.
    fn answer(&self, asked: &Asked<'_>) -> Answer {
        if decoded(asked.request(), asked.body()).is_none() {
            return Answer::new(415).with("Content-Type", "text/plain");
        }
        let (status, length) = self
            .answers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop_front()
            .unwrap_or((200, 0));
        Answer::new(status)
            .with("Content-Type", "application/x-protobuf")
            .with_body(vec![b'x'; length])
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
    /// connection it held is ended; the port it keeps meanwhile, refusing,
    /// so that no other server is given it ([`http::Server::away`]).
    ///
    /// # Panics
    ///
    /// As [`http::Server::away`].
    pub fn away(&mut self) {
        self.server.away();
    }

    /// Back on the port it had, which it kept.
    ///
    /// # Panics
    ///
    /// As [`http::Server::back`].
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
            .extend(statuses.iter().map(|status| (*status, 0)));
    }

    /// The next request answered with `status` and a body of `length`
    /// bytes, each an `x`, in OTLP's encoding as its type says -- after any
    /// answers set before: an answer as long as a shipper reads, or one
    /// byte longer.
    pub fn answering_with(&self, status: u16, length: usize) {
        self.server
            .origin()
            .answers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push_back((status, length));
    }

    /// The bodies of the requests posted to `path` -- `/v1/logs`,
    /// `/v1/metrics` -- that it answered, in order, each decoded by its
    /// coding with the status it was answered -- one answered 415 as it
    /// came: once every answer's writing is over, as the serving
    /// threads mark it -- a shipper reads its answer a moment before its
    /// server marks it written.
    #[must_use]
    pub fn bodies(&self, path: &str) -> Vec<(u16, Vec<u8>)> {
        self.server
            .record_when(settled, Timeout::Answer, |record| bodies(record, path))
    }

    /// The bodies of the requests posted to `path` that it answered, as
    /// [`Received::bodies`] gives them, once `enough` holds of them and
    /// every answer's writing is over -- each waited for as the receiver's
    /// thread keeps it -- or once `patience` is over without: what it kept
    /// then, of which `enough` does not hold.
    ///
    /// Its bound is a category, never a bare duration (CONTRIBUTING.md
    /// §5d rule 35): this compiles,
    ///
    /// ```
    /// # use std::time::{Duration, Instant};
    /// # use atomos_testkit::received::Received;
    /// # use atomos_testkit::timeout::{Deadline, Timeout};
    /// let _waited = |received: &Received| received.bodies_within("/v1/logs", Timeout::Answer, |_| true);
    /// ```
    ///
    /// and the same with a bare duration in its place does not:
    ///
    /// ```compile_fail
    /// # use std::time::{Duration, Instant};
    /// # use atomos_testkit::received::Received;
    /// # use atomos_testkit::timeout::{Deadline, Timeout};
    /// let _waited = |received: &Received| received.bodies_within("/v1/logs", Duration::ZERO, |_| true);
    /// ```
    #[must_use]
    pub fn bodies_within(
        &self,
        path: &str,
        patience: Timeout,
        enough: impl Fn(&[(u16, Vec<u8>)]) -> bool,
    ) -> Vec<(u16, Vec<u8>)> {
        self.bodies_by(path, patience.duration(), enough)
    }

    /// [`Received::bodies_within`] with a patience of any length: its
    /// tests show a patience of none, which no category is.
    pub(crate) fn bodies_by(
        &self,
        path: &str,
        patience: Duration,
        enough: impl Fn(&[(u16, Vec<u8>)]) -> bool,
    ) -> Vec<(u16, Vec<u8>)> {
        self.server.record_when_by(
            |record| settled(record) && enough(&bodies(record, path)),
            patience,
            |record| bodies(record, path),
        )
    }

    /// The coding each request posted to `path` that it answered came in,
    /// in the order of [`Received::bodies`], as its `Content-Encoding`
    /// names it: [`Coding::Identity`] for none; none for a request in a
    /// coding atomos does not decode.
    #[must_use]
    pub fn codings(&self, path: &str) -> Vec<Option<Coding>> {
        self.server
            .record_when(settled, Timeout::Answer, |record| codings(record, path))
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
    ///
    /// Its bound is a category, never a bare duration (CONTRIBUTING.md
    /// §5d rule 35): this compiles,
    ///
    /// ```
    /// # use std::time::{Duration, Instant};
    /// # use atomos_testkit::received::Received;
    /// # use atomos_testkit::timeout::{Deadline, Timeout};
    /// let _waited = |received: &Received| received.refused_within(1, Timeout::Answer);
    /// ```
    ///
    /// and the same with a bare duration in its place does not:
    ///
    /// ```compile_fail
    /// # use std::time::{Duration, Instant};
    /// # use atomos_testkit::received::Received;
    /// # use atomos_testkit::timeout::{Deadline, Timeout};
    /// let _waited = |received: &Received| received.refused_within(1, Duration::ZERO);
    /// ```
    #[must_use]
    pub fn refused_within(&self, least: usize, patience: Timeout) -> usize {
        self.refused_by(least, patience.duration())
    }

    /// [`Received::refused_within`] with a patience of any length: its
    /// tests show a patience of none, which no category is.
    fn refused_by(&self, least: usize, patience: Duration) -> usize {
        self.server.record_when_by(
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
/// client for a certificate one of `client_roots` issued -- the test's own
/// roots, which no revocation list names: nothing is judged by one.
///
/// # Panics
///
/// Where the certificate, the key or the roots are none OpenSSL takes.
fn server(certificate: &[u8], key: &[u8], client_roots: &[u8]) -> Server {
    Server::presenting_and_asking(
        certificate,
        key,
        client_roots,
        Checked::Not(Unchecked::TestAuthority),
    )
    .expect("a server of the certificate, its key and the clients' roots")
}

/// Whether every answer `record` holds has been written, or failed to be.
fn settled(record: &Record) -> bool {
    record.exchanges.iter().all(|exchange| exchange.settled)
}

/// The body of each request posted to `path` that `record` holds answered,
/// in order, with the status it was answered: where the answer was
/// written. A request that ended early, or one whose answer could not be
/// written, is the shipper's to send again, and nothing of it is kept.
fn bodies(record: &Record, path: &str) -> Vec<(u16, Vec<u8>)> {
    kept(record, path)
        .map(|exchange| {
            let body =
                decoded(&exchange.request, &exchange.body).unwrap_or_else(|| exchange.body.clone());
            (exchange.status, body)
        })
        .collect()
}

/// The coding each request posted to `path` that `record` holds answered
/// came in, in order, as [`Received::codings`] says them.
fn codings(record: &Record, path: &str) -> Vec<Option<Coding>> {
    kept(record, path)
        .map(|exchange| {
            coding::single(exchange.request.fields().all(coding::CONTENT_ENCODING)).ok()
        })
        .collect()
}

/// The requests posted to `path` that `record` holds answered, in order:
/// where the answer was written.
fn kept<'record>(
    record: &'record Record,
    path: &'record str,
) -> impl Iterator<Item = &'record crate::http::Exchange> {
    record
        .exchanges
        .iter()
        .filter(move |exchange| exchange.written && exchange.request.target() == path)
}

/// `body`, the body of `request`, decoded by its `Content-Encoding`
/// through atomos-http's one table and atomos-archive-decoder, as a
/// receiver that takes `zstd` and `gzip` decodes it: to [`BODY`] bytes at
/// most and within RFC 9659's window ([`coding::MEMORY`]). None for a
/// coding atomos does not decode, codings stacked, or a body that does not
/// decode within those bounds: a body the receiver refuses.
fn decoded(request: &atomos_http::Request, body: &[u8]) -> Option<Vec<u8>> {
    let (_, decoding) = Accepted::identity()
        .and(atomos_archive_methods::Zstd::default())
        .and(atomos_archive_methods::Gzip::default())
        .decoding(request.fields().all(coding::CONTENT_ENCODING))
        .ok()?;
    let Some(decoding) = decoding else {
        return Some(body.to_vec());
    };
    let mut decoded = Vec::new();
    decoding(Box::new(body), BODY as u64)
        .read_to_end(&mut decoded)
        .ok()?;
    Some(decoded)
}

#[cfg(test)]
mod tests {
    use std::io::{ErrorKind, Read, Write};
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use atomos_http::coding::{self, Coding};

    use super::{Received, Receiver, SETTINGS, bodies, codings, server};
    use crate::http::Serving;
    use crate::timeout::Timeout;

    /// The path a shipper posts its logs to.
    const LOGS: &str = "/v1/logs";
    /// The path a shipper posts its metrics to.
    const METRICS: &str = "/v1/metrics";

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
    /// `answers` first, each a status and the length of its body: what a
    /// request of a test's own is handed to.
    fn serving(answers: &[(u16, usize)]) -> Serving<Receiver> {
        let (certificate, key, roots) = world();
        let receiver = Receiver {
            tls: Mutex::new(Arc::new(server(
                certificate.as_bytes(),
                key.as_bytes(),
                roots.as_bytes(),
            ))),
            answers: Mutex::new(answers.iter().copied().collect()),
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
        let serving = serving(&[(503, 3)]);
        let sent = b"POST /v1/logs HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\n\r\nabc";
        let answer = answered(&serving, sent, true);
        // The status set, with a body of the length set.
        let said = String::from_utf8_lossy(&answer);
        assert!(
            said.starts_with("HTTP/1.1 503 Service Unavailable\r\n")
                && said.ends_with("\r\n\r\nxxx"),
            "{said}"
        );
        let answer = answered(&serving, sent, true);
        assert!(answer.starts_with(b"HTTP/1.1 200 OK\r\n"));
        assert!(
            answer.ends_with(b"\r\n\r\n"),
            "no body: {}",
            String::from_utf8_lossy(&answer)
        );
        // One that ends before its body, and one whose answer cannot be
        // written: answered never, or never heard to be -- nothing kept.
        for (sent, writable) in [
            (&b"POST / HTTP/1.1\r\nHost: localhost\r\n"[..], true),
            (&sent[..], false),
        ] {
            assert_eq!(answered(&serving, sent, writable), Vec::<u8>::new());
        }
        assert_eq!(
            serving.record(|record| bodies(record, LOGS)),
            [(503, b"abc".to_vec()), (200, b"abc".to_vec())]
        );
        // Kept by the path it was posted to: the logs' bodies are none of
        // the metrics'.
        assert_eq!(
            serving.record(|record| bodies(record, METRICS)),
            Vec::<(u16, Vec<u8>)>::new()
        );
        answered(
            &serving,
            b"POST /v1/metrics HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\n\r\ndef",
            true,
        );
        assert_eq!(
            serving.record(|record| bodies(record, METRICS)),
            [(200, b"def".to_vec())]
        );
        assert_eq!(serving.record(|record| bodies(record, LOGS)).len(), 2);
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
            serving.record(|record| (bodies(record, LOGS).len(), record.refused)),
            (0, 0)
        );
    }

    /// A `POST` of `body` to the logs' path with `coding` said of it.
    fn posted(coding: &str, body: &[u8]) -> Vec<u8> {
        let mut sent = format!(
            "POST /v1/logs HTTP/1.1\r\nHost: localhost\r\nContent-Encoding: {coding}\r\n\
             Content-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        sent.extend_from_slice(body);
        sent
    }

    /// Verifies: the test's receiver decodes a body as a receiver of OTLP
    /// atomos runs decodes one. Technique: partition, a body in each
    /// coding, in one atomos does not decode, one that does not decode,
    /// and one that decodes past the most a body is kept to. Oracle: the
    /// body as it was before it was coded, and RFC 9110's 415.
    #[test]
    fn a_coded_body_is_kept_decoded_and_one_that_does_not_decode_is_answered_415() {
        let serving = serving(&[(200, 0), (200, 0), (200, 0)]);
        let records = b"the records, as a shipper writes them".repeat(100);
        for (coding, coded) in [
            (
                "zstd",
                coding::encoded(atomos_archive_methods::Zstd(3), &records).expect("coded"),
            ),
            (
                "gzip",
                coding::encoded(atomos_archive_methods::Gzip(6), &records).expect("coded"),
            ),
            ("identity", records.clone()),
        ] {
            let answer = answered(&serving, &posted(coding, &coded), true);
            assert!(answer.starts_with(b"HTTP/1.1 200 OK\r\n"), "{coding}");
        }
        let oversized = coding::encoded(atomos_archive_methods::Gzip(6), &vec![0; super::BODY + 1])
            .expect("coded");
        for (coding, body) in [
            ("br", records.clone()),
            ("zstd", records.clone()),
            ("gzip", oversized.clone()),
        ] {
            let answer = answered(&serving, &posted(coding, &body), true);
            assert!(
                answer.starts_with(b"HTTP/1.1 415 Unsupported Media Type\r\n"),
                "{coding}: {}",
                String::from_utf8_lossy(&answer)
            );
        }
        let (kept_bodies, said) =
            serving.record(|record| (bodies(record, LOGS), codings(record, LOGS)));
        assert_eq!(
            kept_bodies,
            [
                (200, records.clone()),
                (200, records.clone()),
                (200, records.clone()),
                (415, records.clone()),
                (415, records),
                (415, oversized),
            ]
        );
        assert_eq!(
            said,
            [
                Some(Coding::Zstd),
                Some(Coding::Gzip),
                Some(Coding::Identity),
                None,
                Some(Coding::Zstd),
                Some(Coding::Gzip),
            ]
        );
    }

    #[test]
    fn a_request_s_body_is_read_after_its_head_by_its_length() {
        let serving = serving(&[]);
        answered(
            &serving,
            b"POST /v1/logs HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\n\r\nabcdef",
            true,
        );
        assert_eq!(
            serving.record(|record| bodies(record, LOGS)),
            [(200, b"abc".to_vec())]
        );
        answered(
            &serving,
            b"POST /v1/logs HTTP/1.1\r\nHost: localhost\r\n\r\n",
            true,
        );
        assert_eq!(
            serving.record(|record| bodies(record, LOGS))[1],
            (200, Vec::new())
        );
    }

    #[test]
    fn a_request_that_ends_early_or_is_too_large_is_none() {
        let serving = serving(&[]);
        let large = format!(
            "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n",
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
            &b"POST /v1/logs HTTP/1.1\r\nHost: localhost\r\n"[..],
            b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\n\r\nab",
            endless.as_slice(),
        ] {
            answered(&serving, sent, true);
        }
        assert_eq!(
            serving.record(|record| bodies(record, LOGS)),
            Vec::<(u16, Vec<u8>)>::new()
        );
    }

    #[test]
    fn a_wait_for_more_refusals_than_came_ends_with_its_patience_at_the_count() {
        // A patience of none: the count as it is, whatever is waited for.
        let (certificate, key, roots) = world();
        let received = Received::start(certificate.as_bytes(), key.as_bytes(), roots.as_bytes());
        assert_eq!(received.refused_by(1, Duration::ZERO), 0);
        drop(std::net::TcpStream::connect(received.address()).expect("it listens"));
        assert_eq!(
            received.refused_within(1, Timeout::Answer),
            1,
            "a client that shows nothing"
        );
        assert_eq!(received.refused_by(2, Duration::ZERO), 1);
        assert_eq!(received.refused(), 1);
    }

    /// The system call a thread waiting on a condition variable is in:
    /// `futex`, numbered as x86-64 numbers it.
    const FUTEX: &str = "202";

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_refusal_counted_while_one_waits_for_it_ends_the_wait() {
        // The connection is the test's alone, from a listener of its own:
        // one to a receiver's port -- of a test that looked whether a
        // server of its own still listened -- was counted refused while the
        // waiter waited, which ended its wait before the test counted
        // (2026-12-25).
        let serving = serving(&[]);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let answer = told_while_waiting(
            || {
                serving.record_when(
                    |record| record.refused >= 1,
                    Timeout::Start.duration(),
                    |record| record.refused,
                )
            },
            // A client that shows nothing, gone before its handshake,
            // refused on a thread the serving starts.
            || {
                let client = std::net::TcpStream::connect(listener.local_addr().expect("its port"))
                    .expect("it listens");
                let ours = client.local_addr().expect("the client's port");
                drop(client);
                let connection = loop {
                    let (connection, peer) = listener.accept().expect("a connection");
                    if peer == ours {
                        break connection;
                    }
                };
                serving.accepting([Ok(connection)], &AtomicBool::new(false), |_| {});
            },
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
            received.bodies_by(METRICS, Duration::ZERO, any),
            Vec::<(u16, Vec<u8>)>::new()
        );
        assert_eq!(
            received.bodies_by(LOGS, Duration::ZERO, |bodies| bodies.len() == 2),
            Vec::<(u16, Vec<u8>)>::new()
        );
        // What holds already is not waited for: none kept, none wanted.
        assert_eq!(
            received.bodies_within(LOGS, Timeout::Answer, <[_]>::is_empty),
            Vec::<(u16, Vec<u8>)>::new()
        );
    }

    #[test]
    fn a_body_kept_while_one_waits_for_it_ends_the_wait() {
        // The wait [`Received::bodies_within`] makes, of a server answered
        // here: the request is posted once the waiter waits.
        let serving = serving(&[]);
        let answer = told_while_waiting(
            || {
                serving.record_when(
                    |record| !bodies(record, METRICS).is_empty(),
                    Timeout::Start.duration(),
                    |record| bodies(record, METRICS),
                )
            },
            || {
                answered(
                    &serving,
                    b"POST /v1/metrics HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\n\r\nabc",
                    true,
                );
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
            received.refused_within(least, Timeout::Answer)
        };
        assert_eq!(refused(&received, 1), 1, "a client that shows nothing");
        received.asking(
            certificate.as_bytes(),
            key.as_bytes(),
            certificate.as_bytes(),
        );
        assert_eq!(received.address().port(), port);
        assert_eq!(refused(&received, 2), 2, "and again, by the other roots");
        assert_eq!(received.bodies(LOGS), Vec::<(u16, Vec<u8>)>::new());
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
