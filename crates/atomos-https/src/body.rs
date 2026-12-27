// SPDX-License-Identifier: Apache-2.0

//! An answer's body, read by one bounded read: the one way any client of
//! atomos takes a body (CONTRIBUTING.md §5d rule 38).
//!
//! A caller states its [`Bound`] when it asks -- the most bytes it takes and
//! how long the body is given to arrive -- and gets an [`Answer`]: its
//! status and headers, and its body read within that bound alone, once:
//! whole ([`Answer::read`]) or as it arrives ([`Answer::reader`]), either
//! taking the answer, so that no second read starts the count anew.
//! `ureq`'s own reads of a body are no caller's: a limit of its own is a
//! second place to get wrong, and it refuses a body exactly as long as its
//! limit (`ureq` 3.4 asks for more once the limit is read, and fails),
//! which the forecasts and the archive fetcher made up for by adding one
//! and the other fetchers did not.
//!
//! - **Size:** a body of `most` bytes is read whole, and one byte more is
//!   refused as [`Unread::Oversized`] -- whatever its `Content-Length` said,
//!   since a server's word on its length is no bound.
//! - **Time:** the request is sent with `within` as the time the whole body
//!   is given to arrive (`ureq`'s `timeout_recv_body`, a budget that is not
//!   restarted by each read): a body still arriving after it is
//!   [`Unread::Late`], however it trickles. The agent's own deadlines hold
//!   as well; the earlier ends the read.

use std::fmt;
use std::io::{self, Read};
use std::time::Duration;

/// How much of an answer's body its caller takes, and how long the body is
/// given to arrive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bound {
    most: u64,
    within: Duration,
}

impl Bound {
    /// A body of at most `most` bytes, all of it arrived within `within` of
    /// the answer's head.
    #[must_use]
    pub const fn new(most: u64, within: Duration) -> Self {
        Self { most, within }
    }

    /// The most bytes a body is read to: a body this long is read whole.
    #[must_use]
    pub const fn most(self) -> u64 {
        self.most
    }

    /// How long the whole body is given to arrive.
    #[must_use]
    pub const fn within(self) -> Duration {
        self.within
    }
}

/// Why an answer's body was not read.
#[derive(Debug, thiserror::Error)]
pub enum Unread {
    /// The body is longer than its bound allows.
    #[error("the answer is longer than the {most} bytes it may be")]
    Oversized {
        /// The most the bound allows.
        most: u64,
    },
    /// The body had not arrived whole when its time was over.
    #[error("the answer had not arrived whole within {within:?}")]
    Late {
        /// The time the bound gave it.
        within: Duration,
    },
    /// The body ended before the end its framing says, or, over TLS, its
    /// connection ended without TLS's closure before it was whole
    /// ([`crate::Incomplete`]).
    #[error("the answer was cut short")]
    CutShort,
    /// The connection failed as the body was read, or the body's framing
    /// broke: said as every failure of the one client is, without anything
    /// the request carried.
    #[error("the answer could not be read")]
    Broken(#[source] crate::Failure),
}

impl Unread {
    /// What a failure `error` of `ureq`'s read of a body within `bound` was.
    fn of(error: io::Error, bound: Bound) -> Self {
        match ureq::Error::from(error) {
            ureq::Error::Timeout(ureq::Timeout::RecvBody) => Self::Late {
                within: bound.within,
            },
            error if crate::closure::cut_short(&error) => Self::CutShort,
            error => Self::Broken(error.into()),
        }
    }
}

impl From<Unread> for crate::Failure {
    /// The failure of a request whose body was not read, in the words every
    /// failure of the one client is said in.
    fn from(unread: Unread) -> Self {
        match unread {
            Unread::Oversized { .. } => Self::Other("the answer is longer than it may be"),
            Unread::Late { .. } => Self::Late(crate::Step::Body),
            Unread::CutShort => Self::Other("the answer was cut short"),
            Unread::Broken(failure) => failure,
        }
    }
}

/// An answer to a request sent with its [`Bound`]: its status and headers,
/// and its body, read within the bound alone.
pub struct Answer {
    response: ureq::http::Response<ureq::Body>,
    bound: Bound,
}

impl fmt::Debug for Answer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Answer")
            .field("status", &self.status())
            .field("bound", &self.bound)
            .finish_non_exhaustive()
    }
}

impl Answer {
    /// The answer `response` is, its body to be read within `bound`.
    pub(crate) const fn new(response: ureq::http::Response<ureq::Body>, bound: Bound) -> Self {
        Self { response, bound }
    }

    /// Its status code.
    #[must_use]
    pub fn status(&self) -> u16 {
        self.response.status().as_u16()
    }

    /// The value of its header `name`, where it has one and it is visible
    /// ASCII text.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.response
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
    }

    /// The addresses asked on the way to it, in order, the first and its
    /// own among them: more than one where it was redirected.
    #[must_use]
    pub fn redirects(&self) -> Vec<String> {
        ureq::ResponseExt::get_redirect_history(&self.response)
            .unwrap_or_default()
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// Its bound lowered to `most` bytes, where that is less: for a caller
    /// that learns from the head how long the body can be.
    pub fn at_most(&mut self, most: u64) {
        self.bound.most = self.bound.most.min(most);
    }

    /// Its body, whole, within its bound.
    ///
    /// # Errors
    ///
    /// [`Unread`]: a body longer than the bound, late, cut short, or a
    /// connection that failed.
    pub fn read(self) -> Result<Vec<u8>, Unread> {
        let mut bytes = Vec::new();
        self.reader().read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    /// Its body as it arrives, within its bound: a read past the bound
    /// fails with an [`io::Error`] that holds the [`Unread`], as does every
    /// other failure ([`Unread::from`] takes it back).
    #[expect(
        clippy::disallowed_methods,
        reason = "the one bounded read: ureq's reader of the body, held to the bound by Reading (CONTRIBUTING.md §5d rule 38)"
    )]
    #[must_use]
    pub fn reader(self) -> Reading<Incoming> {
        Reading::new(
            Incoming(self.response.into_body().into_reader()),
            self.bound,
        )
    }
}

/// An answer's body as the connection hands it on, beneath the
/// [`Reading`] that bounds it ([`Answer::reader`]).
pub struct Incoming(ureq::BodyReader<'static>);

impl fmt::Debug for Incoming {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Incoming").finish_non_exhaustive()
    }
}

impl Read for Incoming {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.0.read(buffer)
    }
}

impl From<io::Error> for Unread {
    /// The [`Unread`] a failed read of a [`Reading`] holds -- every one
    /// holds one; any other failure, as the connection's.
    fn from(error: io::Error) -> Self {
        error
            .downcast::<Self>()
            .unwrap_or_else(|error| Self::Broken(crate::Failure::Connection(error)))
    }
}

/// A body as it arrives, within its [`Bound`]: what [`Answer::reader`]
/// reads an answer's body through, over `ureq`'s reader of it; over any
/// other reader, the same bounded read a test or a fuzz target drives with
/// bytes of its own.
pub struct Reading<R> {
    body: R,
    bound: Bound,
    read: u64,
}

impl<R> fmt::Debug for Reading<R> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Reading")
            .field("bound", &self.bound)
            .field("read", &self.read)
            .finish_non_exhaustive()
    }
}

impl<R: Read> Reading<R> {
    /// `body` read within `bound`.
    #[must_use]
    pub const fn new(body: R, bound: Bound) -> Self {
        Self {
            body,
            bound,
            read: 0,
        }
    }
}

impl<R: Read> Read for Reading<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let bound = self.bound;
        let failed = |error| io::Error::other(Unread::of(error, bound));
        let left = bound.most - self.read;
        if left == 0 {
            // As much as the bound allows is read: the body is whole only
            // where nothing follows.
            let mut probe = [0; 1];
            return match self.body.read(&mut probe).map_err(failed)? {
                0 => Ok(0),
                _ => Err(io::Error::other(Unread::Oversized { most: bound.most })),
            };
        }
        let most = usize::try_from(left).map_or(buffer.len(), |left| left.min(buffer.len()));
        let read = self.body.read(&mut buffer[..most]).map_err(failed)?;
        self.read += read as u64;
        Ok(read)
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;
    use std::thread::JoinHandle;
    use std::time::Duration;

    use atomos_cryptography::tls::Uninterrupted;
    use atomos_testkit::timeout::Timeout;
    use proptest::prelude::*;

    use super::{Bound, Reading, Unread};
    use crate::Failure;

    /// The most a body is read to in the table.
    const MOST: usize = 64;

    /// A server of plain HTTP on the loopback that answers one request with
    /// `head` and then `body`, written in pieces of `piece` bytes, and then
    /// -- where `lingering` -- keeps the connection open until the client has
    /// gone: its address, and the server's thread.
    fn serving(
        head: String,
        body: Vec<u8>,
        piece: usize,
        lingering: bool,
    ) -> (String, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = atomos_testkit::port::Port::of_listener(&listener)
            .expect("its address")
            .number();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("a connection");
            let mut stream = Uninterrupted::new(stream, Timeout::Answer.duration());
            let mut asked = Vec::new();
            let mut byte = [0_u8];
            while !asked.ends_with(b"\r\n\r\n")
                && stream.read(&mut byte).is_ok_and(|read| read == 1)
            {
                asked.push(byte[0]);
            }
            let _ = stream.write_all(head.as_bytes());
            for piece in body.chunks(piece.max(1)) {
                if stream.write_all(piece).is_err() {
                    return;
                }
            }
            if lingering {
                // Read until the client closes its end: its end is the
                // event the server waits for.
                let _ = stream.read(&mut [0_u8; 16]);
            }
        });
        (format!("http://127.0.0.1:{port}/"), server)
    }

    /// The client the table asks `url` with: a program's policy over plain
    /// HTTP, within the harness's bound, reaching the server.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's server on the loopback, asked over plain HTTP within the harness's bound (CONTRIBUTING.md §5d rule 38)"
    )]
    fn client(url: &str) -> crate::Client {
        crate::Client::new(
            crate::policy::LOCATION
                .plain("a test's server on the loopback")
                .within(Timeout::Answer.duration()),
        )
        .reaching(url)
    }

    /// What the body of an answer with `head` and `body`, sent in pieces of
    /// `piece` bytes, is read to within `bound`.
    fn read(head: String, body: Vec<u8>, piece: usize, bound: Bound) -> Result<Vec<u8>, Unread> {
        let (url, server) = serving(head, body, piece, false);
        let answer = client(&url).get(&url).call(bound).expect("an answer");
        assert_eq!(answer.status(), 200);
        let read = answer.read();
        server.join().expect("the server");
        read
    }

    /// The head of an answer of `length` bytes framed as `framing` says:
    /// its length, its chunks, or the connection's close.
    fn head(framing: &str, length: usize) -> String {
        match framing {
            "length" => format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n"),
            "chunked" => "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_owned(),
            _ => "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_owned(),
        }
    }

    /// `body` as `framing` sends it.
    fn framed(framing: &str, body: &[u8]) -> Vec<u8> {
        if framing != "chunked" {
            return body.to_vec();
        }
        let mut sent = Vec::new();
        for chunk in body.chunks(7) {
            sent.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
            sent.extend_from_slice(chunk);
            sent.extend_from_slice(b"\r\n");
        }
        sent.extend_from_slice(b"0\r\n\r\n");
        sent
    }

    /// Boundary, in each framing HTTP/1.1 has (RFC 9112 section 6): a body
    /// empty, one byte short of the bound, at it and one byte past it, and
    /// far past it, sent whole and a byte at a time. The oracle is the
    /// bound's own statement: a body of `most` bytes is read whole, and any
    /// longer is refused as longer than `most`.
    /// Verifies: CONTRIBUTING.md §5d rule 38 (the one bounded read)
    #[test]
    fn a_body_as_long_as_its_bound_is_read_whole_and_a_byte_more_refused() {
        let bound = Bound::new(MOST as u64, Timeout::Answer.duration());
        for framing in ["length", "chunked", "close"] {
            for length in [0, MOST - 1, MOST, MOST + 1, MOST * 64] {
                for piece in [1, 4096] {
                    let body: Vec<u8> = (0..length)
                        .map(|at| u8::try_from(at % 251).expect("below 251"))
                        .collect();
                    let read = read(head(framing, length), framed(framing, &body), piece, bound);
                    let case = format!("{framing}, {length} bytes in pieces of {piece}");
                    if length <= MOST {
                        assert_eq!(read.expect(&case), body, "{case}");
                    } else {
                        assert!(
                            matches!(read, Err(Unread::Oversized { most }) if most == MOST as u64),
                            "{case}: {read:?}"
                        );
                    }
                }
            }
        }
    }

    /// Boundary in time: a body whose first byte comes and whose rest
    /// never does is refused once the time its bound gives it is over,
    /// and said with that time; the oracle is the bound.
    /// Verifies: CONTRIBUTING.md §5d rule 38 (the one bounded read)
    #[test]
    fn a_body_still_arriving_when_its_time_is_over_is_late() {
        let within = Duration::from_millis(300);
        let (url, server) = serving(head("length", 10), b"0".to_vec(), 1, true);
        let started = std::time::Instant::now();
        let answer = client(&url)
            .get(&url)
            .call(Bound::new(10, within))
            .expect("an answer");
        let read = answer.read();
        let took = started.elapsed();
        server.join().expect("the server");
        assert!(
            matches!(read, Err(Unread::Late { within: said }) if said == within),
            "{read:?}"
        );
        assert!(took >= within, "{took:?}");
        assert!(took < Timeout::Answer.duration(), "{took:?}");
        assert_eq!(
            Unread::Late { within }.to_string(),
            "the answer had not arrived whole within 300ms"
        );
    }

    /// Partition: a body that ends before its framing's end is cut short,
    /// in both framings that say an end; the oracle is RFC 9112 section
    /// 8, an incomplete message.
    #[test]
    fn a_body_that_ends_before_its_framing_says_is_cut_short() {
        let bound = Bound::new(MOST as u64, Timeout::Answer.duration());
        let length = read(head("length", 10), b"01234".to_vec(), 1, bound);
        assert!(matches!(length, Err(Unread::CutShort)), "{length:?}");
        let chunked = read(head("chunked", 0), b"a\r\n01234".to_vec(), 1, bound);
        assert!(matches!(chunked, Err(Unread::CutShort)), "{chunked:?}");
    }

    /// The answer's head is its own: the status, a header by its name --
    /// one that is no text none -- and the addresses asked on the way,
    /// its own alone where it was not redirected; the bound lowered by
    /// what the head says, never raised.
    #[test]
    fn an_answer_says_its_head_and_its_bound_is_lowered_alone() {
        let (url, server) = serving(
            "HTTP/1.1 203 Fine\r\nContent-Length: 4\r\nX-Text: yes\r\nX-Bytes: \u{ff}\r\n\r\n"
                .to_owned(),
            b"abcd".to_vec(),
            4,
            false,
        );
        let mut answer = client(&url)
            .get(&url)
            .call(Bound::new(8, Timeout::Answer.duration()))
            .expect("an answer");
        assert_eq!(answer.status(), 203);
        assert_eq!(answer.header("x-text"), Some("yes"));
        assert_eq!(answer.header("x-bytes"), None);
        assert_eq!(answer.header("x-none"), None);
        assert_eq!(answer.redirects(), [url]);
        assert!(format!("{answer:?}").starts_with("Answer { status: 203, bound: Bound { most: 8"));
        answer.at_most(16);
        answer.at_most(3);
        let read = answer.read();
        server.join().expect("the server");
        assert!(
            matches!(read, Err(Unread::Oversized { most: 3 })),
            "{read:?}"
        );
    }

    /// The reader of an answer's body says nothing of what it reads (§6).
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test of the reader the one bounded read reads through, made as it makes it (CONTRIBUTING.md §5d rule 38)"
    )]
    fn an_answer_s_reader_says_nothing_of_its_body() {
        let (url, server) = serving(
            "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\n".to_owned(),
            b"s3cr3t".to_vec(),
            6,
            false,
        );
        let answer = client(&url)
            .get(&url)
            .call(Bound::new(8, Timeout::Answer.duration()))
            .expect("an answer");
        let mut incoming = super::Incoming(answer.response.into_body().into_reader());
        assert_eq!(format!("{incoming:?}"), "Incoming { .. }");
        let mut body = Vec::new();
        incoming.read_to_end(&mut body).expect("its body");
        assert_eq!(body, b"s3cr3t");
        server.join().expect("the server");
    }

    /// A request with a body is sent and its answer read within the bound,
    /// as one without is.
    #[test]
    fn a_request_sent_with_a_body_is_answered_within_its_bound() {
        let (url, server) = serving(head("length", 2), b"ok".to_vec(), 2, false);
        let answer = client(&url)
            .post(&url)
            .send(b"asked", Bound::new(2, Timeout::Answer.duration()))
            .expect("an answer");
        assert_eq!(answer.read().expect("its body"), b"ok");
        server.join().expect("the server");
    }

    /// A reader of bytes that fails with `error` after them.
    struct Failing(Option<std::io::Error>);

    impl std::io::Read for Failing {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(self
                .0
                .take()
                .unwrap_or_else(|| std::io::ErrorKind::Other.into()))
        }
    }

    /// Partition of the failures beneath: the connection's error kept as
    /// the cause, an end before the framing's cut short, and any failure
    /// taken back from the reader's error whole -- one that holds none
    /// said as the connection's; each said as a failure of the one client
    /// in its words. The oracle is each variant's documented meaning.
    #[test]
    fn a_failure_beneath_is_kept_and_said_in_the_client_s_words() {
        let bound = Bound::new(4, Duration::ZERO);
        let reset = std::io::Error::new(std::io::ErrorKind::ConnectionReset, "reset");
        let read = Reading::new(Failing(Some(reset)), bound).read(&mut [0; 4]);
        let unread = Unread::from(read.expect_err("reset"));
        assert!(
            matches!(&unread, Unread::Broken(Failure::Connection(error)) if error.kind() == std::io::ErrorKind::ConnectionReset),
            "{unread:?}"
        );
        assert_eq!(
            atomos_error::said(&unread),
            "the answer could not be read: the connection failed: reset"
        );
        let ended = std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "ended");
        let read = Reading::new(Failing(Some(ended)), bound).read(&mut [0; 4]);
        assert!(matches!(
            Unread::from(read.expect_err("ended")),
            Unread::CutShort
        ));
        let other = Unread::from(std::io::Error::other("not one of ours"));
        assert!(matches!(other, Unread::Broken(Failure::Connection(_))));
        for (unread, said) in [
            (
                Unread::Oversized { most: 4 },
                "the answer is longer than it may be",
            ),
            (
                Unread::Late {
                    within: Duration::ZERO,
                },
                "the step `receive body` took longer than it was given",
            ),
            (Unread::CutShort, "the answer was cut short"),
            (
                Unread::Broken(Failure::Unconnected),
                "no connection could be made",
            ),
        ] {
            assert_eq!(Failure::from(unread).to_string(), said);
        }
        assert_eq!(
            Unread::Oversized { most: 4 }.to_string(),
            "the answer is longer than the 4 bytes it may be"
        );
        let mut empty = Reading::new(&b"x"[..], bound);
        assert_eq!(empty.read(&mut []).expect("nothing asked"), 0);
        assert!(format!("{empty:?}").starts_with("Reading { bound: Bound { most: 4"));
        assert_eq!(bound.most(), 4);
        assert_eq!(bound.within(), Duration::ZERO);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Whatever a body holds and however it arrives, it is read whole
        /// where it is no longer than its bound and refused as longer
        /// where it is, what was read before held to its first bytes. The
        /// oracle is the bound's statement.
        #[test]
        fn any_body_is_read_to_its_bound_and_no_further(
            body in proptest::collection::vec(any::<u8>(), 0..256),
            most in 0_u64..300,
            piece in 1_usize..64,
        ) {
            let mut taken = Vec::new();
            let read = Reading::new(Pieces { bytes: &body, piece }, Bound::new(most, Duration::ZERO))
                .read_to_end(&mut taken);
            if body.len() as u64 <= most {
                prop_assert_eq!(read.expect("whole"), body.len());
                prop_assert_eq!(taken, body);
            } else {
                let unread = Unread::from(read.expect_err("longer"));
                let refused = matches!(unread, Unread::Oversized { most: said } if said == most);
                prop_assert!(refused);
                prop_assert_eq!(&taken[..], &body[..usize::try_from(most).expect("small")]);
            }
        }
    }

    /// `bytes` handed in reads of at most `piece` bytes.
    struct Pieces<'bytes> {
        bytes: &'bytes [u8],
        piece: usize,
    }

    impl std::io::Read for Pieces<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            let length = self.piece.min(buffer.len()).min(self.bytes.len());
            buffer[..length].copy_from_slice(&self.bytes[..length]);
            self.bytes = &self.bytes[length..];
            Ok(length)
        }
    }
}
