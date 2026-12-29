// SPDX-License-Identifier: Apache-2.0

//! An answer's body, read by one bounded read: the one way any client of
//! atomos takes a body (CONTRIBUTING.md §5d rule 38).
//!
//! A caller states its [`Bound`] when it asks -- the most bytes it takes and
//! how long the body is given to arrive -- and gets an [`Answer`]: its
//! status and headers, and its body read within that bound alone, once:
//! whole ([`Answer::read`]) or as it arrives ([`Answer::reader`]), either
//! taking the answer, so that no second read starts the count anew.
//!
//! - **Size:** a body of `most` bytes is read whole, and one byte more is
//!   refused as [`Unread::Oversized`] -- whatever its `Content-Length` said,
//!   since a server's word on its length is no bound.
//! - **Time:** the whole body is given `within` to arrive, from the
//!   answer's head -- a budget no read restarts: a body still arriving after
//!   it is [`Unread::Late`], however it trickles. The request's own
//!   deadline holds as well; the earlier ends the read.
//!
//! Each refusal names the host and port the answer came from, and one
//! that ends a body before its end says how much of it came, of the length
//! its head stated where it stated one.
//!
//! The body is read off its connection by atomos-http's client machine
//! ([`atomos_http::client::Downloading`]), by the framing its head states:
//! a length, chunks, or -- where it states neither -- the connection's end,
//! over TLS its closure alone. Once it has ended, its connection is kept
//! for the next request where the machine says it may be; a link of a
//! device is given back ready, or with the rest of its answer to be read
//! and thrown away where the body was left before its end.

use std::fmt;
use std::io::{self, Read};
use std::sync::Arc;
use std::time::Duration;

use atomos_http::Malformed;
use atomos_http::Response;
use atomos_http::client::{Done, Downloading, Failed};

use crate::agent::{Bounded, Connection, Pool, Servers, StoodStill, Wire};
use crate::failure::{Came, Interval, Late, bytes};
use crate::link::Left;
use crate::{Failure, Incomplete};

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
    #[error("the answer of {at} is longer than the {most} {} it may be", bytes(*most))]
    Oversized {
        /// The host and port the answer came from.
        at: String,
        /// The most the bound allows.
        most: u64,
    },
    /// The body had not arrived whole when its time was over -- its
    /// bound's, or the whole request's: the time, and how much came.
    #[error("{0}")]
    Late(Late),
    /// The body ended before the end its framing says, or, over TLS, its
    /// connection ended without TLS's closure before it was whole
    /// ([`crate::Incomplete`]).
    #[error("the answer of {at} was cut short: {came}")]
    CutShort {
        /// The host and port the answer came from.
        at: String,
        /// How much of it came.
        came: Came,
    },
    /// Nothing of the body came for as long as the client allows a peer
    /// to stand still ([`crate::Connect::still`]): how long, and how much
    /// of it came before.
    #[error("nothing of the answer of {at} came for {}: {came}", Interval(still.after))]
    Stalled {
        /// The host and port the answer came from.
        at: String,
        /// How long nothing came.
        still: StoodStill,
        /// How much of it came.
        came: Came,
    },
    /// The connection failed as the body was read, or the body's framing
    /// broke: said as every failure of the one client is, without anything
    /// the request carried. Never [`crate::Failure::Late`], which is
    /// [`Unread::Late`], with how much came.
    #[error(transparent)]
    Broken(crate::Failure),
    /// What took the body's bytes as they were read failed -- the memory
    /// to hold them refused --, beneath: no failure of the answer's.
    #[error("the answer's body could not be taken")]
    Untaken(#[source] io::Error),
}

/// An answer to a request sent with its [`Bound`]: its status and headers,
/// and its body, read within the bound alone.
pub struct Answer {
    response: Response,
    body: Incoming,
    redirects: Vec<String>,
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
    /// The answer `response` is, its body `body` to be read within
    /// `bound`, asked by way of `redirects`.
    pub(crate) fn new(
        response: Response,
        body: Incoming,
        redirects: Vec<String>,
        bound: Bound,
    ) -> Self {
        Self {
            response,
            body,
            redirects,
            bound,
        }
    }

    /// Its status code.
    #[must_use]
    pub fn status(&self) -> u16 {
        self.response.status()
    }

    /// The value of its first header `name`, in any case, where it has one
    /// and it is visible ASCII text, spaces and tabs within it.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.response
            .fields()
            .get(name)
            .filter(|value| {
                value
                    .iter()
                    .all(|&byte| byte == b'\t' || (b' '..=b'~').contains(&byte))
            })
            .and_then(|value| std::str::from_utf8(value).ok())
    }

    /// The addresses asked on the way to it, in order, the first and its
    /// own among them: more than one where it was redirected.
    #[must_use]
    pub fn redirects(&self) -> Vec<String> {
        self.redirects.clone()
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
        // As long as its framing says it is, where it says so, and no
        // longer than its bound takes and one byte more, nor than a MiB
        // before a byte of it came: one allocation for a body of known
        // length that is not large, and none a server's word alone makes
        // large.
        let certain = self
            .body
            .certain()
            .min(self.bound.most.saturating_add(1))
            .min(PRESIZED);
        let mut bytes = Vec::with_capacity(usize::try_from(certain).unwrap_or(0));
        self.reader().read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    /// Its body as it arrives, within its bound: a read past the bound
    /// fails with an [`io::Error`] that holds the [`Unread`], as does every
    /// other failure ([`Unread::from`] takes it back).
    #[must_use]
    pub fn reader(self) -> Reading<Incoming> {
        let at = self.body.progress.at.clone();
        Reading::new(self.body, self.bound, at)
    }
}

/// The most a body's buffer is made for at once by what its framing says
/// of its length.
const PRESIZED: u64 = 1 << 20;

/// Where an answer's body stands.
#[derive(Debug)]
pub(crate) enum Body {
    /// Still coming.
    Coming(Downloading),
    /// Ended: the exchange is done.
    Done(Done),
}

/// How much of an answer's body came, from which host and port, and how
/// long its head said it is: what its refusals say.
#[derive(Debug)]
struct Progress {
    at: String,
    came: u64,
    length: Option<u64>,
}

impl Progress {
    /// How much came, of the length its head stated.
    const fn came(&self) -> Came {
        Came {
            bytes: self.came,
            of: self.length,
        }
    }

    /// The body cut short where it stands.
    fn cut(&self) -> Unread {
        Unread::CutShort {
            at: self.at.clone(),
            came: self.came(),
        }
    }

    /// What a refusal of the machine's, reading the body, is.
    fn unread(&self, failed: Failed) -> Unread {
        match failed {
            Failed::Content(Malformed::Truncated) => self.cut(),
            cause => Unread::Broken(Failure::Malformed {
                at: self.at.clone(),
                cause,
            }),
        }
    }
}

/// An answer's body as its connection hands it on, beneath the
/// [`Reading`] that bounds it ([`Answer::reader`]): read off the
/// connection by atomos-http's client machine, within the time its bound
/// gives it.
pub struct Incoming {
    connection: Option<Connection>,
    body: Option<Body>,
    reading: Bounded,
    progress: Progress,
    pool: Arc<Pool>,
    /// Content decoded that the last read had no room for, and how much of
    /// it was handed on.
    ready: Vec<u8>,
    handed: usize,
    /// Whether a read of it failed: a link is reset, never drained.
    failed: bool,
}

impl fmt::Debug for Incoming {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Incoming")
            .field("ended", &matches!(self.body, Some(Body::Done(_)) | None))
            .finish_non_exhaustive()
    }
}

impl Incoming {
    /// How many bytes of the body are certain to come: its length left,
    /// where its framing gives one.
    fn certain(&self) -> u64 {
        match &self.body {
            Some(Body::Coming(downloading)) => downloading.certain(),
            Some(Body::Done(_)) | None => 0,
        }
    }

    /// The body `body` of an answer over `connection`, read by `reading`'s
    /// time, its connection kept in `pool` once it has ended.
    pub(crate) fn new(
        connection: Connection,
        body: Body,
        reading: Bounded,
        pool: Arc<Pool>,
    ) -> Self {
        let progress = Progress {
            at: connection.at.clone(),
            came: 0,
            length: match &body {
                Body::Coming(downloading) => downloading.left(),
                Body::Done(_) => None,
            },
        };
        let mut incoming = Self {
            connection: Some(connection),
            body: Some(body),
            reading,
            progress,
            pool,
            ready: Vec::new(),
            handed: 0,
            failed: false,
        };
        // An answer without a body leaves its connection free at once.
        incoming.release();
        incoming
    }

    /// The connection given back where the body has ended: kept for the
    /// next request where the machine says it may be, a link given back
    /// ready, whatever it sent after the end passed over.
    fn release(&mut self) {
        let (connection, done) = match (self.connection.take(), self.body.take()) {
            (Some(connection), Some(Body::Done(done))) => (connection, done),
            (connection, body) => {
                self.connection = connection;
                self.body = body;
                return;
            }
        };
        if let Wire::Linked(linked) = connection.wire {
            linked.release(Some(Left::Ready));
            return;
        }
        if done.next(connection.input.len()).is_ok() {
            self.pool.keep(connection);
        }
    }

    /// The content that the input holds, decoded into `buffer` -- what it
    /// has no room for kept for the next read, and counted in `progress`:
    /// how many bytes were handed on, and whether any of the input was
    /// taken.
    fn decoded(
        downloading: &mut Downloading,
        connection: &mut Connection,
        buffer: &mut [u8],
        ready: &mut Vec<u8>,
        progress: &mut Progress,
    ) -> Result<(usize, bool), Unread> {
        let piece = downloading
            .read(&connection.input)
            .map_err(|failed| progress.unread(failed))?;
        let content = &connection.input[piece.content];
        progress.came = progress.came.saturating_add(content.len() as u64);
        let handed = content.len().min(buffer.len());
        buffer[..handed].copy_from_slice(&content[..handed]);
        ready.clear();
        ready.extend_from_slice(&content[handed..]);
        connection.input.drain(..piece.taken);
        Ok((handed, piece.taken > 0))
    }

    /// The next bytes of the body into `buffer`; none at its end.
    fn next(&mut self, buffer: &mut [u8]) -> Result<usize, Unread> {
        loop {
            if self.handed < self.ready.len() {
                let handed = (self.ready.len() - self.handed).min(buffer.len());
                buffer[..handed].copy_from_slice(&self.ready[self.handed..self.handed + handed]);
                self.handed += handed;
                return Ok(handed);
            }
            self.ready.clear();
            self.handed = 0;
            let (Some(connection), Some(Body::Coming(mut downloading))) = (
                self.connection.as_mut(),
                self.body.take_if(|body| matches!(body, Body::Coming(_))),
            ) else {
                self.release();
                return Ok(0);
            };
            if downloading.ended() {
                self.body = downloading.finish().ok().map(Body::Done);
                continue;
            }
            if !connection.input.is_empty() {
                match Self::decoded(
                    &mut downloading,
                    connection,
                    buffer,
                    &mut self.ready,
                    &mut self.progress,
                ) {
                    Ok((0, false)) => {}
                    Ok((handed, _)) => {
                        self.body = Some(Body::Coming(downloading));
                        if handed > 0 {
                            return Ok(handed);
                        }
                        continue;
                    }
                    Err(why) => {
                        self.body = Some(Body::Coming(downloading));
                        return Err(why);
                    }
                }
            }
            let certain = downloading.certain();
            match connection.fill(&self.reading, certain) {
                Ok(0) => {
                    // Read to its close: never kept.
                    self.connection = None;
                    downloading
                        .close()
                        .map_err(|failed| self.progress.unread(failed))?;
                    return Ok(0);
                }
                Ok(_) => self.body = Some(Body::Coming(downloading)),
                Err(Failure::Connection { cause, .. })
                    if cause
                        .get_ref()
                        .is_some_and(<dyn std::error::Error + Send + Sync>::is::<Incomplete>) =>
                {
                    // RFC 9112 section 9.8: a world's server's answer whose
                    // last chunk came is whole without the closure.
                    if connection.servers == Servers::Others && downloading.trailing() {
                        self.connection = None;
                        return Ok(0);
                    }
                    self.body = Some(Body::Coming(downloading));
                    return Err(self.progress.cut());
                }
                Err(failure) => {
                    self.body = Some(Body::Coming(downloading));
                    return Err(match failure {
                        Failure::Late(late) => Unread::Late(Late {
                            came: Some(self.progress.came()),
                            ..late
                        }),
                        Failure::Connection { at, cause } => match stood(&cause) {
                            Some(still) => Unread::Stalled {
                                at,
                                still,
                                came: self.progress.came(),
                            },
                            None => Unread::Broken(Failure::Connection { at, cause }),
                        },
                        failure => Unread::Broken(failure),
                    });
                }
            }
        }
    }
}

impl Read for Incoming {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        self.next(buffer).map_err(|why| {
            self.failed = true;
            io::Error::other(why)
        })
    }
}

impl Drop for Incoming {
    /// A body left before its end: a link given back with the rest of its
    /// answer to be read and thrown away before it carries another, or
    /// reset where a read of it failed -- nothing then says what of it
    /// is still to come; any other connection closed, nothing saying where
    /// its answer stands.
    fn drop(&mut self) {
        self.release();
        if let (Some(connection), Some(Body::Coming(downloading))) =
            (self.connection.take(), self.body.take())
            && let Wire::Linked(linked) = connection.wire
        {
            let left = if self.failed {
                Left::Failed
            } else {
                Left::Abandoned(Box::new(downloading), connection.input)
            };
            linked.release(Some(left));
        }
    }
}

/// The silence `cause`, a connection's failure, is, where it is one: a
/// wait for input that nothing ended ([`StoodStill`]).
fn stood(cause: &io::Error) -> Option<StoodStill> {
    cause
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<StoodStill>())
        .copied()
}

impl From<io::Error> for Unread {
    /// The [`Unread`] a failed read of a [`Reading`] holds -- every one
    /// holds one; any other error, of what took the bytes read, as
    /// [`Unread::Untaken`].
    fn from(error: io::Error) -> Self {
        error.downcast::<Self>().unwrap_or_else(Self::Untaken)
    }
}

/// A body as it arrives, within its [`Bound`], from `at`, a host and port:
/// what [`Answer::reader`] reads an answer's body through, over its
/// [`Incoming`]; over any other reader, the same bounded read a test or a
/// fuzz target drives with bytes of its own.
pub struct Reading<R> {
    body: R,
    bound: Bound,
    read: u64,
    at: String,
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
    /// `body`, from `at`, a host and port, read within `bound`.
    #[must_use]
    pub const fn new(body: R, bound: Bound, at: String) -> Self {
        Self {
            body,
            bound,
            read: 0,
            at,
        }
    }

    /// `error` of the reader beneath, holding an [`Unread`]: its own where
    /// it holds one, an end before the body's end as cut short where it
    /// stands, the connection's failure otherwise.
    fn held(&self, error: io::Error) -> io::Error {
        if error
            .get_ref()
            .is_some_and(<dyn std::error::Error + Send + Sync>::is::<Unread>)
        {
            error
        } else if error.kind() == io::ErrorKind::UnexpectedEof {
            io::Error::other(Unread::CutShort {
                at: self.at.clone(),
                came: Came {
                    bytes: self.read,
                    of: None,
                },
            })
        } else {
            io::Error::other(Unread::Broken(crate::Failure::Connection {
                at: self.at.clone(),
                cause: error,
            }))
        }
    }
}

impl<R: Read> Read for Reading<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let bound = self.bound;
        let left = bound.most - self.read;
        if left == 0 {
            // As much as the bound allows is read: the body is whole only
            // where nothing follows.
            let mut probe = [0; 1];
            let probed = self.body.read(&mut probe);
            return match probed.map_err(|error| self.held(error))? {
                0 => Ok(0),
                _ => Err(io::Error::other(Unread::Oversized {
                    at: self.at.clone(),
                    most: bound.most,
                })),
            };
        }
        let most = usize::try_from(left).map_or(buffer.len(), |left| left.min(buffer.len()));
        let read = self.body.read(&mut buffer[..most]);
        let read = read.map_err(|error| self.held(error))?;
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

    use atomos_testkit::timeout::Timeout;
    use proptest::prelude::*;

    use super::{Bound, Reading, Unread};
    use crate::{Came, Failure};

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
        let port = listener.local_addr().expect("its address").port();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("a connection");
            let mut stream = crate::tests::served(stream);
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
        crate::tests::client(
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
                            matches!(read, Err(Unread::Oversized { most, .. }) if most == MOST as u64),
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
        assert!(took >= within, "{took:?}");
        assert!(took < Timeout::Answer.duration(), "{took:?}");
        let late = read.expect_err("late");
        assert_eq!(
            atomos_error::said(&late),
            format!(
                "the answer of {} had not arrived whole within 300 ms: 1 byte of 10 came",
                &url["http://".len()..url.len() - 1]
            )
        );
    }

    /// Partition: a body that ends before its framing's end is cut short,
    /// in both framings that say an end; the oracle is RFC 9112 section
    /// 8, an incomplete message.
    #[test]
    fn a_body_that_ends_before_its_framing_says_is_cut_short() {
        let bound = Bound::new(MOST as u64, Timeout::Answer.duration());
        // The server's host and port, and the body's refusal said.
        let cut = |head: String, body: &[u8]| {
            let (url, server) = serving(head, body.to_vec(), 1, false);
            let answer = client(&url).get(&url).call(bound).expect("an answer");
            let cut = answer.read().expect_err("cut short");
            server.join().expect("the server");
            assert!(matches!(cut, Unread::CutShort { .. }), "{cut:?}");
            let at = url.trim_start_matches("http://").trim_end_matches('/');
            (at.to_owned(), atomos_error::said(&cut))
        };
        let (at, said) = cut(head("length", 10), b"01234");
        assert_eq!(
            said,
            format!("the answer of {at} was cut short: 5 bytes of 10 came")
        );
        let (at, said) = cut(head("chunked", 0), b"a\r\n01234");
        assert_eq!(
            said,
            format!("the answer of {at} was cut short: 5 bytes came")
        );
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
            matches!(read, Err(Unread::Oversized { most: 3, .. })),
            "{read:?}"
        );
    }

    /// The reader of an answer's body says nothing of what it reads (§6).
    #[test]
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
        let mut incoming = answer.body;
        assert_eq!(format!("{incoming:?}"), "Incoming { ended: false, .. }");
        // A read into no room takes nothing, and the body is all still there.
        assert_eq!(incoming.read(&mut []).expect("no room"), 0);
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
    /// the cause, an end before the framing's cut short where it stands,
    /// any failure taken back from the reader's error whole, and one that
    /// holds none -- of what took the bytes -- said as such; each said in
    /// the client's words, naming the host and port. The oracle is each
    /// variant's documented meaning.
    #[test]
    fn a_failure_beneath_is_kept_and_said_in_the_client_s_words() {
        const AT: &str = "registry.test:443";
        let bound = Bound::new(4, Duration::ZERO);
        let reading = |error| Reading::new(Failing(Some(error)), bound, AT.to_owned());
        let reset = std::io::Error::new(std::io::ErrorKind::ConnectionReset, "reset");
        let read = reading(reset).read(&mut [0; 4]);
        let unread = Unread::from(read.expect_err("reset"));
        assert!(
            matches!(&unread, Unread::Broken(Failure::Connection { cause, .. }) if cause.kind() == std::io::ErrorKind::ConnectionReset),
            "{unread:?}"
        );
        assert_eq!(
            atomos_error::said(&unread),
            "the connection to registry.test:443 failed: reset"
        );
        let ended = std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "ended");
        let read = reading(ended).read(&mut [0; 4]);
        assert_eq!(
            Unread::from(read.expect_err("ended")).to_string(),
            "the answer of registry.test:443 was cut short: 0 bytes came"
        );
        let other = Unread::from(std::io::Error::from(std::io::ErrorKind::OutOfMemory));
        assert!(matches!(other, Unread::Untaken(_)), "{other:?}");
        assert_eq!(
            atomos_error::said(&other),
            "the answer's body could not be taken: out of memory"
        );
        assert_eq!(
            Unread::Oversized {
                at: AT.to_owned(),
                most: 4
            }
            .to_string(),
            "the answer of registry.test:443 is longer than the 4 bytes it may be"
        );
        assert_eq!(
            Unread::Oversized {
                at: AT.to_owned(),
                most: 1
            }
            .to_string(),
            "the answer of registry.test:443 is longer than the 1 byte it may be"
        );
        let stalled = Unread::Stalled {
            at: AT.to_owned(),
            still: crate::StoodStill {
                after: Duration::from_millis(200),
            },
            came: Came {
                bytes: 2,
                of: Some(9),
            },
        };
        assert_eq!(
            atomos_error::said(&stalled),
            "nothing of the answer of registry.test:443 came for 200 ms: 2 bytes of 9 came"
        );
        assert_eq!(
            crate::stood_still(&stalled),
            Some(Duration::from_millis(200))
        );
        let mut empty = Reading::new(&b"x"[..], bound, AT.to_owned());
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
            let read = Reading::new(
                Pieces { bytes: &body, piece },
                Bound::new(most, Duration::ZERO),
                "registry.test:443".to_owned(),
            )
            .read_to_end(&mut taken);
            if body.len() as u64 <= most {
                prop_assert_eq!(read.expect("whole"), body.len());
                prop_assert_eq!(taken, body);
            } else {
                let unread = Unread::from(read.expect_err("longer"));
                let refused = matches!(unread, Unread::Oversized { most: said, .. } if said == most);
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
