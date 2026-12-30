// SPDX-License-Identifier: Apache-2.0

//! An answer's body, read by one bounded read: the one way any client of
//! atomos takes a body (CONTRIBUTING.md §5d rule 38).
//!
//! A caller states its [`Bound`] when it asks -- the most bytes it takes and
//! how long the body is given to arrive -- and gets an [`Answer`]: its
//! status and headers, and its body read within that bound alone, once:
//! whole ([`Answer::read`]) or as it arrives ([`Answer::reader`], decoded
//! where its request accepted codings; [`Answer::undecoded`], as it came),
//! each taking the answer, so that no second read starts the count anew.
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

use std::cell::Cell;
use std::fmt;
use std::io::{self, Read};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use atomos_archive_decoder::Decoder;
use atomos_http::Malformed;
use atomos_http::Response;
use atomos_http::client::{Done, Downloading, Failed};
use atomos_http::coding::{self, Accepted, Coding};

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
    /// The body is coded as its request did not take it: in a coding atomos
    /// does not decode, coded twice over, or said in a `Content-Encoding`
    /// that is no list of codings.
    #[error("the answer is coded as it was not asked for")]
    Coding(#[source] coding::Error),
    /// The body's coding does not decode: its stream is damaged, or names
    /// more memory than RFC 9659 lets a decoder be asked for.
    #[error("the answer's coded body does not decode")]
    Undecodable(#[source] io::Error),
}

/// Why a request came to no success: no answer, an answer whose body was
/// not read whole, or one of a status that is no success -- what a client
/// of an API judges an answer by ([`succeeded`]).
#[derive(Debug, thiserror::Error)]
pub enum Unsucceeded {
    /// No answer came within the request's bound: whether the request was
    /// acted on is not known.
    #[error(transparent)]
    Unanswered(crate::Failure),
    /// An answer came, and its body was not read whole within its bound.
    #[error(transparent)]
    Unread(Unread),
    /// The answer's status is no success, and its body was read whole: the
    /// server's word on why, in the form its API writes.
    #[error("the answer's status is {status}")]
    Unsuccessful {
        /// The status.
        status: u16,
        /// The body it came with.
        body: Vec<u8>,
    },
}

/// What a request `made` came to, judged by its status: the body of a
/// success -- a status of 200 to 299, RFC 9110 section 15.3 -- read whole
/// within the bound it was asked with; the body of any other read as well,
/// since a server says in it why.
///
/// # Errors
///
/// [`Unsucceeded`]: no answer, its body not read whole, or a status that is
/// no success.
pub fn succeeded(made: Result<Answer, crate::Failure>) -> Result<Vec<u8>, Unsucceeded> {
    let answer = made.map_err(Unsucceeded::Unanswered)?;
    let status = answer.status();
    let body = answer.read().map_err(Unsucceeded::Unread)?;
    if (200..300).contains(&status) {
        Ok(body)
    } else {
        Err(Unsucceeded::Unsuccessful { status, body })
    }
}

/// An answer to a request sent with its [`Bound`]: its status and headers,
/// and its body, read within the bound alone.
pub struct Answer {
    response: Response,
    body: Incoming,
    redirects: Vec<String>,
    bound: Bound,
    accepted: Option<Accepted>,
}

impl fmt::Debug for Answer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Answer")
            .field("status", &self.status())
            .field("bound", &self.bound)
            .field("accepted", &self.accepted)
            .finish_non_exhaustive()
    }
}

impl Answer {
    /// The answer `response` is, its body `body` to be read within
    /// `bound`, asked by way of `redirects`; it decodes no coding until its
    /// request's codings are given it ([`Answer::accepting`]).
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
            accepted: None,
        }
    }

    /// The same, its body decoded by its coding, where its request
    /// accepted `accepted` ([`crate::Request::accepting`]).
    pub(crate) fn accepting(mut self, accepted: Option<Accepted>) -> Self {
        self.accepted = accepted;
        self
    }

    /// The coding its body comes in, as its `Content-Encoding` says it,
    /// read by atomos-http's one table: [`Coding::Identity`] where it says
    /// none, and otherwise one its request accepted
    /// ([`crate::Request::accepting`]).
    ///
    /// # Errors
    ///
    /// [`Unread::Coding`]: a coding its request did not accept or atomos
    /// does not decode, codings stacked, or a field that is no list of
    /// codings.
    pub fn coding(&self) -> Result<Coding, Unread> {
        self.decoding().map(|(coding, _)| coding)
    }

    /// Its coding and that coding's decoder, which its request accepted
    /// ([`Accepted::decoding`]): none for `identity`, and every coding
    /// refused where its request accepted none.
    fn decoding(&self) -> Result<(Coding, Option<coding::Decoding>), Unread> {
        let identity = Accepted::identity();
        self.accepted
            .as_ref()
            .unwrap_or(&identity)
            .decoding(self.response.fields().all(coding::CONTENT_ENCODING))
            .map_err(Unread::Coding)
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

    /// Its body, whole, within its bound -- decoded, where its request
    /// accepted codings ([`Answer::reader`]).
    ///
    /// # Errors
    ///
    /// [`Unread`]: a body longer than the bound, late, cut short, a
    /// connection that failed, or a coding not taken or that does not
    /// decode.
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
        self.reader()?.read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    /// Its body as it arrives, within its bound: decoded as it is read,
    /// where its request accepted codings ([`crate::Request::accepting`])
    /// and its `Content-Encoding` names one of them -- both what arrives
    /// and what it decodes to held to the bound's bytes, and the decoder to
    /// RFC 9659's window ([`coding::MEMORY`]) -- and as it came where its
    /// request accepted none. A read past the bound fails with an
    /// [`io::Error`] that holds the [`Unread`], as does every other failure
    /// ([`Unread::from`] takes it back).
    ///
    /// # Errors
    ///
    /// [`Unread::Coding`], where its request accepted codings and its
    /// `Content-Encoding` names another ([`Answer::coding`]).
    pub fn reader(self) -> Result<Content, Unread> {
        let decoding = if self.accepted.is_some() {
            self.decoding()?.1
        } else {
            None
        };
        let most = self.bound.most;
        let arriving = self.undecoded();
        let at = arriving.at.clone();
        let Some(decoding) = decoding else {
            return Ok(Content(Taking::Plain(Box::new(arriving))));
        };
        let failed = Rc::new(Cell::new(None));
        let tapped = Tapped {
            reading: arriving,
            failed: Rc::clone(&failed),
        };
        Ok(Content(Taking::Decoded {
            decoder: decoding(Box::new(tapped), most),
            failed,
            at,
        }))
    }

    /// Its body as it arrives, as the server coded it, within its bound:
    /// for a caller whose request accepted no coding -- a registry's blob,
    /// a device's page -- and for one that keeps the coded bytes themselves
    /// after it has read their coding ([`Answer::coding`]), as the scan
    /// keeps a feed gzip-packed. A read past the bound fails as
    /// [`Answer::reader`]'s does.
    #[must_use]
    pub fn undecoded(self) -> Reading<Incoming> {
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

/// An answer's body as its reader takes it ([`Answer::reader`]): as it
/// arrived, or decoded by its coding, within its bound.
pub struct Content(Taking);

impl fmt::Debug for Content {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let coded = match &self.0 {
            Taking::Plain(_) => false,
            Taking::Decoded { .. } => true,
        };
        formatter
            .debug_struct("Content")
            .field("decoded", &coded)
            .finish_non_exhaustive()
    }
}

/// How a [`Content`] is read.
enum Taking {
    /// As it arrives.
    Plain(Box<Reading<Incoming>>),
    /// Decoded as it arrives: the decoder over what arrives, the failure
    /// of what arrives, kept where it is said ([`Tapped`]), and the host
    /// and port it comes from.
    Decoded {
        decoder: Decoder<'static>,
        failed: Rc<Cell<Option<Unread>>>,
        at: String,
    },
}

/// What arrives of a coded body, beneath its decoder: a failure of it --
/// the bound, the time, the connection -- kept whole for the [`Content`] to
/// say, since a decoder says its input's failure as its own.
struct Tapped {
    reading: Reading<Incoming>,
    failed: Rc<Cell<Option<Unread>>>,
}

impl Read for Tapped {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.reading.read(buffer).map_err(|error| {
            let unread = Unread::from(error);
            let said = io::Error::other(unread.to_string());
            self.failed.set(Some(unread));
            said
        })
    }
}

impl Read for Content {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match &mut self.0 {
            Taking::Plain(reading) => reading.read(buffer),
            Taking::Decoded {
                decoder,
                failed,
                at,
            } => decoder.read(buffer).map_err(|error| {
                io::Error::other(failed.take().unwrap_or_else(|| decoded(error, at)))
            }),
        }
    }
}

/// What a decoder's refusal `error` is, as an answer's body from `at`, a
/// host and port, is said: a body that decodes past its bound is longer
/// than it may be, as a plain one is; any other refusal does not decode.
fn decoded(error: io::Error, at: &str) -> Unread {
    match atomos_archive_decoder::Error::of(&error) {
        Some(atomos_archive_decoder::Error::Expanded { limit, .. }) => Unread::Oversized {
            at: at.to_owned(),
            most: *limit,
        },
        _ => Unread::Undecodable(error),
    }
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
                    // RFC 9112 sections 7.1 and 9.8: a body whose last
                    // chunk came is whole at its connection's close; no
                    // caller reads the trailer section it leaves.
                    if downloading.trailing() {
                        return Ok(0);
                    }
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
/// what [`Answer::undecoded`] reads an answer's body through, over its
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

    use atomos_archive_decoder::Format;
    use atomos_archive_encoder::Method;
    use atomos_archive_methods::{Gzip, Zstd};
    use atomos_http::coding::{self, Accepted, Coding};
    use atomos_testkit::http::{self, Answer, Asked, Cut, Settings};
    use atomos_testkit::timeout::Timeout;
    use proptest::prelude::*;

    use super::{Bound, Reading, Unread};
    use crate::{Came, Failure, Given, Late, Step};

    /// The most a body is read to in the table.
    const MOST: usize = 64;

    /// A server of plain HTTP on the loopback that answers one request with
    /// `head` and then `body`, written in pieces of `piece` bytes, and then
    /// -- where `lingering` -- keeps the connection open until the client has
    /// gone: its address, and the server's thread.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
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
            // Each piece sent at once, not held back until the client has
            // acknowledged the one before.
            stream.set_nodelay(true).expect("sent at once");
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

    /// `body` as `framing` sends it, in chunks of `size` bytes where it is
    /// chunked, its last chunk after them.
    fn framed(framing: &str, body: &[u8], size: usize) -> Vec<u8> {
        if framing != "chunked" {
            return body.to_vec();
        }
        let mut sent = Vec::new();
        for chunk in body.chunks(size) {
            sent.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
            sent.extend_from_slice(chunk);
            sent.extend_from_slice(b"\r\n");
        }
        sent.extend_from_slice(b"0\r\n\r\n");
        sent
    }

    /// How many bytes of a body of `length` bytes, framed as `framing` says
    /// in chunks of `size` bytes, the first `sent` bytes of its framing
    /// carry: every byte of a chunk whose size line came whole.
    fn carried(framing: &str, length: usize, size: usize, sent: usize) -> usize {
        if framing != "chunked" {
            return sent.min(length);
        }
        let (mut at, mut carried) = (0, 0);
        for start in (0..length).step_by(size) {
            let chunk = size.min(length - start);
            at += format!("{chunk:x}\r\n").len();
            carried += sent.saturating_sub(at).min(chunk);
            at += chunk + 2;
        }
        carried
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
                    let read = read(
                        head(framing, length),
                        framed(framing, &body, 7),
                        piece,
                        bound,
                    );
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

    /// The body of an answer of ten bytes, read within `bound`, from a
    /// test's server that sends the head and two of the bytes and then
    /// ends the connection as `cut` says.
    fn cut_after_two(cut: Cut, bound: Bound) -> Result<Vec<u8>, Unread> {
        let server = http::Server::start(
            move |_: &Asked<'_>| {
                Answer::new(200)
                    .with_body(b"0123456789".to_vec())
                    .cut_after(2, cut)
            },
            Settings::closing("a server that fails a body"),
        );
        let url = format!("http://{}/", server.address());
        let answer = client(&url).get(&url).call(bound).expect("an answer");
        answer.read()
    }

    /// Verifies: M0.516. Technique: partition, fault-injection. Oracle:
    /// specification, RFC 9293 section 3.6.1: a connection aborted is
    /// reset, which its peer reads as `ECONNRESET`.
    ///
    /// The two ways a body's connection fails it once its head has come,
    /// which a client of a scanner or a printer carries whole in its own
    /// error: held, nothing more sent, the body is late once its bound's
    /// time is over, and said as its step run out; dropped by a reset, it
    /// is broken, the system's reset kept beneath as the connection's
    /// failure -- in neither case a device gone.
    #[test]
    fn a_body_held_back_is_late_and_one_whose_connection_is_reset_is_broken() {
        let within = Duration::from_millis(300);
        let late = cut_after_two(Cut::Still, Bound::new(10, within));
        assert!(
            matches!(
                &late,
                Err(Unread::Late(Late { step: Step::Body, given: Given::Step(said), .. }))
                    if *said == within
            ),
            "{late:?}"
        );
        let late = match late {
            Err(Unread::Late(late)) => late,
            other => panic!("not late: {other:?}"),
        };
        // The client carries a body late as it carries every step late.
        let late = Failure::Late(late);
        assert!(
            matches!(
                &late,
                Failure::Late(Late {
                    step: Step::Body,
                    ..
                })
            ),
            "{late:?}"
        );
        assert!(!late.device_gone());
        let dropped = cut_after_two(Cut::Reset, Bound::new(10, Timeout::Answer.duration()));
        let failure = match dropped {
            Err(Unread::Broken(failure)) => failure,
            other => panic!("not broken: {other:?}"),
        };
        assert!(
            matches!(&failure, Failure::Connection { cause, .. }
                if cause.kind() == std::io::ErrorKind::ConnectionReset),
            "{failure:?}"
        );
        assert!(!failure.device_gone());
        let said = atomos_error::said(&Unread::Broken(failure));
        assert!(said.starts_with("the connection to "), "{said}");
    }

    /// Partition and boundary: an answer of a success -- 200, and 299 at
    /// the class's end -- is its body; one of a client's or a server's
    /// error is its status with its body, read whole as well; a body not
    /// read whole is said as unread whatever the status; no answer is said
    /// as none. The oracle is RFC 9110 section 15.3: 2xx alone is a
    /// success. What an etcd client and a Kubernetes client judge an
    /// answer by.
    #[test]
    fn an_answer_succeeded_by_a_status_of_200_to_299_alone() {
        let bound = Bound::new(MOST as u64, Timeout::Answer.duration());
        let asked = |status: &str, body: &[u8]| {
            let head = format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            let (url, server) = serving(head, body.to_vec(), 4096, false);
            let made = client(&url).get(&url).call(bound);
            let judged = super::succeeded(made);
            server.join().expect("the server");
            judged
        };
        assert_eq!(asked("200 OK", b"{}").expect("a success"), b"{}");
        assert_eq!(asked("299 Fine", b"x").expect("a success"), b"x");
        for (status, code) in [("400 Bad Request", 400), ("503 Unavailable", 503)] {
            let judged = asked(status, b"why");
            assert!(
                matches!(&judged, Err(super::Unsucceeded::Unsuccessful { status, body })
                    if *status == code && body == b"why"),
                "{judged:?}"
            );
        }
        let refused = asked("409 Conflict", b"").expect_err("no success");
        assert_eq!(refused.to_string(), "the answer's status is 409");
        let (url, server) = serving(head("length", 10), b"01234".to_vec(), 1, false);
        let cut = super::succeeded(client(&url).get(&url).call(bound));
        server.join().expect("the server");
        assert!(
            matches!(
                &cut,
                Err(super::Unsucceeded::Unread(Unread::CutShort { .. }))
            ),
            "{cut:?}"
        );
        let unanswered = super::succeeded(Err(Failure::Unconnected {
            at: "192.0.2.1:80".to_owned(),
            cause: std::io::ErrorKind::ConnectionRefused.into(),
        }))
        .expect_err("no answer");
        assert!(matches!(
            unanswered,
            super::Unsucceeded::Unanswered(Failure::Unconnected { .. })
        ));
        assert_eq!(
            unanswered.to_string(),
            "no connection to 192.0.2.1:80 could be made"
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

        /// Verifies: CONTRIBUTING.md §5d rule 38 (the one bounded read). Technique: property. Oracle: specification.
        ///
        /// However a server's answer over plain TCP arrives -- its head and
        /// body split at any byte, each piece sent at once --, in whatever
        /// reads its caller takes it, framed by its length, by chunks of any
        /// size or by the connection's end, and cut at any byte: what the
        /// body's reader hands on is the body's own beginning, each byte once
        /// and in its place -- all that came of it, and all of it where
        /// nothing was cut, or where only its last chunk's trailer was --,
        /// and a body cut before its length or its last chunk is said cut
        /// short. A right answer never comes out with a stretch twice, as
        /// gmplib.org's server sent GMP's archive (fetchsplice). The cut
        /// falls anywhere, around the head's end and a few bytes before the
        /// answer's end, beside none; lengths, pieces, chunks and reads small
        /// and large. The oracle is RFC 9112 sections 6 to 8 and the body
        /// sent, a count of four bytes a position, so that no stretch of it
        /// can stand twice unseen.
        #[test]
        fn what_a_body_hands_on_is_its_own_beginning_however_it_arrives_and_is_cut(
            length in prop_oneof![Just(0_usize), 1_usize..64, 0_usize..40_000],
            framing in prop_oneof![Just("length"), Just("chunked"), Just("close")],
            chunk in prop_oneof![1_usize..16, 1_usize..20_000],
            piece in prop_oneof![1_usize..64, 1_usize..20_000],
            taking in prop_oneof![1_usize..64, 1_usize..70_000],
            spot in prop_oneof![
                Just(Spot::Nowhere),
                any::<proptest::sample::Index>().prop_map(Spot::Anywhere),
                (-3_isize..=3).prop_map(Spot::Head),
                (0_usize..12).prop_map(Spot::End),
            ],
        ) {
            let body: Vec<u8> = (0_u32..)
                .flat_map(u32::to_be_bytes)
                .take(length)
                .collect();
            let head = head(framing, length);
            let mut answer = head.clone().into_bytes();
            answer.extend(framed(framing, &body, chunk));
            let whole = answer.len();
            let sent = spot.at(head.len(), whole);
            answer.truncate(sent);
            let (url, server) = serving(String::new(), answer, piece, false);
            let bound = Bound::new(1 << 20, Timeout::Answer.duration());
            let Ok(asked) = client(&url).get(&url).call(bound) else {
                server.join().expect("the server");
                prop_assert!(sent < head.len(), "no answer, its head sent: {sent} bytes");
                return Ok(());
            };
            let mut reader = asked.undecoded();
            let (mut taken, mut buffer) = (Vec::new(), vec![0_u8; taking]);
            let ended = loop {
                match reader.read(&mut buffer) {
                    Ok(0) => break Ok(()),
                    Ok(read) => taken.extend_from_slice(&buffer[..read]),
                    Err(error) => break Err(Unread::from(error)),
                }
            };
            drop(reader);
            server.join().expect("the server");
            prop_assert_eq!(&taken[..], &body[..taken.len()]);
            let came = carried(framing, length, chunk, sent.saturating_sub(head.len()));
            match ended {
                Ok(()) if framing == "close" => prop_assert_eq!(taken.len(), came),
                Ok(()) => prop_assert_eq!(taken.len(), body.len()),
                Err(unread) => {
                    let cut = framing != "close" && sent < whole;
                    prop_assert!(cut, "{framing}: {sent} of {whole}");
                    prop_assert!(matches!(unread, Unread::CutShort { .. }), "{unread:?}");
                    prop_assert_eq!(taken.len(), came);
                }
            }
        }
    }

    /// Where the property's answer is cut: nowhere, at any byte, a few
    /// bytes either side of its head's end, or a few before its own end.
    #[derive(Debug, Clone)]
    enum Spot {
        Nowhere,
        Anywhere(proptest::sample::Index),
        Head(isize),
        End(usize),
    }

    impl Spot {
        /// How many bytes of an answer of `whole` bytes, its head `head`
        /// long, are sent.
        fn at(&self, head: usize, whole: usize) -> usize {
            match self {
                Self::Nowhere => whole,
                Self::Anywhere(index) => index.index(whole + 1),
                Self::Head(offset) => head.saturating_add_signed(*offset).min(whole),
                Self::End(back) => whole.saturating_sub(*back),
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

    /// A server of plain HTTP on the loopback that answers every request
    /// with `answer`: its address, and the server, which keeps what it
    /// heard.
    fn answering(
        answer: atomos_testkit::http::Answer,
    ) -> (
        String,
        atomos_testkit::http::Server<impl atomos_testkit::http::Origin>,
    ) {
        let server = atomos_testkit::http::Server::start(
            move |_: &atomos_testkit::http::Asked<'_>| answer.clone(),
            atomos_testkit::http::Settings::closing("a coded answer"),
        );
        (format!("http://{}/", server.address()), server)
    }

    /// An answer of 200 with `body`, said to be coded in `coding`.
    fn coded_answer(coding: &str, body: Vec<u8>) -> atomos_testkit::http::Answer {
        atomos_testkit::http::Answer::new(200)
            .with("Content-Encoding", coding)
            .with_body(body)
    }

    /// The one request `server` heard: its `Accept-Encoding` and
    /// `Content-Encoding`, and its body.
    fn heard(
        server: &atomos_testkit::http::Server<impl atomos_testkit::http::Origin>,
    ) -> (Option<String>, Option<String>, Vec<u8>) {
        server.record(|record| {
            assert_eq!(record.exchanges.len(), 1, "{record:?}");
            let exchange = &record.exchanges[0];
            let text = |name| exchange.request.fields().text(name).map(str::to_owned);
            (
                text("Accept-Encoding"),
                text("Content-Encoding"),
                exchange.body.clone(),
            )
        })
    }

    /// gzip at zlib's own default level.
    const GZIP: Gzip = Gzip(6);

    /// Zstandard at libzstd's own default level.
    const ZSTD: Zstd = Zstd(3);

    /// The body `server`'s one request carried, sent coded by `method`:
    /// what it heard of the codings, and that body decoded as `format`.
    fn sent_coded<M, F>(
        method: M,
        format: F,
        body: &[u8],
    ) -> (Option<String>, Option<String>, Vec<u8>)
    where
        M: Method,
        F: Format,
        Coding: From<M> + From<F>,
    {
        let (url, server) = answering(atomos_testkit::http::Answer::new(200));
        let answer = client(&url)
            .post(&url)
            .send_coded(body, method, Bound::new(8, Timeout::Answer.duration()))
            .expect("an answer");
        assert_eq!(answer.status(), 200);
        let (accepted, said, sent) = heard(&server);
        assert!(sent.len() < body.len() / 4, "{}", sent.len());
        let mut decoded = Vec::new();
        coding::decoder(format, sent.as_slice(), body.len() as u64)
            .read_to_end(&mut decoded)
            .expect("decoded");
        (accepted, said, decoded)
    }

    /// Verifies: a request's body is sent coded by a method, its
    /// `Content-Encoding` saying so. Technique: every method HTTP carries,
    /// and a host not reached. Oracle: the body the server heard, decoded by
    /// the one decoder, is the body sent.
    #[test]
    fn a_body_is_sent_coded_and_said_so() {
        let body = b"a request's body, as a shipper sends it, ".repeat(64);
        assert_eq!(
            sent_coded(GZIP, Gzip::default(), &body),
            (None, Some("gzip".to_owned()), body.clone())
        );
        assert_eq!(
            sent_coded(ZSTD, Zstd::default(), &body),
            (None, Some("zstd".to_owned()), body.clone())
        );
        // A host its program does not reach: refused before it is coded.
        let refused = crate::tests::client(crate::policy::LOCATION)
            .post("https://elsewhere.test/")
            .send_coded(&body, ZSTD, Bound::new(8, Timeout::Answer.duration()))
            .expect_err("unreached");
        assert!(matches!(refused, Failure::Unreached { .. }), "{refused:?}");
    }

    /// Verifies: an answer is decoded by its coding within its bound where
    /// its request accepted it, refused where it did not, and taken as it
    /// came where its request accepted none. Technique: partition over the
    /// codings, the acceptance, a damaged stream and boundary values of the
    /// bound. Oracle: the body before it was coded, and each refusal's
    /// documented meaning.
    #[test]
    fn an_answer_is_decoded_within_its_bound_where_its_request_accepted_its_coding() {
        let body = b"an answer's body, ".repeat(64);
        let most = body.len() as u64;
        let bound = Bound::new(most, Timeout::Answer.duration());
        let asked = |answer, accepted: Option<Accepted>, bound| {
            let (url, server) = answering(answer);
            let asking = client(&url);
            let mut request = asking.get(&url);
            if let Some(accepted) = accepted {
                request = request.accepting(accepted);
            }
            let answer = request.call(bound).expect("an answer");
            let coding = answer.coding();
            let read = answer.read();
            (heard(&server).0, coding, read)
        };
        let all = || {
            Some(
                Accepted::identity()
                    .and(Zstd::default())
                    .and(Gzip::default()),
            )
        };
        for (coding, coded) in [
            (Coding::Identity, body.clone()),
            (Coding::Gzip, coding::encoded(GZIP, &body).expect("coded")),
            (Coding::Zstd, coding::encoded(ZSTD, &body).expect("coded")),
        ] {
            let (accepted, said, read) =
                asked(coded_answer(coding.word(), coded.clone()), all(), bound);
            assert_eq!(accepted.as_deref(), Some("zstd, gzip"));
            assert_eq!(said.expect("its coding"), coding);
            assert_eq!(read.expect("decoded"), body, "{coding}");
            // As long as its bound decoded, and a byte longer refused.
            let shorter = Bound::new(most - 1, Timeout::Answer.duration());
            let (_, _, read) = asked(coded_answer(coding.word(), coded.clone()), all(), shorter);
            let unread = read.expect_err("longer than its bound");
            assert!(
                matches!(unread, Unread::Oversized { most: said, .. } if said == most - 1),
                "{coding}: {unread:?}"
            );
            // Taken as it came where the request accepted none.
            let (accepted, _, read) =
                asked(coded_answer(coding.word(), coded.clone()), None, bound);
            assert_eq!(accepted, None);
            assert_eq!(read.expect("as it came"), coded, "{coding}");
        }
        // Accepting identity alone says so.
        let (accepted, said, read) = asked(
            atomos_testkit::http::Answer::new(200).with_body(body.clone()),
            Some(Accepted::identity()),
            bound,
        );
        assert_eq!(accepted.as_deref(), Some("identity"));
        assert_eq!(said.expect("no coding"), Coding::Identity);
        assert_eq!(read.expect("as it is"), body);
        // A coding the request did not accept, one atomos does not decode,
        // and codings stacked: refused, said in the client's words.
        for (said, accepted, refusal) in [
            (
                "gzip",
                Accepted::identity(),
                "the body is coded in gzip, which was not accepted",
            ),
            (
                "zstd",
                Accepted::identity().and(Gzip::default()),
                "the body is coded in zstd, which was not accepted",
            ),
            (
                "br",
                Accepted::identity().and(Gzip::default()),
                "the body is coded in \"br\", which is no coding atomos decodes",
            ),
            (
                "gzip, zstd",
                Accepted::identity().and(Gzip::default()),
                "the body is coded 2 times over, and is decoded only where it is coded once",
            ),
        ] {
            let (_, coding, read) = asked(coded_answer(said, body.clone()), Some(accepted), bound);
            let unread = read.expect_err("refused");
            assert!(matches!(&unread, Unread::Coding(_)), "{said}: {unread:?}");
            assert_eq!(
                atomos_error::said(&unread),
                format!("the answer is coded as it was not asked for: {refusal}")
            );
            assert!(matches!(coding, Err(Unread::Coding(_))), "{said}");
            assert_eq!(
                unread.to_string(),
                "the answer is coded as it was not asked for"
            );
        }
        // A stream that is not of its coding.
        let (_, _, read) = asked(coded_answer("gzip", body.clone()), all(), bound);
        let unread = read.expect_err("damaged");
        assert!(matches!(&unread, Unread::Undecodable(_)), "{unread:?}");
        assert!(
            atomos_error::said(&unread)
                .starts_with("the answer's coded body does not decode: the gzip stream "),
            "{}",
            atomos_error::said(&unread)
        );
        assert_eq!(
            unread.to_string(),
            "the answer's coded body does not decode"
        );
    }

    /// Verifies: a coded body's own failures as it arrives -- its bound
    /// as it came, its time, its end before its framing's -- are said as a
    /// plain body's are, not as the decoder's. Technique: partition.
    /// Oracle: each refusal's documented meaning.
    #[test]
    fn a_coded_body_that_fails_as_it_arrives_is_said_as_a_plain_one_is() {
        // Incompressible bytes coded, drawn from the workspace's one seeded
        // stream: longer as they come than decoded.
        let mut stream = atomos_syscall_process::random::Seeded::new(0x9e37_79b9);
        let body: Vec<u8> = (0..4096).map(|_| stream.draw().to_le_bytes()[0]).collect();
        let coded = coding::encoded(GZIP, &body).expect("coded");
        assert!(coded.len() > body.len());
        let (url, _server) = answering(coded_answer("gzip", coded.clone()));
        let read = client(&url)
            .get(&url)
            .accepting(Accepted::identity().and(Gzip::default()))
            .call(Bound::new(body.len() as u64, Timeout::Answer.duration()))
            .expect("an answer")
            .read();
        assert!(
            matches!(read, Err(Unread::Oversized { most, .. }) if most == body.len() as u64),
            "{read:?}"
        );
        // Cut halfway: its framing says more than came.
        let (url, _server) = answering(
            coded_answer("gzip", coded.clone())
                .cut_after(coded.len() / 2, atomos_testkit::http::Cut::Closed),
        );
        let read = client(&url)
            .get(&url)
            .accepting(Accepted::identity().and(Gzip::default()))
            .call(Bound::new(1 << 20, Timeout::Answer.duration()))
            .expect("an answer")
            .read();
        assert!(matches!(read, Err(Unread::CutShort { .. })), "{read:?}");
        // Its first byte comes, the rest never: late.
        let within = Duration::from_millis(300);
        let (url, server) = serving(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 10\r\n\r\n".to_owned(),
            vec![0x1f],
            1,
            true,
        );
        let mut reader = client(&url)
            .get(&url)
            .accepting(Accepted::identity().and(Gzip::default()))
            .call(Bound::new(1 << 20, within))
            .expect("an answer")
            .reader()
            .expect("its reader");
        assert_eq!(format!("{reader:?}"), "Content { decoded: true, .. }");
        let late = Unread::from(reader.read_to_end(&mut Vec::new()).expect_err("late"));
        assert!(
            matches!(
                late,
                Unread::Late(Late { step: Step::Body, given: Given::Step(said), .. })
                    if said == within
            ),
            "{late:?}"
        );
        drop(reader);
        server.join().expect("the server");
        let (url, _server) =
            answering(atomos_testkit::http::Answer::new(200).with_body(b"as it came".to_vec()));
        let reader = client(&url)
            .get(&url)
            .call(Bound::new(64, Timeout::Answer.duration()))
            .expect("an answer")
            .reader()
            .expect("its reader");
        assert_eq!(format!("{reader:?}"), "Content { decoded: false, .. }");
    }
}
