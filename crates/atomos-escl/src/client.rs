// SPDX-License-Identifier: Apache-2.0

//! A scanner asked over the one HTTPS client: its capabilities and status
//! read, a job started, its pages streamed into what the caller writes
//! them to, and the job cancelled.
//!
//! Each request follows no redirect -- its client's policy follows none,
//! and answers a redirect as any other status -- and takes every status as
//! an answer to read, never as a failure of the request, and bounds every
//! step: the connection -- a TLS handshake among it -- and the request
//! sent are waited for 30 seconds at most, so that a device that takes a
//! connection and never says a word cannot hold a caller for ever. A
//! document -- capabilities, status -- is waited for 30 seconds at most,
//! for its head and again for its body, and read up to a megabyte; more is
//! refused. A page is waited for ten minutes at most, its head and its body
//! each: a flatbed scanning at its highest resolution answers only once its
//! carriage is through, and a page is copied through a buffer of 64 KiB as
//! it arrives, never held whole. The whole of a request is bounded by its
//! steps and its body together; a job started and a job cancelled are
//! answered within a document's bounds, and of their answers only the
//! status and a job's `Location` are read.
//!
//! What a device says it cannot do yet is asked again (SC-22, as
//! sane-airscan asks): a 503 -- and, for a job, a 409 -- after a second,
//! ten times at most for a document or a job, thirty for a page, a 404 or
//! 410 for a job's first page too where the scanner's [`Quirks`] say so.
//! Each pause is the caller's [`Patience`], which ends the wait where the
//! caller cancels. A job refused every time is said as the condition the
//! scanner's status shows, busy where it shows none.
//!
//! Where the quirks say so, every request after the capabilities names
//! `localhost` as its `Host`, or the scanner's address with its port
//! written even where it is the scheme's -- `localhost` where both say so
//! -- in place of the one the HTTPS client writes, which leaves the
//! scheme's port out; and each page from the feeder after the first is asked for a
//! second after the page before arrived at the earliest, what is left of
//! that second waited as the retries' pauses are.
//!
//! A network lost in the middle of a page, or while its head is awaited,
//! is noticed within ten seconds of the scanner's last word (SC-7), not
//! when the ten minutes end: the client `atomos_https::Client::for_device`
//! makes watches each connection by the kernel's probes, which a scanner
//! that is only slow answers and one whose network is gone does not
//! (roadmap M22.96). The read then fails, and the request is
//! [`Error::Unreachable`].

use std::io::{Read as _, Write};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use atomos_http_agent::policy::Steps;
use atomos_http_agent::{Answer, Bound, Failure, Request, Unread};

use crate::Malformed;
use crate::capabilities::{self, Capabilities, Input};
use crate::condition::{self, Condition};
use crate::location;
use crate::quirks::Quirks;
use crate::settings::Settings;
use crate::status::{self, Status};

/// How long a connection, a request sent, and a document's head and its
/// body are each waited for.
const DOCUMENT: Duration = Duration::from_secs(30);

/// How long a page's head, and its body, are waited for.
const PAGE: Duration = Duration::from_mins(10);

/// The longest document read.
const LONGEST_DOCUMENT: u64 = 1024 * 1024;

/// The longest page read: twice the largest a scanner of eSCL sends --
/// a page of the longest platen, US Legal, at 1,200 dots an inch in colour
/// of 16 bits a channel, unpacked, is 10,200 by 16,800 dots of six bytes,
/// 1.03 GB -- so that only an answer that never ends is cut off.
const LONGEST_PAGE: u64 = 2 << 30;

/// The buffer a page is copied through.
const COPIED: usize = 64 * 1024;

/// How long is waited before a request is made again.
const PAUSE: Duration = Duration::from_secs(1);

/// How many times a document or a job is asked for again.
const RETRIES: u32 = 10;

/// How many times a page is asked for again.
const PAGE_RETRIES: u32 = 30;

/// How long after a page from the feeder arrived the next is asked for at
/// the earliest, where the scanner's quirks say so.
const SETTLING: Duration = Duration::from_secs(1);

/// How a job waits between retries, and how a caller stops it.
pub trait Patience {
    /// Waits `pause`: true after it, false where the caller cancelled --
    /// the scan service's cancel. A test's waits for nothing.
    fn wait(&self, pause: Duration) -> bool;
}

/// A scanner at one base address, asked through one client -- which a
/// clone shares.
#[derive(Debug, Clone)]
pub struct Scanner {
    client: atomos_http_agent::Client,
    base: String,
    quirks: Quirks,
    host: Option<String>,
    document: Duration,
    page: Duration,
}

/// A job a scanner took.
#[derive(Debug)]
pub struct Job {
    location: String,
    input: Input,
    delivered: AtomicU32,
    arrived: Mutex<Option<Instant>>,
}

impl Clone for Job {
    /// The job as it stands: its address, its input, how many pages it
    /// delivered and when the last arrived -- what a thread of its own
    /// stops it by, while the one that asked for its pages has ended.
    fn clone(&self) -> Self {
        Self {
            location: self.location.clone(),
            input: self.input,
            delivered: AtomicU32::new(self.delivered.load(Ordering::SeqCst)),
            arrived: Mutex::new(*self.arrived.lock().unwrap_or_else(PoisonError::into_inner)),
        }
    }
}

impl Job {
    /// Its address.
    #[must_use]
    pub fn location(&self) -> &str {
        &self.location
    }
}

/// A page, as it was written to its sink.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    /// Its format, the media type the scanner said, in lower case and
    /// without parameters; `application/octet-stream` where it said none.
    pub format: String,
    /// How many bytes it has.
    pub bytes: u64,
}

/// Why a scanner could not be asked, or its answer used.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// No answer: the scanner could not be connected to, or the
    /// connection failed.
    #[error("the scanner could not be reached")]
    Unreachable(#[source] Failure),
    /// An answer of a status the request has no use for.
    #[error("the scanner answered with status {status}")]
    Answered {
        /// The status.
        status: u16,
    },
    /// A document that could not be read, or a job's address.
    #[error("the scanner's answer could not be read")]
    Malformed(#[from] Malformed),
    /// A document longer than 1 MiB, or a page longer than 2 GiB.
    #[error("the scanner's answer is longer than it may be")]
    Oversized,
    /// A condition of the scanner's that stops the job.
    #[error("{0}")]
    Condition(Condition),
    /// The caller cancelled while a request waited to be made again.
    #[error("the scan was cancelled")]
    Cancelled,
    /// The page could not be written where it goes.
    #[error("the page could not be written")]
    Sink(#[source] std::io::Error),
    /// An answer whose body did not arrive whole: it ended before the
    /// length it said, its chunks were cut off, it stood still, its
    /// framing broke, or what took it failed -- the client's refusal
    /// beneath, with how much of it came.
    #[error("the scanner's answer did not arrive whole")]
    Truncated(#[source] Unread),
}

/// What one request came to: done, or to be made again.
enum Attempt<T> {
    Done(T),
    Again,
}

impl Scanner {
    /// The scanner whose eSCL is at `base` -- `<scheme>://<host>:<port>/<rs>`,
    /// `rs` from its DNS-SD record (`eSCL` by default) -- asked through
    /// `client`.
    #[must_use]
    pub fn new(client: impl Into<atomos_http_agent::Client>, base: &str) -> Self {
        Self {
            client: client.into(),
            base: base.trim_end_matches('/').to_owned(),
            quirks: Quirks::default(),
            host: None,
            document: DOCUMENT,
            page: PAGE,
        }
    }

    /// The scanner, its connections, requests and documents bounded by
    /// `document` and its pages by `page`, in place of 30 seconds and ten
    /// minutes: a caller's that waits less -- the scan service's question
    /// whether a device on USB scans, a test's.
    #[must_use]
    pub fn with_bounds(self, document: Duration, page: Duration) -> Self {
        Self {
            document,
            page,
            ..self
        }
    }

    /// The scanner, with what it needs beyond the protocol.
    #[must_use]
    pub fn with_quirks(self, quirks: Quirks) -> Self {
        let host = named_host(&self.base, quirks);
        Self {
            quirks,
            host,
            ..self
        }
    }

    /// Its capabilities: asked again after a second where the scanner
    /// answers 503, ten times at most.
    ///
    /// # Errors
    ///
    /// [`Error`] where it could not be reached, answered 503 every time or
    /// another status than 200, a document longer than a megabyte, cut
    /// short, or one that could not be read; [`Error::Cancelled`] where
    /// `patience` was cancelled.
    pub fn capabilities(&self, patience: &dyn Patience) -> Result<Capabilities, Error> {
        Ok(capabilities::read(&self.document(
            "ScannerCapabilities",
            None,
            patience,
        )?)?)
    }

    /// Its status, asked again as its capabilities are.
    ///
    /// # Errors
    ///
    /// [`Error`] as [`Scanner::capabilities`].
    pub fn status(&self, patience: &dyn Patience) -> Result<Status, Error> {
        Ok(status::read(&self.document(
            "ScannerStatus",
            self.host.as_deref(),
            patience,
        )?)?)
    }

    /// The job of `settings`, started: asked again after a second where
    /// the scanner answers 503 or 409, ten times at most.
    ///
    /// # Errors
    ///
    /// [`Error::Condition`] where the scanner refused every time -- the
    /// condition its status then shows, busy where none --
    /// [`Error::Cancelled`] where `patience` was cancelled,
    /// [`Error::Malformed`] where it answered 201 with no `Location` a job
    /// can be found at, and [`Error`] as [`Scanner::capabilities`] where it
    /// could not be reached or answered another status.
    pub fn start(&self, settings: &Settings, patience: &dyn Patience) -> Result<Job, Error> {
        let body = settings.xml();
        let url = format!("{}/ScanJobs", self.base);
        let started = retried(RETRIES, patience, || {
            let answer = named(
                self.bounded(self.client.post(&url), self.document),
                self.host.as_deref(),
            )
            .header("Content-Type", "text/xml")
            .send(&body, self.answered())
            .map_err(Error::Unreachable)?;
            match answer.status() {
                201 => {
                    let header = answer.header("location").unwrap_or_default();
                    Ok(Attempt::Done(location::read(&self.base, header)?))
                }
                409 | 503 => Ok(Attempt::Again),
                status => Err(Error::Answered { status }),
            }
        })?;
        match started {
            Some(location) => Ok(Job {
                location,
                input: settings.input,
                delivered: AtomicU32::new(0),
                arrived: Mutex::new(None),
            }),
            None => Err(self.refused(settings.input, patience)),
        }
    }

    /// The next page of `job`, copied into `sink`; none where the job has
    /// no more. Asked again after a second where the scanner answers 503,
    /// thirty times at most, and where it answers 404 or 410 for the first
    /// page of a scanner whose quirks say so; the scanner's status read
    /// before each request where they say that; and, from the feeder, a
    /// second after the page before arrived at the earliest, where they say
    /// that.
    ///
    /// # Errors
    ///
    /// [`Error::Condition`] where the scanner was not ready every time --
    /// the condition its status then shows, busy where none --
    /// [`Error::Cancelled`] where `patience` was cancelled,
    /// [`Error::Sink`] where `sink` would not take the page,
    /// [`Error::Truncated`] where the page did not arrive whole, and [`Error`] as
    /// [`Scanner::capabilities`] where the scanner could not be reached or
    /// answered another status.
    pub fn next(
        &self,
        job: &Job,
        sink: &mut dyn Write,
        patience: &dyn Patience,
    ) -> Result<Option<Page>, Error> {
        let url = location::below(&job.location, "NextDocument");
        let first = job.delivered.load(Ordering::SeqCst) == 0;
        let arrived = *job.arrived.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(arrived) = arrived {
            let left = SETTLING.saturating_sub(arrived.elapsed());
            if !left.is_zero() && !patience.wait(left) {
                return Err(Error::Cancelled);
            }
        }
        let fetched = retried(PAGE_RETRIES, patience, || {
            if self.quirks.status_before_load {
                self.status(patience)?;
            }
            let answer = named(
                self.bounded(self.client.get(&url), self.page),
                self.host.as_deref(),
            )
            .call(Bound::new(LONGEST_PAGE, self.page))
            .map_err(Error::Unreachable)?;
            match answer.status() {
                200 => Ok(Attempt::Done(Some(copied(answer, sink)?))),
                503 => Ok(Attempt::Again),
                404 | 410 if first && self.quirks.retry_on_missing_first_page => Ok(Attempt::Again),
                404 | 410 => Ok(Attempt::Done(None)),
                status => Err(Error::Answered { status }),
            }
        })?;
        let page = fetched.ok_or_else(|| self.refused(job.input, patience))?;
        if page.is_some() {
            job.delivered.fetch_add(1, Ordering::SeqCst);
            if self.quirks.pause_between_feeder_pages && job.input != Input::Platen {
                *job.arrived.lock().unwrap_or_else(PoisonError::into_inner) = Some(Instant::now());
            }
        }
        Ok(page)
    }

    /// `job` cancelled; a job the scanner no longer knows of -- 404, 410 --
    /// is gone already.
    ///
    /// # Errors
    ///
    /// [`Error`] where the scanner could not be reached, or answered
    /// another status than one of success or of a job gone.
    pub fn cancel(&self, job: &Job) -> Result<(), Error> {
        let answer = named(
            self.bounded(self.client.delete(&job.location), self.document),
            self.host.as_deref(),
        )
        .call(self.answered())
        .map_err(Error::Unreachable)?;
        match answer.status() {
            200..=299 | 404 | 410 => Ok(()),
            status => Err(Error::Answered { status }),
        }
    }

    /// The document `name` below the base, up to a megabyte of it, its
    /// request naming `host` where one is given: asked again after each
    /// pause of `patience` where the scanner answers 503, [`RETRIES`] times
    /// at most.
    fn document(
        &self,
        name: &str,
        host: Option<&str>,
        patience: &dyn Patience,
    ) -> Result<Vec<u8>, Error> {
        let url = format!("{}/{name}", self.base);
        let read = retried(RETRIES, patience, || {
            let answer = named(self.bounded(self.client.get(&url), self.document), host)
                .call(self.answered())
                .map_err(Error::Unreachable)?;
            match answer.status() {
                200 => answer.read().map(Attempt::Done).map_err(received),
                503 => Ok(Attempt::Again),
                status => Err(Error::Answered { status }),
            }
        })?;
        read.ok_or(Error::Answered { status: 503 })
    }

    /// `request` bounded at every step: its connection and the request
    /// sent by the scanner's document bound, its answer's head by
    /// `receive` -- and its body by the [`Bound`] it is made with -- and
    /// the whole of it by its steps and `receive` again, for the body,
    /// together.
    fn bounded<'a, B>(&self, request: Request<'a, B>, receive: Duration) -> Request<'a, B> {
        let steps = Steps {
            resolve: None,
            connect: Some(self.document),
            send: Some(self.document),
            send_body: Some(self.document),
            answer: Some(receive),
        };
        request
            .steps(steps)
            .within(steps.total().saturating_add(receive))
    }

    /// The bound of a document's answer: a megabyte, arrived within the
    /// scanner's document bound.
    const fn answered(&self) -> Bound {
        Bound::new(LONGEST_DOCUMENT, self.document)
    }

    /// What a scanner that refused every time is said to be: the condition
    /// its status shows for `input`, busy where it shows none or cannot be
    /// read -- read with `patience`.
    fn refused(&self, input: Input, patience: &dyn Patience) -> Error {
        let shown = self
            .status(patience)
            .ok()
            .and_then(|status| condition::of(&status, input));
        Error::Condition(shown.unwrap_or(Condition::Busy))
    }
}

/// The `Host` every request after the capabilities names for a scanner at
/// `base` with `quirks`: `localhost`, or its address with its port written
/// -- the scheme's where `base` names none -- or none, where the client's
/// own is the one, or `base` is no address the client reads.
fn named_host(base: &str, quirks: Quirks) -> Option<String> {
    if quirks.localhost_as_host {
        return Some("localhost".to_owned());
    }
    if !quirks.port_in_host {
        return None;
    }
    atomos_http_agent::Address::read(base)
        .ok()
        .map(|address| address.authority())
}

/// `request`, naming `host` as its `Host` where one is given -- in place of
/// the one the client writes.
fn named<'a, B>(request: Request<'a, B>, host: Option<&str>) -> Request<'a, B> {
    match host {
        Some(host) => request.header("Host", host),
        None => request,
    }
}

/// `attempt` made, and again after each pause of `patience` while it
/// asks to be, `retries` times at most: what it came to, or none where
/// it asked to be made again every time.
fn retried<T>(
    retries: u32,
    patience: &dyn Patience,
    mut attempt: impl FnMut() -> Result<Attempt<T>, Error>,
) -> Result<Option<T>, Error> {
    for retry in 0..=retries {
        if retry > 0 && !patience.wait(PAUSE) {
            return Err(Error::Cancelled);
        }
        if let Attempt::Done(done) = attempt()? {
            return Ok(Some(done));
        }
    }
    Ok(None)
}

/// The page `response` holds, copied into `sink` through a buffer of
/// [`COPIED`] bytes.
fn copied(response: Answer, sink: &mut dyn Write) -> Result<Page, Error> {
    let format = response
        .header("content-type")
        .and_then(|value| value.split(';').next())
        .map(|media| media.trim().to_ascii_lowercase())
        .filter(|media| !media.is_empty())
        .unwrap_or_else(|| "application/octet-stream".to_owned());
    let mut reader = response.reader();
    let mut buffer = vec![0; COPIED];
    let mut bytes = 0;
    loop {
        let read = reader
            .read(&mut buffer)
            .map_err(|error| received(error.into()))?;
        if read == 0 {
            return Ok(Page { format, bytes });
        }
        sink.write_all(&buffer[..read]).map_err(Error::Sink)?;
        bytes += read as u64;
    }
}

/// What a failure to read an answer's body is: one longer than its bound,
/// one cut short -- before the end its framing says, or, over TLS, by a
/// connection that ended without TLS's closure before it was whole -- one
/// still arriving when its time was over, or late by the request's whole
/// -- said as the client says it, with the time and how much came -- a
/// connection that failed, said as the client's failure of it; or one cut
/// short, one that stood still, one whose framing broke or that could not
/// be taken, which did not arrive whole: the client's refusal held whole,
/// with how much came.
fn received(unread: Unread) -> Error {
    match unread {
        Unread::Oversized { .. } => Error::Oversized,
        Unread::Late(late) => Error::Unreachable(Failure::Late(late)),
        Unread::Broken(failure @ Failure::Connection { .. }) => Error::Unreachable(failure),
        // Cut short or stood still: the client's refusal, with how much
        // of the body came.
        unread @ (Unread::CutShort { .. }
        | Unread::Stalled { .. }
        | Unread::Broken(_)
        | Unread::Untaken(_)) => Error::Truncated(unread),
    }
}

#[cfg(test)]
mod tests {
    use atomos_http_agent::{Failure, Given, Late, Step, Unread};

    use super::{Error, Job, named_host, received};
    use crate::quirks::Quirks;

    #[test]
    fn a_job_cloned_is_the_job_as_it_stands() {
        // Oracle: the clone stops the same job -- its address -- and
        // carries what the job knew when it was taken; the original goes
        // on counting alone.
        let arrived = std::time::Instant::now();
        let job = Job {
            location: "https://192.0.2.1/eSCL/ScanJobs/7".to_owned(),
            input: crate::capabilities::Input::Feeder,
            delivered: std::sync::atomic::AtomicU32::new(2),
            arrived: std::sync::Mutex::new(Some(arrived)),
        };
        let taken = job.clone();
        job.delivered
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(taken.location(), job.location());
        assert_eq!(taken.input, crate::capabilities::Input::Feeder);
        assert_eq!(taken.delivered.into_inner(), 2);
        assert_eq!(taken.arrived.into_inner().ok().flatten(), Some(arrived));
    }

    /// Partition: each way a body is not read, as the one bounded read
    /// says it, is said as the scanner's error of its kind; the oracle is
    /// the error's documented meaning.
    #[test]
    fn a_body_that_could_not_be_read_is_said_by_why() {
        let at = || "192.0.2.1:443".to_owned();
        assert!(matches!(
            received(Unread::Oversized { at: at(), most: 1 }),
            Error::Oversized
        ));
        let came = atomos_http_agent::Came { bytes: 1, of: None };
        assert!(matches!(
            received(Unread::CutShort { at: at(), came }),
            Error::Truncated(Unread::CutShort { .. })
        ));
        assert!(matches!(
            received(Unread::Untaken(std::io::ErrorKind::OutOfMemory.into())),
            Error::Truncated(Unread::Untaken(_))
        ));
        for given in [
            Given::Step(std::time::Duration::ZERO),
            Given::Request(std::time::Duration::ZERO),
        ] {
            let late = Late {
                at: at(),
                step: Step::Body,
                given,
                came: Some(came),
            };
            assert!(matches!(
                received(Unread::Late(late.clone())),
                Error::Unreachable(Failure::Late(said)) if said == late
            ));
        }
        let gone = std::io::Error::new(std::io::ErrorKind::NotConnected, "gone");
        let unreachable = received(Unread::Broken(Failure::Connection {
            at: at(),
            cause: gone,
        }));
        assert!(
            matches!(&unreachable, Error::Unreachable(failure) if failure.device_gone()),
            "{}",
            atomos_error::said(&unreachable)
        );
        assert!(matches!(
            received(Unread::Broken(Failure::Unbounded)),
            Error::Truncated(Unread::Broken(Failure::Unbounded))
        ));
        let stalled = received(Unread::Stalled {
            at: at(),
            still: atomos_http_agent::StoodStill {
                after: std::time::Duration::from_secs(1),
            },
            came,
        });
        assert!(
            matches!(stalled, Error::Truncated(Unread::Stalled { .. })),
            "{stalled:?}"
        );
        let stood = std::error::Error::source(&stalled).expect("the client's refusal");
        assert_eq!(
            atomos_error::said(stood),
            "nothing of the answer of 192.0.2.1:443 came for 1 s: 1 byte came"
        );
    }

    #[test]
    fn the_host_named_after_the_capabilities_is_the_quirks_choice() {
        let localhost = Quirks {
            localhost_as_host: true,
            ..Quirks::default()
        };
        let port = Quirks {
            port_in_host: true,
            ..Quirks::default()
        };
        let both = Quirks {
            localhost_as_host: true,
            port_in_host: true,
            ..Quirks::default()
        };
        for (base, quirks, named) in [
            ("https://192.0.2.7/eSCL", Quirks::default(), None),
            ("https://192.0.2.7/eSCL", localhost, Some("localhost")),
            // The scheme's port is written, as is any other.
            ("https://192.0.2.7/eSCL", port, Some("192.0.2.7:443")),
            ("http://192.0.2.7/eSCL", port, Some("192.0.2.7:80")),
            (
                "http://scanner.local:8080/eSCL",
                port,
                Some("scanner.local:8080"),
            ),
            ("http://[2001:db8::7]/eSCL", port, Some("[2001:db8::7]:80")),
            (
                "HTTPS://[2001:db8::7]:8443",
                port,
                Some("[2001:db8::7]:8443"),
            ),
            // User information is an error in an http address (RFC 9110
            // section 4.2.4): no address the client reads.
            ("http://user@scanner.local:8080/eSCL", port, None),
            // Where both say so, localhost wins, as sane-airscan's choice.
            ("https://192.0.2.7/eSCL", both, Some("localhost")),
            // No address the client reads, which it refuses as it is.
            ("no address", port, None),
            ("/eSCL", port, None),
        ] {
            assert_eq!(
                named_host(base, quirks).as_deref(),
                named,
                "{base} {quirks:?}"
            );
        }
    }
}
