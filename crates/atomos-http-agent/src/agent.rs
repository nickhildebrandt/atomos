// SPDX-License-Identifier: Apache-2.0

//! The driver of the one client: atomos-http's client machine
//! ([`atomos_http::client`]) over a connection, one exchange at a time -- a
//! request's head and body written by the machine, the answer's head read
//! by it, its body read by it as the caller reads ([`crate::Incoming`]) --
//! every wait bounded by the deadline of the step it is in ([`Times`]).
//!
//! A connection is a [`Stream`] its client's [`Connect`] makes --
//! `atomos-https`'s, over TCP and TLS, through a proxy where it was handed
//! one -- or a link a device offers ([`crate::Links`]). A connection the machine
//! leaves fit for another request ([`atomos_http::client::Done::next`]) is
//! kept for the next request to the same scheme, host and port where the
//! client keeps any ([`Pool`]); one taken from the pool that fails before
//! any byte of its answer is given up and the request made again, once,
//! on a new one, where its body can be sent again: a server may close an
//! idle connection at any moment.
//!
//! Redirects are followed as the policy says, every hop held to the hosts
//! the client reaches before its name is looked up: `301`, `302` and `303`
//! ask the new address with `GET` -- `HEAD` stays `HEAD` -- and without the
//! body; `307` and `308` ask it with the same method, where its body can be
//! sent again and the method is not `DELETE`, and are the answer otherwise:
//! a deletion is carried to no address its caller did not name, the
//! redirect handed to the caller to follow or not. A redirect's
//! `Authorization` and `Cookie` are not taken along, nor -- to another host
//! -- its `Host` and the proxy's credentials. A `Location` is a URI
//! reference resolved against the address it answers, as RFC 3986 section
//! 5.2 resolves one (decision 0405 point 7): absolute, a network path, an
//! absolute or a relative path, a query alone; one that resolves to no
//! HTTP address is a redirect not followed ([`Failure::Redirected`]).

use std::io::{Read, Write as _};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use atomos_http::client::{Downloaded, Heard, Idle, Requesting, Sent, Uploading};
use atomos_http::{Fields, Framing, Limits, MessageLimits, Request, RequestLine, Response};
use atomos_secret::Buffer;

use crate::body::{Body, Incoming};
use crate::client::{Address, Reached};
use crate::link::{Linked, Links};
use crate::policy::{Idle as Kept, Policy, Scheme, Steps};
use crate::{Answer, Bound, Failure, Incomplete, Step, USER_AGENT};

/// What an answer may hold before the client refuses it: atomos-http's
/// standard head -- a line of 8 KiB, 100 fields, 64 KiB in all; no bound of
/// its own on a content's length, which the caller's [`Bound`] holds; the
/// chunks' extensions and the trailer section within 16 KiB each, and 16
/// interim answers before the final one.
pub(crate) const LIMITS: MessageLimits = MessageLimits {
    head: Limits::STANDARD,
    length: u64::MAX,
    extension: 16 << 10,
    trailers: 16 << 10,
    interim: 16,
};

/// How much a connection's first read asks for, and a body's piece sent
/// at once.
const RECEIVED: usize = 16 << 10;

/// The most a connection's read asks for: 128 KiB, as ureq read, so that
/// a large body takes few reads -- each a system call, and over a bounded
/// socket two more that set its time (decision 0405, "Measurement": a body
/// of 1 MiB read 16 KiB at a time took 1.3 to 3.3 times as long as
/// ureq's).
const MOST_RECEIVED: usize = 128 << 10;

/// What a connection's next read asks for after one that asked for `asked`
/// and received `received`: twice as much where it was filled, up to
/// [`MOST_RECEIVED`] -- a large body read in ever fewer reads, a small
/// answer given no more than [`RECEIVED`] to fill -- else as much again.
const fn next_received(asked: usize, received: usize) -> usize {
    if received == asked {
        let doubled = asked.saturating_mul(2);
        if doubled < MOST_RECEIVED {
            doubled
        } else {
            MOST_RECEIVED
        }
    } else {
        asked
    }
}

/// How long a connection is kept idle for the next request at most: a
/// server closes one it keeps idle after a while of its own, nginx's after
/// 75 seconds, Apache's after 5.
const KEPT_FOR: Duration = Duration::from_secs(15);

/// How many idle connections a client keeps to one host, and in all,
/// where its policy keeps any and nothing else says.
const KEPT_PER_HOST: usize = 3;
const KEPT_IN_ALL: usize = 10;

/// When the steps of one request end: the whole of it by its deadline,
/// and each step by its own time where its policy or the request gives one;
/// and what ends every step sooner, where its caller holds a stop.
#[derive(Debug, Clone)]
pub struct Times {
    pub(crate) whole: Instant,
    pub(crate) steps: Steps,
    pub(crate) stop: Option<Arc<AtomicBool>>,
}

/// Where a wait ends, and what it is said as where it does: the step's
/// time, the whole request's, or a peer that stood still too long.
#[derive(Debug, Clone, Copy)]
pub struct Bounded {
    pub(crate) at: Instant,
    pub(crate) step: Step,
    pub(crate) still: Option<Duration>,
}

impl Times {
    /// The times of a request: the whole of it by `whole`, and each step
    /// by the time of its own `steps` gives it, where it gives one.
    #[must_use]
    pub const fn new(whole: Instant, steps: Steps) -> Self {
        Self {
            whole,
            steps,
            stop: None,
        }
    }

    /// The same, every step ended once `stop` is set: heard within each
    /// wait, as [`Failure::Stopped`].
    #[must_use]
    pub fn heeding(self, stop: Option<Arc<AtomicBool>>) -> Self {
        Self { stop, ..self }
    }

    /// The stop its steps heed, for a connector to hand each wait of its
    /// own: none where its caller holds none.
    #[must_use]
    pub fn stop(&self) -> Option<Arc<AtomicBool>> {
        self.stop.clone()
    }

    /// Whether its stop is set.
    #[must_use]
    pub fn stopped(&self) -> bool {
        stopped(self.stop.as_ref())
    }

    /// The bound of `step`, begun now.
    #[must_use]
    pub fn of(&self, step: Step) -> Bounded {
        let own = match step {
            Step::Resolve => self.steps.resolve,
            Step::Connect => self.steps.connect,
            Step::Send => self.steps.send,
            Step::SendBody => self.steps.send_body,
            Step::Answer => self.steps.answer,
            Step::Body | Step::Whole => None,
        };
        Bounded::nearer(own.map(after), step, self.whole)
    }
}

impl Bounded {
    /// When it ends.
    #[must_use]
    pub const fn at(&self) -> Instant {
        self.at
    }

    /// The step it is said as where it ends: its own, or the whole
    /// request's where that ends first.
    #[must_use]
    pub const fn step(&self) -> Step {
        self.step
    }

    /// `at` for `step`, or the whole request's deadline where that is the
    /// nearer.
    pub(crate) fn nearer(at: Option<Instant>, step: Step, whole: Instant) -> Self {
        match at {
            Some(at) if at < whole => Self {
                at,
                step,
                still: None,
            },
            _ => Self {
                at: whole,
                step: Step::Whole,
                still: None,
            },
        }
    }

    /// The same, a wait for input ended too where nothing comes for
    /// `still`.
    pub(crate) fn standing(self, still: Option<Duration>) -> Self {
        Self { still, ..self }
    }

    /// When the next wait for input ends, and whether it is the silence
    /// allowed that ends it.
    pub(crate) fn input(&self) -> (Instant, bool) {
        match self.still.map(after) {
            Some(stood) if stood < self.at => (stood, true),
            _ => (self.at, false),
        }
    }

    /// What `error`, of a read or a write within this bound, is: the
    /// bound's time passed -- the silence allowed, the step's, or the whole
    /// request's -- or the connection's own failure.
    #[must_use]
    pub fn failed(&self, error: std::io::Error, stood: bool) -> Failure {
        match (passed(&error), stood, self.still) {
            (true, true, Some(after)) => Failure::Connection(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                StoodStill { after },
            )),
            (true, _, _) => Failure::Late(self.step),
            (false, _, _) => Failure::Connection(error),
        }
    }
}

/// A wait for input that passed with nothing arriving for as long as the
/// client allows a peer to stand still ([`Connect::still`]): said apart
/// from the times a policy gives a request's steps, which bound a part of
/// the conversation as a whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("nothing came for {after:?}")]
pub struct StoodStill {
    /// How long nothing came.
    pub after: Duration,
}

/// Whether `stop`, where there is one, is set.
fn stopped(stop: Option<&Arc<AtomicBool>>) -> bool {
    stop.is_some_and(|stop| stop.load(Ordering::SeqCst))
}

/// Whether `error` is the deadline a read or write was given passing --
/// never the kernel's own `ETIMEDOUT`, which carries the kernel's number:
/// a connection that died, its probes or what it sent unanswered.
#[must_use]
pub fn passed(error: &std::io::Error) -> bool {
    let died = error.raw_os_error().is_some() && error.kind() == std::io::ErrorKind::TimedOut;
    !died
        && matches!(
            error.kind(),
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
        )
}

/// Whose servers a connection reaches, which the constructor of its client
/// decides by the kind of trust it gives -- no caller chooses -- and which
/// says how the end of a connection is read (decision 0261, amended
/// 2026-12-23; the coordinator's ruling of 22:42).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Servers {
    /// The world's, trusted by the machine's store, or a device's, taken by
    /// its key: an end without TLS's closure is taken where the answer's
    /// content came whole by its framing, its last chunk come (RFC 9112
    /// section 9.8).
    Others,
    /// atomos's own, trusted by roots atomos holds -- its own authority's,
    /// a test world's: no end without the closure ends an answer.
    Own,
}

/// A stream a connection carries, made by a [`Connect`]: plain TCP, or TLS
/// over it.
pub trait Stream: std::io::Read + std::io::Write + Send {
    /// Each read and write from now on ending by `deadline`.
    fn until(&mut self, deadline: Instant);

    /// Each read and write from now on ended within a moment once `stop`
    /// is set, however much of its time is left; none, for none.
    fn heeding(&mut self, stop: Option<Arc<AtomicBool>>);

    /// Whether it may carry another request: nothing waiting on it.
    fn reusable(&mut self) -> bool;

    /// Whether it ends by TLS's closure, so that an end without it cuts
    /// what came before short ([`Incomplete`]).
    fn secured(&self) -> bool;
}

/// How a client's connections are made: over a device's links, or by a
/// [`Connect`] -- `atomos-https`'s, over the network.
#[derive(Debug)]
pub(crate) enum Way {
    /// By a connector.
    Connector(Box<dyn Connect>),
    /// Over a device's links.
    Links(Arc<Links>),
}

/// What makes a client's connections, and how they are asked over:
/// `atomos-https`'s, over TCP and TLS, through the proxies it was handed.
pub trait Connect: std::fmt::Debug + Send + Sync {
    /// A new connection to `address`, each step by `times`.
    ///
    /// # Errors
    ///
    /// [`Failure`]: the name not found, no connection made, TLS's refusal,
    /// a step's time passed.
    fn connect(&self, address: &Address, times: &Times) -> Result<Connection, Failure>;

    /// The forward proxy a request to `address` is asked of, where it is
    /// asked of one: the request's line in absolute form.
    fn forward(&self, address: &Address) -> Option<&dyn Forward> {
        let _ = address;
        None
    }

    /// How long a wait for input may pass with nothing arriving, where the
    /// connector bounds it.
    fn still(&self) -> Option<Duration> {
        None
    }

    /// Whether `https` addresses alone are asked: a device's client, which
    /// no plain address may reach past its key.
    fn secure_only(&self) -> bool {
        false
    }
}

/// A forward proxy: a plain-HTTP request asked of it in absolute form, its
/// credentials with it (RFC 9112 section 3.2.2).
pub trait Forward: std::fmt::Display {
    /// `head`, a request's head as the machine wrote it, as it is sent to
    /// the proxy for `origin`, `http://host[:port]`.
    ///
    /// # Errors
    ///
    /// [`Failure`]: a request the proxy is not asked.
    fn forwarded(&self, head: &[u8], origin: &str) -> Result<Buffer, Failure>;

    /// What an answer of the proxy's whose head does not read is said as.
    fn unheard(&self, why: atomos_http::Error) -> Failure;

    /// What the proxy's `407`, its status line `line`, is said as.
    fn unauthorised(&self, line: String) -> Failure;
}

/// The bytes a connection carries: a stream, or a link.
pub(crate) enum Wire {
    Stream(Box<dyn Stream>),
    Linked(Linked),
}

impl std::fmt::Debug for Wire {
    /// Its kind alone: nothing it carries.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Wire").finish_non_exhaustive()
    }
}

impl Wire {
    /// Each read and write from now on ending by `deadline`.
    fn until(&mut self, deadline: Instant) {
        match self {
            Self::Stream(stream) => stream.until(deadline),
            Self::Linked(linked) => linked.until(deadline),
        }
    }

    /// Each read and write from now on heeding `stop`: a stream's within
    /// each wait. A link's waits are its device's own, in pieces of their
    /// own: its request hears the stop before it is asked alone.
    fn heeding(&mut self, stop: Option<Arc<AtomicBool>>) {
        if let Self::Stream(stream) = self {
            stream.heeding(stop);
        }
    }

    /// `bytes`, all of them, sent: over a stream written whole and
    /// flushed, so that nothing of a request waits in a buffer of the
    /// stream's while its answer is awaited.
    fn send(&mut self, bytes: &[u8]) -> Result<(), std::io::Error> {
        match self {
            Self::Stream(stream) => stream.write_all(bytes).and_then(|()| stream.flush()),
            Self::Linked(linked) => linked.send(bytes),
        }
    }

    /// Bytes received into `buffer`, `certain` of them at most where the
    /// wire is a link that must not be asked past a message's end; none at
    /// the connection's end -- over TLS, its closure alone.
    fn receive(&mut self, buffer: &mut [u8], certain: u64) -> Result<usize, std::io::Error> {
        match self {
            Self::Stream(stream) => stream.read(buffer),
            Self::Linked(linked) => {
                let wanted = usize::try_from(certain)
                    .unwrap_or(buffer.len())
                    .clamp(1, buffer.len());
                linked.receive(&mut buffer[..wanted])
            }
        }
    }

    /// Whether it may carry another request: nothing waiting on its stream;
    /// never a link, given back after each exchange.
    pub(crate) fn reusable(&mut self) -> bool {
        match self {
            Self::Stream(stream) => stream.reusable(),
            Self::Linked(_) => false,
        }
    }

    /// Whether it ends by TLS's closure.
    fn secured(&self) -> bool {
        match self {
            Self::Stream(stream) => stream.secured(),
            Self::Linked(_) => false,
        }
    }
}

/// Which connections a request may take from the pool: the same scheme,
/// host and port.
pub(crate) type Key = (bool, String, u16);

/// A connection: its wire, what it received that is not read yet, and how
/// its end is judged.
#[derive(Debug)]
pub struct Connection {
    pub(crate) wire: Wire,
    pub(crate) input: Vec<u8>,
    /// What its next read asks for ([`next_received`]).
    pub(crate) received: usize,
    pub(crate) servers: Servers,
    /// Where it is kept between requests: none where it is never kept.
    pub(crate) key: Option<Key>,
    /// The stop of the request it carries, where its caller holds one.
    pub(crate) stop: Option<Arc<AtomicBool>>,
}

impl Connection {
    /// A connection over `stream` to `address`, kept for the next request
    /// to its scheme, host and port where its client keeps any, its end
    /// judged as `servers`'s.
    #[must_use]
    pub fn new(stream: Box<dyn Stream>, servers: Servers, address: &Address) -> Self {
        Self {
            wire: Wire::Stream(stream),
            input: Vec::new(),
            received: RECEIVED,
            servers,
            key: Some(address.key()),
            stop: None,
        }
    }

    /// The request it carries next heeding `stop`, its wire's every wait
    /// with it.
    pub(crate) fn heed(&mut self, stop: Option<Arc<AtomicBool>>) {
        self.wire.heeding(stop.clone());
        self.stop = stop;
    }

    /// Whether it was made to `address`'s scheme, host and port.
    fn reaches(&self, address: &Address) -> bool {
        self.key.as_ref().is_some_and(|(secure, host, port)| {
            *secure == (address.scheme() == "https")
                && host == address.host()
                && *port == address.port()
        })
    }

    /// More bytes received after its input, by `bounded`'s time: how many;
    /// none at its end.
    ///
    /// # Errors
    ///
    /// [`Failure`]: the time passed, the connection failed, or -- over TLS
    /// -- ended without TLS's closure ([`Incomplete`]).
    pub(crate) fn fill(&mut self, bounded: &Bounded, certain: u64) -> Result<usize, Failure> {
        let (at, stood) = bounded.input();
        self.wire.until(at);
        let (held, asked) = (self.input.len(), self.received);
        self.input.resize(held + asked, 0);
        let received = self.wire.receive(&mut self.input[held..], certain);
        let came = *received.as_ref().unwrap_or(&0);
        self.input.truncate(held + came);
        self.received = next_received(asked, came);
        received.map_err(|error| {
            if stopped(self.stop.as_ref()) {
                Failure::Stopped
            } else if self.wire.secured() && cut(&error) {
                Failure::Connection(std::io::Error::other(Incomplete(error)))
            } else {
                bounded.failed(error, stood)
            }
        })
    }

    /// `bytes` sent by `bounded`'s time.
    fn sent(&mut self, bytes: &[u8], bounded: &Bounded) -> Result<(), Failure> {
        self.wire.until(bounded.at);
        let stop = self.stop.as_ref();
        self.wire.send(bytes).map_err(|error| {
            if stopped(stop) {
                Failure::Stopped
            } else {
                bounded.failed(error, false)
            }
        })
    }
}

/// Whether `error` ends a connection otherwise than in order: an
/// unexpected end, a reset, an abort -- over TLS, an end without its
/// closure.
pub(crate) fn cut(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
    )
}

/// The idle connections a client keeps between requests.
#[derive(Debug)]
pub(crate) struct Pool {
    kept: Mutex<Vec<(Instant, Connection)>>,
    per_host: usize,
    in_all: usize,
}

impl Pool {
    /// A pool of `per_host` connections to one host, `in_all` in all.
    pub(crate) fn new(per_host: usize, in_all: usize) -> Self {
        Self {
            kept: Mutex::default(),
            per_host,
            in_all,
        }
    }

    /// The pool of `policy`, keeping `per_host` to a host and eight times
    /// as many in all, where it keeps any; none where it closes each.
    pub(crate) fn of(policy: &Policy, per_host: Option<usize>) -> Self {
        match (policy.idle(), per_host) {
            (Kept::Closed(_), _) => Self::new(0, 0),
            (Kept::Kept, Some(per_host)) => Self::new(per_host, per_host.saturating_mul(8)),
            (Kept::Kept, None) => Self::new(KEPT_PER_HOST, KEPT_IN_ALL),
        }
    }

    /// A connection kept for `key`, fit to be asked again: the newest
    /// first, every one kept too long or no longer fit let go.
    fn take(&self, address: &Address) -> Option<Connection> {
        let mut kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        kept.retain(|(since, _)| since.elapsed() < KEPT_FOR);
        while let Some(at) = kept.iter().rposition(|(_, held)| held.reaches(address)) {
            let (_, mut connection) = kept.remove(at);
            if connection.wire.reusable() {
                return Some(connection);
            }
        }
        None
    }

    /// `connection` kept for the next request to its key, where it has one
    /// and the pool keeps any: the oldest let go where the pool is full.
    pub(crate) fn keep(&self, connection: Connection) {
        if connection.key.is_none() || self.per_host == 0 || !connection.input.is_empty() {
            return;
        }
        let mut kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        let same = |(_, held): &(Instant, Connection)| held.key == connection.key;
        if kept.iter().filter(|entry| same(entry)).count() >= self.per_host
            && let Some(oldest) = kept.iter().position(same)
        {
            kept.remove(oldest);
        }
        if kept.len() >= self.in_all {
            kept.remove(0);
        }
        kept.push((Instant::now(), connection));
    }

    /// How many it keeps to one host, and in all.
    #[cfg(test)]
    pub(crate) fn sizes(&self) -> (usize, usize) {
        (self.per_host, self.in_all)
    }
}

/// A body a request sends.
pub(crate) enum Sending<'a> {
    /// None.
    Nothing,
    /// These bytes, after their length.
    Bytes(&'a [u8]),
    /// What the reader gives, in chunks: sent once, never again.
    Reader(&'a mut dyn Read),
}

impl Sending<'_> {
    /// How the machine frames it.
    fn framing(&self) -> Framing {
        match self {
            Self::Nothing => Framing::Empty,
            Self::Bytes(bytes) => Framing::Length(bytes.len() as u64),
            Self::Reader(_) => Framing::Chunked,
        }
    }

    /// Whether it can be sent again: a reader's bytes are gone once sent.
    fn again(&self) -> bool {
        !matches!(self, Self::Reader(_))
    }
}

/// A request as the client makes it: its method, address, the caller's
/// fields and its body.
pub(crate) struct Outgoing<'a> {
    pub(crate) method: &'static str,
    pub(crate) address: String,
    pub(crate) fields: Vec<(String, String)>,
    pub(crate) body: Sending<'a>,
}

/// One client's way of asking: its connections, its pool, and what its
/// policy holds every request to.
#[derive(Debug)]
pub(crate) struct Agent {
    pub(crate) way: Way,
    pub(crate) pool: Arc<Pool>,
    pub(crate) reached: Reached,
    pub(crate) https_only: bool,
    pub(crate) redirects: u32,
}

/// What asking over one connection came to, where it failed: whether a
/// byte of an answer had come, so that a kept connection that failed
/// before can be given up and the request asked again.
struct Unasked {
    failure: Failure,
    answered: bool,
}

impl From<Failure> for Unasked {
    fn from(failure: Failure) -> Self {
        Self {
            failure,
            answered: true,
        }
    }
}

impl Agent {
    /// An agent of `policy` over `way`.
    pub(crate) fn new(policy: &Policy, way: Way, pool: Pool, reached: Reached) -> Self {
        Self {
            https_only: matches!(policy.scheme(), Scheme::Https)
                || matches!(&way, Way::Connector(connector) if connector.secure_only()),
            way,
            pool: Arc::new(pool),
            reached,
            redirects: policy.redirects(),
        }
    }

    /// `outgoing` asked, and redirected as the policy says, each step by
    /// `times`, its answer's body to be read within `bound`.
    ///
    /// # Errors
    ///
    /// [`Failure`], where no answer came.
    pub(crate) fn run(
        &self,
        outgoing: Outgoing<'_>,
        times: &Times,
        bound: Bound,
    ) -> Result<Answer, Failure> {
        let Outgoing {
            mut method,
            address: text,
            mut fields,
            mut body,
        } = outgoing;
        let mut address = Address::read(&text)
            .ok_or(Failure::Other("the address is none a request is made to"))?;
        // The first address's host, once a redirect left it.
        let mut first: Option<String> = None;
        let mut redirects = vec![text];
        loop {
            if self.https_only && address.scheme() == "http" {
                return Err(Failure::Insecure);
            }
            if let Some(first) = &first
                && !self.reached.holds(address.host())
            {
                return Err(Failure::RedirectedOutside {
                    from: first.clone(),
                    to: address.host().to_owned(),
                });
            }
            let (response, incoming) =
                self.exchange(&address, method, &fields, &mut body, times, bound)?;
            let status = response.status();
            let location = response.fields().text("Location");
            let redirected = (300..400).contains(&status) && status != 304 && self.redirects > 0;
            let Some(location) = location.filter(|_| redirected) else {
                return Ok(Answer::new(response, incoming, redirects, bound));
            };
            let keeps = matches!(status, 307 | 308);
            if keeps && (!body.again() || method == "DELETE") {
                return Ok(Answer::new(response, incoming, redirects, bound));
            }
            if redirects.len() > self.redirects as usize {
                return Err(Failure::Redirected);
            }
            let next = address.resolve(location).ok_or(Failure::Redirected)?;
            drop(incoming);
            if !keeps && !matches!(method, "GET" | "HEAD") {
                method = "GET";
                body = Sending::Nothing;
            }
            // Credentials never follow a redirect, nor a `Host` or the
            // proxy's credentials one to another host; nor what said the
            // body a `GET` in its place no longer sends.
            let elsewhere = next.host() != address.host();
            let bodiless = method == "GET" && !keeps;
            fields.retain(|(name, _)| {
                let dropped: &[&str] = match (elsewhere, bodiless) {
                    (true, true) => &[
                        "Authorization",
                        "Cookie",
                        "Host",
                        "Proxy-Authorization",
                        "Content-Type",
                    ],
                    (true, false) => &["Authorization", "Cookie", "Host", "Proxy-Authorization"],
                    (false, true) => &["Authorization", "Cookie", "Content-Type"],
                    (false, false) => &["Authorization", "Cookie"],
                };
                !dropped
                    .iter()
                    .any(|dropped| name.eq_ignore_ascii_case(dropped))
            });
            redirects.push(next.to_string());
            first.get_or_insert_with(|| address.host().to_owned());
            address = next;
        }
    }

    /// One exchange with `address`: on a kept connection, and again on a
    /// new one where that failed before any byte of an answer and the body
    /// can be sent again; or on a new one.
    fn exchange(
        &self,
        address: &Address,
        method: &'static str,
        fields: &[(String, String)],
        body: &mut Sending<'_>,
        times: &Times,
        bound: Bound,
    ) -> Result<(Response, Incoming), Failure> {
        let linked = matches!(self.way, Way::Links(_));
        let mut request = written(address, method, fields, linked)?;
        // The machine takes the request before any connection is made: one
        // it refuses is refused without a word to the server.
        #[expect(
            clippy::disallowed_methods,
            reason = "the one client's machine: decision 0405"
        )]
        let machine = |request: Request, body: &Sending<'_>| {
            Idle::new(LIMITS)
                .request(request, body.framing())
                .map_err(Failure::Unwritable)
        };
        if let Some(kept) = self.pool.take(address) {
            let requesting = machine(request, body)?;
            match self.ask(kept, address, requesting, body, times, bound) {
                // Written again for a second try where one may be made: the
                // kept connection was found closed before any byte of an
                // answer -- never a time run out, which a server still
                // working on the request makes --, the method idempotent
                // (RFC 9110 section 9.2.2, RFC 9112 section 9.3.1) and the
                // body one that can be sent again. A request is cloned for
                // no exchange that went well.
                Err(Unasked {
                    answered: false,
                    failure,
                }) if stale(&failure) && idempotent(method) && body.again() => {
                    request = written(address, method, fields, linked)?;
                }
                asked => return asked.map_err(|unasked| unasked.failure),
            }
        }
        let requesting = machine(request, body)?;
        let connection = self.connect(address, times)?;
        self.ask(connection, address, requesting, body, times, bound)
            .map_err(|unasked| unasked.failure)
    }

    /// A new connection to `address`, by the time to connect; none once
    /// the request's stop is set, before or while it is made.
    fn connect(&self, address: &Address, times: &Times) -> Result<Connection, Failure> {
        if times.stopped() {
            return Err(Failure::Stopped);
        }
        self.connected(address, times).map_err(|failure| {
            if times.stopped() {
                Failure::Stopped
            } else {
                failure
            }
        })
    }

    /// [`Agent::connect`], its failures as they came.
    fn connected(&self, address: &Address, times: &Times) -> Result<Connection, Failure> {
        match &self.way {
            Way::Links(links) => {
                if address.scheme() != "http" || address.host() != crate::link::HOST {
                    return Err(Failure::Connection(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "a link reaches its device's http://localhost alone",
                    )));
                }
                let bounded = times.of(Step::Connect);
                let linked = Linked::taken(links, bounded.at)
                    .map_err(|error| bounded.failed(error, false))?;
                Ok(Connection {
                    wire: Wire::Linked(linked),
                    input: Vec::new(),
                    received: RECEIVED,
                    servers: Servers::Others,
                    key: None,
                    stop: None,
                })
            }
            Way::Connector(connector) => connector.connect(address, times),
        }
    }

    /// The request asked over `connection` and its answer's head read: the
    /// head, and its body as the caller reads it.
    fn ask(
        &self,
        mut connection: Connection,
        address: &Address,
        mut requesting: Requesting,
        body: &mut Sending<'_>,
        times: &Times,
        bound: Bound,
    ) -> Result<(Response, Incoming), Unasked> {
        connection.heed(times.stop());
        let linked = matches!(connection.wire, Wire::Linked(_));
        if linked && self.connection_field() == Some("close") {
            requesting = requesting.closing();
        }
        let forwarding = match &self.way {
            Way::Connector(connector) if address.scheme() == "http" => connector.forward(address),
            Way::Connector(_) | Way::Links(_) => None,
        };
        let mut receiving = self.sent(
            &mut connection,
            requesting,
            address,
            forwarding,
            body,
            times,
        )?;
        let answering = times.of(Step::Answer).standing(self.still());
        let mut strays = 0;
        let (response, next) = loop {
            if linked {
                strays = passed_over(&mut connection.input, strays)?;
            }
            let heard =
                receiving
                    .read(&connection.input)
                    .map_err(|failed| match (forwarding, failed) {
                        (Some(proxy), atomos_http::client::Failed::Head(why)) => proxy.unheard(why),
                        (_, failed) => Failure::Malformed(failed),
                    })?;
            match heard {
                Heard::Waiting {
                    receiving: waiting,
                    taken,
                } => {
                    connection.input.drain(..taken);
                    receiving = waiting;
                    if taken > 0 {
                        continue;
                    }
                    let came = connection.fill(&answering, 1).map_err(|failure| Unasked {
                        answered: !connection.input.is_empty() || strays > 0,
                        failure,
                    })?;
                    if came == 0 {
                        return Err(Unasked {
                            answered: !connection.input.is_empty() || strays > 0,
                            failure: Failure::Connection(std::io::Error::new(
                                std::io::ErrorKind::UnexpectedEof,
                                "the server closed the connection before its answer",
                            )),
                        });
                    }
                }
                Heard::Final {
                    response,
                    taken,
                    next,
                } => {
                    connection.input.drain(..taken);
                    break (response, next);
                }
                Heard::Switched { .. } => {
                    return Err(Failure::Malformed(atomos_http::client::Failed::Unoffered).into());
                }
            }
        };
        if let (Some(proxy), 407) = (forwarding, response.status()) {
            return Err(proxy.unauthorised(response.line().to_string()).into());
        }
        let body = match next {
            // A link never closes: an answer that ends with the close alone
            // would be waited on to its time, and the next read as its
            // content -- refused at its head, the link reset.
            Downloaded::Content(downloading) if linked && downloading.close_delimited() => {
                return Err(Failure::Unbounded.into());
            }
            Downloaded::Content(downloading) => Body::Coming(downloading),
            Downloaded::Done(done) => Body::Done(done),
        };
        let reading = Bounded::nearer(Some(after(bound.within())), Step::Body, times.whole)
            .standing(self.still());
        Ok((
            response,
            Incoming::new(
                connection,
                body,
                reading,
                bound.within(),
                Arc::clone(&self.pool),
            ),
        ))
    }

    /// The request's head and body sent over `connection`: its line in
    /// absolute form with the proxy's credentials where it goes to
    /// `forwarding`, a forward proxy, its `Connection` field the device's
    /// over a link.
    fn sent(
        &self,
        connection: &mut Connection,
        requesting: Requesting,
        address: &Address,
        forwarding: Option<&dyn Forward>,
        body: &mut Sending<'_>,
        times: &Times,
    ) -> Result<atomos_http::client::Receiving, Unasked> {
        let mut head = Vec::with_capacity(512);
        let sent = requesting.send(&mut head);
        let unanswered = |failure| Unasked {
            failure,
            answered: false,
        };
        let sending = times.of(Step::Send);
        match (forwarding, &connection.wire) {
            (Some(proxy), _) => {
                let forwarded = proxy.forwarded(&head, &address.origin())?;
                connection
                    .sent(forwarded.expose_secret(), &sending)
                    .map_err(unanswered)?;
            }
            (None, Wire::Linked(_)) => {
                let head = crate::link::rewritten(&head, self.connection_field());
                connection.sent(&head, &sending).map_err(unanswered)?;
            }
            (None, _) => connection.sent(&head, &sending).map_err(unanswered)?,
        }
        let uploading = times.of(Step::SendBody);
        receiving(&mut |bytes| connection.sent(bytes, &uploading), sent, body).map_err(unanswered)
    }

    /// The `Connection` field a device's links write, where they write
    /// one.
    fn connection_field(&self) -> Option<&'static str> {
        match &self.way {
            Way::Links(links) => links.connection(),
            Way::Connector(_) => None,
        }
    }

    /// How long a wait for input may pass with nothing arriving, where the
    /// client bounds it.
    fn still(&self) -> Option<Duration> {
        match &self.way {
            Way::Connector(connector) => connector.still(),
            Way::Links(_) => None,
        }
    }
}

/// The request's head for `address`: its line in origin form, `Host` --
/// the caller's, or the address's authority -- and the caller's fields
/// after the client's own, `User-Agent` and `Accept`, each the caller's in
/// their place where it gives one. Over a link the caller's `Connection`
/// is left out: the device's is written in its place.
fn written(
    address: &Address,
    method: &str,
    fields: &[(String, String)],
    linked: bool,
) -> Result<Request, Failure> {
    let given = |name: &str| {
        fields
            .iter()
            .find(|(given, _)| given.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    };
    let line = RequestLine::new(method, address.target())
        .map_err(|_| Failure::Other("the address is none a request is made to"))?;
    let host = given("Host").unwrap_or_else(|| address.host_field());
    let mut request = Request::new(line)
        .with("Host", host)
        .and_then(|request| request.with("User-Agent", given("User-Agent").unwrap_or(USER_AGENT)))
        .and_then(|request| request.with("Accept", given("Accept").unwrap_or("*/*")))
        .map_err(Failure::Unwritable)?;
    for (name, value) in fields {
        let own = ["Host", "User-Agent", "Accept"]
            .iter()
            .any(|own| own.eq_ignore_ascii_case(name));
        if own || (linked && name.eq_ignore_ascii_case("Connection")) {
            continue;
        }
        request = request.with(name, value).map_err(Failure::Unwritable)?;
    }
    Ok(request)
}

/// What follows a request's head sent: its body `body` sent by `writing`,
/// where it has one -- at once where it expects `100-continue`, which no
/// request of a client's asks for -- and then its answer.
fn receiving(
    writing: &mut dyn FnMut(&[u8]) -> Result<(), Failure>,
    sent: Sent,
    body: &mut Sending<'_>,
) -> Result<atomos_http::client::Receiving, Failure> {
    match sent {
        Sent::Receiving(receiving) => Ok(receiving),
        Sent::Uploading(uploading) => uploaded(writing, uploading, body),
        Sent::Awaiting(awaiting) => uploaded(writing, awaiting.proceed(), body),
    }
}

/// What a proxy's answer to `CONNECT` may hold: a head of 16 KiB -- a
/// proxy's error page has no business being larger before the tunnel --
/// and a few interim answers before it.
const TUNNEL: MessageLimits = MessageLimits {
    head: Limits {
        head: 16 << 10,
        ..Limits::STANDARD
    },
    length: 0,
    extension: 0,
    trailers: 0,
    interim: 4,
};

/// The answer to a tunnel to `target`, a `host:port`, asked for over
/// `stream` (RFC 9110 section 9.3.6) by `bounded`'s time: its `CONNECT`
/// written by the client machine, `credited` adding a proxy's credentials
/// to the head it wrote, and the proxy's answer read by the machine to its
/// final head -- a byte at a time, so that nothing of what follows it is
/// taken from the tunnel. The answer is the caller's to judge.
///
/// # Errors
///
/// [`Failure`]: a target no request line takes ([`Failure::Unwritable`],
/// [`Failure::Other`]), the connection's failure or its time passed, an
/// answer that is no HTTP/1.1 ([`Failure::Malformed`]), or the connection
/// closed before it ([`std::io::ErrorKind::UnexpectedEof`]).
pub fn tunnelled(
    stream: &mut dyn Stream,
    target: &str,
    credited: impl FnOnce(&[u8]) -> Buffer,
    bounded: &Bounded,
) -> Result<Response, Failure> {
    let line = RequestLine::new("CONNECT", target)
        .map_err(|_| Failure::Other("the tunnel's target is no host and port"))?;
    let request = Request::new(line)
        .with("Host", target)
        .map_err(Failure::Unwritable)?;
    #[expect(
        clippy::disallowed_methods,
        reason = "the one client's machine: decision 0405"
    )]
    let requesting = Idle::new(TUNNEL)
        .request(request, Framing::Empty)
        .map_err(Failure::Unwritable)?;
    let mut head = Vec::with_capacity(128);
    let sent = requesting.send(&mut head);
    let mut writing = |bytes: &[u8]| {
        stream.until(bounded.at);
        stream
            .write_all(bytes)
            .and_then(|()| stream.flush())
            .map_err(|error| bounded.failed(error, false))
    };
    writing(credited(&head).expose_secret())?;
    let mut receiving = receiving(&mut writing, sent, &mut Sending::Nothing)?;
    let mut input = Vec::new();
    let mut byte = [0_u8];
    loop {
        match receiving.read(&input).map_err(Failure::Malformed)? {
            Heard::Waiting {
                receiving: further,
                taken,
            } => {
                input.drain(..taken);
                receiving = further;
                stream.until(bounded.at);
                let came = stream
                    .read(&mut byte)
                    .map_err(|error| bounded.failed(error, false))?;
                if came == 0 {
                    return Err(Failure::Connection(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "the proxy closed the connection before its answer",
                    )));
                }
                input.push(byte[0]);
            }
            // A `101` is the machine's refusal: no switch was offered.
            Heard::Final { response, .. } | Heard::Switched { response, .. } => {
                return Ok(response);
            }
        }
    }
}

/// The body `body` sent through `uploading` by `writing`, its end written.
fn uploaded(
    writing: &mut dyn FnMut(&[u8]) -> Result<(), Failure>,
    mut uploading: Uploading,
    body: &mut Sending<'_>,
) -> Result<atomos_http::client::Receiving, Failure> {
    let unwritten = |_| Failure::Other("the request's body is not as long as it said");
    let mut out = Vec::new();
    match body {
        Sending::Nothing => {}
        Sending::Bytes(bytes) => uploading.write(bytes, &mut out).map_err(unwritten)?,
        Sending::Reader(reader) => {
            let mut piece = vec![0; RECEIVED];
            loop {
                let read = match reader.read(&mut piece) {
                    Ok(0) => break,
                    Ok(read) => read,
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(Failure::Connection(error)),
                };
                uploading
                    .write(&piece[..read], &mut out)
                    .map_err(unwritten)?;
                writing(&out)?;
                out.clear();
            }
        }
    }
    let receiving = uploading
        .finish(&Fields::default(), &mut out)
        .map_err(unwritten)?;
    writing(&out)?;
    Ok(receiving)
}

/// The most bytes passed over on a link before a status line.
pub(crate) const MOST_STRAY: usize = 64 << 10;

/// The beginning of a status line.
const STATUS: &[u8] = b"HTTP/";

/// `by` from now, or the furthest the clock can say where that is past it:
/// a bound too large to reckon is none.
pub(crate) fn after(by: Duration) -> Instant {
    let now = Instant::now();
    let mut by = by;
    loop {
        if let Some(at) = now.checked_add(by) {
            return at;
        }
        by /= 2;
    }
}

/// Whether `failure` is a kept connection found closed: its end or a
/// reset before any byte of an answer, the server having let it go -- over
/// TLS too, where an end without TLS's closure is said as [`Incomplete`].
fn stale(failure: &Failure) -> bool {
    let Failure::Connection(error) = failure else {
        return false;
    };
    let error = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<Incomplete>())
        .map_or(error, |incomplete| &incomplete.0);
    matches!(
        error.kind(),
        std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::BrokenPipe
    )
}

/// Whether `method` is idempotent (RFC 9110 section 9.2.2): asked twice,
/// it does what it does once.
fn idempotent(method: &str) -> bool {
    matches!(
        method,
        "GET" | "HEAD" | "PUT" | "DELETE" | "OPTIONS" | "TRACE"
    )
}

/// What a device sent before a status line passed over, `strays` bytes
/// passed over already: the input from its status line's first byte -- or
/// from what may begin one at its end -- and how many have been passed
/// over now. The owner's `LiDE 400` sends stray bytes on an interface
/// after a response it ended (scan.md section 9): no part of any
/// response.
///
/// # Errors
///
/// [`Failure::Connection`] of the kind `InvalidData` past [`MOST_STRAY`]
/// bytes.
pub(crate) fn passed_over(input: &mut Vec<u8>, strays: usize) -> Result<usize, Failure> {
    if input.starts_with(STATUS) {
        return Ok(strays);
    }
    let at = input
        .windows(STATUS.len())
        .position(|window| window == STATUS)
        .unwrap_or_else(|| {
            // A status line's beginning cut off at the end is kept.
            let kept = (1..STATUS.len())
                .rev()
                .find(|&length| input.ends_with(&STATUS[..length]))
                .unwrap_or(0);
            input.len() - kept
        });
    input.drain(..at);
    let strays = strays + at;
    if strays > MOST_STRAY {
        return Err(Failure::Connection(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("the device sent more than {MOST_STRAY} bytes before a response"),
        )));
    }
    Ok(strays)
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::time::Instant;

    use atomos_testkit::timeout::Timeout;

    use super::{MOST_STRAY, passed_over};
    use crate::Failure;
    use crate::tests::{bound, client, head_of, policy, served};

    /// The answer of the test's server: two bytes, the connection kept.
    const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

    /// A kept connection to `listener`, keyed as a plain one to
    /// `127.0.0.1`, and the listener's end of it -- which has said a byte
    /// not asked for, come to the connection, where `unasked`.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn kept_to(listener: &TcpListener, unasked: bool) -> (super::Connection, std::net::TcpStream) {
        let at = listener.local_addr().expect("its address");
        let stream = std::net::TcpStream::connect(at).expect("a connection");
        let (mut server, _) = listener.accept().expect("accepted");
        if unasked {
            std::io::Write::write_all(&mut server, b"x").expect("written");
            stream.peek(&mut [0_u8; 1]).expect("come");
        }
        let connection = super::Connection {
            wire: super::Wire::Stream(Box::new(crate::tests::Plain(crate::tests::served(stream)))),
            input: Vec::new(),
            received: super::RECEIVED,
            servers: super::Servers::Others,
            key: Some((false, "127.0.0.1".to_owned(), at.port())),
            stop: None,
        };
        (connection, server)
    }

    // Requirement: the pool's bounds (the brief httpsclient, connection
    // reuse) -- no more connections are kept to a host than it keeps to
    // one, nor in all than it keeps in all, the oldest let go first; one
    // its server closed meanwhile is never handed out. Technique: boundary
    // values of the two bounds. Oracle: the pool's own count and the
    // connection it hands back.
    #[test]
    fn the_pool_keeps_its_bounds_letting_the_oldest_go_and_hands_out_no_closed_one() {
        let first = TcpListener::bind("127.0.0.1:0").expect("a port");
        let second = TcpListener::bind("127.0.0.1:0").expect("a port");
        let address = |listener: &TcpListener| {
            let port = listener.local_addr().expect("its address").port();
            crate::Address::read(&format!("http://127.0.0.1:{port}/")).expect("an address")
        };
        let pool = super::Pool::new(1, 2);
        let (older, _older_server) = kept_to(&first, false);
        let (newer, _newer_server) = kept_to(&first, false);
        assert_eq!(format!("{:?}", newer.wire), "Wire { .. }");
        pool.keep(older);
        pool.keep(newer);
        // One to a host: the older let go for the newer.
        assert_eq!(pool.kept.lock().expect("the pool").len(), 1);
        let (other, _other_server) = kept_to(&second, true);
        let third_host = TcpListener::bind("127.0.0.1:0").expect("a port");
        let (third, _third_server) = kept_to(&third_host, false);
        pool.keep(other);
        pool.keep(third);
        // Two in all: the oldest, the first host's, let go.
        assert_eq!(pool.kept.lock().expect("the pool").len(), 2);
        assert!(pool.take(&address(&first)).is_none());
        // The second host's server said something unasked on it: never
        // handed out, nor kept any longer.
        assert!(pool.take(&address(&second)).is_none());
        assert_eq!(pool.kept.lock().expect("the pool").len(), 1);
    }

    // Requirement: connection reuse as the machine's verdict decides it
    // (the brief httpsclient) -- an answer read to its end leaves its
    // connection kept, and the next request to the same server is asked
    // over it; a kept connection the server closed meanwhile is replaced
    // by a fresh one, the request asked again, never failed. Technique:
    // state transition of the pool over one server. Oracle: the
    // connections the server accepted and the requests each carried.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_kept_connection_is_asked_again_and_one_the_server_closed_is_replaced() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let server = std::thread::spawn(move || {
            let mut carried = Vec::new();
            for answers in [2, 1] {
                let (client, _) = listener.accept().expect("a connection");
                let mut client = crate::tests::served(client);
                let mut heads = Vec::new();
                for _ in 0..answers {
                    heads.push(head_of(&mut client));
                    std::io::Write::write_all(&mut client, OK).expect("answered");
                }
                carried.push(heads.len());
            }
            carried
        });
        let client = crate::tests::client(policy());
        let address = format!("http://127.0.0.1:{port}/");
        for _ in 0..3 {
            let answer = client.get(&address).call(bound()).expect("answered");
            assert_eq!(answer.read().expect("its body"), b"ok");
        }
        assert_eq!(server.join().expect("the server"), [2, 1]);
    }

    // Requirement: RFC 9112 section 9.3.1 -- a request that is not
    // idempotent is never asked again by itself: a `POST` whose kept
    // connection the server closed fails, the server having heard it
    // once at most. Technique: breaker of the retry. Oracle: the failure,
    // and the connections the server accepted.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_post_on_a_kept_connection_the_server_closed_is_not_asked_again() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let (asked, heard) = std::sync::mpsc::channel::<()>();
        let server = std::thread::spawn(move || {
            let (client, _) = listener.accept().expect("a connection");
            let mut client = crate::tests::served(client);
            head_of(&mut client);
            std::io::Write::write_all(&mut client, OK).expect("answered");
            // The `POST` read on the kept connection, and the connection
            // closed without an answer, as a server closes one it let go.
            let posted = head_of(&mut client);
            drop(client);
            heard.recv().expect("the client's failure");
            listener.set_nonblocking(true).expect("non-blocking");
            (posted, listener.accept().is_ok())
        });
        let client = crate::tests::client(policy());
        let address = format!("http://127.0.0.1:{port}/");
        let answer = client.get(&address).call(bound()).expect("answered");
        assert_eq!(answer.read().expect("its body"), b"ok");
        let failed = client
            .post(&address)
            .send(b"once", bound())
            .expect_err("not asked again");
        asked.send(()).expect("told");
        assert!(matches!(failed, Failure::Connection(_)), "{failed:?}");
        let (posted, second) = server.join().expect("the server");
        assert!(posted.starts_with("POST / "), "{posted}");
        assert!(!second, "the POST was asked again on a second connection");
    }

    // Requirement: a kept connection found closed before any answer is
    // asked again once, on a fresh connection, for an idempotent request
    // (RFC 9112 section 9.3.1; decision 0405 point 4). Technique: the
    // close placed after the request was read, so that the connection
    // looked open when it was taken. Oracle: the requests each connection
    // carried, and the answer of the second.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_get_on_a_kept_connection_the_server_closed_is_asked_again_on_a_fresh_one() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let server = std::thread::spawn(move || {
            let (client, _) = listener.accept().expect("a connection");
            let mut client = crate::tests::served(client);
            head_of(&mut client);
            std::io::Write::write_all(&mut client, OK).expect("answered");
            // The second `GET` read, and the connection closed unanswered.
            let dropped = head_of(&mut client);
            drop(client);
            let (again, _) = listener.accept().expect("a second connection");
            let mut again = crate::tests::served(again);
            let asked = head_of(&mut again);
            std::io::Write::write_all(&mut again, OK).expect("answered");
            (dropped, asked)
        });
        let client = crate::tests::client(policy());
        let address = format!("http://127.0.0.1:{port}/again");
        let answer = client.get(&address).call(bound()).expect("answered");
        assert_eq!(answer.read().expect("its body"), b"ok");
        let answer = client.get(&address).call(bound()).expect("asked again");
        assert_eq!(answer.read().expect("its body"), b"ok");
        let (dropped, asked) = server.join().expect("the server");
        assert!(dropped.starts_with("GET /again "), "{dropped}");
        assert!(asked.starts_with("GET /again "), "{asked}");
    }

    // Requirement: decision 0305 -- bytes a device sends before an
    // answer's status line are passed over, a status line's beginning cut
    // off at the end of what came kept, and a device that sends more than
    // MOST_STRAY bytes of no answer is refused. Technique: boundary values
    // of the strays. Oracle: the bytes left and the count said.
    #[test]
    fn strays_before_a_status_line_are_passed_over_within_their_bound() {
        let mut input = b"\0\0junkHTTP/1.1 200 OK\r\n".to_vec();
        assert_eq!(passed_over(&mut input, 0).ok(), Some(6));
        assert!(input.starts_with(b"HTTP/1.1 "));
        let mut cut = b"junkHTT".to_vec();
        assert_eq!(passed_over(&mut cut, 0).ok(), Some(4));
        assert_eq!(cut, b"HTT");
        let mut none = vec![b'x'; 10];
        assert_eq!(
            passed_over(&mut none, MOST_STRAY - 10).ok(),
            Some(MOST_STRAY)
        );
        assert_eq!(none, b"");
        let mut past = vec![b'x'; 1];
        let refused = passed_over(&mut past, MOST_STRAY).expect_err("too many");
        assert!(
            matches!(&refused, Failure::Connection(error) if error.kind() == std::io::ErrorKind::InvalidData)
        );
    }

    /// A bound that passed is a time run out; the kernel's own
    /// `ETIMEDOUT` -- a connection that died -- and any other error are
    /// not. Technique: partition of the errors a read meets.
    #[test]
    fn a_deadline_passed_is_told_from_a_connection_that_died() {
        use std::io::ErrorKind;
        assert!(super::passed(&std::io::Error::from(ErrorKind::TimedOut)));
        assert!(super::passed(&std::io::Error::from(ErrorKind::WouldBlock)));
        assert!(!super::passed(&std::io::Error::from_raw_os_error(110)));
        assert!(!super::passed(&std::io::Error::from(
            ErrorKind::ConnectionReset
        )));
    }

    // Requirement: decision 0405 point 4 -- a kept connection found closed
    // is found so over TLS too, where its end without TLS's closure is said
    // as `Incomplete`: a reset, an end, an abort, a broken pipe, bare or so
    // wrapped; a time run out, or another failure, never. Technique:
    // partition of the failures. Oracle: the RFC 9112 section 9.3.1 rule.
    #[test]
    fn a_connection_found_closed_is_stale_over_tls_too() {
        use std::io::ErrorKind;
        let closed = |kind: ErrorKind| Failure::Connection(std::io::Error::from(kind));
        let cut = |kind: ErrorKind| {
            Failure::Connection(std::io::Error::other(crate::Incomplete(
                std::io::Error::from(kind),
            )))
        };
        for kind in [
            ErrorKind::UnexpectedEof,
            ErrorKind::ConnectionReset,
            ErrorKind::ConnectionAborted,
            ErrorKind::BrokenPipe,
        ] {
            assert!(super::stale(&closed(kind)), "{kind:?}");
            assert!(super::stale(&cut(kind)), "{kind:?}");
        }
        assert!(!super::stale(&closed(ErrorKind::TimedOut)));
        assert!(!super::stale(&cut(ErrorKind::InvalidData)));
        assert!(!super::stale(&Failure::Late(crate::Step::Answer)));
    }

    /// `requesting`, a request of `framing` made by `made`, asked through
    /// the driver over a fresh connection to a server of the test's own
    /// that answers `answer`: the failure, where it failed, and all the
    /// server read.
    #[expect(
        clippy::disallowed_methods,
        reason = "the one client's machine: decision 0405"
    )]
    fn asked_once(
        framing: atomos_http::Framing,
        made: impl FnOnce(atomos_http::client::Requesting) -> atomos_http::client::Requesting,
        body: &mut super::Sending<'_>,
        answer: &'static [u8],
    ) -> (Option<Failure>, String) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        // The answer said at once, and all the client sends read until it
        // lets the connection go.
        let server = std::thread::spawn(move || {
            let (client, _) = listener.accept().expect("a connection");
            let mut client = crate::tests::served(client);
            // A client that gives up first resets the connection: what came
            // before is kept all the same.
            let reset = |error: std::io::Error| {
                assert!(
                    matches!(
                        error.kind(),
                        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
                    ),
                    "{}",
                    atomos_error::said(&error)
                );
            };
            std::io::Write::write_all(&mut client, answer).unwrap_or_else(reset);
            let mut asked = Vec::new();
            if let Err(error) = std::io::Read::read_to_end(&mut client, &mut asked) {
                reset(error);
            }
            String::from_utf8_lossy(&asked).into_owned()
        });
        let stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("a connection");
        let connection = super::Connection {
            wire: super::Wire::Stream(Box::new(crate::tests::Plain(crate::tests::served(stream)))),
            input: Vec::new(),
            received: super::RECEIVED,
            servers: super::Servers::Others,
            key: None,
            stop: None,
        };
        let address =
            crate::Address::read(&format!("http://127.0.0.1:{port}/")).expect("an address");
        let request = super::written(&address, "POST", &[], false).expect("written");
        let requesting = made(
            atomos_http::client::Idle::new(super::LIMITS)
                .request(request, framing)
                .expect("requested"),
        );
        let times = super::Times::new(
            super::after(Timeout::Answer.duration()),
            crate::policy::Steps::default(),
        );
        let client = crate::tests::client(policy());
        let failure = client
            .agent
            .ask(connection, &address, requesting, body, &times, bound())
            .err()
            .map(|unasked| unasked.failure);
        (failure, server.join().expect("the server"))
    }

    // Requirement: the seam for HTTP/2 (decision 0405 point 5) -- a
    // switch the client offered is not taken by this driver, which speaks
    // HTTP/1.1 alone: the `101` that answers an offer is refused.
    // Technique: a request offering `h2c`, answered `101`. Oracle: the
    // failure, and the offer the server read.
    #[test]
    fn a_switch_answered_to_an_offer_is_refused_by_this_driver() {
        let (failure, asked) = asked_once(
            atomos_http::Framing::Empty,
            |requesting| requesting.upgrading("h2c").expect("offered"),
            &mut super::Sending::Nothing,
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2c\r\nConnection: upgrade\r\n\r\n",
        );
        assert!(
            matches!(
                failure,
                Some(Failure::Malformed(atomos_http::client::Failed::Unoffered))
            ),
            "{failure:?}"
        );
        assert!(asked.contains("\r\nUpgrade: h2c\r\n"), "{asked}");
    }

    // Requirement: a request that expects `100-continue` sends its content
    // all the same, and one whose content falls short of the length it
    // said is refused before its end is written (RFC 9110 section 10.1.1,
    // RFC 9112 section 6.2). Technique: the driver handed a request the
    // client itself never makes -- one expecting, one of a length its body
    // has not. Oracle: what the server read, and the failure.
    #[test]
    fn a_content_expected_to_continue_is_sent_and_one_short_of_its_length_refused() {
        let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        // Its interim answer passed over on the way to the final one.
        let (failure, asked) = asked_once(
            atomos_http::Framing::Length(4),
            atomos_http::client::Requesting::expecting,
            &mut super::Sending::Bytes(b"body"),
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        );
        assert!(failure.is_none(), "{failure:?}");
        assert!(asked.contains("\r\nExpect: 100-continue\r\n"), "{asked}");
        assert!(asked.ends_with("\r\n\r\nbody"), "{asked}");
        let (failure, _) = asked_once(
            atomos_http::Framing::Length(0),
            atomos_http::client::Requesting::expecting,
            &mut super::Sending::Nothing,
            ok,
        );
        assert!(failure.is_none(), "{failure:?}");
        let (failure, asked) = asked_once(
            atomos_http::Framing::Length(5),
            |requesting| requesting,
            &mut super::Sending::Nothing,
            ok,
        );
        assert!(
            matches!(failure, Some(Failure::Other(why)) if why.contains("not as long as it said")),
            "{failure:?}"
        );
        assert!(asked.ends_with("\r\n\r\n"), "{asked}");
    }

    // Requirement: a request is written only as HTTP/1.1's grammar takes
    // it (RFC 9112 section 3): a method that is no token is refused before
    // any connection. Technique: a method with a space. Oracle: the
    // failure.
    #[test]
    fn a_request_the_grammar_does_not_take_is_never_written() {
        // Nor is a `Connection` field of a device's written to the network.
        assert_eq!(
            crate::tests::client(policy()).agent.connection_field(),
            None
        );
        let address = crate::Address::read("http://127.0.0.1/").expect("an address");
        let refused = super::written(&address, "G T", &[], false).expect_err("no method");
        assert!(matches!(refused, Failure::Other(_)), "{refused:?}");
    }

    // Requirement: a step of no time of its own -- the body's, the whole
    // request's -- ends with the whole request, said as it (decision 0405
    // point 2). Technique: each step without a time of its own. Oracle:
    // the bound's instant and step.
    #[test]
    fn a_step_without_a_time_of_its_own_ends_with_the_whole_request() {
        let whole = super::after(Timeout::Answer.duration());
        let times = super::Times::new(whole, crate::policy::Steps::default());
        for step in [crate::Step::Body, crate::Step::Whole, crate::Step::Connect] {
            let bounded = times.of(step);
            assert_eq!(
                (bounded.at, bounded.step),
                (whole, crate::Step::Whole),
                "{step:?}"
            );
        }
    }

    // Requirement: a bound too large to reckon is no failure (the policy's
    // steps, decision 0405 point 2): the furthest instant the clock can
    // say in its place. Technique: boundary values of `Duration`. Oracle:
    // the instant's order beside a near one.
    #[test]
    fn a_bound_too_large_to_reckon_is_the_furthest_the_clock_can_say() {
        let near = super::after(Timeout::Answer.duration());
        let furthest = super::after(std::time::Duration::MAX);
        assert!(furthest > near, "{furthest:?} before {near:?}");
        assert!(super::after(std::time::Duration::ZERO) <= near);
    }

    /// A test's stream that holds what is written until it is flushed, as
    /// a buffered writer does, or refuses every write.
    struct Held {
        stream: crate::tests::Plain,
        unflushed: Vec<u8>,
        refusing: bool,
    }

    impl std::io::Read for Held {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            std::io::Read::read(&mut self.stream, buffer)
        }
    }

    impl std::io::Write for Held {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.refusing {
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            self.unflushed.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            std::io::Write::write_all(&mut self.stream, &self.unflushed)?;
            self.unflushed.clear();
            std::io::Write::flush(&mut self.stream)
        }
    }

    impl super::Stream for Held {
        fn until(&mut self, deadline: std::time::Instant) {
            super::Stream::until(&mut self.stream, deadline);
        }

        fn heeding(&mut self, stop: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>) {
            super::Stream::heeding(&mut self.stream, stop);
        }

        fn reusable(&mut self) -> bool {
            super::Stream::reusable(&mut self.stream)
        }

        fn secured(&self) -> bool {
            false
        }
    }

    /// A connector whose streams hold what is written until it is flushed.
    #[derive(Debug)]
    struct Holding;

    impl super::Connect for Holding {
        fn connect(
            &self,
            address: &crate::Address,
            _: &super::Times,
        ) -> Result<super::Connection, Failure> {
            let stream = std::net::TcpStream::connect(("127.0.0.1", address.port()))
                .map_err(Failure::Connection)?;
            let stream =
                crate::tests::Plain(atomos_cryptography::tls::Uninterrupted::unbounded(stream));
            Ok(super::Connection::new(
                Box::new(Held {
                    stream,
                    unflushed: Vec::new(),
                    refusing: false,
                }),
                super::Servers::Others,
                address,
            ))
        }
    }

    // Requirement: a request is sent whole before its answer is awaited --
    // over a stream that buffers what is written, flushed, its body
    // included, on a fresh connection and a kept one. Technique: breaker
    // of the flush (a stream that sends nothing unflushed). Oracle: the
    // answers, and the heads the server heard.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_request_is_flushed_before_its_answer_is_awaited() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let server = std::thread::spawn(move || {
            let (client, _) = listener.accept().expect("a connection");
            let mut client = crate::tests::served(client);
            let mut heads = Vec::new();
            for _ in 0..2 {
                heads.push(head_of(&mut client));
                std::io::Write::write_all(&mut client, OK).expect("answered");
            }
            heads
        });
        let client = crate::Client::connecting(policy(), Box::new(Holding), None);
        let address = format!("http://127.0.0.1:{port}/held");
        let posted = client.post(&address).send(b"", bound()).expect("answered");
        assert_eq!(posted.read().expect("its body"), b"ok");
        let got = client.get(&address).call(bound()).expect("answered");
        assert_eq!(got.read().expect("its body"), b"ok");
        let heads = server.join().expect("the server");
        assert!(heads[0].starts_with("POST /held HTTP/1.1\r\n"), "{heads:?}");
        assert!(heads[1].starts_with("GET /held HTTP/1.1\r\n"), "{heads:?}");
    }

    // Requirement: a tunnel's `CONNECT` is written by the client's machine
    // alone: a target no request line takes is refused before a byte is
    // sent, and a connection that takes no byte fails as the connection's
    // failure. Technique: error guessing over the two refusals. Oracle:
    // the failures, and the bytes the stream took.
    #[test]
    fn a_tunnel_no_request_line_or_connection_takes_is_refused_as_such() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let held = |refusing: bool| {
            let stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connected");
            Held {
                stream: crate::tests::Plain(atomos_cryptography::tls::Uninterrupted::unbounded(
                    stream,
                )),
                unflushed: Vec::new(),
                refusing,
            }
        };
        let times = super::Times::new(
            std::time::Instant::now() + Timeout::Answer.duration(),
            crate::policy::Steps::NONE,
        );
        let bounded = times.of(crate::Step::Send);
        let mut stream = held(false);
        let unwritable = super::tunnelled(&mut stream, "registry test:443", held_secret, &bounded)
            .expect_err("no request line");
        assert!(matches!(unwritable, Failure::Other(_)), "{unwritable:?}");
        assert_eq!(stream.unflushed, [] as [u8; 0]);
        let refused = super::tunnelled(&mut held(true), "registry.test:443", held_secret, &bounded)
            .expect_err("a connection that takes nothing");
        assert!(
            matches!(&refused, Failure::Connection(error) if error.kind() == std::io::ErrorKind::BrokenPipe),
            "{refused:?}"
        );
    }

    /// `head` as it was written, held as a secret as a proxy's credentials
    /// are.
    fn held_secret(head: &[u8]) -> atomos_secret::Buffer {
        atomos_secret::Buffer::from(head)
    }

    // Requirement: a connection reads a large body in ever larger pieces,
    // up to 128 KiB, and a small answer in 16 KiB (decision 0405,
    // "Measurement"). Technique: boundary values of the doubling. Oracle:
    // the pieces asked for, worked out by hand.
    #[test]
    fn a_read_that_fills_its_piece_asks_for_twice_as_much_next_up_to_the_most() {
        use super::{MOST_RECEIVED, RECEIVED, next_received};
        let mut asked = RECEIVED;
        let mut pieces = vec![asked];
        while asked < MOST_RECEIVED {
            asked = next_received(asked, asked);
            pieces.push(asked);
        }
        assert_eq!(pieces, [16 << 10, 32 << 10, 64 << 10, 128 << 10]);
        assert_eq!(next_received(MOST_RECEIVED, MOST_RECEIVED), MOST_RECEIVED);
        assert_eq!(next_received(96 << 10, 96 << 10), MOST_RECEIVED);
        assert_eq!(next_received(RECEIVED, RECEIVED - 1), RECEIVED);
        assert_eq!(next_received(RECEIVED, 0), RECEIVED);
    }

    /// A connector that sets its request's stop as it connects, and fails:
    /// a stop heard while a connection is made.
    #[derive(Debug)]
    struct Stopping;

    impl crate::Connect for Stopping {
        fn connect(
            &self,
            _: &crate::Address,
            times: &crate::Times,
        ) -> Result<crate::Connection, Failure> {
            if let Some(stop) = times.stop() {
                stop.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            Err(Failure::Unconnected)
        }
    }

    // Requirement: a request's stop is heard in the step it waits in --
    // its sending, its answer, its body's reads, its connection --
    // whatever is left of the step's time (the coordinator's ruling on
    // cifetch, 2026-12-29, decision 1; decision 0200, amended 2026-12-29).
    // Technique: state transition over one server's connections: a kept
    // one asked again once the stop is set; an answer whose body stops
    // after three of its ten bytes; an answer that never comes, the stop
    // set as the request is heard; a stop set before a connection; a
    // connector that sets it as it fails. Oracle: each said as
    // `Failure::Stopped` -- a body's as `Unread::Broken` of it -- none
    // after its step's time, and a request without a stop failing as its
    // connector said.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_request_asked_to_stop_ends_in_the_step_it_waits_in() {
        use std::io::Write as _;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let stop = Arc::new(AtomicBool::new(false));
        let (done, ending) = std::sync::mpsc::channel::<()>();
        let heard = Arc::clone(&stop);
        let server = std::thread::spawn(move || {
            let mut held = Vec::new();
            for answer in [
                &b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"[..],
                b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc",
                b"",
            ] {
                let (stream, _) = listener.accept().expect("a connection");
                let mut stream = served(stream);
                let _ = head_of(&mut stream);
                if answer.is_empty() {
                    heard.store(true, Ordering::SeqCst);
                }
                stream.write_all(answer).expect("answered");
                held.push(stream);
            }
            // Each connection held open, and silent, until the test ends.
            let _ = ending.recv_timeout(Timeout::Answer.duration());
            held.len()
        });
        let url = format!("http://127.0.0.1:{port}/");
        let client = client(policy());
        let asked = || client.get(&url).until(Arc::clone(&stop));
        assert!(asked().call(bound()).expect("answered").read().is_ok());
        let started = Instant::now();
        stop.store(true, Ordering::SeqCst);
        let sending = asked().call(bound()).expect_err("stopped as it sends");
        assert!(matches!(sending, Failure::Stopped), "{sending:?}");
        stop.store(false, Ordering::SeqCst);
        let answer = asked().call(bound()).expect("its head");
        stop.store(true, Ordering::SeqCst);
        let body = answer.read().expect_err("stopped in its body");
        assert!(
            matches!(body, crate::Unread::Broken(Failure::Stopped)),
            "{body:?}"
        );
        stop.store(false, Ordering::SeqCst);
        let answering = asked().call(bound()).expect_err("stopped as it waits");
        assert!(matches!(answering, Failure::Stopped), "{answering:?}");
        assert!(
            started.elapsed() < Timeout::Answer.duration(),
            "no step waited its time out"
        );
        let first = asked()
            .call(bound())
            .expect_err("stopped before it connects");
        assert!(matches!(first, Failure::Stopped), "{first:?}");
        done.send(()).expect("the server waits");
        assert_eq!(
            server.join().expect("the server"),
            3,
            "no fourth connection"
        );
        let stopping = crate::Client::connecting(policy(), Box::new(Stopping), None);
        let connecting = stopping
            .get(&url)
            .until(Arc::new(AtomicBool::new(false)))
            .call(bound())
            .expect_err("stopped as it connects");
        assert!(matches!(connecting, Failure::Stopped), "{connecting:?}");
        assert!(matches!(
            stopping.get(&url).call(bound()),
            Err(Failure::Unconnected)
        ));
        assert!(!crate::Times::new(Instant::now(), crate::policy::Steps::default()).stopped());
    }
}
