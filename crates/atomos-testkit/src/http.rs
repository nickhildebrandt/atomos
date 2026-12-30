// SPDX-License-Identifier: Apache-2.0

//! One HTTP/1.1 server on the loopback, or at an address a test names, of
//! which every server of the harness that speaks HTTP is a configuration:
//! the directory
//! [`crate::served`] to a guest, the files [`crate::hosted`] as a mirror
//! hosts them, the documents [`crate::published`] as a feed's publisher
//! publishes them, the logs [`crate::received`] as a receiver of
//! OpenTelemetry's takes them.
//!
//! The server binds port 0 of `127.0.0.1` itself -- or of the address a
//! test names, one of a network of the test's own ([`Server::start_at`]) --
//! and reads the port it got (§5d rule 37). It accepts as every server of atomos's accepts
//! ([`atomos_serving::accepting`]), and serves each connection on a thread
//! of its own, [`Settings::at_once`] at most: a connection beyond them
//! waits until the oldest is done. Each socket is read through
//! [`Uninterrupted`] within [`Settings::idle`] (rule 38), and met as its
//! [`Origin`] says when it comes ([`Greeting`]): plainly, or over TLS by
//! atomos-cryptography's [`tls::Server`].
//!
//! Each request is read, and each answer written, by atomos-http's server
//! machine (decision 0395), the one a device's server reads by too
//! ([`atomos_device_simulator::Connection`]): its head by the one reader of
//! heads in atomos (decision 0336), held to [`Limits::STANDARD`], and its
//! body after its length or in chunks within [`Settings::largest_body`]. A
//! connection whose first byte cannot begin a request -- no method's first
//! character and no empty line's, a TLS handshake on the plain port among
//! them -- is answered `400` at once, before any line ends, as no line's
//! end could make it one; a request the machine refuses
//! is answered as it refuses it -- a body
//! larger `413 Content Too Large`, a request of HTTP/1.0 `505`, a head,
//! framing or host that does not read `400` -- and the connection closed;
//! a stream that ends inside a request ends the connection unanswered: no
//! request came that an answer could be matched to.
//!
//! The answer is the origin's ([`Answer`]): a status, its fields and a body,
//! said after its length or in chunks by the machine's writer of contents
//! -- and, as a test asks, paced, or cut short, the last chunk never
//! written, and then closed or reset ([`Cut`]), or withheld, nothing of it
//! written until its client gives up ([`Answer::withheld`]), each fault one
//! way, here. A
//! `HEAD` is answered with the head alone. A
//! connection is kept for the next request where the server is
//! [`Settings::persistent`] and its client keeps it (RFC 9112 section 9.3),
//! and closed after its answer otherwise, which the answer says. Every
//! request the origin answers is recorded ([`Record`]) before its answer
//! goes out, marked written once all of it went and settled once its
//! writing is over, whole or not; one the server
//! refuses before its origin sees it is not. The server stops when it is dropped,
//! every connection it holds ended; it can go away and come back on the
//! same port ([`Server::away`], [`Server::back`]), which it keeps while it
//! is away -- nobody answers there, the kernel refuses a connection, and
//! no other server is given it (`atomos_device_simulator::port`).

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::ops::Range;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{JoinHandle, ScopedJoinHandle};
use std::time::{Duration, Instant};

use atomos_cryptography::tls::{self, Uninterrupted};
use atomos_device_simulator::port::{self, Kept};
use atomos_device_simulator::{Arrived, Came, Connection};
use atomos_http::server as machine;
use atomos_http::{
    Fields, Framing, Limits, MessageLimits, Request, RequestLine, Response, Scheme, StatusLine,
};

use crate::timeout::Timeout;

/// How much of a chunked answer each chunk holds.
const CHUNK: usize = 16 * 1024;

/// The connections a server holds, each by its number and a second
/// descriptor of its socket, which it ends each by.
type Open = Mutex<Vec<(u64, TcpStream)>>;

/// How a server serves: what it is called, how long it waits for a peer,
/// how many connections it serves at once, whether it keeps one, and how
/// large a body it reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    /// What a line about a connection that could not be accepted calls the
    /// server.
    pub name: &'static str,
    /// How long each read and each write waits for the peer.
    pub idle: Timeout,
    /// How many connections are served at once: the next waits until the
    /// oldest is done.
    pub at_once: usize,
    /// Whether a connection is kept for the next request where its client
    /// keeps it; every answer is the connection's last otherwise.
    pub persistent: bool,
    /// The most bytes a request's body may hold.
    pub largest_body: usize,
}

impl Settings {
    /// A server called `name` that answers one request on each connection
    /// and closes it, eight connections at once, each read and write
    /// waiting an answer's time, a body of 64 KiB at most: what a test's own
    /// server is.
    #[must_use]
    pub const fn closing(name: &'static str) -> Self {
        Self {
            name,
            idle: Timeout::Answer,
            at_once: 8,
            persistent: false,
            largest_body: 64 << 10,
        }
    }
}

/// How a connection is met when it comes.
#[derive(Debug, Clone)]
pub enum Greeting {
    /// Plain HTTP.
    Plain,
    /// HTTP over TLS, as this server speaks it: a connection that completes
    /// no handshake is counted ([`Record::refused`]) and let go.
    Tls(Arc<tls::Server>),
}

/// What follows an answer cut short.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cut {
    /// The connection closed in order (`FIN`): a connection lost on the
    /// way.
    Closed,
    /// The connection reset (`RST`, the socket closed with a linger of
    /// nought): a connection a middlebox or a crashed server drops.
    Reset,
    /// The connection kept open and nothing more sent, until the peer
    /// closes it or the server stops: a server alive but silent, which
    /// every probe of the peer's kernel finds there.
    Still,
}

/// An answer, as its origin gives it and the server sends it: a head that
/// reads, by construction, and a body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    head: Response,
    body: Vec<u8>,
    chunked: bool,
    pace: Option<usize>,
    cut: Option<(usize, Cut)>,
    withheld: bool,
}

impl Answer {
    /// An answer of `status` in HTTP/1.1, its reason phrase RFC 9110's, no
    /// fields of its own and no body.
    ///
    /// # Panics
    ///
    /// If `status` is not from 100 to 599.
    #[must_use]
    pub fn new(status: u16) -> Self {
        Self {
            head: Response::new(StatusLine::new(status).expect("a status from 100 to 599")),
            body: Vec::new(),
            chunked: false,
            pace: None,
            cut: None,
            withheld: false,
        }
    }

    /// The same, with the field `name: value` after its others; the
    /// server's own -- `Connection`, and the body's length or its chunks --
    /// come after every one.
    ///
    /// # Panics
    ///
    /// If the field would not read: a name that is no token, a value with a
    /// control character or white space around it.
    #[must_use]
    pub fn with(self, name: &str, value: impl AsRef<[u8]>) -> Self {
        Self {
            head: self.head.with(name, value).expect("a field that reads"),
            ..self
        }
    }

    /// The same, with `body` for its body.
    #[must_use]
    pub fn with_body(self, body: Vec<u8>) -> Self {
        Self { body, ..self }
    }

    /// The same, its body sent in chunks rather than after its length.
    #[must_use]
    pub fn chunked(self) -> Self {
        Self {
            chunked: true,
            ..self
        }
    }

    /// The same, its body sent at no more than `bytes` a second, in
    /// twentieths of that.
    #[must_use]
    pub fn paced(self, bytes: usize) -> Self {
        Self {
            pace: Some(bytes),
            ..self
        }
    }

    /// The same, its body cut short after `bytes` of it -- its whole length
    /// said all the same, or the last chunk never sent -- and the
    /// connection ended as `then` says.
    #[must_use]
    pub fn cut_after(self, bytes: usize, then: Cut) -> Self {
        Self {
            cut: Some((bytes, then)),
            ..self
        }
    }

    /// The same, never sent: the request heard and recorded, and nothing
    /// written -- not its head either -- the connection kept until its
    /// peer closes it or the server stops: a server that took a request
    /// and hangs, which its client's own deadline ends.
    #[must_use]
    pub fn withheld(self) -> Self {
        Self {
            withheld: true,
            ..self
        }
    }

    /// Its status.
    #[must_use]
    pub fn status(&self) -> u16 {
        self.head.status()
    }

    /// It as the server writes it to a `GET` of HTTP/1.1, its head and as
    /// much of its body as is sent; `Connection: close` among its fields
    /// where the connection is `closing` after it; nothing where it is
    /// [`Answer::withheld`].
    ///
    /// # Panics
    ///
    /// If the server's machine takes no such answer: an interim status, or
    /// a field of the machine's own among its fields.
    #[must_use]
    pub fn written(&self, closing: bool) -> Vec<u8> {
        if self.withheld {
            return Vec::new();
        }
        // A GET of HTTP/1.1, which reads and has no content: the machine's
        // state that answers it, to write this by.
        let wire = self
            .answering(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n", closing)
            .expect("an answer the server's machine takes");
        let mut written = wire.head;
        written.extend_from_slice(&wire.body);
        written
    }

    /// It written as the answer to `request`, its connection `closing`
    /// after it: none where the server's machine answers the request
    /// itself -- one it cannot read, or of a version it refuses -- or takes
    /// no such answer.
    fn answering(&self, request: &[u8], closing: bool) -> Option<Wire> {
        let mut wire = None;
        if let Ok(machine::Heard::Arrived(arrival)) =
            machine::Receiving::new(limits(0), Scheme::Http).read(request)
            && let machine::Next::Answer(to_answer) = arrival.next
        {
            wire = self.wire(if closing {
                to_answer.closing()
            } else {
                to_answer
            });
        }
        wire
    }

    /// It written by `to_answer`, atomos-http's server machine: its head --
    /// its own fields, then the machine's -- and its body after its length
    /// or in chunks of [`CHUNK`] by the machine's writer of contents, as
    /// much of it as is sent before a cut, the last chunk never sent then;
    /// the exchange done where it was sent whole. None where the machine
    /// takes no such answer.
    fn wire(&self, to_answer: machine::Answer) -> Option<Wire> {
        let framing = match (self.head.status(), self.chunked) {
            (204, _) => Framing::Empty,
            (_, true) => Framing::Chunked,
            (_, false) => Framing::Length(self.body.len() as u64),
        };
        let mut head = Vec::new();
        let mut sending = match to_answer.respond(&self.head, framing, &mut head).ok()? {
            machine::Responded::Done(done) => {
                return Some(Wire {
                    head,
                    body: Vec::new(),
                    done: Some(done),
                });
            }
            machine::Responded::Sending(sending) => sending,
        };
        let cut = self
            .cut
            .map_or(self.body.len(), |(bytes, _)| bytes.min(self.body.len()));
        let mut body = Vec::new();
        for chunk in self.body[..cut].chunks(CHUNK) {
            sending.write(chunk, &mut body).ok()?;
        }
        let done = match self.cut {
            Some(_) => None,
            None => Some(sending.finish(&Fields::default(), &mut body).ok()?),
        };
        Some(Wire { head, body, done })
    }
}

/// An answer as the server's machine wrote it: its head, as much of its
/// body as is sent, and the exchange done where all of it was.
struct Wire {
    head: Vec<u8>,
    body: Vec<u8>,
    done: Option<machine::Done>,
}

/// What a server reads a request within: the standard head, a body of
/// `largest` bytes at most, a chunk's extensions and a trailer section of
/// 16 KiB each.
const fn limits(largest: usize) -> MessageLimits {
    MessageLimits {
        head: Limits::STANDARD,
        length: largest as u64,
        extension: 16 << 10,
        trailers: 16 << 10,
        interim: 0,
    }
}

/// A request, as its origin is asked it: its head and its body.
#[derive(Debug)]
pub struct Asked<'a> {
    request: &'a Request,
    body: &'a [u8],
}

impl<'a> Asked<'a> {
    /// Its head.
    #[must_use]
    pub fn request(&self) -> &'a Request {
        self.request
    }

    /// Its body, as its head framed it.
    #[must_use]
    pub fn body(&self) -> &'a [u8] {
        self.body
    }
}

/// What an origin is asked, as the server answered it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exchange {
    /// The request's head.
    pub request: Request,
    /// Its body.
    pub body: Vec<u8>,
    /// The status it was answered with.
    pub status: u16,
    /// The number of the connection it came on.
    pub connection: u64,
    /// Whether that connection resumed a TLS session an earlier one was
    /// given, rather than agreeing a key anew: false over plain HTTP.
    pub resumed: bool,
    /// Whether its answer was written whole: as much of it as was to be
    /// sent, and the stream flushed.
    pub written: bool,
    /// Whether its answer's writing is over, whole or not: until it is,
    /// whether it was [`Exchange::written`] is not yet known -- a client
    /// may have read the answer before the server marks it.
    pub settled: bool,
    /// When the server did what a client waits on, in order, each from its
    /// start to its end: the request heard (an instant), then each write of
    /// its answer -- the head and the body at once, or the head and each
    /// piece of a paced body, the last of them where the client's end
    /// refused it, gone or reset: until it began, the server sent nothing,
    /// whatever held it up. What a test holds a client's reading of the
    /// server's pace against: from one write's start to the next one's end
    /// is the longest silence a client of it can have met, whatever held
    /// the server up.
    pub writes: Vec<Range<Instant>>,
}

/// What a server heard, as long as it served.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Record {
    /// Every request its origin answered, in the order each was answered.
    pub exchanges: Vec<Exchange>,
    /// Each line said of a connection that could not be accepted, as
    /// [`atomos_serving::accepting`] says it.
    pub unaccepted: Vec<String>,
    /// How many connections were accepted.
    pub accepted: usize,
    /// How many connections met over TLS completed no handshake.
    pub refused: usize,
}

/// What a server is a configuration of: how it meets each connection, what
/// it answers each request with, and what it notes of each connection it
/// accepts.
pub trait Origin: Send + Sync + 'static {
    /// The answer to `asked`.
    fn answer(&self, asked: &Asked<'_>) -> Answer;

    /// How the next connection is met, asked as it comes: plainly, unless
    /// the origin says otherwise.
    fn greeting(&self) -> Greeting {
        Greeting::Plain
    }

    /// `connection` accepted, before it is served: nothing, unless the
    /// origin notes something of it.
    fn accepted(&self, _connection: &TcpStream) {}
}

/// A function of the request is an origin: what a test's own server, which
/// answers and notes nothing more, is.
impl<F> Origin for F
where
    F: Fn(&Asked<'_>) -> Answer + Send + Sync + 'static,
{
    fn answer(&self, asked: &Asked<'_>) -> Answer {
        self(asked)
    }
}

/// A server of an [`Origin`] on a port of the loopback, or of the address
/// a test names, until this is dropped.
#[derive(Debug)]
pub struct Server<O: Origin> {
    address: SocketAddr,
    serving: Arc<Serving<O>>,
    listening: Option<Listening>,
    /// Its port while it is away.
    kept: Option<Kept>,
}

/// A server's accepting thread, and what stops it.
#[derive(Debug)]
struct Listening {
    stop: Arc<AtomicBool>,
    listener: Arc<TcpListener>,
    thread: JoinHandle<()>,
}

impl<O: Origin> Server<O> {
    /// `origin` served as `settings` say, on a port of the loopback.
    ///
    /// # Panics
    ///
    /// If no port on the loopback can be had.
    #[must_use]
    pub fn start(origin: O, settings: Settings) -> Self {
        Self::start_at(origin, settings, IpAddr::V4(Ipv4Addr::LOCALHOST))
    }

    /// `origin` served as `settings` say, on a port of `at`: an address of
    /// a network of the test's own, which a client elsewhere in it reaches
    /// -- a link between two namespaces -- where one of the loopback is
    /// reached from its own namespace alone.
    ///
    /// # Panics
    ///
    /// If no port of `at` can be had: an address the test's network does
    /// not hold, or none free.
    #[must_use]
    pub fn start_at(origin: O, settings: Settings, at: IpAddr) -> Self {
        // A port of the server's own bind: proven by construction (§5d rule
        // 37), and held until the server is dropped, kept while it is away.
        let listener = port::listener(SocketAddr::new(at, 0)).expect("a port of the address");
        let address = listener.local_addr().expect("the port it was given");
        let mut server = Self {
            address,
            serving: Arc::new(Serving::new(origin, settings)),
            listening: None,
            kept: None,
        };
        server.listen(listener);
        server
    }

    /// `listener` accepted from on a thread of its own, until
    /// [`Server::away`].
    fn listen(&mut self, listener: TcpListener) {
        let stop = Arc::new(AtomicBool::new(false));
        let listener = Arc::new(listener);
        let thread = std::thread::spawn({
            let (serving, stop, listener) = (
                Arc::clone(&self.serving),
                Arc::clone(&stop),
                Arc::clone(&listener),
            );
            move || {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "exhaustion backoff: a refused accept's backoff: while no descriptor is free (EMFILE) the listener stays readable, and nothing says when one is free"
                )]
                serving.accepting(
                    listener
                        .incoming()
                        .take_while(|_| !stop.load(Ordering::SeqCst)),
                    &stop,
                    std::thread::sleep,
                );
            }
        });
        self.listening = Some(Listening {
            stop,
            listener,
            thread,
        });
    }

    /// Where it is on the host.
    #[must_use]
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// Its origin, as the configuration it is asks it.
    #[must_use]
    pub fn origin(&self) -> &O {
        self.serving.origin()
    }

    /// What `read` makes of what it heard so far.
    #[must_use]
    pub fn record<T>(&self, read: impl FnOnce(&Record) -> T) -> T {
        self.serving.record(read)
    }

    /// What `read` makes of what it heard, once `ready` holds of it -- each
    /// change waited for as the serving threads make it, never looked at
    /// again on a clock -- or once `patience` is over without.
    ///
    /// Its bound is a category, never a bare duration (CONTRIBUTING.md
    /// §5d rule 35): this compiles,
    ///
    /// ```
    /// # use std::time::{Duration, Instant};
    /// # use atomos_testkit::http::{Answer, Asked, Server};
    /// # use atomos_testkit::timeout::{Deadline, Timeout};
    /// let _waited = |server: &Server<fn(&Asked<'_>) -> Answer>| server.record_when(|_| true, Timeout::Answer, |_| ());
    /// ```
    ///
    /// and the same with a bare duration in its place does not:
    ///
    /// ```compile_fail
    /// # use std::time::{Duration, Instant};
    /// # use atomos_testkit::http::{Answer, Asked, Server};
    /// # use atomos_testkit::timeout::{Deadline, Timeout};
    /// let _waited = |server: &Server<fn(&Asked<'_>) -> Answer>| server.record_when(|_| true, Duration::ZERO, |_| ());
    /// ```
    #[must_use]
    pub fn record_when<T>(
        &self,
        ready: impl Fn(&Record) -> bool,
        patience: Timeout,
        read: impl FnOnce(&Record) -> T,
    ) -> T {
        self.record_when_by(ready, patience.duration(), read)
    }

    /// [`Server::record_when`] with a patience of any length: the kit's
    /// waits built on it show a patience of none in their tests, which no
    /// category is.
    #[must_use]
    pub(crate) fn record_when_by<T>(
        &self,
        ready: impl Fn(&Record) -> bool,
        patience: Duration,
        read: impl FnOnce(&Record) -> T,
    ) -> T {
        self.serving.record_when(ready, patience, read)
    }

    /// Gone: nothing listens on its port until [`Server::back`], and every
    /// connection it held is ended. What it heard it keeps, and its port:
    /// kept beside its listener before that goes, so that the kernel
    /// refuses a connection there and gives the port to no other server
    /// meanwhile.
    ///
    /// # Panics
    ///
    /// If its port could not be kept: the process out of descriptors, or
    /// the kernel out of memory for a socket.
    pub fn away(&mut self) {
        if self.listening.is_some() {
            self.kept = Some(Kept::beside(self.address).expect("its port kept"));
            self.stopped();
        }
    }

    /// Back on the port it had, where it is away: listened on again before
    /// the port is let go of, so that it is never free in between.
    ///
    /// # Panics
    ///
    /// If the port could not be listened on again: the process out of
    /// descriptors, or the kernel out of memory for a socket.
    pub fn back(&mut self) {
        if let Some(kept) = self.kept.take() {
            self.listen(kept.listener().expect("the port it kept"));
        }
    }

    /// Listening no more, where it listens: its listener shut
    /// ([`port::shut`]), so that no copy of it a fork carries takes a
    /// connection either -- the accept its thread waits in ends -- every
    /// connection it held ended, and its thread waited for.
    fn stopped(&mut self) {
        if let Some(Listening {
            stop,
            listener,
            thread,
        }) = self.listening.take()
        {
            stop.store(true, Ordering::SeqCst);
            // A listener of `port::listener`'s making listens, and the
            // kernel shuts a listening socket without fail.
            let _ = port::shut(&listener);
            shut(&self.serving.open);
            let _ = thread.join();
        }
    }
}

impl<O: Origin> Drop for Server<O> {
    fn drop(&mut self) {
        self.stopped();
    }
}

/// What a server's threads share: its origin, its settings, what it heard,
/// and the connections it holds.
#[derive(Debug)]
pub(crate) struct Serving<O: Origin> {
    origin: O,
    settings: Settings,
    record: Mutex<Record>,
    /// Told each time the record changes.
    changed: Condvar,
    open: Open,
    numbered: AtomicU64,
}

/// How a connection ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ending {
    /// In order: shut down both ways.
    Closed,
    /// Reset: closed with its last descriptor, a linger of nought.
    Reset,
}

/// A connection being served, let go as `ending` says when it is dropped:
/// at the end of its serving, or while a panic unwinds it.
#[derive(Debug)]
struct Letting<'serving, O: Origin> {
    serving: &'serving Serving<O>,
    connection: u64,
    ending: Ending,
}

impl<O: Origin> Drop for Letting<'_, O> {
    fn drop(&mut self) {
        self.serving.ended(self.connection, self.ending);
    }
}

impl<O: Origin> Serving<O> {
    /// What serving `origin` as `settings` say begins with: nothing heard,
    /// no connection held.
    pub(crate) fn new(origin: O, settings: Settings) -> Self {
        Self {
            origin,
            settings,
            record: Mutex::default(),
            changed: Condvar::new(),
            open: Mutex::default(),
            numbered: AtomicU64::new(0),
        }
    }

    /// Its origin.
    pub(crate) fn origin(&self) -> &O {
        &self.origin
    }

    /// What `read` makes of what was heard so far.
    pub(crate) fn record<T>(&self, read: impl FnOnce(&Record) -> T) -> T {
        read(&locked(&self.record))
    }

    /// What `read` makes of what was heard once `ready` holds of it, or
    /// once `patience` is over without ([`Server::record_when`]).
    pub(crate) fn record_when<T>(
        &self,
        ready: impl Fn(&Record) -> bool,
        patience: Duration,
        read: impl FnOnce(&Record) -> T,
    ) -> T {
        let (record, _) = self
            .changed
            .wait_timeout_while(locked(&self.record), patience, |record| !ready(record))
            .unwrap_or_else(PoisonError::into_inner);
        read(&record)
    }

    /// `change` made to what was heard, and told to whoever waits for it.
    fn noted<T>(&self, change: impl FnOnce(&mut Record) -> T) -> T {
        let made = change(&mut locked(&self.record));
        self.changed.notify_all();
        made
    }

    /// Each of `connections` served on a thread of its own, for as long as
    /// they come, and every one served to its end before this returns. One
    /// that could not be accepted is waited out by `pause`, as
    /// [`atomos_serving::accepting`] has it -- a process out of descriptors
    /// would otherwise spin at a whole core -- and what is said of it
    /// recorded; the harness prints nothing (§6b). A connection that comes
    /// once `stop` is set is let go unanswered.
    pub(crate) fn accepting(
        &self,
        connections: impl IntoIterator<Item = Result<TcpStream, std::io::Error>>,
        stop: &AtomicBool,
        pause: impl FnMut(Duration),
    ) {
        std::thread::scope(|scope| {
            let mut threads: Vec<ScopedJoinHandle<'_, ()>> = Vec::new();
            atomos_serving::accepting::serve(
                connections,
                self.settings.name,
                |connection: TcpStream| {
                    self.noted(|record| record.accepted += 1);
                    // Noted before it is served: its client has had no
                    // answer yet.
                    self.origin.accepted(&connection);
                    // At most so many at once: the oldest waited for.
                    threads.retain(|thread| !thread.is_finished());
                    if threads.len() >= self.settings.at_once {
                        let _ = threads.remove(0).join();
                    }
                    threads.push(scope.spawn(move || self.connected(connection, stop)));
                },
                pause,
                |_, _, line| self.noted(|record| record.unaccepted.push(line.to_owned())),
            );
        });
    }

    /// One connection's `stream`, of a test's own making, conversed with to
    /// its end, as a connection over plain HTTP is.
    #[cfg(test)]
    pub(crate) fn conversed(&self, stream: &mut (impl Read + Write)) {
        let connection = self.numbered.fetch_add(1, Ordering::SeqCst) + 1;
        self.conversation(stream, connection, (Scheme::Http, false));
    }

    /// `stream` met as the origin says, its requests answered until it
    /// ends, and ended as its last answer says.
    fn connected(&self, stream: TcpStream, stop: &AtomicBool) {
        let connection = self.numbered.fetch_add(1, Ordering::SeqCst) + 1;
        let kept = stream
            .try_clone()
            .expect("a second descriptor of the connection");
        locked(&self.open).push((connection, kept));
        // Let go however its serving ends: an origin that panics -- one
        // whose assertion fails -- leaves no client waiting on a socket
        // nobody serves.
        let mut letting = Letting {
            serving: self,
            connection,
            ending: Ending::Closed,
        };
        // Held before the stop is looked at, so that a server stopping
        // meanwhile either finds it to end it or is found to have stopped.
        let mut socket = Uninterrupted::new(stream, self.settings.idle.duration());
        letting.ending = match self.origin.greeting() {
            _ if stop.load(Ordering::SeqCst) => Ending::Closed,
            Greeting::Plain => self.conversation(&mut socket, connection, (Scheme::Http, false)),
            Greeting::Tls(server) => {
                if let Ok(mut stream) = server.accept(socket) {
                    let resumed = stream.resumed();
                    let ending =
                        self.conversation(&mut stream, connection, (Scheme::Https, resumed));
                    if ending == Ending::Closed {
                        stream.close();
                    }
                    ending
                } else {
                    self.noted(|record| record.refused += 1);
                    Ending::Closed
                }
            }
        };
    }

    /// Each request `stream` brings answered, until one ends it -- or the
    /// stream ends, as it does when the server stops and shuts it down.
    /// Each request is read, and each answer written, by atomos-http's
    /// server machine, of `scheme`; `resumed`: whether its TLS session
    /// was.
    fn conversation(
        &self,
        stream: &mut (impl Read + Write),
        number: u64,
        (scheme, resumed): (Scheme, bool),
    ) -> Ending {
        // A request begins with its method, a token: a first byte that
        // cannot begin one -- a TLS handshake's record on the plain port --
        // is refused now, never waited on for a line's end it need not
        // have, so that its peer fails at once.
        let mut first = [0_u8];
        match stream.read(&mut first) {
            Ok(1) if begins_request(first[0]) => {}
            Ok(1) => {
                let refused = machine::Refused::Head(atomos_http::Error::Method);
                let _ = send(stream, refused.answer(), &[], None, |_| {});
                return Ending::Closed;
            }
            _ => return Ending::Closed,
        }
        let mut connection = Connection::new(Begun {
            first: Some(first[0]),
            stream,
        });
        let mut receiving = machine::Receiving::new(limits(self.settings.largest_body), scheme);
        loop {
            let Arrived {
                request,
                body,
                answer: to_answer,
            } = match connection.request(receiving) {
                Came::Arrived(arrived) => *arrived,
                // Refused by the machine, before the origin sees it: a
                // request of HTTP/1.0 answered `505`, as every server of
                // atomos answers it (the owner, D-20261226-1648), a body
                // past the bound `413`, a head that does not read `400`.
                Came::Refused(refused) => {
                    let _ = send(connection.stream(), refused.answer(), &[], None, |_| {});
                    return Ending::Closed;
                }
                Came::Ended => return Ending::Closed,
            };
            let request = request.head().clone();
            let heard = Instant::now();
            let answer = self.origin.answer(&Asked {
                request: &request,
                body: &body,
            });
            let at = self.noted(|record| {
                record.exchanges.push(Exchange {
                    request,
                    body,
                    status: answer.status(),
                    connection: number,
                    resumed,
                    written: false,
                    settled: false,
                    writes: vec![heard..heard],
                });
                record.exchanges.len() - 1
            });
            if answer.withheld {
                self.noted(|record| record.exchanges[at].settled = true);
                silent(connection.stream());
                return Ending::Closed;
            }
            let to_answer = if self.settings.persistent {
                to_answer
            } else {
                to_answer.closing()
            };
            let (written, done) = match answer.wire(to_answer) {
                Some(wire) => (
                    send(
                        connection.stream(),
                        wire.head,
                        &wire.body,
                        answer.pace,
                        |write| self.noted(|record| record.exchanges[at].writes.push(write)),
                    )
                    .is_ok(),
                    wire.done,
                ),
                None => (false, None),
            };
            self.noted(|record| {
                let exchange = &mut record.exchanges[at];
                exchange.written = written;
                exchange.settled = true;
            });
            match (written, answer.cut) {
                (true, Some((_, Cut::Reset))) => return Ending::Reset,
                (true, Some((_, Cut::Still))) => {
                    silent(connection.stream());
                    return Ending::Closed;
                }
                (true, None) => {}
                _ => return Ending::Closed,
            }
            match done.map(machine::Done::next) {
                Some(machine::After::Next(next)) => receiving = next,
                _ => return Ending::Closed,
            }
        }
    }

    /// The connection numbered `connection` let go, as `ending` says.
    fn ended(&self, connection: u64, ending: Ending) {
        // The one descriptor `connected` kept of it, taken out of those the
        // server holds, and let go after the lock.
        let kept: Vec<TcpStream> = locked(&self.open)
            .extract_if(.., |(number, _)| *number == connection)
            .map(|(_, stream)| stream)
            .collect();
        for kept in kept {
            match ending {
                // Shut down, whoever else holds the socket: a program
                // another thread started carries a copy of its descriptor
                // until its exec (§5d rule 36), which would keep it open
                // for the client to wait on.
                Ending::Closed => {
                    let _ = kept.shutdown(Shutdown::Both);
                }
                // Closed with its last descriptor, never shut down first: a
                // shutdown is an orderly FIN.
                Ending::Reset => {
                    let _ = atomos_syscall::net::sockopt::set_socket_linger(
                        &kept,
                        Some(Duration::ZERO),
                    );
                }
            }
        }
    }
}

/// `stream` kept, nothing more sent on it, until the peer gives up: its
/// close, or the server's stop -- which shuts the connection -- or the
/// stream's own deadline ends the wait; what the peer sends is read and let
/// go.
fn silent(stream: &mut impl Read) {
    let mut rest = [0_u8; 512];
    while matches!(stream.read(&mut rest), Ok(read) if read > 0) {}
}

/// Whether `byte` can begin a request: its method's first character, a
/// token's (RFC 9110 section 9.1), as atomos-http's request line holds it;
/// or the carriage return of the one empty line a server passes over
/// before a request line (RFC 9112 section 2.2), as the machine does.
fn begins_request(byte: u8) -> bool {
    byte == b'\r'
        || std::str::from_utf8(&[byte]).is_ok_and(|method| RequestLine::new(method, "/").is_ok())
}

/// A connection's stream whose first byte was read to judge it: that byte
/// given back first, then the stream's own.
struct Begun<'stream, S> {
    first: Option<u8>,
    stream: &'stream mut S,
}

impl<S: Read> Read for Begun<'_, S> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        match (self.first, buffer.first_mut()) {
            (Some(byte), Some(slot)) => {
                *slot = byte;
                self.first = None;
                Ok(1)
            }
            _ => self.stream.read(buffer),
        }
    }
}

impl<S: Write> Write for Begun<'_, S> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.stream.write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

/// The shared state, whoever held it last and panicked.
fn locked<T>(shared: &Mutex<T>) -> MutexGuard<'_, T> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Every connection of `open` shut down both ways, so that its reads end,
/// and its client's.
fn shut(open: &Open) {
    for (_, kept) in locked(open).iter() {
        let _ = kept.shutdown(Shutdown::Both);
    }
}

/// `head` and `body` written to `stream` and flushed: at once, or the body
/// at no more than `pace` bytes a second; `wrote` told of each write, from
/// its start to its end -- a paced one its client's end refused as well
/// ([`Exchange::writes`]).
fn send(
    stream: &mut impl Write,
    mut head: Vec<u8>,
    body: &[u8],
    pace: Option<usize>,
    mut wrote: impl FnMut(Range<Instant>),
) -> Result<(), std::io::Error> {
    let Some(rate) = pace else {
        let begun = Instant::now();
        head.extend_from_slice(body);
        stream.write_all(&head)?;
        stream.flush()?;
        wrote(begun..Instant::now());
        return Ok(());
    };
    // Each write told whether its client's end took it or not: the server
    // stood silent until it began it, whoever then refused it.
    let begun = Instant::now();
    let written = stream.write_all(&head);
    wrote(begun..Instant::now());
    written?;
    for chunk in body.chunks((rate / 20).max(1)) {
        let begun = Instant::now();
        let written = stream.write_all(chunk);
        wrote(begun..Instant::now());
        written?;
        let (sent, rate) = (
            u32::try_from(chunk.len()).unwrap_or(u32::MAX),
            u32::try_from(rate).unwrap_or(u32::MAX).max(1),
        );
        // The pace is the fault: a server that sends no faster.
        #[expect(
            clippy::disallowed_methods,
            reason = "test subject: a slow server, which sends its body at the rate the fault names"
        )]
        std::thread::sleep(Duration::from_secs(1) * sent / rate);
    }
    stream.flush()
}

#[cfg(test)]
mod tests {
    use std::io::{ErrorKind, Read, Write};
    use std::net::TcpStream;
    use std::sync::Arc;

    use atomos_cryptography::tls::revocation::{Checked, Unchecked};
    use atomos_cryptography::tls::{self, Uninterrupted};

    use super::{Answer, Asked, Cut, Greeting, Origin, Record, Server, Serving, Settings};
    use crate::timeout::Timeout;

    /// An origin that answers each request with the length of its body.
    #[derive(Debug)]
    struct Measuring;

    impl Origin for Measuring {
        fn answer(&self, asked: &Asked<'_>) -> Answer {
            Answer::new(200).with_body(asked.body().len().to_string().into_bytes())
        }
    }

    /// A server that keeps its connections and reads eight bytes of a body
    /// at most.
    const KEEPING: Settings = Settings {
        name: "the measuring server",
        idle: Timeout::Answer,
        at_once: 1,
        persistent: true,
        largest_body: 8,
    };

    /// One connection's bytes: what the client sent, and what it was
    /// answered.
    struct Exchange<'a> {
        sent: &'a [u8],
        answered: Vec<u8>,
    }

    impl Read for Exchange<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            self.sent.read(buffer)
        }
    }

    impl Write for Exchange<'_> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.answered.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// What `sent` is answered on a connection of its own, as text, and
    /// what the server heard of it.
    fn answered(sent: &[u8]) -> (String, Record) {
        let serving = Serving::new(Measuring, KEEPING);
        let mut exchange = Exchange {
            sent,
            answered: Vec::new(),
        };
        serving.conversed(&mut exchange);
        (
            String::from_utf8_lossy(&exchange.answered).into_owned(),
            serving.record(Record::clone),
        )
    }

    #[test]
    fn a_body_past_the_bound_is_too_large_one_in_chunks_read_and_a_broken_one_refused() {
        // Boundary: eight bytes read, nine refused.
        let (answer, record) =
            answered(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 9\r\n\r\n123456789");
        assert!(
            answer.starts_with(
                "HTTP/1.1 413 Content Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
            ),
            "{answer}"
        );
        assert_eq!(record.exchanges, []);
        let (answer, _) =
            answered(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 8\r\n\r\n12345678");
        assert!(answer.ends_with("\r\n\r\n8"), "{answer}");
        // Chunks: read by the server's machine, as a length is.
        let (answer, record) = answered(
            b"POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n\
              3\r\nabc\r\n0\r\n\r\n",
        );
        assert!(answer.ends_with("\r\n\r\n3"), "{answer}");
        assert_eq!(record.exchanges[0].body, b"abc");
        // A body framed both ways, a head that is no request and one that
        // names no host: refused 400 by the machine, nothing heard.
        for sent in [
            "POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\nabc",
            "GET\r\n\r\n",
            "GET / HTTP/1.1\r\n\r\n",
        ] {
            let (answer, record) = answered(sent.as_bytes());
            assert_eq!(
                answer,
                "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                "{sent:?}"
            );
            assert_eq!(record.exchanges, [], "{sent:?}");
        }
        // A stream that ends in the body: nothing answered, nothing heard.
        let (answer, record) =
            answered(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\n\r\nab");
        assert_eq!((answer.as_str(), record.exchanges.len()), ("", 0));
    }

    /// An origin over TLS whose every answer is cut after two bytes of its
    /// body, the connection reset.
    struct Resetting(Arc<tls::Server>);

    impl Origin for Resetting {
        fn answer(&self, _: &Asked<'_>) -> Answer {
            Answer::new(200)
                .with_body(b"abcdef".to_vec())
                .cut_after(2, Cut::Reset)
        }

        fn greeting(&self) -> Greeting {
            Greeting::Tls(Arc::clone(&self.0))
        }
    }

    /// The first bytes of a TLS `ClientHello`'s record (RFC 8446 section
    /// 5.1): a handshake, of TLS 1.0's record version, its length, then the
    /// message's type and length -- no line feed among them, as none need
    /// come for a while.
    const CLIENT_HELLO: &[u8] = b"\x16\x03\x01\x00\xa5\x01\x00\x00\xa1\x03\x03";

    /// The machine's refusal of a head that is no request.
    const BAD_REQUEST: &str =
        "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

    #[test]
    fn a_connection_whose_first_byte_begins_no_request_is_refused_at_once() {
        // Partition of a first byte: a handshake's record, a byte that is
        // no UTF-8, a line feed, white space -- each no method's first
        // character -- and a token's or the carriage return of an empty
        // line before a request, which are read on.
        for sent in [
            CLIENT_HELLO,
            b"\xffGET / HTTP/1.1\r\n\r\n",
            b"\nGET / HTTP/1.1\r\n\r\n",
            b" GET",
        ] {
            let (answer, record) = answered(sent);
            assert_eq!(answer, BAD_REQUEST, "{sent:?}");
            assert_eq!(record.exchanges, [], "{sent:?}");
        }
        assert!(super::begins_request(b'G'));
        assert!(super::begins_request(b'!'));
        assert!(super::begins_request(b'\r'));
        assert!(!super::begins_request(0x16));
        let (answer, record) = answered(b"G");
        assert_eq!((answer.as_str(), record.exchanges.len()), ("", 0));
        // The one empty line before a request is passed over, as the
        // machine passes it over.
        let (answer, record) = answered(b"\r\nGET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert_eq!(record.exchanges.len(), 1, "{answer}");
    }

    /// Verifies: a TLS handshake sent to a plain server is refused within
    /// the client's deadline, not after the server's own wait for a line's
    /// end -- what a browser sent to an `https` address on the plain port
    /// needs to fail at once (the kiosk's oracle, atomos-modules
    /// `tests/kiosk.rs`). Technique: breaker of the wait -- the server's
    /// idle set past the client's deadline, so that a server that waited
    /// would leave the client's read to time out. Oracle: the machine's
    /// refusal, then the connection's end.
    #[test]
    fn a_handshake_on_the_plain_port_is_refused_within_the_client_s_deadline() {
        let server = Server::start(
            Measuring,
            Settings {
                idle: Timeout::Start,
                ..Settings::closing("the plain server")
            },
        );
        let stream = TcpStream::connect(server.address()).expect("the server");
        let mut client = Uninterrupted::new(stream, Timeout::Answer.duration());
        client.write_all(CLIENT_HELLO).expect("the handshake begun");
        let mut answer = String::new();
        client
            .read_to_string(&mut answer)
            .expect("answered and closed within the client's deadline");
        assert_eq!(answer, BAD_REQUEST);
        assert_eq!(server.record(|record| record.exchanges.len()), 0);
    }

    /// Verifies: a server started at an address the test names listens
    /// there and nowhere else, in a network of the test's own: a client at
    /// that address is answered, and one at the loopback's first address,
    /// where [`Server::start`] listens, is refused -- the breaker: a server
    /// of the loopback's is not reached at another address of a network,
    /// as a second namespace's browser reaches the caller's link
    /// (atomos-network-manager `tests/media_flows.rs`). Technique: a
    /// namespace of the test's own ([`crate::network_namespace::isolated`]),
    /// whose one card is the loopback and whose second address of it is
    /// the address named. Oracle: tcp(7), a port listened on by nobody at
    /// an address is answered with a reset.
    #[test]
    fn a_server_started_at_an_address_answers_there_alone() {
        crate::network_namespace::isolated(Timeout::Start, || {
            let named = std::net::IpAddr::from([127, 0, 0, 2]);
            let server = Server::start_at(Measuring, Settings::closing("the named server"), named);
            assert_eq!(server.address().ip(), named);
            let asked = |at: std::net::SocketAddr| {
                let mut stream = TcpStream::connect(at)?;
                stream.write_all(
                    b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\n\r\nabc",
                )?;
                let mut answer = String::new();
                stream.read_to_string(&mut answer)?;
                Ok::<_, std::io::Error>(answer)
            };
            assert!(
                asked(server.address())
                    .expect("answered at the address named")
                    .ends_with("\r\n\r\n3")
            );
            let elsewhere = std::net::SocketAddr::from(([127, 0, 0, 1], server.address().port()));
            assert_eq!(
                asked(elsewhere).map_err(|error| error.kind()),
                Err(ErrorKind::ConnectionRefused)
            );
            let loopback = Server::start(Measuring, Settings::closing("the loopback's server"));
            assert_eq!(
                loopback.address().ip(),
                std::net::IpAddr::from([127, 0, 0, 1])
            );
            let other = std::net::SocketAddr::from((named, loopback.address().port()));
            assert_eq!(
                asked(other).map_err(|error| error.kind()),
                Err(ErrorKind::ConnectionRefused)
            );
        });
    }

    #[test]
    fn a_tls_connection_cut_by_a_reset_is_reset_and_not_closed_in_order() {
        let tls = tls::Server::self_certified("localhost").expect("a TLS server");
        let client = tls::Client::trusting_only(
            tls.certificate().as_bytes(),
            atomos_cryptography::tls::revocation::Authority::Project,
            Checked::Not(Unchecked::TestAuthority),
        )
        .expect("a client");
        let server = Server::start(
            Resetting(Arc::new(tls)),
            Settings::closing("the resetting server"),
        );
        let stream = TcpStream::connect(server.address()).expect("the server");
        let mut stream = client
            .connect(
                "localhost",
                Uninterrupted::new(stream, Timeout::Answer.duration()),
            )
            .expect("a handshake");
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .expect("the request is sent");
        // No close_notify and no FIN: the client sees its connection reset,
        // never an answer that ended in order.
        let mut answer = Vec::new();
        assert_eq!(
            stream
                .read_to_end(&mut answer)
                .map_err(|error| error.kind()),
            Err(ErrorKind::ConnectionReset)
        );
        let written = server.record(|record| {
            record
                .exchanges
                .iter()
                .map(|exchange| (exchange.status, exchange.written))
                .collect::<Vec<_>>()
        });
        assert_eq!(written, [(200, true)]);
    }

    /// Verifies: M0.454 (a server away is answered by nobody at its port -- not
    /// by its own listener while a fork's copy of it is open -- and no other
    /// server is given the port, until it is back there, where it answers
    /// again: the receivers that go away and come back (atomos-node's shipped
    /// and sampled tests)). Technique: state transition -- answering, away,
    /// back, away again. Oracle: tcp(7): a port bound and listened on by nobody
    /// is answered with a reset (`ECONNREFUSED`); a bind of it is refused
    /// (`EADDRINUSE`); the answers heard are the server's own, its record
    /// counting them.
    #[test]
    fn a_server_away_keeps_its_port_refusing_and_comes_back_on_it() {
        let mut server = Server::start(Measuring, Settings::closing("the measuring server"));
        let at = server.address();
        let asked = || {
            let mut stream = TcpStream::connect(at)?;
            stream
                .write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\nab")?;
            let mut answer = String::new();
            stream.read_to_string(&mut answer)?;
            Ok::<_, std::io::Error>(answer)
        };
        assert!(asked().expect("answered").ends_with("\r\n\r\n2"));
        for round in 1..=2 {
            // A copy of its listener's descriptor, as a program another
            // thread starts carries one from its fork until it executes.
            let forked = server
                .listening
                .as_ref()
                .map(|listening| listening.listener.try_clone().expect("a copy"));
            server.away();
            server.away();
            assert_eq!(
                asked().map_err(|error| error.kind()),
                Err(ErrorKind::ConnectionRefused),
                "round {round}"
            );
            assert_eq!(
                std::net::TcpListener::bind(at)
                    .map(drop)
                    .map_err(|error| error.kind()),
                Err(ErrorKind::AddrInUse),
                "round {round}"
            );
            drop(forked);
            server.back();
            server.back();
            assert_eq!(server.address(), at);
            assert!(asked().expect("answered").ends_with("\r\n\r\n2"));
        }
        assert_eq!(server.record(|record| record.exchanges.len()), 3);
    }

    #[test]
    fn a_connection_whose_origin_panics_is_ended_rather_than_left_open() {
        let server = Server::start(
            |_: &Asked<'_>| -> Answer { panic!("the origin's assertion fails") },
            Settings::closing("the panicking server"),
        );
        let stream = TcpStream::connect(server.address()).expect("the server");
        let mut client = Uninterrupted::new(stream, Timeout::Answer.duration());
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .expect("the request is sent");
        let mut answer = Vec::new();
        // Ended by the server, not by the time the client waits.
        assert_eq!(
            client
                .read_to_end(&mut answer)
                .map_err(|error| error.kind()),
            Ok(0)
        );
        assert_eq!(server.record(|record| record.exchanges.len()), 0);
    }

    #[test]
    fn a_kept_connection_is_answered_until_its_client_asks_it_closed() {
        let (answer, record) = answered(
            b"GET /a HTTP/1.1\r\nHost: localhost\r\n\r\n\
              HEAD /b HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n\
              GET /c HTTP/1.1\r\nHost: localhost\r\nConnection: upgrade, Close\r\n\r\n\
              GET /d HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        assert_eq!(answer.matches("HTTP/1.1 200 OK\r\n").count(), 3, "{answer}");
        assert!(
            answer.contains("Content-Length: 1\r\n\r\nHTTP/1.1 200 OK\r\n"),
            "a HEAD's answer is its head alone: {answer}"
        );
        assert!(
            answer.ends_with("Content-Length: 1\r\nConnection: close\r\n\r\n0"),
            "{answer}"
        );
        let targets: Vec<_> = record
            .exchanges
            .iter()
            .map(|exchange| exchange.request.target())
            .collect();
        assert_eq!(targets, ["/a", "/b", "/c"]);
        // A head of HTTP/1.0 is no request the server reads: it is
        // answered 505 and the connection closes, nothing after it
        // answered (the owner, D-20261226-1648).
        let (answer, record) = answered(
            b"GET /a HTTP/1.0\r\nHost: localhost\r\n\r\nGET /b HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        assert!(
            answer.starts_with("HTTP/1.1 505 HTTP Version Not Supported\r\n"),
            "{answer}"
        );
        assert_eq!(answer.matches("HTTP/1.1 ").count(), 1, "{answer}");
        assert_eq!(record.exchanges.len(), 0);
        // The breaker: a head that is no request at all is refused 400 by
        // the machine, nothing heard.
        let (answer, record) = answered(b"SSH-2.0-OpenSSH_9.9\r\n\r\n");
        assert!(
            answer.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "{answer}"
        );
        assert_eq!(record.exchanges.len(), 0);
    }

    /// Verifies: a withheld answer is heard, recorded and never written --
    /// not its head either -- its connection held until the client gives
    /// up, then let go. Technique: scenario -- a client that sends its
    /// request, closes its side, and reads to the end. Oracle: the bytes
    /// the client read, none, and the connection's end after its close;
    /// the record's exchange settled and not written.
    #[test]
    fn a_withheld_answer_is_heard_and_never_sent() {
        let answer = Answer::new(200).with_body(b"never".to_vec()).withheld();
        assert_eq!(answer.written(true), b"");
        let server = Server::start(
            move |_: &Asked<'_>| answer.clone(),
            Settings::closing("the withholding server"),
        );
        let stream = TcpStream::connect(server.address()).expect("the server");
        let closer = stream.try_clone().expect("a second descriptor");
        let mut client = Uninterrupted::new(stream, Timeout::Answer.duration());
        client
            .write_all(b"GET /held HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .expect("the request is sent");
        let heard = server.record_when(
            |record| record.exchanges.iter().any(|exchange| exchange.settled),
            Timeout::Answer,
            |record| {
                record
                    .exchanges
                    .iter()
                    .map(|exchange| (exchange.request.target().to_owned(), exchange.written))
                    .collect::<Vec<_>>()
            },
        );
        assert_eq!(heard, [("/held".to_owned(), false)]);
        closer
            .shutdown(std::net::Shutdown::Write)
            .expect("the client's side closed");
        let mut answer = Vec::new();
        client
            .read_to_end(&mut answer)
            .expect("the connection ended once the client gave up");
        assert_eq!(answer, b"");
    }

    // Requirement: a `204` is written with no content and no framing,
    // whatever body or chunks the origin gave it. Technique: boundary --
    // the one status with no content an origin answers with. Oracle: RFC
    // 9110 section 15.3.5.
    #[test]
    fn a_204_is_written_without_content_or_framing() {
        let answer = Answer::new(204).with_body(b"ignored".to_vec()).chunked();
        assert_eq!(answer.written(false), b"HTTP/1.1 204 No Content\r\n\r\n");
    }

    /// A request the server's machine answers itself -- of a version it
    /// refuses, or no request at all -- is answered by none of a test's
    /// answers. Technique: partition of the requests the machine takes.
    /// Oracle: RFC 9112 section 2.6, the machine's refusal.
    #[test]
    fn a_request_the_machine_answers_itself_gets_no_answer_of_the_test_s() {
        let answer = Answer::new(200).with_body(b"ok".to_vec());
        assert!(answer.answering(b"GET / HTTP/1.0\r\n\r\n", false).is_none());
        assert!(answer.answering(b"not a request\r\n\r\n", true).is_none());
        assert!(
            answer
                .answering(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n", true)
                .is_some()
        );
    }

    #[test]
    fn an_answer_is_written_with_its_fields_then_the_servers_and_its_chunks() {
        let answer = Answer::new(201)
            .with("Location", "/1")
            .with_body(b"abc".to_vec())
            .chunked();
        assert_eq!(answer.status(), 201);
        assert_eq!(
            answer.written(false),
            b"HTTP/1.1 201 Created\r\nLocation: /1\r\nTransfer-Encoding: chunked\r\n\r\n\
              3\r\nabc\r\n0\r\n\r\n"
        );
        assert_eq!(
            answer.cut_after(2, Cut::Closed).written(true),
            b"HTTP/1.1 201 Created\r\nLocation: /1\r\nTransfer-Encoding: chunked\r\n\
              Connection: close\r\n\r\n2\r\nab\r\n"
        );
    }
}
