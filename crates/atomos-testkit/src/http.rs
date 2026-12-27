// SPDX-License-Identifier: Apache-2.0

//! One HTTP/1.1 server on the loopback, of which every server of the
//! harness that speaks HTTP is a configuration: the directory
//! [`crate::served`] to a guest, the files [`crate::hosted`] as a mirror
//! hosts them, the documents [`crate::published`] as a feed's publisher
//! publishes them, the logs [`crate::received`] as a receiver of
//! OpenTelemetry's takes them.
//!
//! The server binds port 0 of `127.0.0.1` itself and reads the port it got
//! (§5d rule 37). It accepts as every server of atomos's accepts
//! ([`atomos_journal::accepting`]), and serves each connection on a thread
//! of its own, [`Settings::at_once`] at most: a connection beyond them
//! waits until the oldest is done. Each socket is read through
//! [`Uninterrupted`] within [`Settings::idle`] (rule 38), and met as its
//! [`Origin`] says when it comes ([`Greeting`]): plainly, or over TLS by
//! atomos-cryptography's [`tls::Server`].
//!
//! Each request's head is read by atomos-http, the one reader of a head in
//! atomos, held to [`Limits::STANDARD`], and its body after its length
//! within [`Settings::largest_body`]: a body larger is answered `413
//! Content Too Large` and the connection closed, the body unread; a body in
//! chunks, which no client of a test's sends, is answered `411 Length
//! Required` (RFC 9112 section 6.3) and the connection closed -- chunks are
//! read by no second reader here. A head that does not read, a body framed
//! no way a server may read it by, and a stream that ends inside either end
//! the connection unanswered: no request came that an answer could be
//! matched to.
//!
//! The answer is the origin's ([`Answer`]): a status, its fields and a body,
//! said after its length or in chunks -- and, as a test asks, paced, or cut
//! short and then closed or reset ([`Cut`]), each fault one way, here. A `HEAD` is answered with the head alone. A
//! connection is kept for the next request where the server is
//! [`Settings::persistent`] and its client keeps it (RFC 9112 section 9.3),
//! and closed after its answer otherwise, which the answer says. Every
//! request the origin answers is recorded ([`Record`]) before its answer
//! goes out, marked written once all of it went and settled once its
//! writing is over, whole or not; one the server
//! refuses before its origin sees it -- a body past its bound (`413`) or
//! sent in chunks (`411`) -- is not. The server stops when it is dropped,
//! every connection it holds ended; it can go away and come back on the
//! same port ([`Server::away`], [`Server::back`]), which it keeps while it
//! is away -- nobody answers there, the kernel refuses a connection, and
//! no other server is given it (`atomos_device_simulator::port`).

use std::io::{BufReader, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::ops::Range;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{JoinHandle, ScopedJoinHandle};
use std::time::{Duration, Instant};

use atomos_cryptography::tls::{self, Uninterrupted};
use atomos_device_simulator::port::{self, Kept};
use atomos_http::{Error, Framing, Head as _, Limits, Request, Response, StatusLine, Unreceived};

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

    /// Its status.
    #[must_use]
    pub fn status(&self) -> u16 {
        self.head.status()
    }

    /// It as it goes on the wire, its head and as much of its body as is
    /// sent; `Connection: close` among its fields where the connection is
    /// `closing` after it.
    #[must_use]
    pub fn written(&self, closing: bool) -> Vec<u8> {
        let mut written = self.head(closing);
        written.extend_from_slice(&self.sent());
        written
    }

    /// Its head as it goes on the wire: its own fields, then the server's.
    fn head(&self, closing: bool) -> Vec<u8> {
        let head = if closing {
            self.head.clone().with("Connection", "close")
        } else {
            Ok(self.head.clone())
        };
        let head = if self.chunked {
            head.and_then(|head| head.with("Transfer-Encoding", "chunked"))
        } else {
            head.and_then(|head| head.with("Content-Length", self.body.len().to_string()))
        };
        head.expect("the server's own fields read").written()
    }

    /// Its body as it goes on the wire: after its length, or in chunks --
    /// as much as is sent before a cut, the last chunk never sent then.
    fn sent(&self) -> Vec<u8> {
        let cut = self.cut.map(|(bytes, _)| bytes.min(self.body.len()));
        let sent = &self.body[..cut.unwrap_or(self.body.len())];
        if !self.chunked {
            return sent.to_vec();
        }
        let mut wire = chunks(sent);
        if cut.is_none() {
            wire.extend_from_slice(b"0\r\n\r\n");
        }
        wire
    }
}

/// `bytes` in chunks of [`CHUNK`], each after its length, as they go on the
/// wire: the last chunk not among them.
fn chunks(bytes: &[u8]) -> Vec<u8> {
    let mut wire = Vec::new();
    for chunk in bytes.chunks(CHUNK) {
        wire.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
        wire.extend_from_slice(chunk);
        wire.extend_from_slice(b"\r\n");
    }
    wire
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
    /// piece of a paced body. What a test holds a client's reading of the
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
    /// [`atomos_journal::accepting`] says it.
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

/// A server of an [`Origin`] on a port of the loopback, until this is
/// dropped.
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
        // A port of the server's own bind: proven by construction (§5d rule
        // 37), and held until the server is dropped, kept while it is away.
        let listener = port::listener(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .expect("a port on the loopback");
        let address = crate::port::Port::of_listener(&listener)
            .expect("the port it was given")
            .address();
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
                    reason = "a refused accept's backoff: while no descriptor is free (EMFILE) the listener stays readable, and nothing says when one is free"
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
    #[must_use]
    pub fn record_when<T>(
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

/// Why a request's body was not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unread {
    /// The server refuses it with this status: `413` for one larger than it
    /// reads, `411` for one in chunks.
    Refused(u16),
    /// It is framed no way a server may read it by, or the stream ended or
    /// failed inside it.
    Broken,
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
        let (record, _) =
            crate::waited::notified_by(&self.changed, locked(&self.record), patience, |record| {
                !ready(record)
            })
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
    /// [`atomos_journal::accepting`] has it -- a process out of descriptors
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
            atomos_journal::accepting::serve(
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
                |_, line| self.noted(|record| record.unaccepted.push(line.to_owned())),
            );
        });
    }

    /// One connection's `stream`, of a test's own making, conversed with to
    /// its end, as a connection over plain HTTP is.
    #[cfg(test)]
    pub(crate) fn conversed(&self, stream: &mut (impl Read + Write)) {
        let connection = self.numbered.fetch_add(1, Ordering::SeqCst) + 1;
        self.conversation(stream, connection, false);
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
            Greeting::Plain => self.conversation(&mut socket, connection, false),
            Greeting::Tls(server) => {
                if let Ok(mut stream) = server.accept(socket) {
                    let resumed = stream.resumed();
                    let ending = self.conversation(&mut stream, connection, resumed);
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
    /// `resumed`: whether its TLS session was.
    fn conversation(
        &self,
        stream: &mut (impl Read + Write),
        connection: u64,
        resumed: bool,
    ) -> Ending {
        // Read a byte at a time by the head's reader, which takes nothing
        // after the head: what follows stays here for the body.
        let mut reader = BufReader::new(stream);
        loop {
            let request = match atomos_http::receive::<Request>(&mut reader, &Limits::STANDARD) {
                Ok(Some(request)) => request,
                // A request of HTTP/1.0 is answered `505`, as every server
                // of atomos answers it (the owner, D-20261226-1648), and
                // the connection closes: nothing after it is read.
                Err(Unreceived::Malformed(Error::Version)) => {
                    let _ = send(
                        reader.get_mut(),
                        Answer::new(505).written(true),
                        &[],
                        None,
                        |_| {},
                    );
                    return Ending::Closed;
                }
                Ok(None) | Err(_) => return Ending::Closed,
            };
            let body = match body_of(&mut reader, &request, self.settings.largest_body) {
                Ok(body) => body,
                Err(Unread::Refused(status)) => {
                    let _ = send(
                        reader.get_mut(),
                        Answer::new(status).written(true),
                        &[],
                        None,
                        |_| {},
                    );
                    return Ending::Closed;
                }
                Err(Unread::Broken) => return Ending::Closed,
            };
            let heard = Instant::now();
            let closing = !self.settings.persistent || closes(&request);
            let head_only = request.method() == "HEAD";
            let answer = self.origin.answer(&Asked {
                request: &request,
                body: &body,
            });
            let at = self.noted(|record| {
                record.exchanges.push(Exchange {
                    request,
                    body,
                    status: answer.status(),
                    connection,
                    resumed,
                    written: false,
                    settled: false,
                    writes: vec![heard..heard],
                });
                record.exchanges.len() - 1
            });
            let sent = if head_only { Vec::new() } else { answer.sent() };
            let written = send(
                reader.get_mut(),
                answer.head(closing),
                &sent,
                answer.pace,
                |write| self.noted(|record| record.exchanges[at].writes.push(write)),
            )
            .is_ok();
            self.noted(|record| {
                let exchange = &mut record.exchanges[at];
                exchange.written = written;
                exchange.settled = true;
            });
            match (written, answer.cut) {
                (true, Some((_, Cut::Reset))) => return Ending::Reset,
                (true, Some((_, Cut::Still))) => {
                    // Silent until the peer gives up: its close, or the
                    // server's stop, is what ends the wait.
                    let mut rest = [0_u8; 512];
                    while matches!(reader.read(&mut rest), Ok(read) if read > 0) {}
                    return Ending::Closed;
                }
                (true, None) if !closing => {}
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

/// Whether `request` asks its connection closed after its answer, as RFC
/// 9112 section 9.3 has it: `Connection: close`.
fn closes(request: &Request) -> bool {
    request.fields().lists("Connection", "close")
}

/// The body of `request`, read off `reader` after its length, `largest`
/// bytes at most.
fn body_of(reader: &mut impl Read, request: &Request, largest: usize) -> Result<Vec<u8>, Unread> {
    match request.framing(u64::MAX) {
        Ok(Framing::Empty) => Ok(Vec::new()),
        Ok(Framing::Length(length)) => {
            let length = usize::try_from(length)
                .ok()
                .filter(|&length| length <= largest)
                .ok_or(Unread::Refused(413))?;
            let mut body = vec![0; length];
            reader.read_exact(&mut body).map_err(|_| Unread::Broken)?;
            Ok(body)
        }
        Ok(Framing::Chunked) => Err(Unread::Refused(411)),
        Err(_) => Err(Unread::Broken),
    }
}

/// `head` and `body` written to `stream` and flushed: at once, or the body
/// at no more than `pace` bytes a second; `wrote` told of each write, from
/// its start to its end ([`Exchange::writes`]).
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
    let begun = Instant::now();
    stream.write_all(&head)?;
    wrote(begun..Instant::now());
    for chunk in body.chunks((rate / 20).max(1)) {
        let begun = Instant::now();
        stream.write_all(chunk)?;
        wrote(begun..Instant::now());
        let (sent, rate) = (
            u32::try_from(chunk.len()).unwrap_or(u32::MAX),
            u32::try_from(rate).unwrap_or(u32::MAX).max(1),
        );
        // The pace is the fault: a server that sends no faster.
        #[expect(
            clippy::disallowed_methods,
            reason = "the fault's subject: a slow server, which sends its body at the rate the fault names"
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
    fn a_body_past_the_bound_is_too_large_one_in_chunks_refused_and_a_broken_one_not_answered() {
        // Boundary: eight bytes read, nine refused.
        let (answer, record) = answered(b"POST / HTTP/1.1\r\nContent-Length: 9\r\n\r\n123456789");
        assert!(
            answer.starts_with(
                "HTTP/1.1 413 Content Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
            ),
            "{answer}"
        );
        assert_eq!(record.exchanges, []);
        let (answer, _) = answered(b"POST / HTTP/1.1\r\nContent-Length: 8\r\n\r\n12345678");
        assert!(answer.ends_with("\r\n\r\n8"), "{answer}");
        // Chunks: a length required (RFC 9112 section 6.3), nothing read.
        let (answer, record) =
            answered(b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n");
        assert!(
            answer.starts_with("HTTP/1.1 411 Length Required\r\nConnection: close\r\n"),
            "{answer}"
        );
        assert_eq!(record.exchanges, []);
        // A body framed both ways, no head at all, and a stream that ends in
        // the body: nothing answered, nothing heard.
        for sent in [
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\nabc",
            "GET\r\n\r\n",
            "POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nab",
        ] {
            let (answer, record) = answered(sent.as_bytes());
            assert_eq!(answer, "", "{sent:?}");
            assert_eq!(record.exchanges, [], "{sent:?}");
        }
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

    #[test]
    fn a_tls_connection_cut_by_a_reset_is_reset_and_not_closed_in_order() {
        let tls = tls::Server::self_certified("localhost").expect("a TLS server");
        let client = tls::Client::trusting_only(tls.certificate().as_bytes()).expect("a client");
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
            .write_all(b"GET / HTTP/1.1\r\n\r\n")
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
            stream.write_all(b"POST / HTTP/1.1\r\nContent-Length: 2\r\n\r\nab")?;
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
            .write_all(b"GET / HTTP/1.1\r\n\r\n")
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
            b"GET /a HTTP/1.1\r\n\r\nHEAD /b HTTP/1.1\r\nConnection: keep-alive\r\n\r\n\
              GET /c HTTP/1.1\r\nConnection: upgrade, Close\r\n\r\nGET /d HTTP/1.1\r\n\r\n",
        );
        assert_eq!(answer.matches("HTTP/1.1 200 OK\r\n").count(), 3, "{answer}");
        assert!(
            answer.contains("Content-Length: 1\r\n\r\nHTTP/1.1 200 OK\r\n"),
            "a HEAD's answer is its head alone: {answer}"
        );
        assert!(
            answer.ends_with("Connection: close\r\nContent-Length: 1\r\n\r\n0"),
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
        let (answer, record) = answered(b"GET /a HTTP/1.0\r\n\r\nGET /b HTTP/1.1\r\n\r\n");
        assert!(
            answer.starts_with("HTTP/1.1 505 HTTP Version Not Supported\r\n"),
            "{answer}"
        );
        assert_eq!(answer.matches("HTTP/1.1 ").count(), 1, "{answer}");
        assert_eq!(record.exchanges.len(), 0);
        // The breaker: a head that is no request at all is answered
        // nothing.
        let (answer, record) = answered(b"SSH-2.0-OpenSSH_9.9\r\n\r\n");
        assert_eq!((answer.as_str(), record.exchanges.len()), ("", 0));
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
            b"HTTP/1.1 201 Created\r\nLocation: /1\r\nConnection: close\r\n\
              Transfer-Encoding: chunked\r\n\r\n2\r\nab\r\n"
        );
    }
}
