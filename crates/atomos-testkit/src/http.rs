// SPDX-License-Identifier: Apache-2.0

//! One HTTP/1.1 server on the loopback, of which every server of the
//! harness that speaks HTTP is a configuration: the directory
//! [`crate::served`] to a guest, the files [`crate::hosted`] as a mirror
//! hosts them, the documents [`crate::published`] as a feed's publisher
//! publishes them, the logs [`crate::received`] as a receiver of
//! OpenTelemetry's takes them, and the scanner of [`crate::escl`].
//!
//! The server binds port 0 of `127.0.0.1` itself and reads the port it got
//! (§5d rule 37). It accepts as every server of atomos's accepts
//! ([`atomos_journal::accepting`]), and serves each connection on a thread
//! of its own, [`Settings::at_once`] at most: a connection beyond them
//! waits until the oldest is done. Each socket is read through
//! [`Uninterrupted`] within [`Settings::idle`] (rule 38), and met as its
//! [`Origin`] says when it comes ([`Greeting`]): plainly, over TLS by
//! atomos-cryptography's [`tls::Server`], or not at all -- taken, and never
//! answered.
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
//! said after its length or in chunks -- and, as a test asks, delayed,
//! paced, or cut short and then closed, reset or held in flight ([`Cut`]),
//! each fault one way, here. A `HEAD` is answered with the head alone. A
//! connection is kept for the next request where the server is
//! [`Settings::persistent`] and its client keeps it (RFC 9112 section 9.3),
//! and closed after its answer otherwise, which the answer says. Every
//! request the origin answers is recorded ([`Record`]) before its answer
//! goes out, marked written once all of it went and settled once its
//! writing is over, whole or not -- after its client may hold all of it,
//! so that a reader of the marks waits for them
//! ([`Server::record_settled`]); one the server
//! refuses before its origin sees it -- a body past its bound (`413`) or
//! sent in chunks (`411`) -- is not. The server stops when it is dropped,
//! every connection it holds ended; it can go away and come back on the
//! same port ([`Server::away`], [`Server::back`]).
//!
//! An exchange may come on a carrier of the harness's own making rather
//! than a socket -- an interface of IPP over USB ([`crate::ippusb`]), which
//! nobody closes: it is served as a connection over
//! plain HTTP is, ended by the carrier's own word, and an answer held in
//! flight on it is sent to its end once let go, as a device ends an answer
//! it can no longer hold back.

use std::io::{BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{JoinHandle, ScopedJoinHandle};
use std::time::Duration;

use atomos_cryptography::tls::{self, Uninterrupted};
use atomos_http::{Body, Head as _, Limits, Request, Response, StatusLine, Version};

use crate::timeout::Timeout;

/// How much of a chunked answer each chunk holds.
const CHUNK: usize = 16 * 1024;

/// The connections a server holds, each by its number, and what it ends
/// each by.
type Open = Mutex<Vec<(u64, Kept)>>;

/// What a server keeps of a connection it holds, to end it by.
enum Kept {
    /// A second descriptor of its socket.
    Socket(TcpStream),
    /// Its carrier's own end of the exchange ([`Serving::carried`]).
    Carried(Box<dyn Fn() + Send>),
}

impl std::fmt::Debug for Kept {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Socket(stream) => formatter.debug_tuple("Socket").field(stream).finish(),
            Self::Carried(_) => formatter.write_str("Carried"),
        }
    }
}

impl Kept {
    /// The connection ended: shut down both ways, or its carrier's
    /// exchange ended, so that its reads end, and its client's.
    fn end(&self) {
        match self {
            Self::Socket(stream) => {
                let _ = stream.shutdown(Shutdown::Both);
            }
            Self::Carried(end) => end(),
        }
    }
}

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
    /// Not at all: no handshake answered, no request read as one --
    /// whatever comes is read, until the client goes or the server stops.
    Silent,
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
    /// The connection held, nothing more sent, until its client goes or the
    /// server ends it ([`Asked::end`]), and closed then: an answer held in
    /// flight. On a carrier of the harness's own making -- an interface of
    /// IPP over USB -- the rest of the answer is sent then, and the exchange
    /// ends.
    Held,
}

/// An answer, as its origin gives it and the server sends it: a head that
/// reads, by construction, and a body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    head: Response,
    body: Vec<u8>,
    chunked: bool,
    delay: Duration,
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
            delay: Duration::ZERO,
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

    /// The same, sent once `by` has passed: as a device answers once its
    /// work is through.
    #[must_use]
    pub fn delayed(self, by: Duration) -> Self {
        Self { delay: by, ..self }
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

    /// What a cut at `cut` bytes left of its body unsent, as it goes on the
    /// wire: the rest of its bytes, in chunks and the last chunk after them
    /// where it is chunked.
    fn rest(&self, cut: usize) -> Vec<u8> {
        let left = &self.body[cut.min(self.body.len())..];
        if !self.chunked {
            return left.to_vec();
        }
        let mut wire = chunks(left);
        wire.extend_from_slice(b"0\r\n\r\n");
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

/// A request, as its origin is asked it: its head, its body, and the
/// connection it came on.
#[derive(Debug)]
pub struct Asked<'a> {
    request: &'a Request,
    body: &'a [u8],
    connection: u64,
    open: &'a Open,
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

    /// The number of the connection it came on: the server's first is 1.
    #[must_use]
    pub fn connection(&self) -> u64 {
        self.connection
    }

    /// The connection numbered `connection` ended, where the server holds
    /// it: shut down both ways -- or its carrier's exchange ended -- so that
    /// its reads end, and its client's.
    pub fn end(&self, connection: u64) {
        shut(self.open, Some(connection));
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
}

/// A server's accepting thread, and what stops it.
#[derive(Debug)]
struct Listening {
    stop: Arc<AtomicBool>,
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
        // 37), and held until the server is dropped.
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port on the loopback");
        let address = listener.local_addr().expect("the port it was given");
        let mut server = Self {
            address,
            serving: Arc::new(Serving::new(origin, settings)),
            listening: None,
        };
        server.listen(listener);
        server
    }

    /// `listener` accepted from on a thread of its own, until
    /// [`Server::away`].
    fn listen(&mut self, listener: TcpListener) {
        let stop = Arc::new(AtomicBool::new(false));
        let thread = std::thread::spawn({
            let (serving, stop) = (Arc::clone(&self.serving), Arc::clone(&stop));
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
        self.listening = Some(Listening { stop, thread });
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

    /// What `read` makes of what it heard once every answer's writing is
    /// over ([`Exchange::settled`]), or once [`Timeout::Answer`] is over
    /// without: what a test reads right after its client had an answer
    /// whole, which the server's thread marks only after.
    #[must_use]
    pub fn record_settled<T>(&self, read: impl FnOnce(&Record) -> T) -> T {
        self.serving.record_settled(read)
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

    /// Whether the next connection waits for the oldest of those it serves
    /// at once to be done.
    #[must_use]
    pub fn waiting(&self) -> bool {
        self.serving.waiting.load(Ordering::SeqCst)
    }

    /// Gone: nothing listens on its port until [`Server::back`], and every
    /// connection it held is ended. What it heard it keeps.
    pub fn away(&mut self) {
        if let Some(Listening { stop, thread }) = self.listening.take() {
            stop.store(true, Ordering::SeqCst);
            shut(&self.serving.open, None);
            // The listener is waiting for a connection; this is the one it
            // gets, and it is not served.
            let _ = TcpStream::connect(self.address);
            let _ = thread.join();
        }
    }

    /// Back on the port it had, where it is away.
    ///
    /// # Panics
    ///
    /// If the port was taken meanwhile.
    pub fn back(&mut self) {
        if self.listening.is_none() {
            let listener = TcpListener::bind(self.address).expect("the port it had");
            self.listen(listener);
        }
    }
}

impl<O: Origin> Drop for Server<O> {
    fn drop(&mut self) {
        self.away();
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
    waiting: AtomicBool,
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
            waiting: AtomicBool::new(false),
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

    /// What `read` makes of what was heard once no answer is still being
    /// sent ([`Server::record_settled`]).
    pub(crate) fn record_settled<T>(&self, read: impl FnOnce(&Record) -> T) -> T {
        self.record_when(
            |record| record.exchanges.iter().all(|exchange| exchange.settled),
            Timeout::Answer.duration(),
            read,
        )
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
                        self.waiting.store(true, Ordering::SeqCst);
                        let _ = threads.remove(0).join();
                        self.waiting.store(false, Ordering::SeqCst);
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
        self.conversation(stream, connection, (false, false));
    }

    /// One exchange on `stream`, a carrier of the harness's own making --
    /// an interface of IPP over USB -- served as a connection over plain
    /// HTTP is, and numbered as one: until a request ends it or the stream
    /// ends, which `end` makes it do where the server ends the exchange
    /// ([`Asked::end`], or the scanner dropped). Nobody closes a carrier: an
    /// answer held in flight is sent to its end once let go, as a device
    /// ends an answer it can no longer hold back -- ipp-usb drains an
    /// interface and never resets it.
    pub(crate) fn carried(
        &self,
        stream: &mut (impl Read + Write),
        end: impl Fn() + Send + 'static,
    ) {
        let connection = self.numbered.fetch_add(1, Ordering::SeqCst) + 1;
        locked(&self.open).push((connection, Kept::Carried(Box::new(end))));
        let _letting = Letting {
            serving: self,
            connection,
            ending: Ending::Closed,
        };
        self.conversation(stream, connection, (false, true));
    }

    /// `stream` met as the origin says, its requests answered until it
    /// ends, and ended as its last answer says.
    fn connected(&self, stream: TcpStream, stop: &AtomicBool) {
        let connection = self.numbered.fetch_add(1, Ordering::SeqCst) + 1;
        let kept = stream
            .try_clone()
            .expect("a second descriptor of the connection");
        locked(&self.open).push((connection, Kept::Socket(kept)));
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
            Greeting::Plain => self.conversation(&mut socket, connection, (false, false)),
            Greeting::Tls(server) => {
                if let Ok(mut stream) = server.accept(socket) {
                    let resumed = stream.resumed();
                    let ending = self.conversation(&mut stream, connection, (resumed, false));
                    if ending == Ending::Closed {
                        stream.close();
                    }
                    ending
                } else {
                    self.noted(|record| record.refused += 1);
                    Ending::Closed
                }
            }
            Greeting::Silent => {
                while matches!(socket.read(&mut [0; 64]), Ok(1..)) {}
                Ending::Closed
            }
        };
    }

    /// Each request `stream` brings answered, until one ends it -- or the
    /// stream ends, as it does when the server stops and shuts it down.
    /// `resumed`: whether its TLS session was; `carried`: whether it is a
    /// carrier's exchange ([`Serving::carried`]).
    fn conversation(
        &self,
        stream: &mut (impl Read + Write),
        connection: u64,
        (resumed, carried): (bool, bool),
    ) -> Ending {
        // Read a byte at a time by the head's reader, which takes nothing
        // after the head: what follows stays here for the body.
        let mut reader = BufReader::new(stream);
        loop {
            let Ok(Some(request)) = atomos_http::receive::<Request>(&mut reader, &Limits::STANDARD)
            else {
                return Ending::Closed;
            };
            let body = match body_of(&mut reader, &request, self.settings.largest_body) {
                Ok(body) => body,
                Err(Unread::Refused(status)) => {
                    let _ = send(
                        reader.get_mut(),
                        Answer::new(status).written(true),
                        &[],
                        None,
                    );
                    return Ending::Closed;
                }
                Err(Unread::Broken) => return Ending::Closed,
            };
            let closing = !self.settings.persistent || closes(&request);
            let head_only = request.method() == "HEAD";
            let answer = self.origin.answer(&Asked {
                request: &request,
                body: &body,
                connection,
                open: &self.open,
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
                });
                record.exchanges.len() - 1
            });
            // The delay is the fault: an answer that comes no sooner.
            #[expect(
                clippy::disallowed_methods,
                reason = "the fault's subject: a slow server, whose answer comes no sooner than the delay it names"
            )]
            std::thread::sleep(answer.delay);
            let sent = if head_only { Vec::new() } else { answer.sent() };
            let written = send(reader.get_mut(), answer.head(closing), &sent, answer.pace).is_ok();
            self.noted(|record| {
                let exchange = &mut record.exchanges[at];
                exchange.written = written;
                exchange.settled = true;
            });
            match (written, answer.cut) {
                (true, Some((_, Cut::Reset))) => return Ending::Reset,
                (true, Some((cut, Cut::Held))) => {
                    // Held until its client goes or the server ends it:
                    // each ends this read.
                    while matches!(reader.read(&mut [0; 64]), Ok(1..)) {}
                    if carried {
                        let _ = send(reader.get_mut(), Vec::new(), &answer.rest(cut), None);
                    }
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
            .filter_map(|(_, kept)| match kept {
                Kept::Socket(stream) => Some(stream),
                // A carrier is never closed: its exchange ended with its
                // stream.
                Kept::Carried(_) => None,
            })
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

/// The connection of `open` numbered `which` -- every one, where none is
/// named -- ended as [`Kept::end`] ends it.
fn shut(open: &Open, which: Option<u64>) {
    for (_, kept) in locked(open)
        .iter()
        .filter(|(number, _)| which.is_none_or(|which| *number == which))
    {
        kept.end();
    }
}

/// Whether `request` asks its connection closed after its answer, as RFC
/// 9112 section 9.3 has it: `Connection: close`, or HTTP/1.0 without
/// `keep-alive`.
fn closes(request: &Request) -> bool {
    let named = |option: &[u8]| {
        request
            .fields()
            .all("Connection")
            .flat_map(|value| value.split(|&byte| byte == b','))
            .any(|token| token.trim_ascii().eq_ignore_ascii_case(option))
    };
    named(b"close") || (request.version() == Version::Http10 && !named(b"keep-alive"))
}

/// The body of `request`, read off `reader` after its length, `largest`
/// bytes at most.
fn body_of(reader: &mut impl Read, request: &Request, largest: usize) -> Result<Vec<u8>, Unread> {
    match request.body() {
        Ok(Body::Empty) => Ok(Vec::new()),
        Ok(Body::Length(length)) => {
            let length = usize::try_from(length)
                .ok()
                .filter(|&length| length <= largest)
                .ok_or(Unread::Refused(413))?;
            let mut body = vec![0; length];
            reader.read_exact(&mut body).map_err(|_| Unread::Broken)?;
            Ok(body)
        }
        Ok(Body::Chunked) => Err(Unread::Refused(411)),
        Err(_) => Err(Unread::Broken),
    }
}

/// `head` and `body` written to `stream` and flushed: at once, or the body
/// at no more than `pace` bytes a second.
fn send(
    stream: &mut impl Write,
    mut head: Vec<u8>,
    body: &[u8],
    pace: Option<usize>,
) -> Result<(), std::io::Error> {
    let Some(rate) = pace else {
        head.extend_from_slice(body);
        stream.write_all(&head)?;
        return stream.flush();
    };
    stream.write_all(&head)?;
    for chunk in body.chunks((rate / 20).max(1)) {
        stream.write_all(chunk)?;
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

    use super::{Answer, Asked, Cut, Greeting, Kept, Origin, Record, Server, Serving, Settings};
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
            b"GET /a HTTP/1.1\r\n\r\nHEAD /b HTTP/1.0\r\nConnection: keep-alive\r\n\r\n\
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
        // HTTP/1.0 without keep-alive is the connection's last.
        let (answer, _) = answered(b"GET /a HTTP/1.0\r\n\r\nGET /b HTTP/1.1\r\n\r\n");
        assert_eq!(answer.matches("HTTP/1.1 200").count(), 1, "{answer}");
    }

    #[test]
    fn a_connection_kept_is_debugged_as_its_kind_and_a_carrier_as_no_more() {
        // Equivalence classes: a socket, whose descriptor is told, and a
        // carrier's end, which is a closure and tells nothing.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a loopback port");
        let socket =
            TcpStream::connect(listener.local_addr().expect("its address")).expect("connected");
        assert!(format!("{:?}", Kept::Socket(socket)).starts_with("Socket(TcpStream"));
        assert_eq!(format!("{:?}", Kept::Carried(Box::new(|| {}))), "Carried");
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
