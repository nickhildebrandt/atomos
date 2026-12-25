// SPDX-License-Identifier: Apache-2.0

//! A device of the local network a test stands up in its own process, as
//! its HTTP/1.1 server: what the eSCL scanner ([`crate::escl`]) and the
//! IPP printer ([`crate::ipp`]) share, each answering its own requests by
//! a function over its own state.
//!
//! The server binds port 0 itself and reads the port it got (§5d rule
//! 37). Each connection is served by a thread of its own, eight at once
//! at most -- an answer held in flight must not keep a request on another
//! connection waiting -- kept open while its client keeps it, closed where
//! the client asks; every request is answered under one lock, in the order
//! the requests came, and heard as its method and path and the `Host` it
//! names. A request naming two hosts is answered 400 by the server itself,
//! as HTTP has it (RFC 9112 section 3.2), before any device sees it. A
//! request's body is read by its length or in chunks (RFC 9112 section
//! 7.1); an answer's is sent once the time the device takes for it passed,
//! outside the lock, so that its wait holds no other request -- by its
//! length or in chunks as the device is set to, cut off where the answer
//! says, or held in flight until the client goes or the device ends the
//! connection. TLS is atomos-cryptography's [`Server`],
//! which the device may change for another's while it runs. A silent
//! device takes each connection and never says a word. Each socket is
//! read through [`Uninterrupted`] (rule 38). It stops when it is dropped.

use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use atomos_cryptography::tls::{Fingerprint, Server, Uninterrupted};

use crate::timeout::Timeout;

/// How many connections are served at once.
const AT_ONCE: usize = 8;

/// How much of a chunked answer each chunk holds.
const CHUNK: usize = 16 * 1024;

/// The longest body of a request read: a test's documents are small.
const LONGEST_BODY: u64 = 64 * 1024 * 1024;

/// What a device's server and its answers share, a record: the device's
/// own state, and the server's.
#[derive(Debug)]
pub(crate) struct DeviceState<S> {
    /// The device's own state.
    pub(crate) state: S,
    /// Its TLS, where it speaks it.
    pub(crate) tls: Option<Arc<Server>>,
    /// Every request heard, as its method and path.
    pub(crate) requests: Vec<String>,
    /// The `Host` each request heard named, in the order of `requests`:
    /// empty where it named none, joined by `, ` where it named more.
    pub(crate) hosts: Vec<String>,
    /// Whether the server waits for its oldest connection to end before it
    /// serves another.
    pub(crate) waiting: bool,
    /// Whether answers are sent in chunks.
    pub(crate) chunked: bool,
    /// Whether the device never says a word.
    pub(crate) silent: bool,
    /// The `Connection` field each request heard named, in the order of
    /// `requests`: empty where it named none.
    pub(crate) connection_fields: Vec<String>,
    /// The exchanges open, by number.
    pub(crate) open: Vec<(u64, Ending)>,
    /// How many exchanges were taken.
    pub(crate) connections: u64,
}

impl<S> DeviceState<S> {
    /// The state of a device of `state`, served in `manner`, over `tls`
    /// where it is given, before its first request.
    fn new(state: S, tls: Option<Arc<Server>>, manner: Manner) -> Self {
        Self {
            state,
            tls,
            requests: Vec::new(),
            hosts: Vec::new(),
            waiting: false,
            chunked: manner.chunked,
            silent: manner.silent,
            connection_fields: Vec::new(),
            open: Vec::new(),
            connections: 0,
        }
    }

    /// The connection numbered `number` ended, whatever it was doing: an
    /// answer held in flight on it let go.
    pub(crate) fn end(&self, number: u64) {
        for (_, open) in self.open.iter().filter(|(open, _)| *open == number) {
            open.end();
        }
    }

    /// A new exchange's carrier registered as `ending`: its number.
    pub(crate) fn opened(&mut self, ending: Ending) -> u64 {
        self.connections += 1;
        self.open.push((self.connections, ending));
        self.connections
    }

    /// The exchange numbered `number` gone.
    pub(crate) fn closed(&mut self, number: u64) {
        self.open.retain(|(open, _)| *open != number);
    }
}

/// What carries an exchange, as the device ends it: a connection shut
/// down, or an interface of IPP over USB whose exchange the device ends.
#[derive(Debug)]
pub(crate) enum Ending {
    /// A TCP connection.
    Socket(TcpStream),
    /// The interface of that number on a simulated bus.
    Interface(Arc<crate::ippusb::Bus>, usize),
}

impl Ending {
    /// The exchange ended: its read ends.
    fn end(&self) {
        match self {
            Self::Socket(stream) => {
                let _ = stream.shutdown(Shutdown::Both);
            }
            Self::Interface(bus, index) => bus.end_exchange(*index),
        }
    }
}

/// A request, as the device reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Request {
    /// Its method.
    pub(crate) method: String,
    /// Its path.
    pub(crate) path: String,
    /// The `Host` it names, each as given: one, as HTTP/1.1 has it, or none
    /// or more, as a client gets it wrong.
    pub(crate) hosts: Vec<String>,
    /// The `Connection` field it names, where it names one.
    pub(crate) connection: Option<String>,
    /// Its body, whole.
    pub(crate) body: Vec<u8>,
    /// Whether the client asked the connection closed after it.
    pub(crate) close: bool,
}

/// An answer, before it goes on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Answer {
    /// Its status.
    pub(crate) status: u16,
    /// Its body's media type; none where empty.
    pub(crate) format: String,
    /// Its body.
    pub(crate) body: Vec<u8>,
    /// Its `Location`, where it has one.
    pub(crate) location: Option<String>,
    /// After how many bytes of its body it is cut off, its connection
    /// closed.
    pub(crate) cut: Option<usize>,
    /// Whether it is held in flight after its cut: the rest never sent,
    /// the connection kept until the client goes or the device ends it.
    pub(crate) paused: bool,
    /// How long the device takes before it is sent, as a scanner answers
    /// once its scan is through: waited outside the lock.
    pub(crate) after: Duration,
}

impl Answer {
    /// An answer of `status` alone.
    pub(crate) fn bare(status: u16) -> Self {
        Self {
            status,
            ..Self::default()
        }
    }

    /// An answer of 200 with `body` of `format`.
    pub(crate) fn document(format: &str, body: Vec<u8>) -> Self {
        Self {
            status: 200,
            format: format.to_owned(),
            body,
            ..Self::default()
        }
    }
}

/// How a device answers a request on the connection of a number, its
/// state changed as the device's changes.
pub(crate) type Answering<S> = fn(&mut DeviceState<S>, &Request, u64) -> Answer;

/// A device's running server, until it is dropped, and the key it
/// presents: every simulated device presents and swaps its key this one
/// way.
#[derive(Debug)]
pub(crate) struct DeviceServer<S> {
    port: u16,
    name: String,
    pem: String,
    fingerprint: Option<Fingerprint>,
    shared: Arc<Mutex<DeviceState<S>>>,
    changed: Arc<Condvar>,
    stop: Arc<AtomicBool>,
    serving: Option<JoinHandle<()>>,
    usb: Option<(Arc<crate::ippusb::Bus>, Vec<JoinHandle<()>>)>,
}

/// How a device is served.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Manner {
    /// Whether answers are sent in chunks.
    pub(crate) chunked: bool,
    /// Whether the device never says a word.
    pub(crate) silent: bool,
}

impl<S: Send + 'static> DeviceServer<S> {
    /// `state` served by `answering` in `manner`: over TLS under a
    /// certificate of its own for `name` where one is given, over plain
    /// HTTP otherwise.
    ///
    /// # Panics
    ///
    /// If no port of the loopback, key or certificate can be had.
    pub(crate) fn start(
        state: S,
        name: Option<&str>,
        manner: Manner,
        answering: Answering<S>,
    ) -> Self {
        let tls = name.map(|name| Server::self_certified(name).expect("a server of the policy's"));
        Self::serving(state, tls, name.unwrap_or_default(), manner, answering)
    }

    /// `state` served by `answering` in `manner` over TLS as `tls` presents
    /// it: under a certificate the test made itself, for what a
    /// self-certified server's would not name -- an address, which a
    /// certificate names apart from a host's name (RFC 5280 section
    /// 4.2.1.6). It has no name of its own to present another certificate
    /// for.
    ///
    /// # Panics
    ///
    /// If no port of the loopback can be had.
    pub(crate) fn presenting(
        state: S,
        tls: Server,
        manner: Manner,
        answering: Answering<S>,
    ) -> Self {
        Self::serving(state, Some(tls), "", manner, answering)
    }

    /// `state` served by `answering` in `manner`, over `tls` where it is
    /// given and plain HTTP where not, under `name`.
    fn serving(
        state: S,
        tls: Option<Server>,
        name: &str,
        manner: Manner,
        answering: Answering<S>,
    ) -> Self {
        let pem = tls
            .as_ref()
            .map_or_else(String::new, |server| server.certificate().to_owned());
        let fingerprint = tls.as_ref().map(Server::fingerprint);
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port on the loopback");
        let port = listener.local_addr().expect("its address").port();
        let shared = Arc::new(Mutex::new(DeviceState::new(
            state,
            tls.map(Arc::new),
            manner,
        )));
        let stop = Arc::new(AtomicBool::new(false));
        let changed = Arc::new(Condvar::new());
        let serving = std::thread::spawn({
            let (shared, changed, stop) =
                (Arc::clone(&shared), Arc::clone(&changed), Arc::clone(&stop));
            move || {
                let connections = listener
                    .incoming()
                    .filter_map(Result::ok)
                    .take_while(|_| !stop.load(Ordering::SeqCst));
                let mut threads: Vec<JoinHandle<()>> = Vec::new();
                for stream in connections {
                    // At most so many at once: the oldest waited for.
                    threads.retain(|thread| !thread.is_finished());
                    if threads.len() == AT_ONCE {
                        locked(&shared).waiting = true;
                        let _ = threads.remove(0).join();
                        locked(&shared).waiting = false;
                    }
                    let (shared, changed, stop) =
                        (Arc::clone(&shared), Arc::clone(&changed), Arc::clone(&stop));
                    threads.push(std::thread::spawn(move || {
                        connected(stream, (&shared, &changed), &stop, answering);
                    }));
                }
                for each in threads {
                    let _ = each.join();
                }
            }
        });
        Self {
            port,
            name: name.to_owned(),
            pem,
            fingerprint,
            shared,
            changed,
            stop,
            serving: Some(serving),
            usb: None,
        }
    }

    /// `state` served by `answering` in `manner` over IPP over USB: its
    /// interfaces on `bus`, each by a thread of its own, but those `bus`
    /// says never answer.
    pub(crate) fn over_usb(
        state: S,
        manner: Manner,
        answering: Answering<S>,
        bus: &Arc<crate::ippusb::Bus>,
    ) -> Self {
        let shared = Arc::new(Mutex::new(DeviceState::new(state, None, manner)));
        let changed = Arc::new(Condvar::new());
        let threads = (0..bus.answering())
            .map(|index| {
                let (shared, changed, bus) =
                    (Arc::clone(&shared), Arc::clone(&changed), Arc::clone(bus));
                std::thread::spawn(move || {
                    crate::ippusb::served(&bus, index, (&shared, &changed), answering);
                })
            })
            .collect();
        Self {
            port: 0,
            name: String::new(),
            pem: String::new(),
            fingerprint: None,
            shared,
            changed,
            stop: Arc::new(AtomicBool::new(false)),
            serving: None,
            usb: Some((Arc::clone(bus), threads)),
        }
    }

    /// Whether it is served over IPP over USB.
    pub(crate) fn is_usb(&self) -> bool {
        self.usb.is_some()
    }

    /// The `Connection` field each request heard so far named, in the
    /// order of [`DeviceServer::requests`]; empty where it named none.
    pub(crate) fn connection_fields(&self) -> Vec<String> {
        self.locked().connection_fields.clone()
    }

    /// The port it listens on.
    pub(crate) fn port(&self) -> u16 {
        self.port
    }

    /// Whether it speaks TLS.
    pub(crate) fn is_tls(&self) -> bool {
        self.fingerprint.is_some()
    }

    /// The certificate it presents, as PEM -- the one root a client of it
    /// is to trust -- or nothing over plain HTTP.
    pub(crate) fn certificate(&self) -> &str {
        &self.pem
    }

    /// The fingerprint of the key it presents, as a person would have
    /// confirmed it; none over plain HTTP.
    pub(crate) fn fingerprint(&self) -> Option<Fingerprint> {
        self.fingerprint
    }

    /// The device, presenting another certificate from now on, for the
    /// same name, which no client was given: an impostor at its address.
    ///
    /// # Panics
    ///
    /// If no key or certificate can be had.
    pub(crate) fn presenting_another(&mut self) {
        let server = Server::self_certified(&self.name).expect("a server of the policy's");
        server.certificate().clone_into(&mut self.pem);
        self.fingerprint = Some(server.fingerprint());
        self.locked().tls = Some(Arc::new(server));
    }

    /// Every request heard so far, in the order it was, each as its method
    /// and path.
    pub(crate) fn requests(&self) -> Vec<String> {
        self.locked().requests.clone()
    }

    /// The `Host` each request heard so far named, in the order of
    /// [`DeviceServer::requests`]; empty where it named none, and each joined by
    /// `, ` where it named more.
    pub(crate) fn hosts(&self) -> Vec<String> {
        self.locked().hosts.clone()
    }

    /// What it shares with its answers, whoever held it last and panicked.
    pub(crate) fn locked(&self) -> MutexGuard<'_, DeviceState<S>> {
        locked(&self.shared)
    }

    /// Whether `done` came to hold of what it shares within `within`: the
    /// test waits for the device's word, never in a loop of its own.
    pub(crate) fn wait_until(
        &self,
        within: Timeout,
        done: impl Fn(&DeviceState<S>) -> bool,
    ) -> bool {
        let (held, _) = self
            .changed
            .wait_timeout_while(self.locked(), within.duration(), |held| !done(held))
            .unwrap_or_else(PoisonError::into_inner);
        done(&held)
    }
}

impl<S> Drop for DeviceServer<S> {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some((bus, threads)) = self.usb.take() {
            bus.stop();
            for thread in threads {
                let _ = thread.join();
            }
            return;
        }
        // A connection the client keeps open, or an answer held in flight,
        // would hold its thread until its read's bound: ended here, its
        // read ends.
        for (_, open) in std::mem::take(&mut locked(&self.shared).open) {
            open.end();
        }
        // The listener is waiting for a connection; this is the one it gets.
        let _ = TcpStream::connect(("127.0.0.1", self.port));
        // Taken once, here: a device is dropped once.
        let _ = self.serving.take().map(JoinHandle::join);
    }
}

/// The shared state, and how its change is told to whoever waits for one.
pub(crate) type Shared<'a, S> = (&'a Mutex<DeviceState<S>>, &'a Condvar);

/// The shared state, whoever held it last and panicked.
pub(crate) fn locked<S>(shared: &Mutex<DeviceState<S>>) -> MutexGuard<'_, DeviceState<S>> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `stream` served until its client closes it, asks it closed, or the
/// device stops -- over TLS where the device speaks it, a client that fails
/// the handshake let go.
fn connected<S>(
    stream: TcpStream,
    (shared, changed): Shared<'_, S>,
    stop: &AtomicBool,
    answering: Answering<S>,
) {
    let (tls, number, silent) = {
        let mut held = locked(shared);
        let clone = stream
            .try_clone()
            .expect("a second descriptor of the connection");
        let number = held.opened(Ending::Socket(clone));
        (held.tls.clone(), number, held.silent)
    };
    // Registered before the stop is looked at, so that a device dropped
    // meanwhile either sees it to end it or is seen to have stopped.
    let mut socket = Uninterrupted::new(stream, Timeout::Answer.duration());
    match tls {
        _ if stop.load(Ordering::SeqCst) => {}
        // Not a word: whatever comes is read, until the client goes.
        _ if silent => while matches!(socket.read(&mut [0; 64]), Ok(1..)) {},
        Some(server) => {
            if let Ok(stream) = server.accept(socket) {
                exchanged(stream, (shared, changed), (number, false), answering);
            }
        }
        None => exchanged(socket, (shared, changed), (number, false), answering),
    }
    locked(shared).closed(number);
}

/// Each request `stream` brings answered, until one asks the connection
/// closed, an answer is cut off or held in flight, or there are no more.
///
/// An answer held in flight and let go is ended by sending its rest where
/// `ends_held` -- an interface of IPP over USB, which nobody closes and a
/// device ends an answer on, as ipp-usb, which drains an interface and
/// never resets it, needs -- and by the connection's end where not.
pub(crate) fn exchanged<S>(
    stream: impl Read + Write,
    (shared, changed): Shared<'_, S>,
    (number, ends_held): (u64, bool),
    answering: Answering<S>,
) {
    let mut reader = BufReader::new(stream);
    while let Some(request) = request(&mut reader) {
        let (answer, chunked) = {
            let mut held = locked(shared);
            held.requests
                .push(format!("{} {}", request.method, request.path));
            held.hosts.push(request.hosts.join(", "));
            held.connection_fields
                .push(request.connection.clone().unwrap_or_default());
            // Two hosts: which one is meant is no device's guess.
            let answer = if request.hosts.len() > 1 {
                Answer::bare(400)
            } else {
                answering(&mut held, &request, number)
            };
            (answer, held.chunked)
        };
        changed.notify_all();
        // The device at its work, outside the lock.
        #[expect(
            clippy::disallowed_methods,
            reason = "the fake device's own pacing: the time its answer is set to take, a scan's, which the case asks for"
        )]
        std::thread::sleep(answer.after);
        let written = reader
            .get_mut()
            .write_all(&wire(&answer, chunked, request.close))
            .is_ok();
        if written && answer.paused {
            // Held until the device ends the connection, the client goes,
            // or the device is dropped: each ends the connection, or its
            // read.
            while matches!(reader.read(&mut [0; 64]), Ok(1..)) {}
            if ends_held {
                let _ = reader.get_mut().write_all(&rest(&answer, chunked));
            }
        }
        if !written || request.close || answer.cut.is_some() {
            return;
        }
    }
}

/// The request `stream` brings next, its body read after its length or in
/// its chunks; none where the connection ended, brought no request line,
/// or a body whose length or chunks do not read or that is longer than
/// [`LONGEST_BODY`], however it is sent.
fn request(stream: &mut impl BufRead) -> Option<Request> {
    let mut line = String::new();
    stream.read_line(&mut line).ok()?;
    let mut words = line.split_whitespace();
    let (method, path) = (words.next()?.to_owned(), words.next()?.to_owned());
    let mut close = words.next() == Some("HTTP/1.0");
    let mut length = 0;
    let mut chunked = false;
    let mut hosts = Vec::new();
    let mut connection = None;
    loop {
        let mut header = String::new();
        if stream.read_line(&mut header).ok()? == 0 || header.trim().is_empty() {
            break;
        }
        let Some((name, value)) = header.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match name.trim().to_ascii_lowercase().as_str() {
            "content-length" => length = value.parse().ok()?,
            "connection" => {
                close = value.eq_ignore_ascii_case("close");
                connection = Some(value.to_owned());
            }
            "transfer-encoding" => chunked = value.eq_ignore_ascii_case("chunked"),
            "host" => hosts.push(value.to_owned()),
            _ => {}
        }
    }
    let body = if chunked {
        chunks(stream)?
    } else {
        if length > LONGEST_BODY {
            return None;
        }
        let mut body = Vec::new();
        stream.take(length).read_to_end(&mut body).ok()?;
        body
    };
    Some(Request {
        method,
        path,
        hosts,
        connection,
        body,
        close,
    })
}

/// A body sent in chunks, read to its last chunk and the trailer after it,
/// held to RFC 9112 section 7.1: each chunk's size in hexadecimal digits
/// alone, white space allowed before its extensions, and its data ended by
/// CRLF. None where a size does not read so, a chunk is shorter than its
/// size or not ended by CRLF, the connection ends before the last chunk,
/// or the body is longer than [`LONGEST_BODY`].
fn chunks(stream: &mut impl BufRead) -> Option<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let mut line = String::new();
        stream.read_line(&mut line).ok()?;
        let size = line.trim().split(';').next()?.trim_end();
        // Digits alone: `from_str_radix` would take a sign too.
        if !size.bytes().all(|digit| digit.is_ascii_hexdigit()) {
            return None;
        }
        let size = u64::from_str_radix(size, 16).ok()?;
        if size == 0 {
            // The trailer, to its empty line.
            loop {
                let mut trailer = String::new();
                if stream.read_line(&mut trailer).ok()? == 0 || trailer.trim().is_empty() {
                    return Some(body);
                }
            }
        }
        if (body.len() as u64).checked_add(size)? > LONGEST_BODY {
            return None;
        }
        let before = body.len();
        stream.take(size).read_to_end(&mut body).ok()?;
        if (body.len() - before) as u64 != size {
            return None;
        }
        let mut end = [0; 2];
        stream.read_exact(&mut end).ok()?;
        if end != *b"\r\n" {
            return None;
        }
    }
}

/// `answer` as it goes on the wire: its body after its length, or in
/// chunks; the connection said closed after it where `close`; and its body
/// cut off where the answer is to be, the last chunk never sent.
fn wire(answer: &Answer, chunked: bool, close: bool) -> Vec<u8> {
    let mut head = format!("HTTP/1.1 {} Said\r\n", answer.status);
    if !answer.format.is_empty() {
        let _ = write!(head, "Content-Type: {}\r\n", answer.format);
    }
    if let Some(location) = &answer.location {
        let _ = write!(head, "Location: {location}\r\n");
    }
    if close {
        head.push_str("Connection: close\r\n");
    }
    let body = &answer.body[..answer.cut.unwrap_or(usize::MAX).min(answer.body.len())];
    if !chunked {
        let _ = write!(head, "Content-Length: {}\r\n\r\n", answer.body.len());
        let mut out = head.into_bytes();
        out.extend_from_slice(body);
        return out;
    }
    head.push_str("Transfer-Encoding: chunked\r\n\r\n");
    let mut out = head.into_bytes();
    for chunk in body.chunks(CHUNK) {
        out.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
        out.extend_from_slice(chunk);
        out.extend_from_slice(b"\r\n");
    }
    if answer.cut.is_none() {
        out.extend_from_slice(b"0\r\n\r\n");
    }
    out
}

/// What `answer`, cut off, did not send of its body: the rest of its bytes,
/// in chunks and ended where it is `chunked`.
fn rest(answer: &Answer, chunked: bool) -> Vec<u8> {
    let left = &answer.body[answer.cut.unwrap_or(usize::MAX).min(answer.body.len())..];
    if !chunked {
        return left.to_vec();
    }
    let mut out = Vec::new();
    for chunk in left.chunks(CHUNK) {
        out.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
        out.extend_from_slice(chunk);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

#[cfg(test)]
mod tests {
    use std::io::BufReader;

    use super::{LONGEST_BODY, request};

    #[test]
    fn a_body_in_chunks_is_read_whole_with_its_extensions_and_trailer() {
        let sent = b"POST /ipp/print HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n\
            4;name=value\r\nabcd\r\n2 ;x\r\nef\r\n0\r\nTrailer: x\r\n\r\nGET / HTTP/1.1\r\n\r\n";
        let mut stream = BufReader::new(&sent[..]);
        let first = request(&mut stream).expect("a request");
        assert_eq!(first.body, b"abcdef");
        assert_eq!(first.path, "/ipp/print");
        let second = request(&mut stream).expect("the next");
        assert_eq!(second.method, "GET");
        assert_eq!(second.body, b"");
    }

    #[test]
    fn each_host_a_request_names_is_read_as_given_by_any_spelling() {
        let sent = b"GET / HTTP/1.1\r\nhost:  printer.local:631 \r\nHOST: localhost\r\n\r\n\
            GET / HTTP/1.1\r\n\r\n";
        let mut stream = BufReader::new(&sent[..]);
        assert_eq!(
            request(&mut stream).map(|request| request.hosts),
            Some(vec!["printer.local:631".to_owned(), "localhost".to_owned()])
        );
        assert_eq!(
            request(&mut stream).map(|request| request.hosts),
            Some(Vec::new())
        );
    }

    #[test]
    fn a_body_too_long_or_whose_chunks_do_not_read_is_no_request() {
        let longest = format!("{:x}", LONGEST_BODY + 1);
        for sent in [
            format!(
                "POST / HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
                LONGEST_BODY + 1
            ),
            // A chunk's size that would overflow the count.
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\nffffffffffffffff\r\n"
                .to_owned(),
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nab\r\n0\r\n\r\n".to_owned(),
            // No size at all, and one past what 64 bits hold.
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n\r\nab\r\n0\r\n\r\n".to_owned(),
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n10000000000000000\r\n".to_owned(),
            // A size with a sign, which no chunk's size has.
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n+2\r\nab\r\n0\r\n\r\n".to_owned(),
            // A chunk's data not ended by CRLF.
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nabXY0\r\n\r\n".to_owned(),
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nab".to_owned(),
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab".to_owned(),
            format!("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n{longest}\r\n"),
        ] {
            let mut stream = BufReader::new(sent.as_bytes());
            assert_eq!(request(&mut stream), None, "{sent:?}");
        }
        // The last chunk, and the connection ended before its trailer's
        // empty line: the body is whole.
        let mut stream =
            BufReader::new(&b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n"[..]);
        assert_eq!(
            request(&mut stream).map(|request| request.body),
            Some(Vec::new())
        );
    }
}
