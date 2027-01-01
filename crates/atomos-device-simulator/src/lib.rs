// SPDX-License-Identifier: Apache-2.0

//! A device of the local network simulated, as its one HTTP/1.1 server
//! (decision 0224): what the eSCL scanner (`atomos-escl-simulator`) and the
//! IPP printer (`atomos-ipp-simulator`) share, each answering its own
//! requests by a function over its own state ([`Answering`]).
//!
//! Test code, never shipped (CONTRIBUTING §7): the tests of the scan and
//! print services stand devices up in their own process, and the test
//! daemon stands scanners up in a test image -- the same server, so that
//! what a service is tested against in-process is what it meets in QEMU.
//!
//! A device is served over TCP at the address it is given -- port 0 one the
//! kernel picks, read back (§5d rule 37) -- plainly or over TLS, or over IPP
//! over USB's in-memory interfaces ([`usb`]). At an address it may be
//! [`DeviceServer::moved_to`] another, as a device that took another lease
//! is: its key, its state and what it heard stay, the connections it had
//! end, and the old address answers no more; and it may be
//! [`DeviceServer::gone`], as a device switched off is, its port kept so
//! that nobody answers there while a test asks ([`port`]). Its listener is
//! waited on by poll(2) beside a pipe whose writing end a stop closes, so
//! that a device stopped or moved stops at once and nothing waits in a loop
//! of its own; a listener that fails to take a connection otherwise than
//! for a moment stops listening, rather than try again at once and for
//! ever.
//!
//! Each connection is served by a thread of its own, eight at once at most
//! -- an answer held in flight must not keep a request on another
//! connection waiting -- kept open while its client keeps it, closed where
//! the client asks; every request is answered under one lock, in the order
//! the requests came, and heard as its method and path and the `Host` and
//! `Connection` it names. Each request is read, and each answer written, by
//! atomos-http's server machine (decision 0395), the head by the one reader
//! of heads (decision 0336): a request it refuses -- naming no host or two
//! (RFC 9112 section 3.2), of HTTP/1.0 (`505`), whose head, framing or body
//! does not read -- is answered so by the server itself, before any device
//! sees it, and the connection closed; so is one a test picked to be lost
//! while its body comes ([`Cut`]), unanswered. A request's body is read by its
//! length or in chunks (RFC 9112 section 7.1); an answer's is sent once the
//! time the device takes for it passed, outside the lock, so that its wait
//! holds no other request -- by its length or in chunks as the device is
//! set to, by the machine's writer of contents, cut off where the
//! answer says, dropped unsent with its connection, held in flight until
//! the client goes or the device ends the connection, or withheld until
//! the test lets it go
//! ([`DeviceServer::let_go`]). TLS is atomos-cryptography's [`Server`],
//! which the device may change for another's while it runs. A silent
//! device takes each connection and never says a word. Each socket is read
//! through [`Uninterrupted`] (§5d rule 38), each read waiting as long as a
//! test waits for an answer at the most ([`PATIENCE`]). It stops when it is
//! dropped.

#![forbid(unsafe_code)]

pub mod port;
pub mod usb;

use std::io::{ErrorKind, PipeReader, PipeWriter, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use atomos_cryptography::tls::{self, Fingerprint, Server, Uninterrupted};
use atomos_http::server as machine;
use atomos_http::{Fields, Framing, Limits, MessageLimits, Response, Scheme, StatusLine};
use atomos_syscall::event::{self, PollFd, PollFlags};

/// How long a connection waits for its client's next bytes, an answer held
/// in flight for its device's word or its client's going, and an answer
/// withheld for the test's word: as long as a test waits for an answer
/// (atomos-testkit's `Timeout::Answer`, which a test holds it to), so that
/// nothing a test still waits for is ended under it.
pub const PATIENCE: Duration = Duration::from_secs(30);

/// The loopback's address, its port the kernel's to pick: where a test's
/// devices are served in its own process.
pub const LOOPBACK: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));

/// How many connections are served at once.
const AT_ONCE: usize = 8;

/// How much of a chunked answer each chunk holds.
const CHUNK: usize = 16 * 1024;

/// The longest body of a request read: a test's documents are small.
const LONGEST_BODY: u64 = 64 * 1024 * 1024;

/// What a device's server and its answers share, a record: the device's
/// own state, and the server's.
#[derive(Debug)]
pub struct DeviceState<S> {
    /// The device's own state.
    pub state: S,
    /// The server's: what it heard, and the exchanges it holds open.
    pub server: ServerState,
}

impl<S> DeviceState<S> {
    /// The state of a device of `state`, served in `manner`, over `tls`
    /// where it is given, before its first request.
    fn new(state: S, tls: Option<Arc<Server>>, manner: Manner) -> Self {
        Self {
            state,
            server: ServerState {
                tls,
                requests: Vec::new(),
                refused: Vec::new(),
                hosts: Vec::new(),
                connection_fields: Vec::new(),
                waiting: false,
                chunked: manner.chunked,
                silent: manner.silent,
                open: Vec::new(),
                connections: 0,
                let_go: false,
                dropped: false,
                cut: None,
            },
        }
    }
}

/// What a device's server keeps of its own: its TLS, every request heard
/// and every one it refused itself, the exchanges it holds open, and
/// whether it waits, withholds or was dropped.
#[derive(Debug)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each a state of its own the server keeps, none a state of another's"
)]
pub struct ServerState {
    tls: Option<Arc<Server>>,
    requests: Vec<String>,
    refused: Vec<String>,
    hosts: Vec<String>,
    connection_fields: Vec<String>,
    waiting: bool,
    chunked: bool,
    silent: bool,
    open: Vec<(u64, Ending)>,
    connections: u64,
    let_go: bool,
    dropped: bool,
    cut: Option<Cut>,
}

/// A request a device loses while its body still comes: the first whose
/// body holds `bytes` at `at` is read until `after` bytes of its body came,
/// then its connection is closed unanswered -- the device never hears it,
/// and a client still writing it fails to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cut {
    /// Where in a body the bytes that pick the request stand.
    pub at: usize,
    /// The bytes that pick it.
    pub bytes: Vec<u8>,
    /// How much of its body is read before its connection is closed.
    pub after: usize,
}

impl Cut {
    /// Whether `body`, the part of a request's body come so far, is of the
    /// request picked and as long as it is read.
    fn cuts(&self, body: &[u8]) -> bool {
        body.len() >= self.after
            && body.get(self.at..self.at.saturating_add(self.bytes.len()))
                == Some(self.bytes.as_slice())
    }
}

impl ServerState {
    /// The next request `cut` picks lost while its body comes: read `cut`'s
    /// far, then its connection closed unanswered.
    pub fn cutting(&mut self, cut: Cut) {
        self.cut = Some(cut);
    }

    /// The exchange numbered `number` ended, whatever it was doing: an
    /// answer held in flight on it let go -- its connection shut down, or
    /// over IPP over USB the rest of the answer sent.
    pub fn end(&self, number: u64) {
        for (_, open) in self.open.iter().filter(|(open, _)| *open == number) {
            open.end();
        }
    }

    /// A new exchange's carrier registered as `ending`: its number.
    fn opened(&mut self, ending: Ending) -> u64 {
        self.connections += 1;
        self.open.push((self.connections, ending));
        self.connections
    }

    /// The exchange numbered `number` gone.
    fn closed(&mut self, number: u64) {
        self.open.retain(|(open, _)| *open != number);
    }
}

/// What carries an exchange, as the device ends it: a connection shut
/// down, or an interface of IPP over USB whose exchange the device ends.
#[derive(Debug)]
enum Ending {
    /// A TCP connection, shared with the thread that serves it.
    Socket(Arc<TcpStream>),
    /// The interface of that number on a simulated bus.
    Interface(Arc<usb::Bus>, usize),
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
pub struct Request {
    /// Its method.
    pub method: String,
    /// Its path.
    pub path: String,
    /// The `Host` it names, each as given: one, as HTTP/1.1 has it, or none
    /// or more, as a client gets it wrong.
    pub hosts: Vec<String>,
    /// The `Connection` field it names, where it names one.
    pub connection: Option<String>,
    /// Its body, whole.
    pub body: Vec<u8>,
    /// Whether the client asked the connection closed after it.
    pub close: bool,
}

/// An answer, before it goes on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Answer {
    /// Its status.
    pub status: u16,
    /// Its body's media type; none where empty.
    pub format: String,
    /// Its body.
    pub body: Vec<u8>,
    /// Its `Location`, where it has one.
    pub location: Option<String>,
    /// After how many bytes of its body it is cut off, its connection
    /// closed.
    pub cut: Option<usize>,
    /// Whether nothing of it is sent, not even its head: the connection
    /// closed in its place, as by a device that lost its power or its
    /// link before it answered.
    pub dropped: bool,
    /// Whether it is held in flight after its cut: the rest never sent,
    /// the connection kept until the client goes or the device ends it.
    pub paused: bool,
    /// Whether it is withheld, whole, until the test lets it go
    /// ([`DeviceServer::let_go`]) or the device is dropped or moved -- over
    /// IPP over USB an interface's reset or the device unplugged does not
    /// cut the wait short, which then ends at [`PATIENCE`].
    pub withheld: bool,
    /// How long the device takes before it is sent, as a scanner answers
    /// once its scan is through: waited outside the lock.
    pub after: Duration,
}

impl Answer {
    /// An answer of `status` alone.
    #[must_use]
    pub fn bare(status: u16) -> Self {
        Self {
            status,
            ..Self::default()
        }
    }

    /// An answer of 200 with `body` of `format`.
    #[must_use]
    pub fn document(format: &str, body: Vec<u8>) -> Self {
        Self {
            status: 200,
            format: format.to_owned(),
            body,
            ..Self::default()
        }
    }
}

/// How a device answers a request on the exchange of a number, its state
/// changed as the device's changes.
pub type Answering<S> = fn(&mut DeviceState<S>, &Request, u64) -> Answer;

/// How a device is served.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Manner {
    /// Whether answers are sent in chunks.
    pub chunked: bool,
    /// Whether the device never says a word.
    pub silent: bool,
}

/// Why a device could not be stood up, or not moved, given another key or
/// its port kept.
#[derive(Debug, thiserror::Error)]
pub enum Unstarted {
    /// No key or certificate could be made for its name.
    #[error("no key or certificate could be made for {name}")]
    Uncertified {
        /// The name it was to be certified for.
        name: String,
        /// What the policy's server said.
        source: tls::Error,
    },
    /// Its address could not be listened on.
    #[error("{address} could not be listened on")]
    Unbound {
        /// The address it was told.
        address: SocketAddr,
        /// What the kernel said.
        source: std::io::Error,
    },
    /// It is served over IPP over USB, which is at no address.
    #[error("a device on IPP over USB is at no address, so not at {address} either")]
    OverUsb {
        /// The address it was told.
        address: SocketAddr,
    },
    /// It speaks no TLS -- plain HTTP, or IPP over USB -- so it presents no
    /// key, and no other in its place.
    #[error("a device that speaks no TLS presents no key, so no other either")]
    Plain,
    /// Its port could not be kept once it was gone ([`port::Kept`]).
    #[error("the port of {address} could not be kept")]
    Unkept {
        /// Where it listened.
        address: SocketAddr,
        /// What the kernel said.
        source: std::io::Error,
    },
    /// It is served over IPP over USB, which has no port to keep.
    #[error("a device on IPP over USB has no port to keep")]
    Portless,
}

impl Unstarted {
    /// What makes the kernel's word on a port that could not be kept at
    /// `address` [`Unstarted::Unkept`].
    fn unkept(address: SocketAddr) -> impl FnOnce(std::io::Error) -> Self {
        move |source| Self::Unkept { address, source }
    }
}

/// A device's running server, until it is dropped, and the key it
/// presents: every simulated device is served, moved, and presents and
/// swaps its key this one way.
#[derive(Debug)]
pub struct DeviceServer<S> {
    name: String,
    pem: String,
    fingerprint: Option<Fingerprint>,
    shared: Arc<Mutex<DeviceState<S>>>,
    changed: Arc<Condvar>,
    answering: Answering<S>,
    carrier: Carrier,
}

/// What a device is reached over.
#[derive(Debug)]
enum Carrier {
    /// TCP, where it listens.
    Network(Listening),
    /// IPP over USB: the bus, and the thread that serves each interface.
    Usb(Arc<usb::Bus>, Vec<JoinHandle<()>>),
}

impl<S: Send + 'static> DeviceServer<S> {
    /// `state` served by `answering` in `manner` at `address` -- port 0 one
    /// the kernel picks, read back: over TLS under a certificate of its own
    /// for `name` where one is given, over plain HTTP otherwise.
    ///
    /// # Errors
    ///
    /// [`Unstarted`] where no key or certificate can be had, or `address`
    /// cannot be listened on.
    pub fn start(
        address: SocketAddr,
        state: S,
        name: Option<&str>,
        manner: Manner,
        answering: Answering<S>,
    ) -> Result<Self, Unstarted> {
        let server = name.map(certified).transpose()?;
        Self::serving(
            address,
            state,
            (server, name.unwrap_or_default()),
            manner,
            answering,
        )
    }

    /// `state` served by `answering` in `manner` at `address` -- port 0 one
    /// the kernel picks, read back -- over TLS as `tls` presents it: under
    /// a certificate the test made itself, for what a self-certified
    /// server's would not name -- an address, which a certificate names
    /// apart from a host's name (RFC 5280 section 4.2.1.6). It has no name
    /// of its own to present another certificate for.
    ///
    /// # Errors
    ///
    /// [`Unstarted`] where `address` cannot be listened on.
    pub fn presenting(
        address: SocketAddr,
        state: S,
        tls: Server,
        manner: Manner,
        answering: Answering<S>,
    ) -> Result<Self, Unstarted> {
        Self::serving(address, state, (Some(tls), ""), manner, answering)
    }

    /// `state` served by `answering` in `manner` at `address`, over the
    /// server's TLS where one is given and plain HTTP where not, under the
    /// name given with it.
    fn serving(
        address: SocketAddr,
        state: S,
        (server, name): (Option<Server>, &str),
        manner: Manner,
        answering: Answering<S>,
    ) -> Result<Self, Unstarted> {
        let bound = bound(address)?;
        let pem = server
            .as_ref()
            .map_or_else(String::new, |server| server.certificate().to_owned());
        let fingerprint = server.as_ref().map(Server::fingerprint);
        let shared = Arc::new(Mutex::new(DeviceState::new(
            state,
            server.map(Arc::new),
            manner,
        )));
        let changed = Arc::new(Condvar::new());
        let listening = accepting(bound, &shared, &changed, answering);
        Ok(Self {
            name: name.to_owned(),
            pem,
            fingerprint,
            shared,
            changed,
            answering,
            carrier: Carrier::Network(listening),
        })
    }

    /// `state` served by `answering` in `manner` over IPP over USB: its
    /// interfaces on `bus`, each by a thread of its own, but those `bus`
    /// says never answer.
    #[must_use]
    pub fn over_usb(
        state: S,
        manner: Manner,
        answering: Answering<S>,
        bus: &Arc<usb::Bus>,
    ) -> Self {
        let shared = Arc::new(Mutex::new(DeviceState::new(state, None, manner)));
        let changed = Arc::new(Condvar::new());
        let threads = (0..bus.answering())
            .map(|index| {
                let (shared, changed, bus) =
                    (Arc::clone(&shared), Arc::clone(&changed), Arc::clone(bus));
                std::thread::spawn(move || {
                    usb::served(&bus, index, (&shared, &changed), answering);
                })
            })
            .collect();
        Self {
            name: String::new(),
            pem: String::new(),
            fingerprint: None,
            shared,
            changed,
            answering,
            carrier: Carrier::Usb(Arc::clone(bus), threads),
        }
    }

    /// The device, at `address` from now on, as a device that took another
    /// lease: its key, its state and what it heard kept, every connection
    /// it had ended, every answer withheld let go and none withheld from
    /// then on, and the address it was at answering no more. Port 0 is one
    /// the kernel picks.
    ///
    /// # Errors
    ///
    /// [`Unstarted::Unbound`] where `address` cannot be listened on, and
    /// [`Unstarted::OverUsb`] where the device is on IPP over USB: it then
    /// stays where it was.
    pub fn moved_to(&mut self, address: SocketAddr) -> Result<(), Unstarted> {
        let Carrier::Network(listening) = &mut self.carrier else {
            return Err(Unstarted::OverUsb { address });
        };
        let bound = bound(address)?;
        listening.stopped((&self.shared, &self.changed));
        *listening = accepting(bound, &self.shared, &self.changed, self.answering);
        Ok(())
    }
}

impl<S> DeviceServer<S> {
    /// The device gone from its network, as one switched off: stopped as a
    /// drop stops it, its port kept beside its listener first ([`port`]),
    /// so that nobody answers where it was -- the kernel refuses a
    /// connection there -- and no other server is given the port, for as
    /// long as what is returned is held.
    ///
    /// # Errors
    ///
    /// [`Unstarted::Unkept`] where its port could not be kept, and
    /// [`Unstarted::Portless`] over IPP over USB, which has no port: the
    /// device is stopped all the same.
    pub fn gone(self) -> Result<port::Kept, Unstarted> {
        let kept = match self.address() {
            Some(address) => port::Kept::beside(address).map_err(Unstarted::unkept(address)),
            None => Err(Unstarted::Portless),
        };
        drop(self);
        kept
    }

    /// Where it listens: the address it was told, the port the kernel gave
    /// it; none over IPP over USB.
    #[must_use]
    pub fn address(&self) -> Option<SocketAddr> {
        match &self.carrier {
            Carrier::Network(listening) => Some(listening.address),
            Carrier::Usb(..) => None,
        }
    }

    /// The authority a client names it by, as its URLs write it: `localhost`
    /// and its port on the loopback, as a test's client asks it and its
    /// certificate holds; its address elsewhere, as RFC 3986 writes one;
    /// and over IPP over USB `localhost` alone, as IPP over USB names the
    /// device's own server.
    #[must_use]
    pub fn authority(&self) -> String {
        match self.address() {
            None => "localhost".to_owned(),
            Some(address) => authority(address),
        }
    }

    /// Whether it speaks TLS.
    #[must_use]
    pub fn is_tls(&self) -> bool {
        self.fingerprint.is_some()
    }

    /// The certificate it presents, as PEM -- the one root a client of it
    /// is to trust -- or nothing over plain HTTP.
    #[must_use]
    pub fn certificate(&self) -> &str {
        &self.pem
    }

    /// The fingerprint of the key it presents, as a person would have
    /// confirmed it; none over plain HTTP.
    #[must_use]
    pub fn fingerprint(&self) -> Option<Fingerprint> {
        self.fingerprint
    }

    /// The device, presenting another certificate from now on, for the
    /// same name, which no client was given: an impostor at its address.
    ///
    /// # Errors
    ///
    /// [`Unstarted::Plain`] where it speaks no TLS, and
    /// [`Unstarted::Uncertified`] where no key or certificate can be had:
    /// the device then presents the one it did.
    pub fn presenting_another(&mut self) -> Result<(), Unstarted> {
        if !self.is_tls() {
            return Err(Unstarted::Plain);
        }
        let server = certified(&self.name)?;
        server.certificate().clone_into(&mut self.pem);
        self.fingerprint = Some(server.fingerprint());
        self.locked().server.tls = Some(Arc::new(server));
        Ok(())
    }

    /// Every request heard so far, in the order it was, each as its method
    /// and path.
    #[must_use]
    pub fn requests(&self) -> Vec<String> {
        self.locked().server.requests.clone()
    }

    /// Every request the server refused itself so far, as HTTP has it,
    /// before any device saw it -- one naming no host, say -- in the order
    /// it was, each as its status and why: a test whose request never
    /// came says so ([`Unheard`]).
    #[must_use]
    pub fn refused(&self) -> Vec<String> {
        self.locked().server.refused.clone()
    }

    /// The `Host` each request heard so far named, in the order of
    /// [`DeviceServer::requests`]; empty where it named none, and each
    /// joined by `, ` where it named more.
    #[must_use]
    pub fn hosts(&self) -> Vec<String> {
        self.locked().server.hosts.clone()
    }

    /// The `Connection` field each request heard so far named, in the
    /// order of [`DeviceServer::requests`]; empty where it named none.
    #[must_use]
    pub fn connection_fields(&self) -> Vec<String> {
        self.locked().server.connection_fields.clone()
    }

    /// What the device hears, for whoever logs it on a thread of its own:
    /// read without the server, which a test may move meanwhile.
    #[must_use]
    pub fn log(&self) -> Log<S> {
        Log {
            shared: Arc::clone(&self.shared),
            changed: Arc::clone(&self.changed),
        }
    }

    /// What it shares with its answers, whoever held it last and panicked.
    pub fn locked(&self) -> MutexGuard<'_, DeviceState<S>> {
        locked(&self.shared)
    }

    /// Whether `done` came to hold of what it shares within `within`: the
    /// test waits for the device's word, never in a loop of its own.
    #[must_use]
    pub fn wait_until(&self, within: Duration, done: impl Fn(&DeviceState<S>) -> bool) -> bool {
        let (held, _) = self
            .changed
            .wait_timeout_while(self.locked(), within, |held| !done(held))
            .unwrap_or_else(PoisonError::into_inner);
        done(&held)
    }

    /// Every answer withheld ([`Answer::withheld`]) sent, and none withheld
    /// from now on.
    pub fn let_go(&self) {
        self.locked().server.let_go = true;
        self.changed.notify_all();
    }
}

impl<S> Drop for DeviceServer<S> {
    fn drop(&mut self) {
        match &mut self.carrier {
            Carrier::Network(listening) => listening.stopped((&self.shared, &self.changed)),
            Carrier::Usb(bus, threads) => {
                // An answer withheld is sent, and every read on the device's
                // side ends.
                locked(&self.shared).server.let_go = true;
                self.changed.notify_all();
                bus.stop();
                for thread in threads.drain(..) {
                    let _ = thread.join();
                }
            }
        }
        locked(&self.shared).server.dropped = true;
        self.changed.notify_all();
    }
}

/// What a device hears, read on a thread of its own:
/// [`DeviceServer::log`].
#[derive(Debug)]
pub struct Log<S> {
    shared: Arc<Mutex<DeviceState<S>>>,
    changed: Arc<Condvar>,
}

impl<S> Clone for Log<S> {
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
            changed: Arc::clone(&self.changed),
        }
    }
}

impl<S> Log<S> {
    /// The requests heard after the first `beyond`, as
    /// [`DeviceServer::requests`] says them, waited for until there is one
    /// -- none once the device is dropped with nothing more heard: whoever
    /// logs what the device hears waits for its word, never in a loop of
    /// its own, never past the device, and never past `within`.
    ///
    /// # Errors
    ///
    /// [`Unheard`] where no request beyond the first `beyond` came within
    /// `within` and the device stands: what was waited for, and what came
    /// -- every request heard and every one the server refused itself.
    pub fn after(&self, beyond: usize, within: Duration) -> Result<Option<Vec<String>>, Unheard> {
        let (held, waited) = self
            .changed
            .wait_timeout_while(locked(&self.shared), within, |held| {
                held.server.requests.len() <= beyond && !held.server.dropped
            })
            .unwrap_or_else(PoisonError::into_inner);
        if waited.timed_out() && held.server.requests.len() <= beyond && !held.server.dropped {
            return Err(Unheard {
                beyond,
                within,
                heard: held.server.requests.clone(),
                refused: held.server.refused.clone(),
            });
        }
        let new = held.server.requests.get(beyond..).unwrap_or_default();
        Ok((!new.is_empty()).then(|| new.to_vec()))
    }

    /// What the device shares with its answers, whoever held it last and
    /// panicked -- as [`DeviceServer::locked`], and past the device: a
    /// request is heard and answered under one lock, so that once
    /// [`Log::after`] gives a request, what its answer changed holds here.
    pub fn locked(&self) -> MutexGuard<'_, DeviceState<S>> {
        locked(&self.shared)
    }
}

/// No request beyond those already read came within a log's wait
/// ([`Log::after`]), and the device still stands: what was waited for, and
/// what came instead.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "no request beyond the first {beyond} came within {} ms; heard: {}; refused by the server \
     itself: {}",
    .within.as_millis(),
    listed(.heard),
    listed(.refused)
)]
pub struct Unheard {
    /// The requests read before the wait.
    pub beyond: usize,
    /// How long it waited.
    pub within: Duration,
    /// Every request the device heard, as [`DeviceServer::requests`] says
    /// them.
    pub heard: Vec<String>,
    /// Every request its server refused itself, as
    /// [`DeviceServer::refused`] says them.
    pub refused: Vec<String>,
}

/// The requests `all` names, one after another, or that there were none.
fn listed(all: &[String]) -> String {
    if all.is_empty() {
        "none".to_owned()
    } else {
        all.join("; ")
    }
}

/// Where a device takes connections, until it is stopped: the address its
/// listener got, the listener, the writing end of the pipe whose closing
/// wakes the thread that takes them there, and that thread.
#[derive(Debug)]
struct Listening {
    address: SocketAddr,
    listener: Arc<TcpListener>,
    stop: Arc<AtomicBool>,
    waking: Option<PipeWriter>,
    thread: Option<JoinHandle<()>>,
}

impl Listening {
    /// Stopped: no connection taken from now on -- its listener shut
    /// ([`port::shut`]), so that a copy of it a fork carries takes none
    /// either -- its thread woken by the pipe's writing end closed, every
    /// connection open ended -- an answer held in flight, or a connection
    /// its client keeps, would hold its thread until its read's bound --
    /// every answer withheld sent, and the thread that took them waited
    /// for, once: a device is stopped once at each address.
    fn stopped<S>(&mut self, (shared, changed): Shared<'_, S>) {
        self.stop.store(true, Ordering::SeqCst);
        // A listener of `port::listener`'s making listens, and the kernel
        // shuts a listening socket without fail.
        let _ = port::shut(&self.listener);
        drop(self.waking.take());
        {
            let mut held = locked(shared);
            held.server.let_go = true;
            for (_, open) in std::mem::take(&mut held.server.open) {
                open.end();
            }
        }
        changed.notify_all();
        let _ = self.thread.take().map(JoinHandle::join);
    }
}

/// A listener made, not yet taking connections: the address it got, and
/// the pipe that wakes the thread that is to take them -- made before, so
/// that a move that cannot have one leaves the device where it was.
#[derive(Debug)]
struct Bound {
    listener: TcpListener,
    address: SocketAddr,
    woken: PipeReader,
    waking: PipeWriter,
}

/// The policy's server, under a certificate of its own for `name`.
fn certified(name: &str) -> Result<Server, Unstarted> {
    Server::self_certified(name).map_err(|source| Unstarted::Uncertified {
        name: name.to_owned(),
        source,
    })
}

/// The authority of a device at `address`: by the name `localhost` on the
/// loopback, and by the address elsewhere.
fn authority(address: SocketAddr) -> String {
    if address.ip().is_loopback() {
        format!("localhost:{}", address.port())
    } else {
        address.to_string()
    }
}

/// A listener at `address`, which does not wait to take a connection -- the
/// thread that takes them waits by poll(2), beside the pipe that wakes it
/// -- and the address it got.
fn bound(address: SocketAddr) -> Result<Bound, Unstarted> {
    let unbound = |source| Unstarted::Unbound { address, source };
    let listener = port::listener(address).map_err(unbound)?;
    listener.set_nonblocking(true).map_err(unbound)?;
    let got = listener.local_addr().map_err(unbound)?;
    let (woken, waking) = std::io::pipe().map_err(unbound)?;
    Ok(Bound {
        listener,
        address: got,
        woken,
        waking,
    })
}

/// Whether taking a connection failed for a moment alone: it was gone
/// before it was taken, or a signal came first.
fn passing(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::WouldBlock | ErrorKind::Interrupted | ErrorKind::ConnectionAborted
    )
}

/// The connections `bound`'s listener takes, served by `answering` on a
/// thread of their own until the device is stopped there -- the thread
/// woken by a connection or by the pipe's writing end closed -- or the
/// listener fails otherwise than for a moment: at most so many at once,
/// the oldest waited for.
#[expect(
    clippy::disallowed_methods,
    reason = "a debt of ci/listeners.tsv, and a wait of its own over poll(2) standing when its row of ci/owners.tsv came, both granted until lane servingusers6 takes them onto the event loop, by 2027-03-26 (decisions 0381 and 0149)"
)]
fn accepting<S: Send + 'static>(
    bound: Bound,
    shared: &Arc<Mutex<DeviceState<S>>>,
    changed: &Arc<Condvar>,
    answering: Answering<S>,
) -> Listening {
    let Bound {
        listener,
        address,
        woken,
        waking,
    } = bound;
    let stop = Arc::new(AtomicBool::new(false));
    let listener = Arc::new(listener);
    let thread = std::thread::spawn({
        let (shared, changed, stop) = (Arc::clone(shared), Arc::clone(changed), Arc::clone(&stop));
        let listener = Arc::clone(&listener);
        move || {
            let mut threads: Vec<JoinHandle<()>> = Vec::new();
            loop {
                let mut waited = [
                    PollFd::new(&*listener, PollFlags::IN),
                    PollFd::new(&woken, PollFlags::IN),
                ];
                let polled = event::poll(&mut waited, None);
                if polled.is_err() || stop.load(Ordering::SeqCst) {
                    break;
                }
                let stream = match listener.accept() {
                    Ok((stream, _)) => stream,
                    // Gone before it was taken: the next waited for. Any
                    // other failure -- a listener that cannot take, which
                    // stays ready -- ends the listening, which would
                    // otherwise try again at once and for ever.
                    Err(error) if passing(&error) => continue,
                    Err(_) => break,
                };
                threads.retain(|thread| !thread.is_finished());
                if threads.len() == AT_ONCE {
                    locked(&shared).server.waiting = true;
                    // Told, so that whoever waits for it hears it at once.
                    changed.notify_all();
                    let _ = threads.remove(0).join();
                    locked(&shared).server.waiting = false;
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
    Listening {
        address,
        listener,
        stop,
        waking: Some(waking),
        thread: Some(thread),
    }
}

/// The shared state, and how its change is told to whoever waits for one.
type Shared<'a, S> = (&'a Mutex<DeviceState<S>>, &'a Condvar);

/// The shared state, whoever held it last and panicked.
fn locked<S>(shared: &Mutex<DeviceState<S>>) -> MutexGuard<'_, DeviceState<S>> {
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
    // Shared with the device, by which a stop or an answer's end ends it.
    let stream = Arc::new(stream);
    let (tls, number, silent) = {
        let mut held = locked(shared);
        let number = held.server.opened(Ending::Socket(Arc::clone(&stream)));
        (held.server.tls.clone(), number, held.server.silent)
    };
    // Registered before the stop is looked at, so that a device stopped
    // meanwhile either sees it to end it or is seen to have stopped.
    let mut socket = Uninterrupted::new(&*stream, PATIENCE);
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
    locked(shared).server.closed(number);
}

/// Each request `stream` brings answered, until one asks the connection
/// closed, an answer is cut off or held in flight, or there are no more.
///
/// An answer held in flight and let go is ended by sending its rest where
/// `ends_held` -- an interface of IPP over USB, which nobody closes and a
/// device ends an answer on, as ipp-usb, which drains an interface and
/// never resets it, needs -- and by the connection's end where not.
fn exchanged<S>(
    stream: impl Read + Write,
    (shared, changed): Shared<'_, S>,
    (number, ends_held): (u64, bool),
    answering: Answering<S>,
) {
    let mut connection = Connection::new(stream);
    let mut receiving = machine::Receiving::new(LIMITS, Scheme::Http);
    loop {
        // A request picked to be lost while its body comes is read so far,
        // then its connection closed: the device never hears it.
        let cut = locked(shared).server.cut.clone();
        let fired = std::cell::Cell::new(false);
        let came = connection.request_until(receiving, |body| {
            let cuts = cut.as_ref().is_some_and(|cut| cut.cuts(body));
            fired.set(cuts);
            cuts
        });
        if fired.get() {
            locked(shared).server.cut = None;
            changed.notify_all();
            return;
        }
        let (request, to_answer) = match came {
            Came::Arrived(arrived) => {
                let Arrived {
                    request,
                    body,
                    answer,
                } = *arrived;
                (Request::heard(&request, body), answer)
            }
            Came::Refused(refused) => {
                // Refused by the server itself, as HTTP has it, before any
                // device sees it; the connection closes. Kept, so that a
                // test waiting for the request says why it never came.
                locked(shared)
                    .server
                    .refused
                    .push(format!("{} {refused}", refused.status()));
                changed.notify_all();
                let _ = connection.stream.write_all(&refused.answer());
                return;
            }
            Came::Ended => return,
        };
        let (answer, chunked) = {
            let mut held = locked(shared);
            held.server
                .requests
                .push(format!("{} {}", request.method, request.path));
            held.server.hosts.push(request.hosts.join(", "));
            held.server
                .connection_fields
                .push(request.connection.clone().unwrap_or_default());
            let answer = answering(&mut held, &request, number);
            (answer, held.server.chunked)
        };
        changed.notify_all();
        // The device at its work, outside the lock.
        #[expect(
            clippy::disallowed_methods,
            reason = "the fake device's own pacing: the time its answer is set to take, a scan's, which the case asks for"
        )]
        std::thread::sleep(answer.after);
        if answer.withheld {
            // Sent once the test lets it go, or the device stops.
            let _ = changed
                .wait_timeout_while(locked(shared), PATIENCE, |held| !held.server.let_go)
                .unwrap_or_else(PoisonError::into_inner);
        }
        if answer.dropped {
            return;
        }
        let Some(sent) = Sent::of(to_answer, &answer, chunked) else {
            return;
        };
        let written = connection.stream.write_all(&sent.out).is_ok();
        if written && answer.paused {
            // Held until the device ends the connection, the client goes,
            // or the device is dropped: each ends the connection, or its
            // read.
            while matches!(connection.stream.read(&mut [0; 64]), Ok(1..)) {}
            if let (true, Some(held)) = (ends_held, sent.held) {
                let _ = connection.stream.write_all(&rest(held, &answer));
            }
        }
        match sent.done.map(machine::Done::next) {
            Some(machine::After::Next(next)) if written && answer.cut.is_none() => {
                receiving = next;
            }
            _ => return,
        }
    }
}

/// What a device reads its requests within: the standard head, a body of
/// [`LONGEST_BODY`] at most, a chunk's extensions and a trailer section of
/// 16 KiB each.
const LIMITS: MessageLimits = MessageLimits {
    head: Limits::STANDARD,
    length: LONGEST_BODY,
    extension: 16 * 1024,
    trailers: 16 * 1024,
    interim: 0,
};

/// A connection as a server of a test's reads it, by atomos-http's server
/// machine: its stream, and what came of it that the machine has not taken
/// yet. The one reader of a whole request for the servers of tests -- a
/// device's here, and atomos-testkit's HTTP server.
#[derive(Debug)]
pub struct Connection<T> {
    stream: T,
    input: Vec<u8>,
}

/// A request read whole: its head as the machine read it, its body, and the
/// machine's state that answers it.
#[derive(Debug)]
pub struct Arrived {
    /// The request.
    pub request: machine::Inbound,
    /// Its body, whole.
    pub body: Vec<u8>,
    /// The machine's state that answers it.
    pub answer: machine::Answer,
}

/// What came on a connection next.
#[derive(Debug)]
pub enum Came {
    /// A request, read whole.
    Arrived(Box<Arrived>),
    /// A request the server's machine refused: answer it with
    /// [`machine::Refused::answer`], and close.
    Refused(machine::Refused),
    /// Nothing more: the connection ended, or failed.
    Ended,
}

impl<T: Read + Write> Connection<T> {
    /// `stream`, nothing read of it yet.
    #[must_use]
    pub fn new(stream: T) -> Self {
        Self {
            stream,
            input: Vec::new(),
        }
    }

    /// The stream, which the answers are written to.
    pub fn stream(&mut self) -> &mut T {
        &mut self.stream
    }

    /// More of the stream taken in; false where it ended or failed.
    fn filled(&mut self) -> bool {
        let mut buffer = [0; 16 * 1024];
        match self.stream.read(&mut buffer) {
            Ok(0) | Err(_) => false,
            Ok(came) => {
                self.input.extend_from_slice(&buffer[..came]);
                true
            }
        }
    }

    /// The request the stream brings next, read by atomos-http's server
    /// machine from `receiving` on: its head, and its body after its
    /// length or in its chunks -- `100 Continue` sent first where it
    /// expects one.
    pub fn request(&mut self, receiving: machine::Receiving) -> Came {
        self.request_until(receiving, |_| false)
    }

    /// The request the stream brings next, as [`Connection::request`]
    /// reads it -- or [`Came::Ended`], nothing more read, once `cut` says
    /// of the part of its body come so far that it is lost there.
    pub fn request_until(
        &mut self,
        mut receiving: machine::Receiving,
        cut: impl Fn(&[u8]) -> bool,
    ) -> Came {
        let arrival = loop {
            match receiving.read(&self.input) {
                Err(refused) => return Came::Refused(refused),
                Ok(machine::Heard::Arrived(arrival)) => break arrival,
                Ok(machine::Heard::Waiting(waiting)) => {
                    receiving = waiting;
                    if !self.filled() {
                        return Came::Ended;
                    }
                }
            }
        };
        self.input.drain(..arrival.taken);
        let mut content = match arrival.next {
            machine::Next::Answer(answer) => {
                return Came::Arrived(Box::new(Arrived {
                    request: arrival.request,
                    body: Vec::new(),
                    answer,
                }));
            }
            machine::Next::Content(content) => content,
            machine::Next::Expecting(expecting) => {
                let mut out = Vec::new();
                let content = expecting.go_on(&mut out);
                if self.stream.write_all(&out).is_err() {
                    return Came::Ended;
                }
                content
            }
        };
        let mut body = Vec::new();
        while !content.ended() {
            match content.read(&self.input) {
                Err(refused) => return Came::Refused(refused),
                Ok(piece) => {
                    body.extend_from_slice(&self.input[piece.content.clone()]);
                    self.input.drain(..piece.taken);
                    if cut(&body) {
                        return Came::Ended;
                    }
                    if piece.taken == 0 && !content.ended() && !self.filled() {
                        return Came::Ended;
                    }
                }
            }
        }
        Came::Arrived(Box::new(Arrived {
            request: arrival.request,
            body,
            answer: content.answer(),
        }))
    }
}

impl Request {
    /// `request`, as a device hears it, with its `body`.
    fn heard(request: &machine::Inbound, body: Vec<u8>) -> Self {
        let head = request.head();
        let fields = head.fields();
        Self {
            method: head.method().to_owned(),
            path: head.target().to_owned(),
            hosts: fields
                .all("Host")
                .map(|host| String::from_utf8_lossy(host).into_owned())
                .collect(),
            connection: fields.text("Connection").map(str::to_owned),
            body,
            close: fields.lists("Connection", "close"),
        }
    }
}

/// An answer as written by the server's machine: what goes on the wire at
/// once, the exchange done where it was sent whole, and its body's
/// writer, where it was cut off, to send the rest by.
struct Sent {
    out: Vec<u8>,
    done: Option<machine::Done>,
    held: Option<machine::Sending>,
}

impl Sent {
    /// `answer` written by `to_answer`: its body after its length, or in
    /// chunks of [`CHUNK`] where `chunked`; the connection said closed
    /// after it where the request asked; and its body cut off where the
    /// answer is to be, the last chunk never sent. None where the machine
    /// takes no such answer -- a status no line holds.
    fn of(to_answer: machine::Answer, answer: &Answer, chunked: bool) -> Option<Self> {
        let line = StatusLine::new(answer.status).and_then(|line| line.with_reason("Said"));
        let mut response = Response::new(line.ok()?);
        if !answer.format.is_empty() {
            response = response.with("Content-Type", &answer.format).ok()?;
        }
        if let Some(location) = &answer.location {
            response = response.with("Location", location).ok()?;
        }
        let framing = match (answer.status, chunked) {
            (204, _) => Framing::Empty,
            (_, true) => Framing::Chunked,
            (_, false) => Framing::Length(answer.body.len() as u64),
        };
        let mut out = Vec::new();
        let mut sending = match to_answer.respond(&response, framing, &mut out).ok()? {
            machine::Responded::Done(done) => {
                return Some(Self {
                    out,
                    done: Some(done),
                    held: None,
                });
            }
            machine::Responded::Sending(sending) => sending,
        };
        let cut = answer.cut.unwrap_or(usize::MAX).min(answer.body.len());
        for chunk in answer.body[..cut].chunks(CHUNK) {
            sending.write(chunk, &mut out).ok()?;
        }
        if answer.cut.is_some() {
            return Some(Self {
                out,
                done: None,
                held: Some(sending),
            });
        }
        let done = sending.finish(&Fields::default(), &mut out).ok()?;
        Some(Self {
            out,
            done: Some(done),
            held: None,
        })
    }
}

/// What `answer`, cut off, did not send of its body, written by `held`,
/// its body's writer: the rest of its bytes, in chunks and ended where it
/// is chunked. The writer takes it whole: the rest is what the length it
/// said leaves, and chunks have none.
fn rest(mut held: machine::Sending, answer: &Answer) -> Vec<u8> {
    let left = &answer.body[answer.cut.unwrap_or(usize::MAX).min(answer.body.len())..];
    let mut out = Vec::new();
    let _ = left
        .chunks(CHUNK)
        .try_for_each(|chunk| held.write(chunk, &mut out))
        .and_then(|()| held.finish(&Fields::default(), &mut out));
    out
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::TcpStream;
    use std::sync::{Arc, Condvar, Mutex};

    use atomos_cryptography::tls::Uninterrupted;

    use super::{
        Answer, Bound, Came, Connection, Cut, DeviceServer, DeviceState, LIMITS, LONGEST_BODY,
        LOOPBACK, Manner, PATIENCE, Request, Scheme, Sent, Unheard, Unstarted, accepting,
        authority, machine, passing, usb,
    };

    /// A device that answers every request with its path, as text.
    fn echoing() -> DeviceServer<()> {
        DeviceServer::start(LOOPBACK, (), None, Manner::default(), |_, request, _| {
            Answer::document("text/plain", request.path.clone().into_bytes())
        })
        .expect("a device")
    }

    /// A connection's bytes as a test writes them: what the client sent,
    /// and what the device wrote back.
    struct Scripted<'a> {
        sent: &'a [u8],
        written: Vec<u8>,
    }

    impl std::io::Read for Scripted<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            self.sent.read(buffer)
        }
    }

    impl std::io::Write for Scripted<'_> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.written.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// What `sent` brings, request after request, as the device reads it:
    /// each request, then how the reading ended -- the status a refusal is
    /// answered with, or none where the connection ended.
    fn read(sent: &[u8]) -> (Vec<Request>, Option<u16>) {
        let mut connection = Connection::new(Scripted {
            sent,
            written: Vec::new(),
        });
        let mut receiving = machine::Receiving::new(LIMITS, Scheme::Http);
        let mut requests = Vec::new();
        loop {
            match connection.request(receiving) {
                Came::Arrived(arrived) => {
                    let super::Arrived {
                        request,
                        body,
                        answer: to_answer,
                    } = *arrived;
                    requests.push(Request::heard(&request, body));
                    let mut out = Vec::new();
                    let response = atomos_http::Response::new(
                        atomos_http::StatusLine::new(204).expect("a status"),
                    );
                    let machine::Responded::Done(done) = to_answer
                        .respond(&response, atomos_http::Framing::Empty, &mut out)
                        .expect("answered")
                    else {
                        unreachable!("a 204 has no content")
                    };
                    match done.next() {
                        machine::After::Next(next) => receiving = next,
                        other => unreachable!("{other:?}"),
                    }
                }
                Came::Refused(refused) => return (requests, Some(refused.status())),
                Came::Ended => return (requests, None),
            }
        }
    }

    // Requirement: a request's body in chunks is read whole by the server's
    // machine, its extensions and trailer passed over, and the next request
    // read after it. Oracle: RFC 9112 section 7.1.
    #[test]
    fn a_body_in_chunks_is_read_whole_with_its_extensions_and_trailer() {
        let sent = b"POST /ipp/print HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n\
            4;name=value\r\nabcd\r\n2 ;x\r\nef\r\n0\r\nX-Checksum: x\r\n\r\nGET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
        let (requests, ending) = read(sent);
        assert_eq!(ending, None);
        assert_eq!(requests[0].body, b"abcdef");
        assert_eq!(requests[0].path, "/ipp/print");
        assert_eq!(requests[1].method, "GET");
        assert_eq!(requests[1].body, b"");
    }

    // Requirement: the one host a request names is heard as given, its
    // white space aside, by any spelling of the field's name; a request
    // naming none or two is refused 400 by the server itself, before any
    // device sees it (RFC 9112 section 3.2). Oracle: the hosts read and
    // the status refused with.
    #[test]
    fn the_host_a_request_names_is_read_and_none_or_two_refused() {
        let (requests, ending) = read(b"GET / HTTP/1.1\r\nhost:  printer.local:631 \r\n\r\n");
        assert_eq!(
            (requests[0].hosts.clone(), ending),
            (vec!["printer.local:631".to_owned()], None)
        );
        for sent in [
            &b"GET / HTTP/1.1\r\nhost: printer.local:631\r\nHOST: localhost\r\n\r\n"[..],
            b"GET / HTTP/1.1\r\n\r\n",
        ] {
            assert_eq!(read(sent), (Vec::new(), Some(400)), "{sent:?}");
        }
    }

    /// A stream that hands `sent` and takes no write: its client gone.
    struct Unwritable<'a>(&'a [u8]);

    impl std::io::Read for Unwritable<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            self.0.read(buffer)
        }
    }

    impl std::io::Write for Unwritable<'_> {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    // Requirement: a request that expects `100-continue` is let send its
    // body -- `100 Continue` written first -- and read whole; where the
    // `100 Continue` cannot be written, the client is gone and no request
    // came. Technique: scenario, and fault injection -- a stream that takes
    // no write. Oracle: RFC 9110 section 10.1.1.
    #[test]
    fn a_request_expecting_to_continue_is_let_go_on_and_read_whole() {
        let sent = b"POST /ipp/print HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\n\
            Content-Length: 2\r\n\r\nab";
        let mut connection = Connection::new(Scripted {
            sent,
            written: Vec::new(),
        });
        let Came::Arrived(arrived) =
            connection.request(machine::Receiving::new(LIMITS, Scheme::Http))
        else {
            panic!("no request")
        };
        assert_eq!(arrived.body, b"ab");
        assert_eq!(
            connection.stream().written,
            b"HTTP/1.1 100 Continue\r\n\r\n"
        );
        let mut gone = Connection::new(Unwritable(sent));
        assert!(matches!(
            gone.request(machine::Receiving::new(LIMITS, Scheme::Http)),
            Came::Ended
        ));
    }

    /// The state that answers a `GET` the server's machine read.
    fn to_answer() -> machine::Answer {
        let mut connection = Connection::new(Scripted {
            sent: b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n",
            written: Vec::new(),
        });
        let Came::Arrived(arrived) =
            connection.request(machine::Receiving::new(LIMITS, Scheme::Http))
        else {
            panic!("no request")
        };
        arrived.answer
    }

    // Requirement: a `204` is written with no content and no framing, the
    // exchange done, whatever its body and the device's chunking say.
    // Technique: boundary -- the one status with no content a device
    // answers with. Oracle: RFC 9110 section 15.3.5.
    #[test]
    fn a_204_is_written_without_content_or_framing() {
        let answer = Answer {
            body: b"ignored".to_vec(),
            ..Answer::bare(204)
        };
        let sent = Sent::of(to_answer(), &answer, true).expect("written");
        assert_eq!(sent.out, b"HTTP/1.1 204 Said\r\n\r\n");
        assert!(sent.done.is_some() && sent.held.is_none());
    }

    // Requirement: an answer the server's machine does not write -- an
    // interim status, or none a status line holds -- is never sent, nor one
    // the device drops: the connection closes unanswered, and the device
    // stays up for the next. Technique: partition -- interim, out of range,
    // dropped, final. Oracle: RFC 9110 section 15: a final status is three
    // digits, 200 to 599, after a request read whole.
    #[test]
    fn an_answer_the_machine_writes_not_closes_its_connection_unanswered() {
        let device =
            DeviceServer::start(
                LOOPBACK,
                (),
                None,
                Manner::default(),
                |_, request, _| match request.path.as_str() {
                    "/interim" => Answer::bare(101),
                    "/unheard-of" => Answer::bare(1000),
                    "/dropped" => Answer {
                        dropped: true,
                        ..Answer::bare(200)
                    },
                    _ => Answer::bare(200),
                },
            )
            .expect("a device");
        let address = device.address().expect("an address");
        let asked = |path: &str| {
            let stream = TcpStream::connect(address).expect("a connection");
            let mut stream = Uninterrupted::new(stream, PATIENCE);
            stream
                .write_all(
                    format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                        .as_bytes(),
                )
                .expect("written");
            let mut answer = Vec::new();
            stream.read_to_end(&mut answer).expect("read");
            answer
        };
        assert_eq!(asked("/interim"), b"");
        assert_eq!(asked("/unheard-of"), b"");
        assert_eq!(asked("/dropped"), b"");
        assert!(asked("/final").starts_with(b"HTTP/1.1 200 Said\r\n"));
        assert_eq!(device.requests().len(), 4);
    }

    // Requirement: a request picked to be lost while its body comes is read
    // so far, then its connection closed unanswered: the device never hears
    // it, a client still writing it fails to, and the next is answered.
    // Technique: fault injection -- a request not picked, one picked whole
    // within the bound, one picked far longer than the bound, the next.
    // Oracle: what the client read and wrote, and the requests heard.
    #[test]
    fn a_request_cut_while_its_body_comes_is_never_heard() {
        let device = DeviceServer::start(LOOPBACK, (), None, Manner::default(), |_, _, _| {
            Answer::bare(200)
        })
        .expect("a device");
        let address = device.address().expect("an address");
        let cut = || Cut {
            at: 1,
            bytes: b"ut".to_vec(),
            after: 4,
        };
        device.locked().server.cutting(cut());
        let posted = |body: &[u8]| {
            let stream = TcpStream::connect(address).expect("a connection");
            let mut stream = Uninterrupted::new(stream, PATIENCE);
            let head = format!(
                "POST / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\
                 Content-Length: {}\r\n\r\n",
                body.len()
            );
            let written = stream
                .write_all(head.as_bytes())
                .and_then(|()| stream.write_all(body));
            let mut answer = Vec::new();
            let _ = stream.read_to_end(&mut answer);
            (written.is_ok(), answer)
        };
        let (_, kept) = posted(b"keep me");
        assert!(kept.starts_with(b"HTTP/1.1 200 Said\r\n"));
        assert_eq!(posted(b"cut me off"), (true, Vec::new()));
        assert_eq!(device.requests().len(), 1);
        // Lost once: the next is answered.
        let (_, next) = posted(b"cut me off");
        assert!(next.starts_with(b"HTTP/1.1 200 Said\r\n"));
        // Far longer than the bound: the client fails as it writes.
        device.locked().server.cutting(cut());
        let mut long = b"cut ".to_vec();
        long.resize(32 * 1024 * 1024, b'.');
        assert_eq!(posted(&long), (false, Vec::new()));
        assert_eq!(device.requests().len(), 2);
    }

    // Requirement: a body too long, or whose chunks do not read, is no
    // request: refused, as the server's machine refuses it, and the
    // connection closed; one the connection ends inside is no request
    // either. Technique: partition of the ways a body fails. Oracle: RFC
    // 9112 section 7.1 and the machine's statuses.
    #[test]
    fn a_body_too_long_or_whose_chunks_do_not_read_is_no_request() {
        let chunked = "POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n";
        let longest = format!("{:x}", LONGEST_BODY + 1);
        for (sent, refused) in [
            (
                format!(
                    "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n",
                    LONGEST_BODY + 1
                ),
                Some(413),
            ),
            // A chunk's size that would overflow the count.
            (
                format!("{chunked}1\r\na\r\nffffffffffffffff\r\n"),
                Some(413),
            ),
            (format!("{chunked}zz\r\nab\r\n0\r\n\r\n"), Some(400)),
            // No size at all, and one past what 64 bits hold.
            (format!("{chunked}\r\nab\r\n0\r\n\r\n"), Some(400)),
            (format!("{chunked}10000000000000000\r\n"), Some(400)),
            // A size with a sign, which no chunk's size has.
            (format!("{chunked}+2\r\nab\r\n0\r\n\r\n"), Some(400)),
            // A chunk's data not ended by CRLF.
            (format!("{chunked}2\r\nabXY0\r\n\r\n"), Some(400)),
            (format!("{chunked}4\r\nab"), None),
            (format!("{chunked}2\r\nab"), None),
            (format!("{chunked}{longest}\r\n"), Some(413)),
            // The last chunk, and the connection ended before its
            // trailer's empty line.
            (format!("{chunked}0\r\n"), None),
        ] {
            assert_eq!(read(sent.as_bytes()), (Vec::new(), refused), "{sent:?}");
        }
    }

    #[test]
    fn connections_beyond_those_served_at_once_wait_for_the_oldest() {
        // Requirement: at most eight connections are served at once, a
        // ninth once the oldest ends. Technique: boundary -- eight kept,
        // the ninth. Oracle: the server's own word that it waits, and the
        // ninth answered once the eight are let go.
        let device = echoing();
        let address = device.address().expect("an address");
        let kept: Vec<_> = (0..8)
            .map(|_| {
                let stream = TcpStream::connect(address).expect("a connection");
                let mut kept = Uninterrupted::new(stream, PATIENCE);
                kept.write_all(b"GET /status HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    .expect("written");
                let mut start = [0; 12];
                kept.read_exact(&mut start).expect("an answer's start");
                kept
            })
            .collect();
        // The ninth is served once the oldest is let go: let go once the
        // ninth waits for it.
        let ninth = std::thread::spawn(move || {
            let stream = TcpStream::connect(address).expect("a connection");
            let mut ninth = Uninterrupted::new(stream, PATIENCE);
            ninth
                .write_all(b"GET /status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .expect("written");
            let mut answer = Vec::new();
            ninth.read_to_end(&mut answer).expect("an answer");
            answer
        });
        assert!(
            device.wait_until(PATIENCE, |held| held.server.waiting),
            "the ninth never came"
        );
        drop(kept);
        let answer = ninth.join().expect("the ninth's answer");
        assert!(
            answer.starts_with(b"HTTP/1.1 200"),
            "{}",
            String::from_utf8_lossy(&answer)
        );
        assert!(answer.ends_with(b"\r\n\r\n/status"));
    }

    #[test]
    fn a_listener_that_cannot_take_a_connection_stops_listening_rather_than_spin() {
        // Requirement: a device's listening waits on the kernel's word
        // alone, never in a loop of its own, and a listener that fails
        // otherwise than for a moment ends it (CONTRIBUTING §5d rule 44).
        // Technique: fault injection -- a socket bound and never listening,
        // which poll(2) says is ready (hung up) and accept(2) refuses
        // (EINVAL) each time it is asked. Oracle: the thread that takes
        // connections ends of itself, no stop asked, within a test's wait
        // for an answer; and a failure of a moment is told from it.
        let socket = atomos_syscall::net::socket(
            atomos_syscall::net::AddressFamily::INET,
            atomos_syscall::net::SocketType::STREAM,
            None,
        )
        .expect("a socket");
        let at = std::net::SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, 0);
        atomos_syscall::net::bind(&socket, &at).expect("bound");
        let listener = std::net::TcpListener::from(socket);
        let (woken, waking) = std::io::pipe().expect("a pipe");
        let shared = Arc::new(Mutex::new(DeviceState::new((), None, Manner::default())));
        let changed = Arc::new(Condvar::new());
        let mut listening = accepting(
            Bound {
                listener,
                address: std::net::SocketAddr::V4(at),
                woken,
                waking,
            },
            &shared,
            &changed,
            |_, _, _| Answer::bare(200),
        );
        let thread = listening.thread.take().expect("its thread");
        let (told, ended) = std::sync::mpsc::channel();
        std::thread::spawn(move || told.send(thread.join().is_ok()));
        assert_eq!(ended.recv_timeout(PATIENCE), Ok(true));
        assert!(!listening.stop.load(std::sync::atomic::Ordering::SeqCst));
        for (kind, passes) in [
            (std::io::ErrorKind::WouldBlock, true),
            (std::io::ErrorKind::Interrupted, true),
            (std::io::ErrorKind::ConnectionAborted, true),
            (std::io::ErrorKind::InvalidInput, false),
        ] {
            assert_eq!(passing(&kind.into()), passes, "{kind:?}");
        }
        assert!(
            !passing(&std::io::Error::from_raw_os_error(24)),
            "no descriptor left"
        );
    }

    #[test]
    fn a_device_is_named_by_name_on_the_loopback_and_by_its_address_elsewhere() {
        // Requirement: a test's client asks a device on the loopback by
        // the name its certificate holds, and one elsewhere by its address
        // (decision 0224). Technique: partition -- the loopback of each
        // family, an address of each family elsewhere. Oracle: the
        // authority of a URL, as RFC 3986 writes an IPv6 address.
        let at = |address: &str| authority(address.parse().expect("an address"));
        assert_eq!(at("127.0.0.1:443"), "localhost:443");
        assert_eq!(at("[::1]:8443"), "localhost:8443");
        assert_eq!(at("192.168.231.11:443"), "192.168.231.11:443");
        assert_eq!(at("[fd00::7]:443"), "[fd00::7]:443");
        let device = echoing();
        assert_eq!(
            device.authority(),
            format!("localhost:{}", device.address().expect("an address").port())
        );
    }

    #[test]
    fn a_device_on_ipp_over_usb_is_at_no_address_to_move_to() {
        // Requirement: a move is a network device's, and a device on IPP
        // over USB told to move says why it stays (decision 0224).
        // Technique: partition -- the carrier that has no address. Oracle:
        // `OverUsb`, naming the address, and the device still at none.
        let (bus, _interfaces) = usb::Bus::attached(1, usb::UsbFaults::default());
        let mut device =
            DeviceServer::over_usb((), Manner::default(), |_, _, _| Answer::bare(200), &bus);
        let elsewhere = "127.0.0.2:0".parse().expect("an address");
        let refused = device.moved_to(elsewhere);
        let Err(Unstarted::OverUsb { address }) = refused else {
            panic!("moved over USB: {refused:?}");
        };
        assert_eq!(address, elsewhere);
        assert_eq!(
            Unstarted::OverUsb { address }.to_string(),
            "a device on IPP over USB is at no address, so not at 127.0.0.2:0 either"
        );
        assert_eq!(device.address(), None);
        assert!(!device.is_tls());
        // Nor does it speak TLS, so it presents no other key.
        let refused = device.presenting_another();
        assert!(matches!(refused, Err(Unstarted::Plain)), "{refused:?}");
        assert_eq!(
            Unstarted::Plain.to_string(),
            "a device that speaks no TLS presents no key, so no other either"
        );
        assert_eq!(device.certificate(), "");
        // Nor has it a port to keep once it is gone.
        let refused = device.gone();
        assert!(matches!(refused, Err(Unstarted::Portless)), "{refused:?}");
        assert_eq!(
            Unstarted::Portless.to_string(),
            "a device on IPP over USB has no port to keep"
        );
    }

    /// Verifies: M0.454 (a device gone from its network is answered by nobody
    /// where it was, for as long as the test holds its port -- not even by
    /// another device told that address, nor by its own listener while a fork's
    /// copy of it is open). Technique: state transition -- answering, gone.
    /// Oracle: tcp(7): a port bound and listened on by nobody is answered with
    /// a reset (`ECONNREFUSED`); `Unbound` for a device told the address.
    #[test]
    fn a_device_gone_is_refused_at_its_address_where_no_other_device_is_given_its_port() {
        let device = echoing();
        let at = device.address().expect("an address");
        let mut asked = TcpStream::connect(at).expect("connected");
        asked
            .write_all(b"GET /here HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .expect("asked");
        let mut answer = String::new();
        asked.read_to_string(&mut answer).expect("answered");
        assert!(answer.ends_with("/here"), "{answer}");
        // A copy of its listener's descriptor, as a program another thread
        // starts carries one from its fork until it executes.
        let super::Carrier::Network(listening) = &device.carrier else {
            panic!("a device of the network");
        };
        let forked = listening.listener.try_clone().expect("a copy");
        let kept = device.gone().expect("its port kept");
        assert_eq!(kept.address(), at);
        assert_eq!(
            TcpStream::connect(at)
                .map(drop)
                .map_err(|error| error.kind()),
            Err(std::io::ErrorKind::ConnectionRefused)
        );
        let told =
            DeviceServer::start(at, (), None, Manner::default(), |_, _, _| Answer::bare(200));
        let Err(Unstarted::Unbound { address, source }) = told else {
            panic!("a device was given a port kept: {told:?}");
        };
        assert_eq!(
            (address, source.kind()),
            (at, std::io::ErrorKind::AddrInUse)
        );
        drop(forked);
    }

    /// Verifies: M0.454. Technique: the error's constructor, as a kernel's
    /// refusal of the bind beside the listener makes it. Oracle: the text names
    /// the address and the kernel's word is its source.
    #[test]
    fn a_port_not_kept_says_where_it_was() {
        let at = "127.0.0.1:631".parse().expect("an address");
        let refused = Unstarted::unkept(at)(std::io::Error::from(std::io::ErrorKind::AddrInUse));
        assert_eq!(
            refused.to_string(),
            "the port of 127.0.0.1:631 could not be kept"
        );
        let Unstarted::Unkept { address, source } = refused else {
            panic!("another refusal: {refused:?}");
        };
        assert_eq!(
            (address, source.kind()),
            (at, std::io::ErrorKind::AddrInUse)
        );
    }

    #[test]
    fn a_name_no_certificate_can_hold_presents_no_other_key() {
        // Requirement: a device is given another key only under a
        // certificate for its name, and otherwise says why and keeps the
        // one it presented (decision 0224). Technique: boundary -- a name
        // one character past what a certificate's common name holds.
        // Oracle: RFC 5280's ub-common-name of 64 characters, which
        // OpenSSL holds a certificate's to.
        let mut device = DeviceServer::start(
            LOOPBACK,
            (),
            Some("localhost"),
            Manner::default(),
            |_, _, _| Answer::bare(200),
        )
        .expect("a device");
        let (presented, fingerprint) = (device.certificate().to_owned(), device.fingerprint());
        assert!(device.is_tls());
        device.name = "s".repeat(65);
        let refused = device.presenting_another();
        let Err(Unstarted::Uncertified { name, .. }) = refused else {
            panic!("certified a name of 65 characters: {refused:?}");
        };
        assert_eq!(name, device.name);
        assert_eq!(device.certificate(), presented, "the one it presented");
        assert_eq!(device.fingerprint(), fingerprint);
    }

    #[test]
    fn a_log_waits_no_longer_than_it_is_told_and_says_what_came_instead() {
        // Requirement: whoever logs what a device hears waits for the
        // device's word within a bound, and a wait that ends unanswered
        // says what it waited for and what came -- among it each request
        // the server refused itself, which no device ever sees -- so that a
        // test whose request never came says its cause rather than wait
        // without end. Technique: state transition -- a request refused,
        // one heard, a wait past the last, the device dropped. Oracle: RFC
        // 9112 section 3.2 (a request naming no host is refused 400) and
        // the requests sent.
        let device = echoing();
        let log = device.log();
        let sent = |request: &[u8]| {
            let stream =
                TcpStream::connect(device.address().expect("an address")).expect("a connection");
            let mut stream = Uninterrupted::new(stream, PATIENCE);
            stream.write_all(request).expect("written");
            let mut answer = Vec::new();
            let _ = stream.read_to_end(&mut answer);
            answer
        };
        let hostless = sent(b"GET /nameless HTTP/1.1\r\nConnection: close\r\n\r\n");
        assert!(hostless.starts_with(b"HTTP/1.1 400 "), "{hostless:?}");
        let short = std::time::Duration::from_millis(50);
        let unheard = log.after(0, short).expect_err("nothing heard");
        let refusal = "400 the request names no authority the server takes".to_owned();
        assert_eq!(
            unheard,
            Unheard {
                beyond: 0,
                within: short,
                heard: Vec::new(),
                refused: vec![refusal.clone()],
            }
        );
        assert_eq!(
            unheard.to_string(),
            format!(
                "no request beyond the first 0 came within 50 ms; heard: none; refused by the \
                 server itself: {refusal}"
            )
        );
        assert_eq!(device.refused(), std::slice::from_ref(&refusal));
        let named = sent(b"GET /named HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        assert!(named.ends_with(b"/named"), "{named:?}");
        assert_eq!(
            log.after(0, PATIENCE),
            Ok(Some(vec!["GET /named".to_owned()]))
        );
        assert_eq!(
            log.after(1, short).map_err(|unheard| unheard.to_string()),
            Err(format!(
                "no request beyond the first 1 came within 50 ms; heard: GET /named; refused by \
                 the server itself: {refusal}"
            ))
        );
        // Dropped, the device ends every wait at once: nothing more comes.
        drop(device);
        assert_eq!(log.after(1, PATIENCE), Ok(None));
    }

    #[test]
    fn a_log_holds_what_a_request_s_answer_changed_once_it_gives_the_request() {
        // Requirement: whoever logs what a device hears on a thread of its
        // own reads, with a request, what its answer changed, and keeps it
        // past the device (the test daemon's printers, decision 0249).
        // Technique: state transition -- before a request, after it, after
        // the device is dropped. Oracle: the count of answers the device
        // kept, one per request.
        let device = DeviceServer::start(
            LOOPBACK,
            0_u32,
            None,
            Manner::default(),
            |held: &mut DeviceState<u32>, request, _| {
                held.state += 1;
                Answer::document("text/plain", request.path.clone().into_bytes())
            },
        )
        .expect("a device");
        let log = device.log();
        assert_eq!(log.locked().state, 0);
        let stream =
            TcpStream::connect(device.address().expect("an address")).expect("a connection");
        let mut stream = Uninterrupted::new(stream, PATIENCE);
        stream
            .write_all(b"GET /counted HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .expect("written");
        assert_eq!(
            log.after(0, PATIENCE),
            Ok(Some(vec!["GET /counted".to_owned()]))
        );
        assert_eq!(log.locked().state, 1);
        let mut answer = Vec::new();
        let _ = stream.read_to_end(&mut answer);
        assert!(answer.ends_with(b"/counted"), "{answer:?}");
        drop(device);
        assert_eq!(log.after(1, PATIENCE), Ok(None));
        let kept = log.locked();
        assert_eq!(kept.state, 1);
        assert_eq!(kept.server.requests, ["GET /counted"]);
    }
}
