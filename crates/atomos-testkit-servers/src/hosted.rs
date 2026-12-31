// SPDX-License-Identifier: Apache-2.0

//! Files hosted over HTTP/1.1 on the loopback, as a mirror of Debian's
//! archive or a publisher's server hosts them, and as each goes wrong: what
//! the tests of atomos's fetcher fetch from in place of the network.
//!
//! Connections are kept between requests, as a CDN keeps them; a request may
//! name one range of a file (`Range: bytes=first-last` and `bytes=first-`,
//! RFC 9110 section 14.2), answered `206 Partial Content` with its
//! `Content-Range`, or whole where the host gives no ranges. And a file may
//! be served badly, which is what the host is for ([`Fault`]): slowly, cut
//! short -- closed, or reset -- with a byte changed on the way, with a
//! `Content-Range` that is not the range sent, moved elsewhere, or refused,
//! with a `Retry-After` where one is to be named. Every request is
//! heard, with the range it named and how it was answered; how many
//! connections its clients held open at once is counted, by the client's
//! end of each as the kernel and the client's descriptors have it
//! ([`atomos_testkit_network::sockets`]), never by when the host noticed an end -- for a client
//! in the test's own process, the code under test, whose descriptors are
//! this process's. A configuration of the harness's one server
//! ([`crate::http`]); it stops when it is dropped.

use std::collections::BTreeMap;
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex, PoisonError};

use atomos_testkit::timeout::Timeout;
use atomos_testkit_network::sockets::Diagnostics;

use crate::http::{self, Asked, Cut, Origin};

/// Connections kept between requests, each waited on as long as a
/// scenario's client may leave it idle; as many at once as the fetchers of
/// a test hold -- sixteen a host, two fetchers at once -- and many more; a
/// body is none of a `GET`'s.
const SETTINGS: http::Settings = http::Settings {
    name: "the hosted files",
    idle: Timeout::Scenario,
    at_once: 256,
    persistent: true,
    largest_body: 64 << 10,
};

/// How a file is served badly.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Fault {
    /// Its body sent at no more than this many bytes a second.
    pub slow: Option<usize>,
    /// The connection closed after this many bytes of the body, for the
    /// first [`Fault::times`] answers: a connection lost on the way.
    pub cut_after: Option<usize>,
    /// The byte at this offset of the file sent changed, for the first
    /// [`Fault::times`] answers that hold it: a corruption on the way.
    pub changed_at: Option<usize>,
    /// Answered with this status and no body, for the first
    /// [`Fault::times`] requests.
    pub status: Option<u16>,
    /// How many answers the fault above spoils; nought is every one.
    pub times: usize,
    /// Ranges given for the first this many requests that name one, the
    /// whole file after: a place behind a balancer, one of whose servers
    /// gives no ranges.
    pub ranges_for: Option<usize>,
    /// Answered for the first this many requests, `404 Not Found` after:
    /// a file taken off its place halfway through a transfer.
    pub gone_after: Option<usize>,
    /// Where [`Fault::cut_after`] cuts, a reset (`RST`, the socket closed
    /// with a linger of nought) rather than an orderly close (`FIN`): a
    /// connection a middlebox or a crashed server drops.
    pub reset: bool,
    /// Where [`Fault::cut_after`] cuts, the connection kept open with
    /// nothing more sent until the peer closes it: a server alive but
    /// silent, its body standing still.
    pub still: bool,
    /// The `Content-Range` a range is answered with in place of its own,
    /// for the answers the fault spoils: a server that says another range
    /// than it sends, or one that cannot be.
    pub content_range: Option<String>,
    /// The `Retry-After` an answer of [`Fault::status`] names.
    pub retry_after: Option<String>,
    /// Answered `301 Moved Permanently` to this address, for every request:
    /// a file that moved.
    pub moved_to: Option<String>,
    /// An answer the fault spoils held until this many such answers, of
    /// any path the host serves, are held -- or [`Timeout::Answer`] has
    /// passed: a burst of refusals that come back only once every request
    /// of it was sent.
    pub gathered: Option<usize>,
}

/// A request, as it was heard and answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// The path it asked for.
    pub path: String,
    /// The `Range` it named, as written.
    pub range: Option<String>,
    /// The status it was answered with.
    pub status: u16,
}

#[derive(Debug, Default)]
struct Files {
    served: BTreeMap<String, (Vec<u8>, Fault)>,
    /// How many answers of each path a fault spoiled.
    spoiled: BTreeMap<String, usize>,
    /// How many requests for a range of each path were answered with one.
    ranged: BTreeMap<String, usize>,
    /// How many requests of each path were answered.
    answered: BTreeMap<String, usize>,
}

/// Files hosted on the loopback, until this is dropped.
#[derive(Debug)]
pub struct Hosted {
    server: http::Server<Host>,
}

impl Hosted {
    /// A host of no files yet, giving ranges.
    ///
    /// # Panics
    ///
    /// If no port on the loopback can be had.
    #[must_use]
    pub fn start() -> Self {
        Self {
            server: http::Server::start(Host::new(), SETTINGS),
        }
    }

    /// Host `bytes` at `path`, served as `fault` says.
    pub fn host(&self, path: &str, bytes: Vec<u8>, fault: Fault) {
        let mut files = self
            .server
            .origin()
            .files
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        files.served.insert(path.to_owned(), (bytes, fault));
        files.spoiled.remove(path);
        files.ranged.remove(path);
        files.answered.remove(path);
    }

    /// Whether a request for a range is answered with it, or with the whole
    /// file as a host that gives no ranges answers.
    pub fn give_ranges(&self, ranges: bool) {
        self.server.origin().ranges.store(ranges, Ordering::SeqCst);
    }

    /// The address of `path` on this host.
    #[must_use]
    pub fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.server.address())
    }

    /// Every request heard, in the order each was answered.
    #[must_use]
    pub fn heard(&self) -> Vec<Request> {
        self.server.record(|record| {
            record
                .exchanges
                .iter()
                .map(|exchange| Request {
                    path: exchange.request.target().to_owned(),
                    range: exchange.request.fields().text("Range").map(str::to_owned),
                    status: exchange.status,
                })
                .collect()
        })
    }

    /// When the host did what a client of `path` waits on, for each answer
    /// of it in the order each was answered: its request heard, then each
    /// write of its answer from its start to its end
    /// ([`http::Exchange::writes`]) -- what a test holds a client's reading
    /// of the host's pace against, whatever held the host up. Read once
    /// every answer of `path` is settled ([`http::Exchange::settled`]) --
    /// each change waited for as the serving threads make it -- or once
    /// [`Timeout::Answer`] is over without: a client that gave an answer up
    /// for its silence has said so before the host's next write, which ends
    /// that silence in the record, and the host goes on writing until a
    /// write is refused; a host's thread held from its processor makes that
    /// write after the client's word (2026-12-29).
    #[must_use]
    pub fn writes(&self, path: &str) -> Vec<Vec<std::ops::Range<std::time::Instant>>> {
        let of = |exchange: &&http::Exchange| exchange.request.target() == path;
        self.server.record_when(
            |record| {
                record
                    .exchanges
                    .iter()
                    .filter(of)
                    .all(|exchange| exchange.settled)
            },
            Timeout::Answer.duration(),
            |record| {
                record
                    .exchanges
                    .iter()
                    .filter(of)
                    .map(|exchange| exchange.writes.clone())
                    .collect()
            },
        )
    }

    /// The most connections its clients held open at once, as the kernel
    /// and this process's descriptors said of the client's end of each when
    /// the host accepted the next. A client in another process holds no
    /// descriptor of this one: its connections are counted as none, and a
    /// bound from above alone (`<=`) holds of it vacuously -- a test asserts
    /// a count of its own process's clients, and one at least where any was
    /// accepted.
    ///
    /// # Panics
    ///
    /// If the kernel's socket diagnostics or this process's descriptors
    /// could not be asked: then nothing was counted.
    #[must_use]
    pub fn most_open(&self) -> usize {
        let host = self.server.origin();
        let held = host.held.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(why) = &held.failed {
            panic!("the connections held open could not be counted: {why}");
        }
        host.most_open.load(Ordering::SeqCst)
    }

    /// How many connections were accepted.
    #[must_use]
    pub fn accepted(&self) -> usize {
        self.server.record(|record| record.accepted)
    }
}

/// What the host answers from and counts by, shared by every connection's
/// thread.
#[derive(Debug)]
struct Host {
    files: Mutex<Files>,
    /// How many answers of a [`Fault::gathered`] were held, told to each.
    gathering: (Mutex<usize>, Condvar),
    most_open: AtomicUsize,
    held: Mutex<Held>,
    ranges: AtomicBool,
}

/// The connections a host counts as its clients hold them.
#[derive(Debug, Default)]
struct Held {
    /// The clients' ends whose sockets were not yet found closed: each
    /// connection's peer, and the inode of its socket when the host
    /// accepted it.
    peers: Vec<(SocketAddr, u32)>,
    /// The kernel's socket diagnostics, once proven.
    diagnostics: Option<Diagnostics>,
    /// Why the kernel or this process's descriptors could not be asked,
    /// the first time they could not.
    failed: Option<String>,
}

impl Held {
    /// The ends whose sockets are open now, each asked of `inode`, which
    /// names the socket of a peer's end where it is open: [`Held::peers`] still
    /// the socket each was when it was accepted -- a port the kernel gave a
    /// new connection is not the old end -- and `accepted`'s, where it is
    /// held open and not counted already: an end reset, and its port given
    /// to the next connection before the reset one's look, finds that next
    /// one's socket, which is one end however often it is found.
    fn looked(
        &self,
        accepted: Option<SocketAddr>,
        mut inode: impl FnMut(SocketAddr) -> Result<Option<u32>, std::io::Error>,
    ) -> Result<Vec<(SocketAddr, u32)>, std::io::Error> {
        let mut still = Vec::new();
        for &(peer, was) in &self.peers {
            if inode(peer)? == Some(was) {
                still.push((peer, was));
            }
        }
        if let Some(peer) = accepted
            && let Some(now) = inode(peer)?
            && still.iter().all(|&(_, counted)| counted != now)
        {
            still.push((peer, now));
        }
        Ok(still)
    }

    /// What a look found kept: an end whose socket was found closed is not
    /// asked again. How many sockets were open; none where the kernel could
    /// not be asked, which is kept for [`Hosted::most_open`] to say.
    fn counted(&mut self, looked: Result<Vec<(SocketAddr, u32)>, std::io::Error>) -> Option<usize> {
        let counted = looked.map(|still| {
            self.peers = still;
            self.peers.len()
        });
        self.kept(counted)
    }

    /// How many of the ends whose sockets are open a descriptor among
    /// `descriptors` -- this process's, as [`atomos_testkit_network::sockets::descriptors`]
    /// reads them -- names: those its client holds; none where they could
    /// not be read, which is kept for [`Hosted::most_open`] to say.
    fn held_of(
        &mut self,
        descriptors: Result<std::collections::BTreeSet<u64>, std::io::Error>,
    ) -> Option<usize> {
        let counted = descriptors.map(|ours| {
            self.peers
                .iter()
                .filter(|(_, inode)| ours.contains(&u64::from(*inode)))
                .count()
        });
        self.kept(counted)
    }

    /// `counted`, or why it could not be: the first such reason kept.
    fn kept(&mut self, counted: Result<usize, std::io::Error>) -> Option<usize> {
        counted
            .map_err(|error| {
                self.failed
                    .get_or_insert_with(|| atomos_error::said(&error));
            })
            .ok()
    }
}

/// What a request is answered with, as the host chose it, before it is
/// put in the words of HTTP.
struct Chosen {
    status: u16,
    body: Vec<u8>,
    /// The first byte of the file the body holds, and the file's size.
    first: usize,
    size: usize,
    fault: Fault,
    /// Whether the fault spoils this answer.
    spoiled: bool,
}

impl Host {
    /// A host of no files, giving ranges, that has counted nothing yet.
    fn new() -> Self {
        Self {
            files: Mutex::default(),
            gathering: (Mutex::new(0), Condvar::new()),
            most_open: AtomicUsize::new(0),
            held: Mutex::default(),
            ranges: AtomicBool::new(true),
        }
    }

    /// The connections its clients hold open now, of the host at
    /// `address`, `peer`'s just accepted among them, as the kernel and this
    /// process's descriptors say of the client's end of each (see
    /// [`atomos_testkit_network::sockets`]): the most counted so far raised to it. Every end the client closed before it asked for
    /// `peer`'s connection is no descriptor of its at this look, whoever
    /// still holds its socket -- a program another thread started, an agent
    /// reading /proc -- and every one counted was open when the look began:
    /// accepted before it, its socket open since, and named by a descriptor
    /// of the client's ever since its connect, a descriptor once closed
    /// never naming it again. So the count is never more than were open at
    /// once. The descriptors are read only where the sockets open could
    /// raise the count: no more than [`Held::peers`] can be held.
    fn count(&self, address: SocketAddr, peer: Option<SocketAddr>) {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        let held = &mut *held;
        let looked = match held.diagnostics.take() {
            Some(diagnostics) => Ok(diagnostics),
            None => Diagnostics::new(address),
        }
        .and_then(|mut diagnostics| {
            let still = held.looked(peer, |asked| diagnostics.open(asked, address));
            held.diagnostics = Some(diagnostics);
            still
        });
        let Some(open) = held.counted(looked) else {
            return;
        };
        if open > self.most_open.load(Ordering::SeqCst)
            && let Some(ours) = held.held_of(atomos_testkit_network::sockets::descriptors())
        {
            self.most_open.fetch_max(ours, Ordering::SeqCst);
        }
    }

    /// One answer more held, until `least` are, or [`Timeout::Answer`] has
    /// passed.
    fn gather(&self, least: usize) {
        let (held, told) = &self.gathering;
        let mut count = held.lock().unwrap_or_else(PoisonError::into_inner);
        *count += 1;
        told.notify_all();
        let _ = told
            .wait_timeout_while(count, Timeout::Answer.duration(), |count| *count < least)
            .unwrap_or_else(PoisonError::into_inner);
    }

    /// What `path` is answered with, for a request of `range`.
    fn chosen(&self, path: &str, range: Option<&str>) -> Chosen {
        let mut files = self.files.lock().unwrap_or_else(PoisonError::into_inner);
        let missing = Chosen {
            status: 404,
            body: Vec::new(),
            first: 0,
            size: 0,
            fault: Fault::default(),
            spoiled: false,
        };
        let Some((bytes, fault)) = files.served.get(path).cloned() else {
            return missing;
        };
        if fault.moved_to.is_some() {
            return Chosen {
                status: 301,
                fault,
                ..missing
            };
        }
        let answered = files.answered.entry(path.to_owned()).or_default();
        *answered += 1;
        if fault.gone_after.is_some_and(|most| *answered > most) {
            return missing;
        }
        let size = bytes.len();
        let gives = range.is_some()
            && self.ranges.load(Ordering::SeqCst)
            && fault.ranges_for.is_none_or(|most| {
                let given = files.ranged.entry(path.to_owned()).or_default();
                *given += 1;
                *given <= most
            });
        let span = range.filter(|_| gives).and_then(|range| asked(range, size));
        let (status, first, body) = match span {
            Some((first, last)) => (206, first, bytes[first..=last].to_vec()),
            None => (200, 0, bytes),
        };
        let holds = fault
            .changed_at
            .is_none_or(|at| at >= first && at < first + body.len());
        let spoils = fault != Fault::default() && holds;
        let spoiled = spoils && {
            let count = files.spoiled.entry(path.to_owned()).or_default();
            if fault.times == 0 || *count < fault.times {
                *count += 1;
                true
            } else {
                false
            }
        };
        let status = match fault.status {
            Some(refused) if spoiled => refused,
            _ => status,
        };
        Chosen {
            status,
            body,
            first,
            size,
            fault,
            spoiled,
        }
    }
}

impl Origin for Host {
    /// Counted before it is served: its client has had no answer yet, so it
    /// cannot have read one and gone. Its peer none where the client has
    /// reset it already: not open.
    fn accepted(&self, connection: &TcpStream) {
        // An accepted connection has its own end on the host's port; a
        // kernel that cannot say it is a harness that cannot count.
        let address = connection
            .local_addr()
            .expect("an accepted connection's own address");
        self.count(address, connection.peer_addr().ok());
    }

    fn answer(&self, asked: &Asked<'_>) -> http::Answer {
        let request = asked.request();
        let chosen = self.chosen(request.target(), request.fields().text("Range"));
        if let Some(least) = chosen.fault.gathered.filter(|_| chosen.spoiled) {
            self.gather(least);
        }
        chosen.worded()
    }
}

impl Chosen {
    /// The answer, in HTTP's words: a refusal, a move or a file gone with
    /// no body; a file, or a range of it, with its length and the range,
    /// spoiled as its fault says.
    fn worded(self) -> http::Answer {
        let Self {
            status,
            mut body,
            first,
            size,
            fault,
            spoiled,
        } = self;
        if !matches!(status, 200 | 206) {
            let mut answer = http::Answer::new(status);
            if let Some(to) = fault.moved_to.as_deref().filter(|_| status == 301) {
                answer = answer.with("Location", to);
            }
            if let Some(after) = fault.retry_after.as_deref().filter(|_| spoiled) {
                answer = answer.with("Retry-After", after);
            }
            return answer;
        }
        if spoiled && let Some(at) = fault.changed_at {
            body[at - first] ^= 0xff;
        }
        let mut answer = http::Answer::new(status).with("Accept-Ranges", "bytes");
        if status == 206 {
            let last = first + body.len() - 1;
            let range = match fault.content_range.as_deref().filter(|_| spoiled) {
                Some(said) => said.to_owned(),
                None => format!("bytes {first}-{last}/{size}"),
            };
            answer = answer.with("Content-Range", range);
        }
        let mut answer = answer.with_body(body);
        if let Some(rate) = fault.slow.filter(|_| spoiled) {
            answer = answer.paced(rate);
        }
        if let Some(cut) = fault.cut_after.filter(|_| spoiled) {
            let then = match (fault.reset, fault.still) {
                (true, _) => Cut::Reset,
                (false, true) => Cut::Still,
                (false, false) => Cut::Closed,
            };
            answer = answer.cut_after(cut, then);
        }
        answer
    }
}

/// The span a `Range` names in a file of `size` bytes: `bytes=first-last`
/// or `bytes=first-`, its last byte within the file. None for anything
/// else, which is answered whole.
fn asked(range: &str, size: usize) -> Option<(usize, usize)> {
    let (first, last) = range.strip_prefix("bytes=")?.split_once('-')?;
    let first: usize = first.parse().ok()?;
    let last: usize = if last.is_empty() {
        size.checked_sub(1)?
    } else {
        last.parse::<usize>().ok()?.min(size.checked_sub(1)?)
    };
    (first <= last).then_some((first, last))
}

#[cfg(test)]
mod tests {
    use std::io::{ErrorKind, Read as _, Write as _};
    use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
    use std::sync::PoisonError;
    use std::time::{Duration, Instant};

    use atomos_cryptography::tls::Uninterrupted;
    use atomos_http::{Limits, Response};
    use atomos_testkit::timeout::Timeout;

    use super::{Fault, Held, Host, Hosted, Request, SETTINGS, asked};
    use crate::http::Serving;

    /// What `hosted` answers `request` with, as text, within
    /// [`Timeout::Answer`].
    fn asked_of(hosted: &Hosted, request: &str) -> String {
        let answer = answered(hosted.server.address(), request, Timeout::Answer.duration())
            .expect("answered");
        String::from_utf8_lossy(&answer).into_owned()
    }

    /// What the peer at `at` answers `request` with, to its close: asked,
    /// its sending half closed, and read within `within` of the call
    /// ([`asked_by`]).
    ///
    /// # Errors
    ///
    /// As [`asked_by`]'s.
    fn answered(at: SocketAddr, request: &str, within: Duration) -> std::io::Result<Vec<u8>> {
        asked_by(at, request, (Instant::now(), within))
    }

    /// What the peer at `at` answers `request` with, to its close, the
    /// whole exchange -- the connection, the request and the answer --
    /// within `within` of `begun`, when it was asked.
    ///
    /// # Errors
    ///
    /// `TimedOut` where the deadline passes at any step, the connection's
    /// and the request's as the answer's: one error, which names `within`
    /// and what was read ([`unended`]); whatever else the connection failed
    /// with.
    fn asked_by(
        at: SocketAddr,
        request: &str,
        (begun, within): (Instant, Duration),
    ) -> std::io::Result<Vec<u8>> {
        let deadline = begun + within;
        let unsent = |error: std::io::Error| {
            if error.kind() == ErrorKind::TimedOut {
                unended(within, 0, &error)
            } else {
                error
            }
        };
        let left = deadline.saturating_duration_since(Instant::now());
        // A connection asked for no time at all is refused as invalid by
        // the standard library: nothing left is the deadline passed.
        let connection = if left.is_zero() {
            Err(std::io::Error::new(
                ErrorKind::TimedOut,
                "no time was left to connect",
            ))
        } else {
            TcpStream::connect_timeout(&at, left)
        }
        .map_err(unsent)?;
        bounded(&connection, deadline)
            .write_all(request.as_bytes())
            .map_err(unsent)?;
        connection.shutdown(Shutdown::Write)?;
        to_its_end(&connection, (begun, within))
    }

    /// The error of an exchange whose deadline, `within` of its asking,
    /// passed with `read` bytes of its answer read, `error` the step's own.
    fn unended(within: Duration, read: usize, error: &std::io::Error) -> std::io::Error {
        std::io::Error::new(
            ErrorKind::TimedOut,
            format!(
                "no end of the answer within {within:?} of the request, {read} byte(s) read: {}",
                atomos_error::said(error)
            ),
        )
    }

    /// `connection` read and written no later than `deadline`, a signal
    /// that interrupts a read never ending it: the one way atomos bounds a
    /// socket (CONTRIBUTING.md §5d rule 38).
    fn bounded(connection: &TcpStream, deadline: Instant) -> Uninterrupted<&TcpStream> {
        let mut socket = Uninterrupted::unbounded(connection);
        socket.set_deadline(Some(deadline));
        socket
    }

    /// Everything `connection` is sent until its peer closes it, read by
    /// `within` of `begun`, when it was asked.
    ///
    /// # Errors
    ///
    /// `TimedOut` where the peer has not closed its end by then, which
    /// names `within` and how much was read; whatever else the read failed
    /// with -- a reset among them.
    fn to_its_end(
        connection: &TcpStream,
        (begun, within): (Instant, Duration),
    ) -> std::io::Result<Vec<u8>> {
        let mut answer = Vec::new();
        match bounded(connection, begun + within).read_to_end(&mut answer) {
            Ok(_) => Ok(answer),
            Err(error) if error.kind() == ErrorKind::TimedOut => {
                Err(unended(within, answer.len(), &error))
            }
            Err(error) => Err(error),
        }
    }

    /// Verifies: M22.634. Technique: fault injection, a peer of the
    /// loopback's that accepts nothing and never closes. Oracle:
    /// specification, `Uninterrupted`'s deadline, which no read waits past.
    /// Every wait has a deadline: a peer that holds the connection open and
    /// says nothing ends the read at the caller's deadline, in an error that
    /// names it, never holding the test.
    #[test]
    fn a_peer_that_never_closes_ends_the_read_at_its_deadline_and_the_error_names_it() {
        let peer = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port of the loopback's");
        let at = peer.local_addr().expect("its address");
        let ended = answered(at, "GET / HTTP/1.1\r\n\r\n", Duration::from_millis(200))
            .expect_err("no answer ends while the peer holds its end");
        let said = atomos_error::said(&ended);
        assert_eq!(ended.kind(), ErrorKind::TimedOut, "{said}");
        // The read's own word follows -- or the request's, the connection's,
        // where the thread was held off the processor past the deadline
        // before it read: the deadline is named all the same.
        assert!(
            said.starts_with("no end of the answer within 200ms of the request, 0 byte(s) read: "),
            "{said}"
        );
    }

    /// Verifies: M22.634. Technique: fault injection, an exchange whose
    /// deadline passed before it connected -- what a test thread held off
    /// the processor past it meets. Oracle: specification, one error that
    /// names the caller's deadline at whatever step it passes.
    /// The deadline names itself whichever step it ends: here the
    /// connection's, before any byte is sent or read.
    #[test]
    fn a_deadline_passed_before_the_connection_ends_the_exchange_in_the_error_that_names_it() {
        let peer = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port of the loopback's");
        let at = peer.local_addr().expect("its address");
        let within = Duration::from_millis(200);
        let begun = Instant::now()
            .checked_sub(within)
            .expect("the clock is past its first 200 ms");
        let ended = asked_by(at, "GET / HTTP/1.1\r\n\r\n", (begun, within))
            .expect_err("no exchange after its deadline");
        let said = atomos_error::said(&ended);
        assert_eq!(ended.kind(), ErrorKind::TimedOut, "{said}");
        assert_eq!(
            said,
            "no end of the answer within 200ms of the request, 0 byte(s) read: no time was left \
             to connect"
        );
    }

    /// What `hosted` answers a `GET` of `path`, as text.
    fn got(hosted: &Hosted, path: &str) -> String {
        asked_of(
            hosted,
            &format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n"),
        )
    }

    /// What `hosted` answers a `GET` of `path` with the field `range`, as
    /// text.
    fn ranged(hosted: &Hosted, path: &str, range: &str) -> String {
        asked_of(
            hosted,
            &format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n{range}\r\n\r\n"),
        )
    }

    #[test]
    fn a_file_is_served_whole_or_by_its_ranges_and_each_fault_spoils_its_answers() {
        let hosted = Hosted::start();
        hosted.host("/a", b"0123456789".to_vec(), Fault::default());
        let whole = asked_of(&hosted, "GET /a HTTP/1.1\r\nHost: x\r\n\r\n");
        assert!(
            whole.starts_with("HTTP/1.1 200 OK\r\n") && whole.ends_with("0123456789"),
            "{whole}"
        );
        let part = ranged(&hosted, "/a", "Range: bytes=2-4");
        assert!(
            part.contains("Content-Range: bytes 2-4/10\r\n") && part.ends_with("\r\n\r\n234"),
            "{part}"
        );
        let rest = ranged(&hosted, "/a", "range: bytes=7-");
        assert!(rest.ends_with("789"), "{rest}");
        hosted.give_ranges(false);
        let ignored = ranged(&hosted, "/a", "Range: bytes=2-4");
        assert!(
            ignored.starts_with("HTTP/1.1 200") && ignored.ends_with("0123456789"),
            "{ignored}"
        );
        hosted.give_ranges(true);
        let missing = got(&hosted, "/b");
        assert!(missing.starts_with("HTTP/1.1 404 Not Found"), "{missing}");

        // Changed once, then served as it is.
        hosted.host(
            "/c",
            b"abc".to_vec(),
            Fault {
                changed_at: Some(1),
                times: 1,
                ..Fault::default()
            },
        );
        let changed = answered(
            hosted.server.address(),
            "GET /c HTTP/1.1\r\nHost: localhost\r\n\r\n",
            Timeout::Answer.duration(),
        )
        .expect("answered");
        assert!(changed.ends_with(&[b'a', b'b' ^ 0xff, b'c']));
        assert!(got(&hosted, "/c").ends_with("abc"));
        // Refused twice, then served.
        hosted.host(
            "/d",
            b"d".to_vec(),
            Fault {
                status: Some(503),
                times: 2,
                ..Fault::default()
            },
        );
        for _ in 0..2 {
            assert!(got(&hosted, "/d").starts_with("HTTP/1.1 503"));
        }
        assert!(got(&hosted, "/d").ends_with("\r\n\r\nd"));
        // Cut short, every time.
        hosted.host(
            "/e",
            b"0123456789".to_vec(),
            Fault {
                cut_after: Some(4),
                ..Fault::default()
            },
        );
        let cut = got(&hosted, "/e");
        assert!(
            cut.contains("Content-Length: 10\r\n") && cut.ends_with("\r\n\r\n0123"),
            "{cut}"
        );
        // Slowly, and whole.
        hosted.host(
            "/f",
            vec![b'f'; 400],
            Fault {
                slow: Some(4000),
                ..Fault::default()
            },
        );
        assert!(got(&hosted, "/f").ends_with(&"f".repeat(400)));
        let heard = hosted.heard();
        assert_eq!(
            heard[1],
            Request {
                path: "/a".to_owned(),
                range: Some("bytes=2-4".to_owned()),
                status: 206
            }
        );
        assert!(hosted.accepted() >= heard.len());
        assert!(hosted.most_open() >= 1);
    }

    #[test]
    fn a_host_may_give_ranges_for_a_while_and_a_file_may_go_halfway() {
        let hosted = Hosted::start();
        // A range given once, then the whole file.
        hosted.host(
            "/g",
            b"0123456789".to_vec(),
            Fault {
                ranges_for: Some(1),
                ..Fault::default()
            },
        );
        let given = asked_of(
            &hosted,
            "GET /g HTTP/1.1\r\nHost: localhost\r\nRange: bytes=2-4\r\n\r\n",
        );
        assert!(
            given.starts_with("HTTP/1.1 206") && given.ends_with("234"),
            "{given}"
        );
        let whole = asked_of(
            &hosted,
            "GET /g HTTP/1.1\r\nHost: localhost\r\nRange: bytes=2-4\r\n\r\n",
        );
        assert!(
            whole.starts_with("HTTP/1.1 200") && whole.ends_with("0123456789"),
            "{whole}"
        );
        // Answered once, then gone.
        hosted.host(
            "/h",
            b"h".to_vec(),
            Fault {
                gone_after: Some(1),
                ..Fault::default()
            },
        );
        assert!(
            asked_of(&hosted, "GET /h HTTP/1.1\r\nHost: localhost\r\n\r\n").ends_with("\r\n\r\nh")
        );
        assert!(
            asked_of(&hosted, "GET /h HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .starts_with("HTTP/1.1 404")
        );
    }

    #[test]
    fn a_file_may_move_say_another_range_name_a_pause_or_be_reset() {
        let hosted = Hosted::start();
        hosted.host(
            "/moved",
            b"m".to_vec(),
            Fault {
                moved_to: Some("http://elsewhere.test/m".to_owned()),
                ..Fault::default()
            },
        );
        let moved = asked_of(&hosted, "GET /moved HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(
            moved.starts_with("HTTP/1.1 301 Moved Permanently\r\n")
                && moved.contains("Location: http://elsewhere.test/m\r\n"),
            "{moved}"
        );
        hosted.host(
            "/lying",
            b"0123456789".to_vec(),
            Fault {
                content_range: Some("bytes 0-18446744073709551615/*".to_owned()),
                times: 1,
                ..Fault::default()
            },
        );
        let lying = asked_of(
            &hosted,
            "GET /lying HTTP/1.1\r\nHost: localhost\r\nRange: bytes=2-4\r\n\r\n",
        );
        assert!(
            lying.contains("Content-Range: bytes 0-18446744073709551615/*\r\n")
                && lying.ends_with("234"),
            "{lying}"
        );
        let honest = asked_of(
            &hosted,
            "GET /lying HTTP/1.1\r\nHost: localhost\r\nRange: bytes=2-4\r\n\r\n",
        );
        assert!(
            honest.contains("Content-Range: bytes 2-4/10\r\n"),
            "{honest}"
        );
        hosted.host(
            "/busy",
            b"b".to_vec(),
            Fault {
                status: Some(429),
                retry_after: Some("1".to_owned()),
                times: 1,
                ..Fault::default()
            },
        );
        let busy = asked_of(&hosted, "GET /busy HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(
            busy.starts_with("HTTP/1.1 429 Too Many Requests\r\n")
                && busy.contains("Retry-After: 1\r\n"),
            "{busy}"
        );
        // A burst: the first refusal held until the second request is
        // heard, then both sent.
        hosted.host(
            "/burst",
            b"b".to_vec(),
            Fault {
                status: Some(429),
                gathered: Some(2),
                ..Fault::default()
            },
        );
        let before = hosted.heard().len();
        std::thread::scope(|scope| {
            let first =
                scope.spawn(|| asked_of(&hosted, "GET /burst HTTP/1.1\r\nHost: localhost\r\n\r\n"));
            while *hosted
                .server
                .origin()
                .gathering
                .0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                < 1
            {
                std::thread::yield_now();
            }
            assert_eq!(
                hosted.heard().len(),
                before,
                "answered before the burst was asked"
            );
            let second = asked_of(&hosted, "GET /burst HTTP/1.1\r\nHost: localhost\r\n\r\n");
            assert!(second.starts_with("HTTP/1.1 429"), "{second}");
            let first = first.join().expect("the first asker");
            assert!(first.starts_with("HTTP/1.1 429"), "{first}");
        });
        // Cut with a reset: what was read before it is all, and the read
        // after it fails as reset rather than ending.
        hosted.host(
            "/reset",
            vec![b'r'; 100_000],
            Fault {
                cut_after: Some(10),
                reset: true,
                ..Fault::default()
            },
        );
        // Read with its sending half open: a reset that comes before a
        // shutdown would fail the shutdown, not the read.
        let connection = TcpStream::connect(hosted.server.address()).expect("the host is there");
        let begun = Instant::now();
        bounded(&connection, begun + Timeout::Answer.duration())
            .write_all(b"GET /reset HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .expect("asked");
        let ended = to_its_end(&connection, (begun, Timeout::Answer.duration()));
        assert!(
            matches!(&ended, Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset),
            "{ended:?}"
        );
        assert_eq!(
            hosted.heard().last().map(|request| request.status),
            Some(200)
        );
    }

    #[test]
    fn a_refusal_is_answered_with_its_status_and_its_reason() {
        let hosted = Hosted::start();
        for (status, line) in [
            (410, "HTTP/1.1 410 Gone\r\n"),
            (416, "HTTP/1.1 416 Range Not Satisfiable\r\n"),
            (403, "HTTP/1.1 403 Forbidden\r\n"),
        ] {
            hosted.host(
                "/refused",
                b"r".to_vec(),
                Fault {
                    status: Some(status),
                    ..Fault::default()
                },
            );
            let answer = asked_of(&hosted, "GET /refused HTTP/1.1\r\nHost: localhost\r\n\r\n");
            assert!(
                answer.starts_with(line) && answer.ends_with("Content-Length: 0\r\n\r\n"),
                "{answer}"
            );
        }
    }

    /// A connection to `hosted` that has asked for `path` and read its
    /// answer of `length` bytes of body, kept open as a client keeps one
    /// for its next request.
    fn kept(hosted: &Hosted, path: &str, length: usize) -> TcpStream {
        let connection = TcpStream::connect(hosted.server.address()).expect("the host is there");
        let mut reading = std::io::BufReader::new(bounded(
            &connection,
            Instant::now() + Timeout::Answer.duration(),
        ));
        // Asked as atomos-http writes a request.
        let request = atomos_http::Request::new(
            atomos_http::RequestLine::new("GET", path).expect("a request line"),
        )
        .with("Host", "localhost")
        .expect("a field");
        reading
            .get_mut()
            .write_all(&atomos_http::Head::written(&request))
            .expect("asked");
        // Its head taken by the one reader of heads, which leaves the body
        // in the buffer it reads through, read from there.
        let answer = atomos_http::receive::<Response>(&mut reading, &Limits::STANDARD)
            .expect("its head reads")
            .expect("its head whole");
        assert_eq!(answer.status(), 200);
        let mut body = vec![0u8; length];
        reading.read_exact(&mut body).expect("its body");
        // Nothing past the body was sent, so nothing is left in the buffer.
        assert_eq!(reading.buffer(), b"");
        drop(reading);
        connection
    }

    #[test]
    fn connections_held_at_once_are_counted_and_one_the_host_closed_is_not() {
        let hosted = Hosted::start();
        hosted.host("/file", vec![1; 64], Fault::default());
        hosted.host(
            "/cut",
            vec![2; 64],
            Fault {
                cut_after: Some(8),
                ..Fault::default()
            },
        );
        // Closed by the host after eight bytes, its client's end still held:
        // the host's own end is closed, and it is not open beside the next.
        let mut cut = TcpStream::connect(hosted.server.address()).expect("the host is there");
        let begun = Instant::now();
        cut.write_all(b"GET /cut HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .expect("asked");
        let answer =
            to_its_end(&cut, (begun, Timeout::Answer.duration())).expect("answered, then closed");
        assert!(answer.ends_with(&[2; 8]), "{answer:?}");
        let first = kept(&hosted, "/file", 64);
        assert_eq!(hosted.most_open(), 1);
        // Two held at once, each kept for a next request: both counted.
        let second = kept(&hosted, "/file", 64);
        assert_eq!(hosted.most_open(), 2);
        drop((cut, first, second));
        assert_eq!(hosted.accepted(), 3);
    }

    #[test]
    fn a_connection_its_client_closed_is_never_counted_beside_its_next_however_late_the_host_notices()
     {
        // The flake of the fetch scheduler's concurrency test (2026-12-18),
        // made to happen every time. A client gives a connection up while the
        // host's thread of it is busy -- here held, as a burst's first answer
        // is, which reads nothing meanwhile -- and opens the next at once. The
        // host's thread notices the first one's end only once the second's
        // request has released it: counted from when the host noticed, the two
        // were open at once, which the client never had.
        let hosted = Hosted::start();
        hosted.host(
            "/held",
            vec![7; 64],
            Fault {
                gathered: Some(2),
                ..Fault::default()
            },
        );
        let mut first = TcpStream::connect(hosted.server.address()).expect("the host is there");
        first
            .write_all(b"GET /held HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .expect("asked");
        drop(first);
        let mut second = TcpStream::connect(hosted.server.address()).expect("the host is there");
        second
            .write_all(b"GET /held HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .expect("asked");
        let begun = Instant::now();
        second
            .shutdown(Shutdown::Write)
            .expect("nothing more to ask");
        let answer = to_its_end(&second, (begun, Timeout::Answer.duration())).expect("answered");
        assert!(answer.starts_with(b"HTTP/1.1 200 OK\r\n"), "{answer:?}");
        assert_eq!(hosted.accepted(), 2);
        assert_eq!(
            hosted.most_open(),
            1,
            "the first was closed before the second was asked for"
        );
    }

    #[test]
    fn a_connection_another_process_still_holds_is_not_counted_beside_its_client_s_next() {
        // The flake of the test above, the 2026-12-20 one, made to happen
        // every time: the client's close returned, and its socket stays open
        // while another process holds a copy of the descriptor -- a program
        // another thread started, until its exec; an agent reading /proc, for
        // its call. Held still here: `cat`'s standard output.
        let hosted = Hosted::start();
        hosted.host("/file", vec![1; 64], Fault::default());
        let first = kept(&hosted, "/file", 64);
        let mut carrying = atomos_testkit::run::command("/bin/cat")
            .stdin(std::process::Stdio::piped())
            .stdout(std::os::fd::OwnedFd::from(
                first.try_clone().expect("a copy"),
            ))
            .spawn()
            .expect("cat runs");
        drop(first);
        let second = kept(&hosted, "/file", 64);
        assert_eq!(hosted.accepted(), 2);
        assert_eq!(
            hosted.most_open(),
            1,
            "the first was its client's no more when the second was asked for"
        );
        drop(carrying.stdin.take());
        assert!(carrying.wait().expect("cat ends").success());
        drop(second);
    }

    #[test]
    fn a_look_counts_each_end_as_the_socket_accepted_and_a_kernel_unasked_is_said() {
        let peer = |port| SocketAddr::from(([127, 0, 0, 1], port));
        let mut held = Held {
            peers: vec![(peer(1), 11), (peer(2), 12), (peer(3), 13)],
            ..Held::default()
        };
        // The first still its socket; the second closed; the third's port
        // given to a new connection, not yet accepted -- not the end that
        // was; and one just accepted, held open.
        let looked = held.looked(Some(peer(4)), |asked| {
            Ok(match asked.port() {
                1 => Some(11),
                3 => Some(99),
                4 => Some(14),
                _ => None,
            })
        });
        assert_eq!(held.counted(looked), Some(2));
        assert_eq!(held.peers, [(peer(1), 11), (peer(4), 14)]);
        // Of those two sockets open, the one a descriptor of the client's
        // names is held: the other's file another process holds a moment
        // longer, its client's close returned.
        assert_eq!(held.held_of(Ok([11, 99].into())), Some(1));
        assert_eq!(held.held_of(Ok([11, 14].into())), Some(2));
        // One accepted that its client closed already, and none at all.
        let looked = held.looked(Some(peer(5)), |asked| Ok((asked.port() == 1).then_some(11)));
        assert_eq!(held.counted(looked), Some(1));
        let looked = held.looked(None, |_| Ok(Some(11)));
        assert_eq!(held.counted(looked), Some(1));
        // One accepted whose socket a look of an earlier peer already found
        // -- that peer reset, its port given to this one: counted once.
        let looked = held.looked(Some(peer(6)), |_| Ok(Some(11)));
        assert_eq!(held.counted(looked), Some(1));
        let refused = held.looked(None, |_| {
            Err(std::io::Error::from(ErrorKind::PermissionDenied))
        });
        assert_eq!(held.counted(refused), None);
        assert_eq!(held.counted(Err(std::io::Error::other("later"))), None);
        assert_eq!(held.peers, [(peer(1), 11)], "asked again at the next");
        assert_eq!(
            held.failed.as_deref(),
            Some("permission denied"),
            "the first"
        );
        // Descriptors that could not be read: no count, and why kept.
        let mut unread = Held {
            peers: vec![(peer(1), 11)],
            ..Held::default()
        };
        assert_eq!(
            unread.held_of(Err(std::io::Error::from(ErrorKind::NotFound))),
            None
        );
        assert_eq!(unread.failed.as_deref(), Some("entity not found"));
        // A host that could not ask says so, rather than a count of nothing.
        let hosted = Hosted::start();
        *hosted
            .server
            .origin()
            .held
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = held;
        let said = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| hosted.most_open()))
            .expect_err("no count");
        assert_eq!(
            said.downcast_ref::<String>().map(String::as_str),
            Some("the connections held open could not be counted: permission denied")
        );
    }

    #[test]
    fn a_connection_that_could_not_be_accepted_is_waited_out_and_never_served() {
        let serving = Serving::new(Host::new(), SETTINGS);
        let mut paused = Vec::new();
        serving.accepting(
            [Err(std::io::Error::other("no file descriptor left"))],
            &std::sync::atomic::AtomicBool::new(false),
            |waited| paused.push(waited),
        );
        assert_eq!(paused.len(), 1, "waited once");
        assert_eq!(serving.record(|record| record.accepted), 0);
        assert!(serving.record(|record| record.exchanges.is_empty()));
    }

    #[test]
    fn a_host_whose_listener_the_kernel_does_not_find_counts_nothing_and_keeps_why() {
        // As on a kernel without TCP's diagnostics, which finds no socket at
        // all: here a port bound and never listening stands for the host's.
        let (_bound, at) = atomos_testkit_network::listening::refusing();
        let host = Host::new();
        let peer = SocketAddr::from(([127, 0, 0, 1], 4711));
        host.count(SocketAddr::V4(at), Some(peer));
        host.count(SocketAddr::V4(at), None);
        assert_eq!(
            host.most_open.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "not raised by a look that failed"
        );
        let held = host.held.lock().unwrap_or_else(PoisonError::into_inner);
        assert!(held.diagnostics.is_none(), "asked again at the next");
        assert_eq!(held.peers, []);
        assert_eq!(
            held.failed.as_deref(),
            Some(
                format!(
                    "the kernel's socket diagnostics do not find {at} listening: no TCP \
                     diagnostics (tcp_diag), or nothing listens there"
                )
                .as_str()
            )
        );
    }

    #[test]
    fn a_range_is_read_as_rfc_9110_writes_one_and_anything_else_is_the_whole_file() {
        assert_eq!(asked("bytes=0-0", 10), Some((0, 0)));
        assert_eq!(asked("bytes=3-", 10), Some((3, 9)));
        assert_eq!(asked("bytes=3-99", 10), Some((3, 9)));
        assert_eq!(asked("bytes=9-3", 10), None);
        assert_eq!(asked("bytes=-3", 10), None);
        assert_eq!(asked("items=0-1", 10), None);
        assert_eq!(asked("bytes=0-1", 0), None);
    }
}
