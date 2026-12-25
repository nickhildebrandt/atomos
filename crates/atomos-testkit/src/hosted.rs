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
//! ([`crate::sockets`]), never by when the host noticed an end -- for a client
//! in the test's own process, the code under test, whose descriptors are
//! this process's. It stops when it is dropped.

use std::collections::BTreeMap;
use std::io::{BufRead as _, BufReader, Write as _};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use atomos_cryptography::tls::Uninterrupted;

use crate::port::Port;
use crate::sockets::Diagnostics;
use crate::timeout::Timeout;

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
    /// The listener's port, held bound for as long as this is.
    port: Port,
    files: Arc<Mutex<Files>>,
    heard: Arc<Mutex<Vec<Request>>>,
    gathering: Arc<(Mutex<usize>, Condvar)>,
    most_open: Arc<AtomicUsize>,
    held: Arc<Mutex<Held>>,
    accepted: Arc<AtomicUsize>,
    ranges: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    connections: Arc<Mutex<Vec<TcpStream>>>,
    thread: Option<JoinHandle<()>>,
}

impl Hosted {
    /// A host of no files yet, giving ranges.
    ///
    /// # Panics
    ///
    /// If no port on the loopback can be had.
    #[must_use]
    pub fn start() -> Self {
        // A port of the server's own bind: proven by construction (§5d rule
        // 37), and held until the host is dropped.
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port on the loopback");
        let port = Port::of_listener(&listener).expect("the port it was given");
        let address = port.address();
        let mut hosted = Self {
            port,
            files: Arc::default(),
            heard: Arc::default(),
            gathering: Arc::default(),
            most_open: Arc::default(),
            held: Arc::default(),
            accepted: Arc::default(),
            ranges: Arc::new(AtomicBool::new(true)),
            stop: Arc::default(),
            connections: Arc::default(),
            thread: None,
        };
        let serving = Serving {
            files: Arc::clone(&hosted.files),
            heard: Arc::clone(&hosted.heard),
            gathering: Arc::clone(&hosted.gathering),
            address,
            most_open: Arc::clone(&hosted.most_open),
            held: Arc::clone(&hosted.held),
            ranges: Arc::clone(&hosted.ranges),
            stop: Arc::clone(&hosted.stop),
        };
        let (accepted, stop, connections) = (
            Arc::clone(&hosted.accepted),
            Arc::clone(&hosted.stop),
            Arc::clone(&hosted.connections),
        );
        let thread = std::thread::spawn(move || {
            #[expect(
                clippy::disallowed_methods,
                reason = "a refused accept's backoff: while no descriptor is free (EMFILE) the listener stays readable, and nothing says when one is free"
            )]
            serving.accepting(
                listener
                    .incoming()
                    .take_while(|_| !stop.load(Ordering::SeqCst)),
                (&accepted, &connections),
                std::thread::sleep,
            );
        });
        hosted.thread = Some(thread);
        hosted
    }

    /// Host `bytes` at `path`, served as `fault` says.
    pub fn host(&self, path: &str, bytes: Vec<u8>, fault: Fault) {
        let mut files = self.files.lock().unwrap_or_else(PoisonError::into_inner);
        files.served.insert(path.to_owned(), (bytes, fault));
        files.spoiled.remove(path);
        files.ranged.remove(path);
        files.answered.remove(path);
    }

    /// Whether a request for a range is answered with it, or with the whole
    /// file as a host that gives no ranges answers.
    pub fn give_ranges(&self, ranges: bool) {
        self.ranges.store(ranges, Ordering::SeqCst);
    }

    /// The address of `path` on this host.
    #[must_use]
    pub fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.port.address())
    }

    /// Every request heard, in the order each was answered.
    #[must_use]
    pub fn heard(&self) -> Vec<Request> {
        self.heard
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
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
        let held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(why) = &held.failed {
            panic!("the connections held open could not be counted: {why}");
        }
        self.most_open.load(Ordering::SeqCst)
    }

    /// How many connections were accepted.
    #[must_use]
    pub fn accepted(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }
}

impl Drop for Hosted {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        for connection in self
            .connections
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain(..)
        {
            let _ = connection.shutdown(Shutdown::Both);
        }
        // The listener is waiting for a connection; this is the one it gets.
        let _ = TcpStream::connect(self.port.address());
        let _ = self.thread.take().map(JoinHandle::join);
    }
}

/// What every connection's thread shares.
#[derive(Debug, Clone)]
struct Serving {
    files: Arc<Mutex<Files>>,
    heard: Arc<Mutex<Vec<Request>>>,
    /// How many answers of a [`Fault::gathered`] were held, told to each.
    gathering: Arc<(Mutex<usize>, Condvar)>,
    /// The host's own address: what each client's end is connected to.
    address: SocketAddr,
    most_open: Arc<AtomicUsize>,
    held: Arc<Mutex<Held>>,
    ranges: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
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
    /// `descriptors` -- this process's, as [`crate::sockets::descriptors`]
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

/// How a connection goes on after an answer.
enum Ending {
    /// Kept, for the next request.
    Kept,
    /// Closed in order.
    Closed,
    /// Reset.
    Reset,
}

/// What a request is answered with.
struct Answer {
    status: u16,
    body: Vec<u8>,
    /// The first byte of the file the body holds, and the file's size.
    first: usize,
    size: usize,
    fault: Fault,
    /// Whether the fault spoils this answer.
    spoiled: bool,
}

impl Serving {
    /// Each of `connections` served on a thread of its own, counted in
    /// `accepted` and kept in `kept` for the host to shut at its end; one
    /// that could not be accepted waited for by `pause`.
    fn accepting(
        &self,
        connections: impl IntoIterator<Item = Result<TcpStream, std::io::Error>>,
        (accepted, kept): (&AtomicUsize, &Arc<Mutex<Vec<TcpStream>>>),
        pause: impl FnMut(Duration),
    ) {
        atomos_journal::accepting::serve(
            connections,
            "the hosted files",
            |connection: TcpStream| {
                accepted.fetch_add(1, Ordering::SeqCst);
                // One that cannot be cloned is not kept: it ends with its
                // requests all the same.
                kept.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .extend(connection.try_clone());
                // Counted before it is served: its client has had no answer
                // yet, so it cannot have read one and gone. None where the
                // client has reset it already: not open.
                self.count(connection.peer_addr().ok());
                let serving = self.clone();
                let kept = Arc::clone(kept);
                std::thread::spawn(move || serving.connection(connection, &kept));
            },
            pause,
            |_, _| {},
        );
    }

    /// The connections its clients hold open now, `peer`'s just accepted
    /// among them, as the kernel and this process's descriptors say of the
    /// client's end of each (see [`crate::sockets`]): the most counted so far
    /// raised to it. Every end the client closed before it asked for
    /// `peer`'s connection is no descriptor of its at this look, whoever
    /// still holds its socket -- a program another thread started, an agent
    /// reading /proc -- and every one counted was open when the look began:
    /// accepted before it, its socket open since, and named by a descriptor
    /// of the client's ever since its connect, a descriptor once closed
    /// never naming it again. So the count is never more than were open at
    /// once. The descriptors are read only where the sockets open could
    /// raise the count: no more than [`Held::peers`] can be held.
    fn count(&self, peer: Option<SocketAddr>) {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        let held = &mut *held;
        let looked = match held.diagnostics.take() {
            Some(diagnostics) => Ok(diagnostics),
            None => Diagnostics::new(self.address),
        }
        .and_then(|mut diagnostics| {
            let still = held.looked(peer, |asked| diagnostics.open(asked, self.address));
            held.diagnostics = Some(diagnostics);
            still
        });
        let Some(open) = held.counted(looked) else {
            return;
        };
        if open > self.most_open.load(Ordering::SeqCst)
            && let Some(ours) = held.held_of(crate::sockets::descriptors())
        {
            self.most_open.fetch_max(ours, Ordering::SeqCst);
        }
    }

    /// Requests over one connection, answered in turn until it closes.
    fn connection(&self, connection: TcpStream, kept: &Mutex<Vec<TcpStream>>) {
        // Shut down when its requests end, whatever ended them: the host
        // keeps a handle on every connection to shut at its end, which
        // would keep this one open for the client to wait on.
        let closing = connection.try_clone();
        let peer = connection.peer_addr().ok();
        let ending = self.requests(connection);
        if let Ok(Ending::Reset) = ending {
            // Reset: the socket closes with its last descriptor, the host's
            // handle among them, and never shut down first -- a shutdown
            // is an orderly FIN.
            kept.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .retain(|kept| kept.peer_addr().ok() != peer);
            drop(closing);
        } else {
            let _ = closing.and_then(|closing| closing.shutdown(Shutdown::Both));
        }
    }

    fn requests(&self, mut connection: TcpStream) -> Result<Ending, std::io::Error> {
        let mut reader = BufReader::new(Uninterrupted::new(
            connection.try_clone()?,
            Timeout::Scenario.duration(),
        ));
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line)? == 0 || self.stop.load(Ordering::SeqCst) {
                return Ok(Ending::Closed);
            }
            let path = line
                .split_whitespace()
                .nth(1)
                .unwrap_or_default()
                .to_owned();
            let mut range = None;
            loop {
                let mut header = String::new();
                if reader.read_line(&mut header)? == 0 || header.trim().is_empty() {
                    break;
                }
                if let Some((name, value)) = header.split_once(':')
                    && name.eq_ignore_ascii_case("range")
                {
                    range = Some(value.trim().to_owned());
                }
            }
            let answer = self.answer(&path, range.as_deref());
            if let Some(least) = answer.fault.gathered.filter(|_| answer.spoiled) {
                self.gather(least);
            }
            self.heard
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(Request {
                    path,
                    range,
                    status: answer.status,
                });
            match Self::send(&mut connection, answer)? {
                Ending::Kept => {}
                // Shut down by its caller.
                Ending::Closed => return Ok(Ending::Closed),
                Ending::Reset => return Ok(Ending::Reset),
            }
        }
    }

    /// One answer more held, until `least` are, or [`Timeout::Answer`] has
    /// passed.
    fn gather(&self, least: usize) {
        let (held, told) = &*self.gathering;
        let mut count = held.lock().unwrap_or_else(PoisonError::into_inner);
        *count += 1;
        told.notify_all();
        let _ = crate::waited::notified(told, count, Timeout::Answer, |count| *count < least)
            .unwrap_or_else(PoisonError::into_inner);
    }

    /// What `path` is answered with, for a request of `range`.
    fn answer(&self, path: &str, range: Option<&str>) -> Answer {
        let mut files = self.files.lock().unwrap_or_else(PoisonError::into_inner);
        let missing = Answer {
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
            return Answer {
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
        Answer {
            status,
            body,
            first,
            size,
            fault,
            spoiled,
        }
    }

    /// `answer` sent: how the connection goes on.
    fn send(connection: &mut TcpStream, answer: Answer) -> Result<Ending, std::io::Error> {
        let Answer {
            status,
            mut body,
            first,
            size,
            fault,
            spoiled,
        } = answer;
        if !matches!(status, 200 | 206) {
            let mut head = format!(
                "HTTP/1.1 {status} {}\r\nContent-Length: 0\r\n",
                reason(status)
            );
            if let Some(to) = fault.moved_to.as_deref().filter(|_| status == 301) {
                head = format!("{head}Location: {to}\r\n");
            }
            if let Some(after) = fault.retry_after.as_deref().filter(|_| spoiled) {
                head = format!("{head}Retry-After: {after}\r\n");
            }
            head.push_str("\r\n");
            connection.write_all(head.as_bytes())?;
            return Ok(Ending::Kept);
        }
        if spoiled && let Some(at) = fault.changed_at {
            body[at - first] ^= 0xff;
        }
        let mut head = format!(
            "HTTP/1.1 {status} {}\r\nContent-Length: {}\r\nAccept-Ranges: bytes\r\n",
            reason(status),
            body.len()
        );
        if status == 206 {
            let last = first + body.len() - 1;
            let range = match fault.content_range.as_deref().filter(|_| spoiled) {
                Some(said) => said.to_owned(),
                None => format!("bytes {first}-{last}/{size}"),
            };
            head = format!("{head}Content-Range: {range}\r\n");
        }
        head.push_str("\r\n");
        connection.write_all(head.as_bytes())?;
        let cut = fault.cut_after.filter(|_| spoiled);
        let slow = fault.slow.filter(|_| spoiled);
        let length = cut.map_or(body.len(), |cut| cut.min(body.len()));
        let step = slow.map_or(body.len().max(1), |rate| (rate / 20).max(1));
        for chunk in body[..length].chunks(step) {
            connection.write_all(chunk)?;
            if let Some(rate) = slow {
                let (sent, rate) = (
                    u32::try_from(chunk.len()).unwrap_or(u32::MAX),
                    u32::try_from(rate).unwrap_or(u32::MAX).max(1),
                );
                #[expect(
                    clippy::disallowed_methods,
                    reason = "the fault's subject: a slow server, which sends its body at the rate the fault names"
                )]
                std::thread::sleep(Duration::from_secs(1) * sent / rate);
            }
        }
        Ok(match cut {
            None => Ending::Kept,
            Some(_) if fault.reset => {
                // A linger of nought: closing sends a reset, not a FIN.
                atomos_syscall::net::sockopt::set_socket_linger(
                    &*connection,
                    Some(Duration::ZERO),
                )?;
                Ending::Reset
            }
            Some(_) => Ending::Closed,
        })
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

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        206 => "Partial Content",
        301 => "Moved Permanently",
        404 => "Not Found",
        410 => "Gone",
        416 => "Range Not Satisfiable",
        429 => "Too Many Requests",
        503 => "Service Unavailable",
        _ => "Status",
    }
}

#[cfg(test)]
mod tests {
    use std::io::{ErrorKind, Read as _, Write as _};
    use std::net::{SocketAddr, TcpStream};
    use std::sync::PoisonError;

    use super::{Fault, Held, Hosted, Request, asked};

    fn asked_of(hosted: &Hosted, request: &str) -> String {
        String::from_utf8_lossy(&answered(hosted, request)).into_owned()
    }

    fn answered(hosted: &Hosted, request: &str) -> Vec<u8> {
        let mut connection = TcpStream::connect(
            hosted
                .url("")
                .trim_start_matches("http://")
                .trim_end_matches('/'),
        )
        .expect("the host is there");
        connection.write_all(request.as_bytes()).expect("asked");
        connection
            .shutdown(std::net::Shutdown::Write)
            .expect("nothing more to ask");
        let mut answer = Vec::new();
        connection.read_to_end(&mut answer).expect("answered");
        answer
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
        let part = asked_of(&hosted, "GET /a HTTP/1.1\r\nRange: bytes=2-4\r\n\r\n");
        assert!(
            part.contains("Content-Range: bytes 2-4/10\r\n") && part.ends_with("\r\n\r\n234"),
            "{part}"
        );
        let rest = asked_of(&hosted, "GET /a HTTP/1.1\r\nrange: bytes=7-\r\n\r\n");
        assert!(rest.ends_with("789"), "{rest}");
        hosted.give_ranges(false);
        let ignored = asked_of(&hosted, "GET /a HTTP/1.1\r\nRange: bytes=2-4\r\n\r\n");
        assert!(
            ignored.starts_with("HTTP/1.1 200") && ignored.ends_with("0123456789"),
            "{ignored}"
        );
        hosted.give_ranges(true);
        let missing = asked_of(&hosted, "GET /b HTTP/1.1\r\n\r\n");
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
        assert!(answered(&hosted, "GET /c HTTP/1.1\r\n\r\n").ends_with(&[b'a', b'b' ^ 0xff, b'c']));
        assert!(asked_of(&hosted, "GET /c HTTP/1.1\r\n\r\n").ends_with("abc"));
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
            assert!(asked_of(&hosted, "GET /d HTTP/1.1\r\n\r\n").starts_with("HTTP/1.1 503"));
        }
        assert!(asked_of(&hosted, "GET /d HTTP/1.1\r\n\r\n").ends_with("\r\n\r\nd"));
        // Cut short, every time.
        hosted.host(
            "/e",
            b"0123456789".to_vec(),
            Fault {
                cut_after: Some(4),
                ..Fault::default()
            },
        );
        let cut = asked_of(&hosted, "GET /e HTTP/1.1\r\n\r\n");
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
        assert!(asked_of(&hosted, "GET /f HTTP/1.1\r\n\r\n").ends_with(&"f".repeat(400)));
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
        let given = asked_of(&hosted, "GET /g HTTP/1.1\r\nRange: bytes=2-4\r\n\r\n");
        assert!(
            given.starts_with("HTTP/1.1 206") && given.ends_with("234"),
            "{given}"
        );
        let whole = asked_of(&hosted, "GET /g HTTP/1.1\r\nRange: bytes=2-4\r\n\r\n");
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
        assert!(asked_of(&hosted, "GET /h HTTP/1.1\r\n\r\n").ends_with("\r\n\r\nh"));
        assert!(asked_of(&hosted, "GET /h HTTP/1.1\r\n\r\n").starts_with("HTTP/1.1 404"));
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
        let moved = asked_of(&hosted, "GET /moved HTTP/1.1\r\n\r\n");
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
        let lying = asked_of(&hosted, "GET /lying HTTP/1.1\r\nRange: bytes=2-4\r\n\r\n");
        assert!(
            lying.contains("Content-Range: bytes 0-18446744073709551615/*\r\n")
                && lying.ends_with("234"),
            "{lying}"
        );
        let honest = asked_of(&hosted, "GET /lying HTTP/1.1\r\nRange: bytes=2-4\r\n\r\n");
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
        let busy = asked_of(&hosted, "GET /busy HTTP/1.1\r\n\r\n");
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
            let first = scope.spawn(|| asked_of(&hosted, "GET /burst HTTP/1.1\r\n\r\n"));
            while *hosted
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
            let second = asked_of(&hosted, "GET /burst HTTP/1.1\r\n\r\n");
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
        let mut connection = TcpStream::connect(
            hosted
                .url("")
                .trim_start_matches("http://")
                .trim_end_matches('/'),
        )
        .expect("the host is there");
        connection
            .write_all(b"GET /reset HTTP/1.1\r\n\r\n")
            .expect("asked");
        let mut answer = Vec::new();
        let ended = connection.read_to_end(&mut answer);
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
            (403, "HTTP/1.1 403 Status\r\n"),
        ] {
            hosted.host(
                "/refused",
                b"r".to_vec(),
                Fault {
                    status: Some(status),
                    ..Fault::default()
                },
            );
            let answer = asked_of(&hosted, "GET /refused HTTP/1.1\r\n\r\n");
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
        let mut connection = TcpStream::connect(hosted.port.address()).expect("the host is there");
        connection
            .write_all(format!("GET {path} HTTP/1.1\r\n\r\n").as_bytes())
            .expect("asked");
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut byte = [0u8; 1];
            connection.read_exact(&mut byte).expect("its head");
            head.push(byte[0]);
        }
        let mut body = vec![0u8; length];
        connection.read_exact(&mut body).expect("its body");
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
        let mut cut = TcpStream::connect(hosted.port.address()).expect("the host is there");
        cut.write_all(b"GET /cut HTTP/1.1\r\n\r\n").expect("asked");
        let mut answer = Vec::new();
        cut.read_to_end(&mut answer).expect("answered, then closed");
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
        let mut first = TcpStream::connect(hosted.port.address()).expect("the host is there");
        first
            .write_all(b"GET /held HTTP/1.1\r\n\r\n")
            .expect("asked");
        drop(first);
        let mut second = TcpStream::connect(hosted.port.address()).expect("the host is there");
        second
            .write_all(b"GET /held HTTP/1.1\r\n\r\n")
            .expect("asked");
        second
            .shutdown(std::net::Shutdown::Write)
            .expect("nothing more to ask");
        let mut answer = Vec::new();
        second.read_to_end(&mut answer).expect("answered");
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
        let mut carrying = crate::run::command("/bin/cat")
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
        assert!(
            crate::run::reaped(&mut carrying, crate::timeout::Timeout::Answer)
                .expect("cat ends")
                .success()
        );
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
        *hosted.held.lock().unwrap_or_else(PoisonError::into_inner) = held;
        let said = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| hosted.most_open()))
            .expect_err("no count");
        assert_eq!(
            said.downcast_ref::<String>().map(String::as_str),
            Some("the connections held open could not be counted: permission denied")
        );
    }

    #[test]
    fn a_connection_that_could_not_be_accepted_is_waited_out_and_never_served() {
        let serving = super::Serving {
            files: std::sync::Arc::default(),
            heard: std::sync::Arc::default(),
            gathering: std::sync::Arc::default(),
            address: std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
            most_open: std::sync::Arc::default(),
            held: std::sync::Arc::default(),
            ranges: std::sync::Arc::default(),
            stop: std::sync::Arc::default(),
        };
        let (accepted, kept) = (
            std::sync::atomic::AtomicUsize::new(0),
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
        );
        let mut paused = Vec::new();
        serving.accepting(
            [Err(std::io::Error::other("no file descriptor left"))],
            (&accepted, &kept),
            |waited| paused.push(waited),
        );
        assert_eq!(paused.len(), 1, "waited once");
        assert_eq!(accepted.into_inner(), 0);
        assert!(kept.lock().expect("held by nobody").is_empty());
    }

    #[test]
    fn a_host_whose_listener_the_kernel_does_not_find_counts_nothing_and_keeps_why() {
        // As on a kernel without TCP's diagnostics, which finds no socket at
        // all: here a port bound and never listening stands for the host's.
        let (_bound, at) = crate::listening::refusing();
        let serving = super::Serving {
            files: std::sync::Arc::default(),
            heard: std::sync::Arc::default(),
            gathering: std::sync::Arc::default(),
            address: SocketAddr::V4(at),
            most_open: std::sync::Arc::default(),
            held: std::sync::Arc::default(),
            ranges: std::sync::Arc::default(),
            stop: std::sync::Arc::default(),
        };
        let peer = SocketAddr::from(([127, 0, 0, 1], 4711));
        serving.count(Some(peer));
        serving.count(None);
        assert_eq!(
            serving.most_open.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "not raised by a look that failed"
        );
        let held = serving.held.lock().unwrap_or_else(PoisonError::into_inner);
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
