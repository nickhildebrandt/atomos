// SPDX-License-Identifier: GPL-3.0-or-later

//! The scan service as the window tests stand it up in place of
//! `atomos-scand`: `de.ts13.atomos.Scanner` over Varlink, on a socket of the
//! test's own, answering as a script says -- the scanners listed, each
//! one's capabilities, the keys confirmed, and each scan's replies -- in the
//! form the service sends them (`crates/atomos-scand/src/service.rs`). A
//! scan's page is two replies: the first, as its first byte comes, with
//! the page's number and the index of the pipe handed over beside it, which
//! the page is then written into to its end; the second, once it is whole,
//! with its format and its length. The last reply says how many pages came
//! and whether their format loses detail. A refusal is the service's error
//! with its parameters.
//!
//! The socket is bound in `atomos_testkit::shallow::directory`, not under
//! `CARGO_TARGET_TMPDIR`: the app connects to it by the path it is given
//! (CONTRIBUTING.md section 5d, rules 31 and 40). Each connection is served
//! on a thread of its own, as the app opens one a call and holds a scan's
<<<<<<< 0f483eae02
//! for the scan; every wait for the app is a wait on its socket (`poll(2)`)
//! or on the test's word, bounded by an answer's time.
//! Every call is kept, for a test to read what the app asked.
||||||| 9cf6fc58702b
//! for the scan; every wait for the app is bounded by an answer's time.
//! Every call is kept, for a test to read what the app asked.
=======
//! for the scan; every wait for the app is bounded by an answer's time.
//! Every call is kept, for a test to read what the app asked. Each change
//! of what the service was asked and does is told as it is made: to the
//! service's threads by a condition variable, and to the test's main
//! context, whose waits read it, by
//! `atomos_desktop_testkit::wait::announce`.
>>>>>>> caa90019f4

use std::collections::VecDeque;
use std::io::Write as _;
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;

use atomos_scanner_interface::reply::INTERFACE;
<<<<<<< 0f483eae02
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::time::Timespec;
||||||| 9cf6fc58702b
=======
>>>>>>> caa90019f4
use atomos_testkit::own_time::Within;
use atomos_testkit::timeout::Timeout;
use atomos_varlink::connection::{Connection, Descriptors, Filled};
use atomos_varlink::message::{Call, Message, Reply};
use gio::prelude::SocketExt as _;
use serde_json::{Map, Value, json};

use super::said;

/// The longest message the tests' service takes: the app's calls are far
/// shorter.
const LONGEST_CALL: usize = 1 << 16;

/// A colour JPEG of 120 by 170 pixels: a sky, a sun and a field
/// (`tests/fixtures/pages/make-fixtures.sh`).
pub(crate) const PHOTO_JPEG: &[u8] = include_bytes!("../fixtures/pages/photo.jpg");

/// The width of a page the tests' scanner hands over: A4 at 50 dpi.
pub(crate) const PAPER_WIDTH: u32 = 413;

/// Its height.
pub(crate) const PAPER_HEIGHT: u32 = 585;

/// The resolution the tests' scanner scans at where it is offered no other.
pub(crate) const PAPER_DPI: u32 = 50;

/// One reply of a scan, or what the service does in its place.
#[derive(Debug, Clone)]
pub(crate) enum Step {
    /// A page, handed over whole: its media type and its bytes.
    Page(&'static str, Vec<u8>),
    /// A page begun and held: a part of its bytes written, the rest never,
    /// until the app goes -- a scanner that takes its time.
    Held,
    /// The scan refused: an error reply, the last.
    Refused(Reply),
    /// The scan done: how many pages, and whether they lost detail.
    Finished(bool),
}

/// What the tests' service answers.
#[derive(Debug, Clone, Default)]
pub(crate) struct Script {
    /// `ListScanners`' answer.
    pub(crate) listing: Reply,
    /// Each scanner's `GetCapabilities` answers by its id: the first each
    /// time, until it is the last, which answers from then on. A scanner
    /// not named is answered `NoSuchScanner`.
    pub(crate) capabilities: Vec<(String, VecDeque<Reply>)>,
    /// `ConfirmKey`'s answers, in turn; none left confirms.
    pub(crate) confirmations: VecDeque<Reply>,
    /// Each scan's steps, in turn; none left scans one page.
    pub(crate) scans: VecDeque<Vec<Step>>,
    /// The scanners whose `GetCapabilities` answers wait until the test
    /// lets them go.
    pub(crate) withheld: Vec<String>,
}

impl Script {
    /// One scanner, `office`, that scans from its glass and its feeder,
    /// one side or both, every page lossless.
    pub(crate) fn one_scanner() -> Self {
        let mut script = Self {
            listing: listing(&[("office", "Office Scanner")]),
            ..Self::default()
        };
        script.answer_capabilities(
            "office",
            capabilities(&[
                source("platen", false, true, &[PAPER_DPI]),
                source("feeder", false, true, &[PAPER_DPI]),
                source("feeder", true, true, &[PAPER_DPI]),
            ]),
        );
        script
    }

    /// No scanner at all.
    pub(crate) fn no_scanner() -> Self {
        Self {
            listing: listing(&[]),
            ..Self::default()
        }
    }

    /// `reply` as every answer of `GetCapabilities` for the scanner `id`.
    pub(crate) fn answer_capabilities(&mut self, id: &str, reply: Reply) {
        self.capabilities.retain(|(known, _)| known != id);
        self.capabilities
            .push((id.to_owned(), VecDeque::from([reply])));
    }
}

/// What the service was asked and does now, shared with its threads.
#[derive(Debug, Default)]
struct Served {
    /// What it answers.
    script: Script,
    /// Every call, in order.
    calls: Vec<Call>,
    /// Whether a page is held now.
    holding: bool,
    /// How many scans' connections the app ended.
    scans_ended: usize,
    /// Whether the withheld answers are let go.
    let_go: bool,
    /// How many `GetCapabilities` answers were sent.
    capabilities_answered: usize,
}

<<<<<<< 0f483eae02
/// What the service was asked and does now, and the word that the test
/// changed it, shared with its threads.
#[derive(Debug, Default)]
struct Shared {
    /// What it was asked and does now.
    served: Mutex<Served>,
    /// Told as the test changes the script or lets the withheld answers go.
    changed: Condvar,
||||||| 9cf6fc58702b
=======
/// What the service was asked and does now, and the condition its threads
/// wait on for it to change.
#[derive(Debug)]
struct Shared {
    /// What it was asked and does now.
    served: Mutex<Served>,
    /// Notified at each change of it ([`changed`]).
    changes: Condvar,
>>>>>>> caa90019f4
}

/// The tests' scan service, served while it is held.
#[derive(Debug)]
pub(crate) struct ScanService {
    /// The service's socket.
    socket: PathBuf,
    /// What it answers and was asked.
    served: Arc<Shared>,
    /// Whether it is to stop taking connections.
    stopping: Arc<AtomicBool>,
    /// The thread that takes them; none once it stopped.
    accepting: Option<JoinHandle<()>>,
    /// The directory of the socket, where it is the service's own:
    /// removed once the service is.
    directory: Option<tempfile::TempDir>,
}

impl ScanService {
    /// A service answering as `script` says, on a socket of its own.
    pub(crate) fn serving(script: Script) -> Self {
        // The app connects to the socket by its path (section 5d, rule 31).
        let directory = atomos_testkit::shallow::directory("scanner")
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        let mut service = Self::serving_at(&directory.path().join("scanner"), script);
        service.directory = Some(directory);
        service
    }

    /// A service answering as `script` says, on a socket at `socket`.
    pub(crate) fn serving_at(socket: &Path, script: Script) -> Self {
        let listener =
            UnixListener::bind(socket).unwrap_or_else(|error| panic!("{}", said(&error)));
        let served = Arc::new(Shared {
            served: Mutex::new(Served {
                script,
                ..Served::default()
            }),
<<<<<<< 0f483eae02
            changed: Condvar::new(),
||||||| 9cf6fc58702b
        let served = Arc::new(Mutex::new(Served {
            script,
            ..Served::default()
        }));
=======
            changes: Condvar::new(),
>>>>>>> caa90019f4
        });
        let stopping = Arc::new(AtomicBool::new(false));
        let accepting = std::thread::spawn({
            let served = served.clone();
            let stopping = stopping.clone();
            move || accepted(&listener, &served, &stopping)
        });
        Self {
            socket: socket.to_owned(),
            served,
            stopping,
            accepting: Some(accepting),
            directory: None,
        }
    }

    /// Where the app reaches it.
    pub(crate) fn socket(&self) -> &Path {
        &self.socket
    }

    /// The service's state, the lock taken back where a panicking thread
    /// poisoned it.
    fn state(&self) -> MutexGuard<'_, Served> {
        locked(&self.served)
    }

    /// Changes what it answers from now on, and tells the threads that
    /// withhold answers.
    pub(crate) fn script(&self, change: impl FnOnce(&mut Script)) {
<<<<<<< 0f483eae02
        change(&mut self.state().script);
        self.served.changed.notify_all();
||||||| 9cf6fc58702b
        change(&mut self.state().script);
=======
        changed(&self.served, |state| change(&mut state.script));
>>>>>>> caa90019f4
    }

    /// The parameters of every call of `member`, in order.
    pub(crate) fn calls(&self, member: &str) -> Vec<Map<String, Value>> {
        let method = format!("{INTERFACE}.{member}");
        self.state()
            .calls
            .iter()
            .filter(|call| call.method == method)
            .map(|call| call.parameters.clone())
            .collect()
    }

    /// Lets the withheld `GetCapabilities` answers go, and tells the
    /// threads that withhold them.
    pub(crate) fn let_go(&self) {
<<<<<<< 0f483eae02
        self.state().let_go = true;
        self.served.changed.notify_all();
||||||| 9cf6fc58702b
        self.state().let_go = true;
=======
        changed(&self.served, |state| state.let_go = true);
>>>>>>> caa90019f4
    }

    /// How many `GetCapabilities` answers were sent.
    pub(crate) fn capabilities_answered(&self) -> usize {
        self.state().capabilities_answered
    }

    /// Whether a page is held now.
    pub(crate) fn holding(&self) -> bool {
        self.state().holding
    }

    /// How many scans' connections the app ended.
    pub(crate) fn scans_ended(&self) -> usize {
        self.state().scans_ended
    }

    /// Stops taking connections, its socket gone: a service that went
    /// away.
    pub(crate) fn close(&mut self) {
        // Ordering: Release -- pairs with the Acquire load in `accepted`; the flag publishes no
        // data -- on seeing it the accepting thread only returns, and is joined below.
        self.stopping.store(true, Ordering::Release);
        // A connection of its own wakes the thread that waits for one.
        let _ = UnixStream::connect(&self.socket);
        if let Some(accepting) = self.accepting.take() {
            let _ = accepting.join();
        }
        let _ = std::fs::remove_file(&self.socket);
    }
}

impl Drop for ScanService {
    fn drop(&mut self) {
        self.close();
        drop(self.directory.take());
    }
}

/// Takes connections on `listener` until `stopping`, each served on a
/// thread of its own.
fn accepted(listener: &UnixListener, served: &Arc<Shared>, stopping: &AtomicBool) {
    for stream in listener.incoming() {
        // Ordering: Acquire -- pairs with the Release store in `ScanService::close`; the flag
        // publishes no data -- on seeing it this thread only returns.
        if stopping.load(Ordering::Acquire) {
            return;
        }
        let Ok(stream) = stream else {
            continue;
        };
        let served = served.clone();
        std::thread::spawn(move || answered(stream, &served));
    }
}

/// The state of `shared`, the lock taken back where a panicking thread
/// poisoned it.
<<<<<<< 0f483eae02
fn locked(shared: &Shared) -> MutexGuard<'_, Served> {
    shared.served.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Whether `connection`'s socket is ready for `events` within an answer's
/// time, bounded on the process's own time as a wait off a window test's
/// main loop is (`own_time::Within`; no deadline on the clock, §5d rule
/// 44): `poll(2)` on it, given the bound and asked again -- where the
/// clock ran it out or a signal ended it -- until the own time reaches it.
fn socket_ready(connection: &Connection, events: PollFlags) -> bool {
    let within = Within::new(Timeout::Answer.duration());
    let bound = Timespec::from(within.bound());
    loop {
        let mut waited = [PollFd::new(connection, events)];
        let again = match poll(&mut waited, Some(&bound)) {
            Ok(0) => true,
            Ok(_) => return true,
            Err(errno) => std::io::Error::from(errno).kind() == std::io::ErrorKind::Interrupted,
        };
        if !again || within.passed() {
            return false;
        }
    }
||||||| 9cf6fc58702b
fn locked(served: &Mutex<Served>) -> MutexGuard<'_, Served> {
    served.lock().unwrap_or_else(PoisonError::into_inner)
=======
fn locked(served: &Shared) -> MutexGuard<'_, Served> {
    served.served.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Changes the state of `served` as `change` says, and tells of it: the
/// service's threads that wait on its condition, and the test's main
/// context, whose waits read it and which nothing else wakes for a change
/// made on a thread of the service's (`atomos_desktop_testkit::wait`).
fn changed(served: &Shared, change: impl FnOnce(&mut Served)) {
    change(&mut locked(served));
    served.changes.notify_all();
    atomos_desktop_testkit::wait::announce();
>>>>>>> caa90019f4
}

/// Answers the calls of one connection until the app ends it.
fn answered(stream: UnixStream, served: &Shared) {
    let mut connection = Connection::new(stream, LONGEST_CALL, Descriptors::Refused);
    let mut scanned = false;
    while let Some(call) = next_call(&mut connection) {
        changed(served, |state| state.calls.push(call.clone()));
        let member = call
            .method
            .strip_prefix(INTERFACE)
            .and_then(|rest| rest.strip_prefix('.'))
            .unwrap_or_default();
        let id = call
            .parameters
            .get("scanner")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let reply = match member {
            "ListScanners" => locked(served).script.listing.clone(),
            "GetCapabilities" => {
                withheld_until_let_go(served, &id);
                capabilities_answer(&mut locked(served).script, &id)
            }
            "ConfirmKey" => locked(served)
                .script
                .confirmations
                .pop_front()
                .unwrap_or_default(),
            "Scan" => {
                scanned = true;
                let steps = locked(served).script.scans.pop_front();
                if scan_answered(&mut connection, served, steps) {
                    continue;
                }
                break;
            }
            _ => Reply::failed("org.varlink.service.MethodNotFound", Map::new()),
        };
        if !sent(&mut connection, &reply, Vec::new()) {
            break;
        }
        if member == "GetCapabilities" {
            changed(served, |state| state.capabilities_answered += 1);
        }
    }
    if scanned {
        changed(served, |state| state.scans_ended += 1);
    }
}

/// Waits, where the scanner `id`'s answers are withheld, until the test
<<<<<<< 0f483eae02
/// lets them go -- told by it -- or an answer's time passed.
fn withheld_until_let_go(shared: &Shared, id: &str) {
    let _ = atomos_testkit::waited::notified(
        &shared.changed,
        locked(shared),
        Timeout::Answer,
        |state| !state.let_go && state.script.withheld.iter().any(|withheld| withheld == id),
    )
    .unwrap_or_else(PoisonError::into_inner);
||||||| 9cf6fc58702b
/// lets them go or an answer's time passed.
fn withheld_until_let_go(served: &Mutex<Served>, id: &str) {
    let within = atomos_testkit::own_time::Within::new(Timeout::Answer.duration());
    while !within.passed() {
        let state = locked(served);
        if state.let_go || !state.script.withheld.iter().any(|withheld| withheld == id) {
            return;
        }
        drop(state);
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the withheld page let go, the served state looked at every 2 ms; the event it should wait on instead: a condition variable signalled as the state changes, waited on within the bound"
        )]
        std::thread::sleep(Duration::from_millis(2));
    }
=======
/// lets them go or an answer's time passed: on the state's condition,
/// which each change of it notifies ([`changed`]).
fn withheld_until_let_go(served: &Shared, id: &str) {
    let (_state, _timed_out) = served
        .changes
        .wait_timeout_while(locked(served), Timeout::Answer.duration(), |state| {
            !state.let_go && state.script.withheld.iter().any(|withheld| withheld == id)
        })
        .unwrap_or_else(PoisonError::into_inner);
>>>>>>> caa90019f4
}

/// The answer to `GetCapabilities` of the scanner `id`.
fn capabilities_answer(script: &mut Script, id: &str) -> Reply {
    let Some((_, answers)) = script
        .capabilities
        .iter_mut()
        .find(|(known, _)| known == id)
    else {
        return refusal("NoSuchScanner", json!({ "scanner": id }));
    };
    if answers.len() > 1 {
        answers.pop_front().unwrap_or_default()
    } else {
        answers.front().cloned().unwrap_or_default()
    }
}

/// Answers a scan with `steps`, or with one page where none are given;
/// whether the connection is still there.
fn scan_answered(connection: &mut Connection, served: &Shared, steps: Option<Vec<Step>>) -> bool {
    let steps = steps.unwrap_or_else(|| {
        vec![
            Step::Page("image/png", paper(Shade::Blue)),
            Step::Finished(false),
        ]
    });
    for (page, step) in (1_u64..).zip(steps) {
        let going = match step {
            Step::Page(format, bytes) => page_handed(connection, page, format, &bytes),
            Step::Held => {
                held(connection, served, page);
                false
            }
            Step::Refused(reply) => sent(connection, &reply, Vec::new()),
            Step::Finished(lossy) => sent(
                connection,
                &Reply::new(object(json!({ "pages": page - 1, "lossy": lossy }))),
                Vec::new(),
            ),
        };
        if !going {
            return false;
        }
    }
    true
}

/// Hands the page `page` over: its pipe, its bytes written to their end,
/// and the reply that says it is whole; whether the app took it.
fn page_handed(connection: &mut Connection, page: u64, format: &str, bytes: &[u8]) -> bool {
    let (reader, mut writer) = std::io::pipe().unwrap_or_else(|error| panic!("{}", said(&error)));
    let begun = continuing(object(json!({ "page": page, "descriptor": 0 })));
    if !sent(connection, &begun, vec![OwnedFd::from(reader)]) {
        return false;
    }
    if writer.write_all(bytes).is_err() {
        return false;
    }
    drop(writer);
    let whole = continuing(object(
        json!({ "page": page, "format": format, "bytes": bytes.len() }),
    ));
    sent(connection, &whole, Vec::new())
}

/// Begins the page `page` and holds it, part of it written, until the app
<<<<<<< 0f483eae02
/// ends the connection -- as it does to stop the scan -- or is silent for
/// an answer's time; the pipe is closed then, as the service closes it.
||||||| 9cf6fc58702b
/// ends the connection -- as it does to stop the scan -- or an answer's
/// time has passed; the pipe is closed then, as the service closes it.
fn held(connection: &mut Connection, served: &Mutex<Served>, page: u64) {
=======
/// ends the connection -- as it does to stop the scan -- or an answer's
/// time has passed; the pipe is closed then, as the service closes it.
>>>>>>> caa90019f4
fn held(connection: &mut Connection, served: &Shared, page: u64) {
    let (reader, mut writer) = std::io::pipe().unwrap_or_else(|error| panic!("{}", said(&error)));
    let begun = continuing(object(json!({ "page": page, "descriptor": 0 })));
    if !sent(connection, &begun, vec![OwnedFd::from(reader)]) {
        return;
    }
    let part = paper(Shade::Green);
    let _ = writer.write_all(&part[..part.len() / 2]);
<<<<<<< 0f483eae02
    locked(served).holding = true;
    loop {
||||||| 9cf6fc58702b
    locked(served).holding = true;
    let within = atomos_testkit::own_time::Within::new(Timeout::Answer.duration());
    while !within.passed() {
=======
    changed(served, |state| state.holding = true);
    let within = Within::new(Timeout::Answer.duration());
    while !within.passed() {
>>>>>>> caa90019f4
        match connection.fill() {
<<<<<<< 0f483eae02
            Ok(Filled::Waiting) if socket_ready(connection, PollFlags::IN) => {}
||||||| 9cf6fc58702b
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/pauses.tsv): the client's next bytes, the connection filled every 2 ms; the event it should wait on instead: the connection's socket readable, polled with the remaining bound"
            )]
            Ok(Filled::Waiting) => std::thread::sleep(Duration::from_millis(2)),
=======
            Ok(Filled::Waiting) => {
                if !socket_ready(connection, glib::IOCondition::IN, &within) {
                    break;
                }
            }
>>>>>>> caa90019f4
            Ok(Filled::Read) => {}
            Ok(Filled::Waiting | Filled::Ended) | Err(_) => break,
        }
    }
    drop(writer);
    changed(served, |state| state.holding = false);
}

/// Waits until `connection`'s socket is ready for `condition` -- bytes to
/// read (`IN`), or room to write (`OUT`) -- or has ended, `within`'s
/// bound at most: poll(2) on a descriptor of the socket's own
/// (`g_socket_condition_timed_wait`, which waits again where a signal
/// interrupts it), reading and writing nothing. Whether it is ready; not
/// where the bound passed first or the socket failed.
fn socket_ready(connection: &Connection, condition: glib::IOCondition, within: &Within) -> bool {
    if within.passed() {
        return false;
    }
    let microseconds = i64::try_from(within.bound().as_micros()).unwrap_or(i64::MAX);
    let Ok(descriptor) = connection.as_fd().try_clone_to_owned() else {
        return false;
    };
    let Ok(socket) = gio::Socket::from_fd(descriptor) else {
        return false;
    };
    socket
        .condition_timed_wait(condition, microseconds, gio::Cancellable::NONE)
        .is_ok()
}

/// The next call on `connection`; none once the app ended it, sent
/// something else, or was silent for an answer's time.
fn next_call(connection: &mut Connection) -> Option<Call> {
<<<<<<< 0f483eae02
||||||| 9cf6fc58702b
    let within = atomos_testkit::own_time::Within::new(Timeout::Answer.duration());
=======
    let within = Within::new(Timeout::Answer.duration());
>>>>>>> caa90019f4
    loop {
        match connection.received() {
            Ok(Some(received)) => {
                return match received.message {
                    Message::Call(call) => Some(call),
                    Message::Reply(_) => None,
                };
            }
            Ok(None) => {}
            Err(_) => return None,
        }
        match connection.fill() {
            Ok(Filled::Read) => {}
<<<<<<< 0f483eae02
            Ok(Filled::Waiting) if socket_ready(connection, PollFlags::IN) => {}
||||||| 9cf6fc58702b
            Ok(Filled::Waiting) if !within.passed() => {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "debt (ci/pauses.tsv): the client's next call, the connection filled every 2 ms; the event it should wait on instead: the connection's socket readable, polled with the remaining bound"
                )]
                std::thread::sleep(Duration::from_millis(2));
            }
=======
            Ok(Filled::Waiting) if socket_ready(connection, glib::IOCondition::IN, &within) => {}
>>>>>>> caa90019f4
            Ok(Filled::Waiting | Filled::Ended) | Err(_) => return None,
        }
    }
}

/// Sends `reply` with `descriptors` to its end, waiting for room on the
/// socket while the app takes none; whether the app took it within an
/// answer's time.
fn sent(connection: &mut Connection, reply: &Reply, descriptors: Vec<OwnedFd>) -> bool {
    connection.send(&reply.json(), descriptors);
<<<<<<< 0f483eae02
||||||| 9cf6fc58702b
    let within = atomos_testkit::own_time::Within::new(Timeout::Answer.duration());
=======
    let within = Within::new(Timeout::Answer.duration());
>>>>>>> caa90019f4
    loop {
        match connection.flush() {
            Ok(true) => return true,
<<<<<<< 0f483eae02
            Ok(false) if socket_ready(connection, PollFlags::OUT) => {}
||||||| 9cf6fc58702b
            Ok(false) if !within.passed() => {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "debt (ci/pauses.tsv): the reply sent whole, the connection flushed every 2 ms; the event it should wait on instead: the connection's socket writable, polled with the remaining bound"
                )]
                std::thread::sleep(Duration::from_millis(2));
            }
=======
            Ok(false) if socket_ready(connection, glib::IOCondition::OUT, &within) => {}
>>>>>>> caa90019f4
            Ok(false) | Err(_) => return false,
        }
    }
}

/// `value`'s fields.
fn object(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(fields) => fields,
        _ => Map::new(),
    }
}

/// A reply of `fields` with another to follow it.
fn continuing(fields: Map<String, Value>) -> Reply {
    let mut reply = Reply::new(fields);
    reply.continues = true;
    reply
}

/// The service's error `member` with `parameters`.
pub(crate) fn refusal(member: &str, parameters: Value) -> Reply {
    Reply::failed(&format!("{INTERFACE}.{member}"), object(parameters))
}

/// The forms of a scanner's key a refusal names, `KeyUnconfirmed`'s.
pub(crate) fn key_shown(scanner: &str) -> Value {
    json!({
        "scanner": scanner,
        "fingerprint": "SHA256:q1w2e3r4t5y6u7i8o9p0a1s2d3f4g5h6j7k8l9z0x1c",
        "keySha256": "AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89",
        "certificateSha256": "01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF",
    })
}

/// `ListScanners`' answer of `scanners`, each an id and a name, every one
/// secure and confirmed.
pub(crate) fn listing(scanners: &[(&str, &str)]) -> Reply {
    let scanners: Vec<Value> = scanners
        .iter()
        .map(|(id, name)| {
            json!({
                "id": id,
                "name": name,
                "address": format!("https://{id}.local/eSCL"),
                "secure": true,
                "keyConfirmed": true,
            })
        })
        .collect();
    Reply::new(object(json!({ "scanners": scanners })))
}

/// A source of `input` -- `platen` or `feeder` -- turning the sheet where
/// `duplex`, handing pages over without loss where `lossless`, at
/// `resolutions`, grey or colour, as large as Legal paper.
pub(crate) fn source(input: &str, duplex: bool, lossless: bool, resolutions: &[u32]) -> Value {
    let formats = if lossless {
        vec!["image/png", "image/jpeg"]
    } else {
        vec!["image/jpeg"]
    };
    json!({
        "input": input,
        "duplex": duplex,
        "modes": ["greyscale8", "rgb24"],
        "resolutions": resolutions,
        "minWidth": 16,
        "maxWidth": 2550,
        "minHeight": 16,
        "maxHeight": 4200,
        "formats": formats,
        "lossless": lossless,
    })
}

/// `GetCapabilities`' answer of `sources`.
pub(crate) fn capabilities(sources: &[Value]) -> Reply {
    Reply::new(object(json!({
        "makeAndModel": "Example ScanJet 9000",
        "sources": sources,
    })))
}

/// The colour of a page's heading band, which tells the pages apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Shade {
    /// Blue.
    Blue,
    /// Green.
    Green,
    /// Red.
    Red,
}

/// A page of a letter as the scanner hands it over, a PNG of
/// [`PAPER_WIDTH`] by [`PAPER_HEIGHT`]: white paper, a heading band of
/// `shade` across its top, a dark square at its top left corner -- which
/// shows which way it is turned -- and lines of grey text below.
pub(crate) fn paper(shade: Shade) -> Vec<u8> {
    let band = match shade {
        Shade::Blue => [40, 90, 200],
        Shade::Green => [40, 160, 80],
        Shade::Red => [200, 50, 40],
    };
    let mut samples = Vec::new();
    for y in 0..PAPER_HEIGHT {
        for x in 0..PAPER_WIDTH {
            let pixel = if (24..64).contains(&x) && (24..64).contains(&y) {
                [20, 20, 20]
            } else if (80..PAPER_WIDTH - 24).contains(&x) && (28..60).contains(&y) {
                band
            } else if (40..PAPER_WIDTH - 40 - (y / 17 % 4) * 30).contains(&x)
                && (100..PAPER_HEIGHT - 60).contains(&y)
                && y % 17 < 7
            {
                [110, 110, 110]
            } else {
                [255, 255, 255]
            };
            samples.extend_from_slice(&pixel);
        }
    }
    png_of(PAPER_WIDTH, PAPER_HEIGHT, &samples)
}

/// `samples` as an eight-bit RGB PNG of `width` by `height`.
pub(crate) fn png_of(width: u32, height: u32, samples: &[u8]) -> Vec<u8> {
    png_coloured(width, height, png::ColorType::Rgb, samples)
}

/// `samples` as an eight-bit grey PNG of `width` by `height`.
pub(crate) fn grey_png(width: u32, height: u32, samples: &[u8]) -> Vec<u8> {
    png_coloured(width, height, png::ColorType::Grayscale, samples)
}

/// `samples` as an eight-bit PNG of `colour`, `width` by `height`.
fn png_coloured(width: u32, height: u32, colour: png::ColorType, samples: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut encoder = png::Encoder::new(&mut bytes, width, height);
    encoder.set_color(colour);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder
        .write_header()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    writer
        .write_image_data(samples)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    writer
        .finish()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    bytes
}

/// A PNG whose header is whole and whose pixels are cut short: taken in by
/// its header, refused as it is decoded.
pub(crate) fn damaged_png() -> Vec<u8> {
    let whole = paper(Shade::Red);
    let mut damaged = whole[..whole.len() / 2].to_vec();
    // The end chunk, so that the file is read to the cut pixels.
    damaged.extend_from_slice(&[0, 0, 0, 0, b'I', b'E', b'N', b'D', 0xae, 0x42, 0x60, 0x82]);
    damaged
}
