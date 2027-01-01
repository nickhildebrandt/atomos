// SPDX-License-Identifier: Apache-2.0

//! systemd's user database as a test stands it up -- the tests' one
//! helper, which no program is built with (the feature `multiplexer`, as
//! `atomos-config`'s `recommended`): a multiplexer
//! (`io.systemd.Multiplexer`) on a socket of the test's, answering
//! `io.systemd.UserDatabase`'s `GetUserRecord` and `GetGroupRecord` from
//! the records the test gives it, as `systemd-userdbd` answers them
//! (`docs/USER_GROUP_API.md`, systemd 257): a record by its ID, its name
//! or both, every record to a call that asks for more,
//! `NoRecordFound` where none matches, `ConflictingRecordFound` where the
//! ID and the name are two records', `BadService` to a call that does not
//! name the service.
//!
//! The records are given as JSON values, so that a test hands over what
//! the database would never answer too -- a record that does not read, a
//! reply other than a record -- and what it answers is held to systemd's
//! own words, not to the reader's under test.

use std::convert::Infallible;
use std::io::{ErrorKind, Read as _, Write as _};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Duration;

use atomos_event_loop::{EventLoop, Generic, Interest, Ping, PostAction, make_ping};
use atomos_json::{Map, Value};
use atomos_varlink::message::{self, Call, Message, Reply};

/// A user's record of `name` and `uid` and nothing else, as systemd writes
/// one: a test adds what else it needs by its field's name.
#[must_use]
pub fn user(name: &str, uid: u32) -> Value {
    atomos_json::json!({"userName": name, "uid": uid})
}

/// A group's record of `name` and `gid` and nothing else.
#[must_use]
pub fn group(name: &str, gid: u32) -> Value {
    atomos_json::json!({"groupName": name, "gid": gid})
}

/// What the multiplexer answers.
#[derive(Debug, Clone, Default)]
pub struct Records {
    /// The users' records.
    pub users: Vec<Value>,
    /// The groups' records.
    pub groups: Vec<Value>,
    /// Where set, the error every call is answered with instead:
    /// `io.systemd.UserDatabase.ServiceNotAvailable`.
    pub failing: Option<String>,
    /// Where set, the reply every call is answered with instead, as it
    /// stands: a reply's parameters without a record, a reply that
    /// continues to a call that asked for one.
    pub replying: Option<Reply>,
}

/// A multiplexer serving [`Records`] at a socket, until it is dropped.
#[derive(Debug)]
pub struct Multiplexer {
    socket: PathBuf,
    records: Arc<Mutex<Records>>,
    calls: Arc<AtomicUsize>,
    stopping: Arc<AtomicBool>,
    waited: Arc<Waited>,
    held: Arc<Held>,
    /// What wakes the serving thread's wait to stop.
    stop: Ping,
    /// Sent nothing ever: it ends once the serving thread has.
    stopped: Receiver<Infallible>,
}

/// What the serving thread shares with the multiplexer.
struct Shared {
    records: Arc<Mutex<Records>>,
    calls: Arc<AtomicUsize>,
    stopping: Arc<AtomicBool>,
    waited: Arc<Waited>,
    held: Arc<Held>,
}

/// Whether calls are held unanswered -- taken, and answered only once they
/// are released -- and how many are held now, with the word to whoever
/// waits for one: a multiplexer that hangs, as one does whose service's
/// start stalls behind its socket.
#[derive(Debug, Default)]
struct Held {
    /// Whether calls are held, and how many are.
    state: Mutex<(bool, usize)>,
    told: Condvar,
}

/// A test's hold on the multiplexer's answers, which a thread other than
/// the test's own may wait on ([`Holding::taken`]).
#[derive(Debug, Clone)]
pub struct Holding(Arc<Held>);

impl Holding {
    /// Whether a call is held by the end of `within`: the event a test of a
    /// client that waits for a database that hangs waits for.
    #[must_use]
    pub fn taken(&self, within: Duration) -> bool {
        let state = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        let (state, _) = self
            .0
            .told
            .wait_timeout_while(state, within, |(_, held)| *held == 0)
            .unwrap_or_else(PoisonError::into_inner);
        state.1 > 0
    }
}

/// How often the multiplexer waited for a client -- to ask, or to read
/// what it was answered -- and the word to whoever waits for that.
#[derive(Debug, Default)]
struct Waited {
    times: Mutex<usize>,
    told: Condvar,
}

impl Multiplexer {
    /// A multiplexer bound at `socket` -- its directory made -- answering
    /// from `records`.
    ///
    /// # Errors
    ///
    /// Where the socket's directory cannot be made, or the socket bound, or
    /// the serving thread's event loop cannot be made: a test's own fault,
    /// or the kernel's, which it says.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381): the stand-in for \
                  systemd-userdbd, built with the feature `multiplexer` alone, which only tests \
                  turn on"
    )]
    pub fn serving(socket: &Path, records: Records) -> Result<Self, std::io::Error> {
        if let Some(directory) = socket.parent() {
            std::fs::create_dir_all(directory)?;
        }
        let listener = UnixListener::bind(socket)?;
        // Not waiting in `accept`, nor in a connection's read or write,
        // but on its event loop, where the multiplexer's drop wakes it to
        // stop: a test whose directory -- and socket with it -- went first,
        // or whose client holds its connection, could not wake it else.
        listener.set_nonblocking(true)?;
        let shared = Shared {
            records: Arc::new(Mutex::new(records)),
            calls: Arc::new(AtomicUsize::new(0)),
            stopping: Arc::new(AtomicBool::new(false)),
            waited: Arc::new(Waited::default()),
            held: Arc::new(Held::default()),
        };
        let (records, calls, stopping, waited, held) = (
            Arc::clone(&shared.records),
            Arc::clone(&shared.calls),
            Arc::clone(&shared.stopping),
            Arc::clone(&shared.waited),
            Arc::clone(&shared.held),
        );
        let (ends, stopped) = std::sync::mpsc::channel();
        // The loop is the thread's own, made on it; what stops it is handed
        // back.
        let (handing, handed) = std::sync::mpsc::sync_channel(1);
        drop(std::thread::spawn(move || {
            let mut waits = match Waits::new() {
                Ok((waits, stop)) => {
                    drop(handing.send(Ok(stop)));
                    waits
                }
                Err(unmade) => {
                    drop(handing.send(Err(unmade)));
                    return;
                }
            };
            while !shared.stopping.load(Ordering::SeqCst) {
                if let Ok((stream, _)) = listener.accept() {
                    serve(&stream, &shared, &mut waits);
                } else if !waits.awaited(&listener, Interest::READ) {
                    break;
                }
            }
            drop(listener);
            drop(ends);
        }));
        let stop = handed
            .recv()
            .map_err(|_| std::io::Error::other("the serving thread ended as it started"))?
            .map_err(std::io::Error::other)?;
        Ok(Self {
            socket: socket.to_path_buf(),
            records,
            calls,
            stopping,
            waited,
            held,
            stop,
            stopped,
        })
    }

    /// From now on, each call is taken and held unanswered until
    /// [`Multiplexer::release`]: a database that hangs. A call still held
    /// when the multiplexer is dropped ends unanswered. Its holding, which
    /// says when a call is held.
    #[must_use]
    pub fn hold(&self) -> Holding {
        self.held
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .0 = true;
        Holding(Arc::clone(&self.held))
    }

    /// Answers the calls held, and every call from now on.
    pub fn release(&self) {
        self.held
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .0 = false;
        self.held.told.notify_all();
    }

    /// Its socket.
    #[must_use]
    pub fn socket(&self) -> &Path {
        &self.socket
    }

    /// The records it answers from from now on.
    pub fn answer(&self, records: Records) {
        *self.records.lock().unwrap_or_else(PoisonError::into_inner) = records;
    }

    /// How many calls it has answered.
    #[must_use]
    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    /// Whether it has waited for a client -- to ask, or to read what it was
    /// answered -- by the end of `within`: the event a test of a client
    /// that keeps it waiting waits for.
    #[must_use]
    pub fn waited_for_a_client(&self, within: Duration) -> bool {
        let times = self
            .waited
            .times
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let (times, _) = self
            .waited
            .told
            .wait_timeout_while(times, within, |times| *times == 0)
            .unwrap_or_else(PoisonError::into_inner);
        *times > 0
    }
}

impl Drop for Multiplexer {
    fn drop(&mut self) {
        // Its socket taken away first: a stopped multiplexer is one nobody
        // reaches, as a stopped `systemd-userdbd` is -- even while a process
        // another test forks holds the listening socket a moment before its
        // `exec` closes it. Gone already where the test's directory went
        // first.
        drop(std::fs::remove_file(&self.socket));
        self.stopping.store(true, Ordering::SeqCst);
        // Woken where it waits: on its loop, or for a call's release -- told
        // once the holding's lock was taken, so that a thread that has not
        // begun to wait yet sees the stop first.
        self.stop.ping();
        drop(
            self.held
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );
        self.held.told.notify_all();
        // Nothing is ever sent: what ends the wait is the serving thread's
        // end, which drops the sender.
        let Err(_) = self.stopped.recv();
    }
}

/// The serving thread's waits, on the one event loop (decision 0149):
/// the descriptor it waits for at the time beside the multiplexer's stop,
/// a [`Ping`] its drop sends.
struct Waits {
    events: EventLoop<Woken>,
}

/// What a dispatch of the [`Waits`]' loop found.
#[derive(Debug, Default)]
struct Woken {
    /// The descriptor waited for is ready.
    ready: bool,
    /// The multiplexer is to stop.
    stopped: bool,
}

impl Waits {
    /// The loop, with the stop in it, and the ping that sends the stop.
    fn new() -> Result<(Self, Ping), atomos_event_loop::Error> {
        let events = EventLoop::new()?;
        let (stop, stopped) = make_ping()?;
        events
            .handle()
            .insert_source(stopped, |(), woken: &mut Woken| woken.stopped = true)?;
        Ok((Self { events }, stop))
    }

    /// Waits until `descriptor` is ready for `interest`, or the
    /// multiplexer is to stop: whether it goes on -- not where it is to
    /// stop, nor where the kernel refused the wait, which a next wait would
    /// be refused as well.
    fn awaited(&mut self, descriptor: &impl AsFd, interest: Interest) -> bool {
        let Ok(file) = descriptor.as_fd().try_clone_to_owned() else {
            return false;
        };
        let handle = self.events.handle();
        let waited = Generic::<OwnedFd, Infallible>::with_interest(file, interest);
        let Ok(token) = handle.insert_source(waited, |_, woken: &mut Woken| {
            woken.ready = true;
            Ok(PostAction::Continue)
        }) else {
            return false;
        };
        let mut woken = Woken::default();
        while !woken.ready && !woken.stopped {
            if self.events.dispatch(None, &mut woken).is_err() {
                return false;
            }
        }
        handle.remove(token).is_ok() && !woken.stopped
    }
}

/// Holds the call just taken while calls are held, counted and told to
/// whoever waits for one, until they are released or the multiplexer is
/// to stop, which its drop tells. Whether the call is to be answered: not
/// where the multiplexer is to stop while it holds the call.
fn held_while_holding(held: &Held, stopping: &AtomicBool) -> bool {
    let mut state = held.state.lock().unwrap_or_else(PoisonError::into_inner);
    if !state.0 {
        return true;
    }
    state.1 += 1;
    held.told.notify_all();
    while state.0 && !stopping.load(Ordering::SeqCst) {
        state = held
            .told
            .wait(state)
            .unwrap_or_else(PoisonError::into_inner);
    }
    state.1 -= 1;
    // Released, not stopped while held.
    !state.0
}

/// Waits for the client of `stream` to be ready for `interest`, as
/// [`Waits::awaited`], and counts the wait, told to whoever waits for one:
/// whether it goes on.
fn waited(stream: &UnixStream, interest: Interest, shared: &Shared, waits: &mut Waits) -> bool {
    *shared
        .waited
        .times
        .lock()
        .unwrap_or_else(PoisonError::into_inner) += 1;
    shared.waited.told.notify_all();
    waits.awaited(stream, interest)
}

/// Serves one connection's calls, one after the other, until its client
/// ends it or the multiplexer is to stop.
fn serve(mut stream: &UnixStream, shared: &Shared, waits: &mut Waits) {
    // Where it cannot be made not to block, a client that holds its
    // connection keeps the multiplexer from stopping: a test's fault, which
    // the test's deadline says.
    drop(stream.set_nonblocking(true));
    let mut pending = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        while let Some(end) = pending.iter().position(|byte| *byte == 0) {
            let message: Vec<u8> = pending.drain(..=end).collect();
            let Ok(Message::Call(call)) = message::read(&message[..end]) else {
                return;
            };
            shared.calls.fetch_add(1, Ordering::SeqCst);
            if !held_while_holding(&shared.held, &shared.stopping) {
                // Stopped while it held the call: the connection ends
                // unanswered, as a stopped `systemd-userdbd`'s does.
                return;
            }
            let records = shared
                .records
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            for reply in answered(&call, &records) {
                let mut written = reply.json();
                written.push(0);
                if !whole(stream, &written, shared, waits) {
                    return;
                }
            }
        }
        match stream.read(&mut chunk) {
            Ok(0) => return,
            Ok(read) => pending.extend_from_slice(&chunk[..read]),
            Err(error) if turn(&error, &shared.stopping) => {
                if !waited(stream, Interest::READ, shared, waits) {
                    return;
                }
            }
            Err(_) => return,
        }
    }
}

/// Whether `bytes` were written to `stream` whole: not where the client
/// went, or the multiplexer is to stop while the client does not read.
fn whole(mut stream: &UnixStream, mut bytes: &[u8], shared: &Shared, waits: &mut Waits) -> bool {
    while !bytes.is_empty() {
        match stream.write(bytes) {
            Ok(written) => bytes = &bytes[written..],
            Err(error) if turn(&error, &shared.stopping) => {
                if !waited(stream, Interest::WRITE, shared, waits) {
                    return false;
                }
            }
            Err(_) => return false,
        }
    }
    true
}

/// Whether `error` is the client's turn, waited for while the multiplexer
/// is not to stop.
fn turn(error: &std::io::Error, stopping: &AtomicBool) -> bool {
    error.kind() == ErrorKind::WouldBlock && !stopping.load(Ordering::SeqCst)
}

/// The error of `io.systemd.UserDatabase` named `name`.
fn failed(name: &str) -> Reply {
    Reply::failed(&format!("io.systemd.UserDatabase.{name}"), Map::new())
}

/// The replies `call` is answered with from `records`.
fn answered(call: &Call, records: &Records) -> Vec<Reply> {
    if let Some(reply) = &records.replying {
        return vec![reply.clone()];
    }
    if let Some(error) = &records.failing {
        return vec![Reply::failed(error, Map::new())];
    }
    let parameters = &call.parameters;
    if parameters.get("service").and_then(Value::as_str) != Some("io.systemd.Multiplexer") {
        return vec![failed("BadService")];
    }
    let (kept, id, name) = match call.method.as_str() {
        "io.systemd.UserDatabase.GetUserRecord" => (&records.users, "uid", "userName"),
        "io.systemd.UserDatabase.GetGroupRecord" => (&records.groups, "gid", "groupName"),
        _ => {
            return vec![Reply::failed(
                "org.varlink.service.MethodNotFound",
                Map::from_iter([("method".to_owned(), Value::from(call.method.clone()))]),
            )];
        }
    };
    let (by_id, by_name) = (parameters.get(id), parameters.get(name));
    let matching: Vec<&Value> = kept
        .iter()
        .filter(|record| {
            by_id.is_none_or(|wanted| record.get(id) == Some(wanted))
                && by_name.is_none_or(|wanted| record.get(name) == Some(wanted))
        })
        .collect();
    if matching.is_empty() {
        let one = |field: &str, wanted: Option<&Value>| {
            wanted.is_some_and(|wanted| kept.iter().any(|record| record.get(field) == Some(wanted)))
        };
        return vec![if one(id, by_id) || one(name, by_name) {
            failed("ConflictingRecordFound")
        } else {
            failed("NoRecordFound")
        }];
    }
    let every = by_id.is_none() && by_name.is_none();
    let last = if every { matching.len() } else { 1 };
    matching
        .into_iter()
        .take(last)
        .enumerate()
        .map(|(at, record)| {
            let mut reply = Reply::new(Map::from_iter([
                ("record".to_owned(), record.clone()),
                ("incomplete".to_owned(), Value::Bool(false)),
            ]));
            reply.continues = call.more && at + 1 < last;
            reply
        })
        .collect()
}
