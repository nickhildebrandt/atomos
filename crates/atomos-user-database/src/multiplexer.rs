// SPDX-License-Identifier: Apache-2.0

//! systemd's user database as a test stands it up -- the tests' one
//! helper, which no program is built with (the feature `multiplexer`, as
//! `atomos-config`'s `recommended`): a multiplexer
//! (`io.systemd.Multiplexer`) on a socket of the test's, answering
//! `io.systemd.UserDatabase`'s `GetUserRecord` and `GetGroupRecord` from
//! the records the test gives it, as `systemd-userdbd` answers them
//! (`docs/USER_GROUP_API.md`, systemd 257): a record by its ID, its name
//! or both, every record to a call that asks for more -- but those the
//! test gives as not enumerated ([`Records::unlisted`]),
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
use std::os::fd::AsFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Duration;

use atomos_json::{Map, Value};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::time::Timespec;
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
    /// Users' records a call for one user -- by its ID or its name --
    /// is answered with and a call for every user is not: a source that
    /// names its users when asked and does not enumerate them, as systemd's
    /// dynamic users and an NSS source with enumeration off are.
    pub unlisted: Vec<Value>,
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
    /// Sent nothing ever: it ends once the serving thread has.
    stopped: Receiver<Infallible>,
}

/// What the serving thread shares with the multiplexer.
struct Shared {
    records: Arc<Mutex<Records>>,
    calls: Arc<AtomicUsize>,
    stopping: Arc<AtomicBool>,
    waited: Arc<Waited>,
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
    /// Where the socket's directory cannot be made, or the socket bound: a
    /// test's own fault, which it says.
    pub fn serving(socket: &Path, records: Records) -> Result<Self, std::io::Error> {
        if let Some(directory) = socket.parent() {
            std::fs::create_dir_all(directory)?;
        }
        let listener = UnixListener::bind(socket)?;
        // Not waiting in `accept`, nor in a connection's read or write:
        // the thread looks every moment whether it is to stop, which a
        // test whose directory -- and socket with it -- went first, or
        // whose client holds its connection, could not wake it to see.
        listener.set_nonblocking(true)?;
        let shared = Shared {
            records: Arc::new(Mutex::new(records)),
            calls: Arc::new(AtomicUsize::new(0)),
            stopping: Arc::new(AtomicBool::new(false)),
            waited: Arc::new(Waited::default()),
        };
        let (records, calls, stopping, waited) = (
            Arc::clone(&shared.records),
            Arc::clone(&shared.calls),
            Arc::clone(&shared.stopping),
            Arc::clone(&shared.waited),
        );
        let (ends, stopped) = std::sync::mpsc::channel();
        drop(std::thread::spawn(move || {
            while !shared.stopping.load(Ordering::SeqCst) {
                if let Ok((stream, _)) = listener.accept() {
                    serve(&stream, &shared);
                } else {
                    awaited(&listener, PollFlags::IN);
                }
            }
            drop(listener);
            drop(ends);
        }));
        Ok(Self {
            socket: socket.to_path_buf(),
            records,
            calls,
            stopping,
            waited,
            stopped,
        })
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
    #[expect(
        clippy::disallowed_methods,
        reason = "a client's wait told as the multiplexer waits for it, within the bound its caller keeps"
    )]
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
        // Nothing is ever sent: what ends the wait is the serving thread's
        // end, which drops the sender.
        let Err(_) = self.stopped.recv();
    }
}

/// How long the multiplexer waits at a time for a connection, or for a
/// client to write or to read, before it looks whether it is to stop.
const MOMENT: Duration = Duration::from_millis(10);

/// Waits until `descriptor` is ready for `events` (`poll(2)`), a
/// [`MOMENT`] at most, so that the multiplexer looks between two waits
/// whether it is to stop: a wait interrupted or refused is a moment passed,
/// and the next look says what is the matter.
fn awaited(descriptor: &impl AsFd, events: PollFlags) {
    let moment = Timespec::from(MOMENT);
    atomos_syscall::event::poll(&mut [PollFd::new(descriptor, events)], Some(&moment)).unwrap_or(0);
}

/// Waits for the client of `stream` to be ready for `events`, as
/// [`awaited`], and counts the wait, told to whoever waits for one.
fn waited(stream: &UnixStream, events: PollFlags, waited: &Waited) {
    *waited.times.lock().unwrap_or_else(PoisonError::into_inner) += 1;
    waited.told.notify_all();
    awaited(stream, events);
}

/// Serves one connection's calls, one after the other, until its client
/// ends it or the multiplexer is to stop.
fn serve(mut stream: &UnixStream, shared: &Shared) {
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
            let records = shared
                .records
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            for reply in answered(&call, &records) {
                let mut written = reply.json();
                written.push(0);
                if !whole(stream, &written, shared) {
                    return;
                }
            }
        }
        match stream.read(&mut chunk) {
            Ok(0) => return,
            Ok(read) => pending.extend_from_slice(&chunk[..read]),
            Err(error) if waits(&error, &shared.stopping) => {
                waited(stream, PollFlags::IN, &shared.waited);
            }
            Err(_) => return,
        }
    }
}

/// Whether `bytes` were written to `stream` whole: not where the client
/// went, or the multiplexer is to stop while the client does not read.
fn whole(mut stream: &UnixStream, mut bytes: &[u8], shared: &Shared) -> bool {
    while !bytes.is_empty() {
        match stream.write(bytes) {
            Ok(written) => bytes = &bytes[written..],
            Err(error) if waits(&error, &shared.stopping) => {
                waited(stream, PollFlags::OUT, &shared.waited);
            }
            Err(_) => return false,
        }
    }
    true
}

/// Whether `error` is the client's turn, waited for while the multiplexer
/// is not to stop.
fn waits(error: &std::io::Error, stopping: &AtomicBool) -> bool {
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
    let (kept, unlisted, id, name) = match call.method.as_str() {
        "io.systemd.UserDatabase.GetUserRecord" => {
            (&records.users, &records.unlisted[..], "uid", "userName")
        }
        "io.systemd.UserDatabase.GetGroupRecord" => (&records.groups, &[][..], "gid", "groupName"),
        _ => {
            return vec![Reply::failed(
                "org.varlink.service.MethodNotFound",
                Map::from_iter([("method".to_owned(), Value::from(call.method.clone()))]),
            )];
        }
    };
    let (by_id, by_name) = (parameters.get(id), parameters.get(name));
    let every = by_id.is_none() && by_name.is_none();
    // A call for every record is answered with those enumerated alone.
    let unlisted = if every { &[][..] } else { unlisted };
    let kept: Vec<&Value> = kept.iter().chain(unlisted).collect();
    let matching: Vec<&Value> = kept
        .iter()
        .copied()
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
