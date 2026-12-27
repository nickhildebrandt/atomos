// SPDX-License-Identifier: Apache-2.0

//! The program around [`crate::service::Service`]: the socket systemd hands
//! it, the connections on it, the lookups made on a thread of their own so
//! that no session waits for the network, the machine's offset kept on the
//! disk, and the end once nobody has asked for [`IDLE`].
//!
//! **One thread waits, in poll(2)**, on the socket, every connection and
//! the pipe a lookup's thread writes to when its answer came; it wakes for
//! nothing else but what [`crate::service::Service::wake`] names while a
//! session runs. With no connection it waits for one, at most [`IDLE`],
//! and then ends: socket activation starts it again for the next.
//!
//! **Who may call** is judged as a connection is accepted, before a byte
//! of it is read (rulebook R22.35, decision 0216): the kernel names the
//! peer by its pidfd, and it must be a process of a logged-in person in
//! one of the units of that person's service manager the settings name as
//! callers ([`crate::settings::Settings::callers`]) -- the portal's and the
//! shell's, in their `session.slice` ([`SLICE`]) -- and still there after
//! the judgment. Any other is closed ([`atomos_peer`]), and said at the
//! first refusal, the second, the fourth, the eighth and on: a caller that
//! connects without end fills no journal. A connection is its person's,
//! the user the kernel names: each person holds [`CONNECTIONS`] at most,
//! and is told its own uses alone ([`crate::service`]). Its unit's
//! methods alone are answered; another is
//! `org.varlink.service.PermissionDenied`.
//!
//! **A connection that cannot be accepted** -- no descriptor left, the
//! process's or the machine's -- waits as every serving loop of atomos's
//! waits ([`atomos_journal::accepting::Backoff`]), and is said at every
//! doubling of its run.
//!
//! **One call at a time per connection.** `Watch` and `Uses` answer for as
//! long as the caller listens; a connection that calls again while it is
//! answered, sends what is no call, or a message longer than
//! [`crate::interface::LONGEST`], is ended. At most [`CONNECTIONS`] are
//! held; one more is closed at once.

use std::collections::BTreeMap;
use std::io::{PipeReader, PipeWriter, Read as _, Write as _};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender};
use std::time::{Duration, Instant, SystemTime};

use atomos_error::said;
use atomos_journal::Priority;
use atomos_journal::accepting::Backoff;
use atomos_secret::SecretString;
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::io::retry_on_intr;
use atomos_syscall::time::Timespec;
use atomos_syscall_process::replacement::{Attributes, Existing, replace};
use atomos_varlink::connection::{Connection, Descriptors, Filled};
use atomos_varlink::message::{Message, Reply};
use atomos_varlink::service::{Failure, Info};

use crate::coarsening::Offset;
use crate::interface::{self, LONGEST, NO_SOURCE, Request, TOO_MANY};
use crate::lookup::Answer;
use crate::ranking::Ask;
use crate::service::{Out, Outcome, Service, Unwatched};
use crate::settings::{Caller, Method};

/// How long the service waits for a connection before it ends.
pub const IDLE: Duration = Duration::from_secs(60);

/// The most connections it holds of one person at once: every session and
/// watcher, and the callers of the service interface beside them.
pub const CONNECTIONS: usize = 80;

/// Where its socket is, as the unit that starts it names it: what a line
/// of the journal about the socket says.
pub const SOCKET: &str = atomos_namespace::varlink_socket!("atomos-location", "Location");

/// The most bytes that wait to be sent to one connection: a caller that
/// lets more wait is ended, so that one that reads nothing holds no more
/// of the service's memory. A reply of the uses of every session is
/// [`crate::service::SESSIONS`] times an application's longest name, some
/// 17 KiB.
pub const QUEUED: usize = 1 << 20;

/// Where the machine's offset is kept, in the unit's state directory.
pub const OFFSET: &str = "/var/lib/atomos-location/offset";

/// How long a lookup may take, from its connection to its answer's last
/// byte: the location's policy's deadline.
pub const LOOKUP: Duration = atomos_https::policy::LOCATION.deadline();

/// The slice of a person's service manager the callers run in: the
/// desktop's infrastructure (rulebook R22.46).
pub const SLICE: &str = "session.slice";

/// The longest key a service is asked with, in bytes.
const KEY: usize = 256;

/// Where the program finds what it is told and keeps what it keeps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Places {
    /// The settings the build wrote.
    pub settings: PathBuf,
    /// Where the offset is kept.
    pub offset: PathBuf,
    /// The directory systemd hands the unit's credentials in, where it
    /// hands any (`$CREDENTIALS_DIRECTORY`).
    pub credentials: Option<PathBuf>,
    /// Where a caller is judged: the control groups and logind's records.
    pub peers: atomos_peer::Roots,
}

impl Places {
    /// The machine's own: [`crate::settings::FILE`], [`OFFSET`], and the
    /// credentials systemd names.
    #[must_use]
    pub fn machine() -> Self {
        Self {
            settings: crate::settings::FILE.into(),
            offset: OFFSET.into(),
            credentials: atomos_secret::credential::directory(),
            peers: atomos_peer::Roots::machine(),
        }
    }
}

/// The one socket systemd handed the process, where `pid` (`LISTEN_PID`)
/// is the process's own, `ours`, and `count` (`LISTEN_FDS`) names one.
#[must_use]
pub fn handed(pid: Option<&str>, count: Option<&str>, ours: u32) -> Option<UnixListener> {
    if pid? != ours.to_string() {
        return None;
    }
    let count: usize = count?.parse().ok()?;
    let mut handed = atomos_syscall::io::take_inherited(count).ok()?;
    (handed.len() == 1).then(|| UnixListener::from(handed.remove(0)))
}

/// Why a keyed service has no key to be asked with. Never said with what
/// the credential holds.
#[derive(Debug, thiserror::Error)]
pub enum Unkeyed {
    /// systemd handed the unit no credentials.
    #[error(
        "the service is asked with a key, and systemd handed no credential {}",
        crate::CREDENTIAL
    )]
    Unhanded,
    /// The credential could not be read.
    #[error("{} could not be read", path.display())]
    Unread {
        /// The credential's file.
        path: PathBuf,
        /// Why.
        #[source]
        why: atomos_secret::credential::Error,
    },
    /// The credential is no key a URL's query carries as it is.
    #[error(
        "{} is no key a service is asked with: letters, digits, - and _ alone, at most {KEY} \
         of them",
        path.display()
    )]
    Unusable {
        /// The credential's file.
        path: PathBuf,
    },
}

/// The key a keyed service is asked with: the credential
/// [`crate::CREDENTIAL`] in `directory`, read by the one reader of a
/// credential (`atomos_secret::credential`), its line's end taken off, and
/// nothing but what a URL's query carries as it is. A secret, wiped when it
/// goes and never printed.
///
/// # Errors
///
/// [`Unkeyed`], why there is none.
pub fn credential(directory: Option<&std::path::Path>) -> Result<SecretString, Unkeyed> {
    let directory = directory.ok_or(Unkeyed::Unhanded)?;
    let path = directory.join(crate::CREDENTIAL);
    let key = match atomos_secret::credential::text(Some(directory), crate::CREDENTIAL) {
        Ok(key) => key,
        Err(why) => return Err(Unkeyed::Unread { path, why }),
    };
    let text = key.expose_secret();
    let usable = !text.is_empty()
        && text.len() <= KEY
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');
    if usable {
        Ok(key)
    } else {
        Err(Unkeyed::Unusable { path })
    }
}

/// The program, on `listener`, with what it finds at `places`, ended once
/// nobody asked for `idle` ([`IDLE`] on a machine): the exit status.
pub fn run(
    listener: Option<UnixListener>,
    places: &Places,
    idle: Duration,
    journal: &mut dyn atomos_journal::Journal,
) -> u8 {
    let Some(listener) = listener else {
        say(
            journal,
            Priority::Error,
            "it is started by its socket alone, and systemd handed it none",
        );
        return 1;
    };
    let settings = match std::fs::read_to_string(&places.settings)
        .map_err(|error| said(&error))
        .and_then(|text| crate::settings::Settings::read(&text).map_err(|error| said(&error)))
    {
        Ok(settings) => settings,
        Err(why) => {
            say(
                journal,
                Priority::Error,
                format!("{} could not be read: {why}", places.settings.display()),
            );
            return 1;
        }
    };
    say(journal, Priority::Info, settings.said());
    let mut look: Option<Look> = None;
    if let Some(lookup) = &settings.lookup {
        let key = if lookup.service.keyed() {
            match credential(places.credentials.as_deref()) {
                Ok(key) => Some(key),
                Err(unkeyed) => {
                    say(journal, Priority::Error, said(&unkeyed));
                    return 1;
                }
            }
        } else {
            None
        };
        let client =
            atomos_https::Client::new(atomos_https::policy::LOCATION).reaching(&lookup.url);
        let asker = crate::asking::Asker::new(
            client,
            &lookup.url,
            key.as_ref().map(SecretString::expose_secret),
        );
        look = Some(Arc::new(move |body: &[u8]| asker.ask(body)));
    }
    let offset = match kept_offset(&places.offset, hour_of(SystemTime::now()), journal) {
        Ok(offset) => offset,
        Err(error) => {
            say(
                journal,
                Priority::Error,
                format!(
                    "the offset could not be kept at {}: {}",
                    places.offset.display(),
                    said(&error)
                ),
            );
            return 1;
        }
    };
    let running = Running {
        offset: places.offset.clone(),
        look,
        idle,
        callers: settings.callers.clone(),
        peers: places.peers.clone(),
    };
    serve(&listener, Service::new(settings, offset), &running, journal)
}

/// A lookup: the request's body in, the service's answer out.
pub type Look = Arc<dyn Fn(&[u8]) -> Result<Answer, crate::asking::Error> + Send + Sync>;

/// A lookup's answer, as its thread hands it to the loop.
type Answered = (Ask, Result<Answer, crate::asking::Error>);

/// A line for the journal, as every program of atomos says it.
#[track_caller]
pub fn say(
    journal: &mut dyn atomos_journal::Journal,
    priority: Priority,
    text: impl std::fmt::Display,
) {
    // A journal that cannot be written to has nobody to tell.
    journal.record(&atomos_journal::entry::Entry::new(
        priority,
        &format!("atomos-location: {text}"),
    ));
}

/// The offset kept at `path`, moved on to `hour` (hours since 1970), and
/// written back there: drawn afresh where none is kept or what is kept
/// does not read -- said in `journal`, since an application could average
/// the answers of two offsets.
///
/// # Errors
///
/// What the machine's randomness, or the file's write, fails with.
pub fn kept_offset(
    path: &std::path::Path,
    hour: u64,
    journal: &mut dyn atomos_journal::Journal,
) -> Result<Offset, std::io::Error> {
    let entropy = entropy()?;
    let offset = match std::fs::read_to_string(path) {
        Ok(text) => match Offset::read(&text) {
            Ok(offset) => offset.at(hour, entropy),
            Err(error) => {
                say(
                    journal,
                    Priority::Warning,
                    format!("the kept offset is drawn afresh: {}", said(&error)),
                );
                Offset::drawn(hour, entropy)
            }
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Offset::drawn(hour, entropy),
        Err(error) => return Err(error),
    };
    keep(path, &offset)?;
    Ok(offset)
}

/// `offset` written to `path`, readable by the service alone, whole or
/// not at all ([`atomos_syscall_process::replacement::replace`]).
fn keep(path: &std::path::Path, offset: &Offset) -> Result<(), std::io::Error> {
    replace(
        path,
        Attributes::mode(0o600),
        Existing::Replaced,
        |mut file| file.write_all(offset.written().as_bytes()),
    )
}

/// Sixteen bytes of the machine's private randomness.
fn entropy() -> Result<[u8; 16], std::io::Error> {
    let mut bytes = [0; 16];
    atomos_cryptography::random::private(&mut bytes).map_err(std::io::Error::other)?;
    Ok(bytes)
}

/// The hour of `now`, in hours since 1970.
#[must_use]
pub fn hour_of(now: SystemTime) -> u64 {
    now.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs() / 3_600)
}

/// What one connection is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    /// Nothing asked yet, or the service interface.
    Calling,
    /// A session: its fixes, until it ends.
    Watching,
    /// The uses: each change, until it ends.
    Listening,
}

/// One connection.
#[derive(Debug)]
struct Held {
    connection: Connection,
    role: Role,
    /// Its person: the user the kernel names at its other end.
    person: u32,
    /// What its unit may call.
    may: Vec<Method>,
}

/// What the loop needs beside the service: where the offset is kept, the
/// lookup, how long it waits idle, and who may call.
pub struct Running {
    /// Where the offset is kept.
    pub offset: PathBuf,
    /// The lookup, where the project chose a service.
    pub look: Option<Look>,
    /// How long it waits for a connection before it ends.
    pub idle: Duration,
    /// The units in [`SLICE`] of a person's service manager whose
    /// processes may call, and what.
    pub callers: Vec<Caller>,
    /// Where a caller is judged.
    pub peers: atomos_peer::Roots,
}

impl std::fmt::Debug for Running {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Running")
            .field("offset", &self.offset)
            .field("look", &self.look.is_some())
            .field("idle", &self.idle)
            .field("callers", &self.callers)
            .field("peers", &self.peers)
            .finish()
    }
}

/// What the program says of itself to `org.varlink.service.GetInfo`.
fn info() -> Info {
    Info {
        vendor: "atomos".to_owned(),
        product: "atomos-location".to_owned(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        url: atomos_namespace::website!().to_owned(),
        interfaces: vec![interface::DEFINITION],
    }
}

/// Why the loop ended before its idle time.
#[derive(Debug, thiserror::Error)]
pub enum Stopped {
    /// The pipe a lookup wakes the loop by could not be made.
    #[error("the pipe a lookup wakes it by could not be made")]
    Pipe(#[source] std::io::Error),
    /// The socket could not be made not to wait.
    #[error("the socket could not be made not to wait")]
    Blocking(#[source] std::io::Error),
    /// The offset could not be moved on to the hour and kept.
    #[error("the offset could not be moved on")]
    Moved(#[source] std::io::Error),
    /// The wait for the socket, the pipe and the connections failed.
    #[error("the wait for its socket failed")]
    Wait(#[source] atomos_syscall_process::Errno),
}

/// Serve `listener` with `service` until nobody has asked for the idle
/// time: the exit status, 0 at that end, and 1 where it [`Stopped`] --
/// said in `journal`.
pub fn serve(
    listener: &UnixListener,
    service: Service,
    running: &Running,
    journal: &mut dyn atomos_journal::Journal,
) -> u8 {
    match served(listener, service, running, journal) {
        Ok(()) => 0,
        Err(stopped) => {
            say(journal, Priority::Error, said(&stopped));
            1
        }
    }
}

/// [`serve`]'s loop, until the idle time passed or it [`Stopped`].
fn served(
    listener: &UnixListener,
    mut service: Service,
    running: &Running,
    journal: &mut dyn atomos_journal::Journal,
) -> Result<(), Stopped> {
    let (reader, writer) = std::io::pipe().map_err(Stopped::Pipe)?;
    let waker = Arc::new(writer);
    listener.set_nonblocking(true).map_err(Stopped::Blocking)?;
    let (answers, answered) = std::sync::mpsc::channel();
    let mut held: BTreeMap<u64, Held> = BTreeMap::new();
    let mut next = 0_u64;
    let mut accepting = Accepting::default();
    // The sessions refused as nothing measures the position: said at the
    // first, the second, the fourth and on, as refused connections are.
    let mut unmeasured = 0_u64;
    let mut last = Instant::now();
    loop {
        let now = Instant::now();
        let boot = boot_time();
        let hour = hour_of(SystemTime::now());
        if hour > service.offset().hour() {
            let moved = service
                .offset()
                .at(hour, entropy().map_err(Stopped::Moved)?);
            keep(&running.offset, &moved).map_err(Stopped::Moved)?;
            service.moved(moved);
        }
        for out in service.step(boot) {
            act(out, &mut held, running, (&answers, &waker), journal);
        }
        // A caller that reads no more, or so slowly that more than
        // [`QUEUED`] waits for it, is ended; and then the uses changed, and
        // are told before the wait.
        let before = held.len();
        held.retain(|id, connection| {
            let kept =
                connection.connection.flush().is_ok() && connection.connection.queued() <= QUEUED;
            if !kept {
                service.ended(*id);
            }
            kept
        });
        if held.len() < before {
            continue;
        }
        if !held.is_empty() {
            last = now;
        }
        let idle_left = held
            .is_empty()
            .then(|| (last + running.idle).saturating_duration_since(now));
        if idle_left == Some(Duration::ZERO) {
            return Ok(());
        }
        let timeout = [idle_left, service.wake(boot)].into_iter().flatten().min();
        let (accept, woken, readable) =
            wait(listener, &reader, &held, timeout).map_err(Stopped::Wait)?;
        if woken {
            took(&reader, &answered, &mut service, journal);
        }
        if accept {
            accepted(
                listener,
                (&mut held, &mut next),
                (running, &mut accepting),
                journal,
            );
        }
        held.retain(|id, connection| {
            let kept = !readable.contains(id)
                || read(*id, connection, (&mut service, &mut unmeasured), journal);
            if !kept {
                service.ended(*id);
            }
            kept
        });
    }
}

/// Wait for the socket, the lookups' pipe and every connection, at most
/// `timeout`: whether a connection waits to be taken, whether a lookup
/// answered, and which connections are ready.
fn wait(
    listener: &UnixListener,
    wakes: &PipeReader,
    held: &BTreeMap<u64, Held>,
    timeout: Option<Duration>,
) -> Result<(bool, bool, Vec<u64>), atomos_syscall_process::Errno> {
    let mut descriptors = vec![
        PollFd::new(listener, PollFlags::IN),
        PollFd::new(wakes, PollFlags::IN),
    ];
    let ids: Vec<u64> = held.keys().copied().collect();
    for connection in held.values() {
        let mut events = PollFlags::IN;
        if connection.connection.queued() > 0 {
            events |= PollFlags::OUT;
        }
        descriptors.push(PollFd::new(&connection.connection, events));
    }
    retry_on_intr(|| {
        let timeout = timeout.map(|left| Timespec {
            tv_sec: i64::try_from(left.as_secs()).unwrap_or(i64::MAX),
            tv_nsec: i64::from(left.subsec_nanos()),
        });
        atomos_syscall::event::poll(&mut descriptors, timeout.as_ref())
    })?;
    let ready = |descriptor: &PollFd<'_>| !descriptor.revents().is_empty();
    Ok((
        ready(&descriptors[0]),
        ready(&descriptors[1]),
        ids.into_iter()
            .zip(&descriptors[2..])
            .filter(|(_, descriptor)| ready(descriptor))
            .map(|(id, _)| id)
            .collect(),
    ))
}

/// What a step asked, done: a fix or the uses sent, a lookup started.
fn act(
    out: Out,
    held: &mut BTreeMap<u64, Held>,
    running: &Running,
    (answers, waker): (&Sender<Answered>, &Arc<PipeWriter>),
    journal: &mut dyn atomos_journal::Journal,
) {
    match out {
        Out::Fix {
            session,
            position,
            origin,
        } => {
            if let Some(connection) = held.get_mut(&session) {
                send(
                    connection,
                    Reply::new(interface::fix(&position, origin)),
                    true,
                );
            }
        }
        Out::Uses { person, uses } => {
            let reply = Reply::new(interface::uses(&uses));
            for connection in held.values_mut() {
                if connection.role == Role::Listening && connection.person == person {
                    send(connection, reply.clone(), true);
                }
            }
        }
        Out::Ask(ask, body) => {
            let Some(look) = running.look.clone() else {
                // `Service::watch` refuses every session where no service
                // is chosen (`Unwatched::NoSource`), so nothing is asked
                // there; and the program is told a service where one is.
                say(journal, Priority::Error, "a lookup was asked of no service");
                let _ = answers.send((ask, Ok(Answer::NotFound)));
                wake(waker);
                return;
            };
            let answers = answers.clone();
            let waker = Arc::clone(waker);
            std::thread::spawn(move || {
                let answer = look(&body);
                let _ = answers.send((ask, answer));
                wake(&waker);
            });
        }
    }
}

/// The loop woken through `waker`: a lookup answered.
fn wake(waker: &PipeWriter) {
    let mut waker = waker;
    // The pipe is the loop's own, open while the loop is: a byte that
    // cannot be written finds one there already.
    let _ = waker.write_all(&[1]);
}

/// The lookups that answered, taken into `service`, each failure said with
/// the service's host and never with what was sent.
fn took(
    wakes: &PipeReader,
    answered: &Receiver<Answered>,
    service: &mut Service,
    journal: &mut dyn atomos_journal::Journal,
) {
    let mut drained = [0; 64];
    let _ = (&*wakes).read(&mut drained);
    let now = boot_time();
    while let Ok((ask, answer)) = answered.try_recv() {
        let outcome = match answer {
            // The access points asked of and the address answered by: no
            // wireless fix, which would rank above the address and claim a
            // precision it has not. The address is asked as itself, where
            // it is the answer.
            Ok(Answer::Found {
                by_address: true, ..
            }) if ask == Ask::Wireless => Outcome::Unknown,
            Ok(Answer::Found { position, .. }) => Outcome::Found(position),
            Ok(Answer::NotFound) => Outcome::Unknown,
            Err(error) => {
                say(
                    journal,
                    Priority::Warning,
                    format!("a lookup failed: {}", said(&error)),
                );
                Outcome::Failed
            }
        };
        service.answered(ask, outcome, now);
    }
}

/// What the accepting of connections keeps from one to the next: the run
/// of failures to accept, and how many were refused.
#[derive(Debug, Default)]
struct Accepting {
    backoff: Backoff,
    refused: u64,
}

/// The connections waiting on `listener`, each judged and taken while its
/// person has room.
fn accepted(
    listener: &UnixListener,
    (held, next): (&mut BTreeMap<u64, Held>, &mut u64),
    (running, accepting): (&Running, &mut Accepting),
    journal: &mut dyn atomos_journal::Journal,
) {
    let callers: Vec<atomos_peer::UserUnit<'_>> = running
        .callers
        .iter()
        .map(|caller| atomos_peer::UserUnit {
            slice: SLICE,
            name: &caller.unit,
        })
        .collect();
    loop {
        let stream = match listener.accept() {
            Ok((stream, _)) => {
                if let Some((priority, line)) = accepting.backoff.accepted(SOCKET) {
                    say(journal, priority, line);
                }
                stream
            }
            // Nothing waits: Linux answers so only where it had a
            // descriptor to give, which ends a run of failures.
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                if let Some((priority, line)) = accepting.backoff.nothing_waiting(SOCKET) {
                    say(journal, priority, line);
                }
                return;
            }
            Err(error) => {
                let (pause, line) = accepting.backoff.failed(SOCKET, &error);
                if let Some((priority, line)) = line {
                    say(journal, priority, line);
                }
                #[expect(
                    clippy::disallowed_methods,
                    reason = "a failed accept's backoff (atomos_journal::accepting): the descriptor or the \
                              memory it wanted comes back when something is closed, which no event says"
                )]
                std::thread::sleep(pause);
                return;
            }
        };
        let judged = match judged(&stream, &running.peers, &callers) {
            Ok(judged) => judged,
            Err(refusal) => {
                accepting.refused = accepting.refused.saturating_add(1);
                if accepting.refused.is_power_of_two() {
                    say(
                        journal,
                        Priority::Warning,
                        format_args!(
                            "a connection is refused, {} so far: {}",
                            accepting.refused,
                            said(&refusal)
                        ),
                    );
                }
                continue;
            }
        };
        if !has_room(held, judged.user().uid()) {
            continue;
        }
        held.insert(*next, holding(&judged, stream, running));
        *next += 1;
    }
}

/// A connection of a caller `judged`, held: its calls are its user's, and
/// may be what the unit it was judged as may call.
fn holding(
    judged: &atomos_peer::Judged<usize>,
    stream: std::os::unix::net::UnixStream,
    running: &Running,
) -> Held {
    Held {
        connection: Connection::new(stream, LONGEST, Descriptors::Refused),
        role: Role::Calling,
        person: judged.user().uid(),
        may: running.callers[*judged.verdict()].methods.clone(),
    }
}

/// Whether `person` holds fewer than [`CONNECTIONS`] of `held`: another
/// person's connections take none of its room.
fn has_room(held: &BTreeMap<u64, Held>, person: u32) -> bool {
    held.values()
        .filter(|connection| connection.person == person)
        .count()
        < CONNECTIONS
}

/// The caller at the other end of `stream`, judged: of a logged-in
/// person, in one of `callers` of that person's service manager -- the
/// verdict its index --, as the kernel names it.
fn judged(
    stream: &std::os::unix::net::UnixStream,
    peers: &atomos_peer::Roots,
    callers: &[atomos_peer::UserUnit<'_>],
) -> Result<atomos_peer::Judged<usize>, atomos_peer::Refusal> {
    atomos_peer::Caller::of(stream)?.judged(peers, callers)
}

/// The boot clock now, which counts the time the machine sleeps; the
/// boot's first moment where the kernel does not say.
fn boot_time() -> Duration {
    atomos_syscall::time::clock_gettime(atomos_syscall::time::ClockId::Boottime).map_or(
        Duration::ZERO,
        |now| {
            Duration::new(
                u64::try_from(now.tv_sec).unwrap_or(0),
                u32::try_from(now.tv_nsec).unwrap_or(0),
            )
        },
    )
}

/// `reply` queued on `connection`, another to follow where `continues`.
fn send(connection: &mut Held, mut reply: Reply, continues: bool) {
    reply.continues = continues;
    connection.connection.send(&reply.json(), Vec::new());
}

/// What `connection` sent, read and answered: whether it is kept; each
/// session refused as nothing measures the position counted in
/// `unmeasured`, and said at the first, the second, the fourth and on.
fn read(
    id: u64,
    connection: &mut Held,
    (service, unmeasured): (&mut Service, &mut u64),
    journal: &mut dyn atomos_journal::Journal,
) -> bool {
    match connection.connection.fill() {
        Ok(Filled::Read | Filled::Waiting) => {}
        Ok(Filled::Ended) | Err(_) => return false,
    }
    loop {
        let message = match connection.connection.received() {
            Ok(Some(received)) => received.message,
            Ok(None) => return true,
            Err(_) => return false,
        };
        let Message::Call(call) = message else {
            return false;
        };
        if connection.role != Role::Calling {
            return false;
        }
        // Every method of the service answers: a call that wants no answer
        // asks nothing of it.
        if call.oneway {
            continue;
        }
        let reply = match info().answer(&call) {
            Some(reply) => reply,
            None => match interface::called(&call) {
                Err(failure) => failure.reply(),
                Ok(Request::Watch(_)) if !connection.may.contains(&Method::Watch) => {
                    Failure::PermissionDenied.reply()
                }
                Ok(Request::Uses) if !connection.may.contains(&Method::Uses) => {
                    Failure::PermissionDenied.reply()
                }
                Ok(Request::Watch(watch)) => {
                    let application = watch.application.clone();
                    match service.watch(id, connection.person, watch) {
                        Ok(()) => {
                            connection.role = Role::Watching;
                            say(
                                journal,
                                Priority::Info,
                                format!("{application} asks where the machine is"),
                            );
                            continue;
                        }
                        Err(Unwatched::NoSource) => {
                            *unmeasured = unmeasured.saturating_add(1);
                            if unmeasured.is_power_of_two() {
                                say(
                                    journal,
                                    Priority::Info,
                                    format!(
                                        "a session is refused, {unmeasured} so far: \
                                         {application} asks where the machine is, and nothing \
                                         measures it: the project chose no lookup service"
                                    ),
                                );
                            }
                            Reply::failed(NO_SOURCE, atomos_json::Map::new())
                        }
                        Err(Unwatched::Full(_)) => Reply::failed(TOO_MANY, atomos_json::Map::new()),
                    }
                }
                Ok(Request::Uses) => match service.listen(id, connection.person) {
                    Ok(uses) => {
                        connection.role = Role::Listening;
                        send(connection, Reply::new(interface::uses(&uses)), true);
                        continue;
                    }
                    Err(_) => Reply::failed(TOO_MANY, atomos_json::Map::new()),
                },
            },
        };
        send(connection, reply, false);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::os::unix::net::UnixStream;
    use std::sync::Arc;
    use std::time::Duration;

    use atomos_varlink::connection::{Connection, Descriptors};

    use super::{Accepting, CONNECTIONS, Held, Role, Running, accepted, act, has_room};
    use crate::accuracy::{Accuracy, Grant};
    use crate::interface::LONGEST;
    use crate::service::Out;

    /// A connection of `person` in `role`, and the other end of it.
    fn held(person: u32, role: Role) -> (Held, UnixStream) {
        let (ours, theirs) = UnixStream::pair().expect("a pair");
        let held = Held {
            connection: Connection::new(ours, LONGEST, Descriptors::Refused),
            role,
            person,
            may: Vec::new(),
        };
        (held, theirs)
    }

    #[test]
    fn a_person_s_connections_take_no_room_of_another_s() {
        let mut connections = BTreeMap::new();
        let mut ends = Vec::new();
        for id in 0..CONNECTIONS as u64 - 1 {
            let (connection, end) = held(1_000, Role::Calling);
            connections.insert(id, connection);
            ends.push(end);
        }
        assert!(has_room(&connections, 1_000));
        let (connection, end) = held(1_000, Role::Watching);
        connections.insert(u64::MAX, connection);
        ends.push(end);
        assert!(!has_room(&connections, 1_000));
        assert!(has_room(&connections, 1_001));
    }

    #[test]
    fn a_person_s_uses_go_to_that_person_s_listeners_alone() {
        let mut connections = BTreeMap::new();
        let mut ends = Vec::new();
        for (id, person, role) in [
            (0, 1_000, Role::Listening),
            (1, 1_001, Role::Listening),
            (2, 1_000, Role::Watching),
            (3, 1_000, Role::Listening),
        ] {
            let (connection, end) = held(person, role);
            connections.insert(id, connection);
            ends.push(end);
        }
        let running = Running {
            offset: "/nonexistent/offset".into(),
            look: None,
            idle: Duration::from_secs(1),
            callers: Vec::new(),
            peers: atomos_peer::Roots::machine(),
        };
        let (answers, _answered) = std::sync::mpsc::channel();
        let (_wakes, waker) = std::io::pipe().expect("a pipe");
        let mut journal = Vec::new();
        act(
            Out::Uses {
                person: 1_000,
                uses: vec![(
                    "org.example.Maps".to_owned(),
                    Grant::Precise,
                    Accuracy::Exact,
                )],
            },
            &mut connections,
            &running,
            (&answers, &Arc::new(waker)),
            &mut journal,
        );
        let queued: Vec<bool> = connections
            .values()
            .map(|connection| connection.connection.queued() > 0)
            .collect();
        // The listeners of person 1000 alone: not its session, and not the
        // listener of another person.
        assert_eq!(queued, [true, false, false, true]);
        assert_eq!(String::from_utf8_lossy(&journal), "");
    }

    /// The test that runs alone in a child, its table of descriptors full.
    const CHILD: &str = "ATOMOS_LOCATION_PROGRAM_CHILD";

    #[test]
    fn a_run_out_of_descriptors_ends_when_nothing_waits_with_a_descriptor_to_be_had() {
        let name = "program::tests::a_run_out_of_descriptors_ends_when_nothing_waits_with_a_descriptor_to_be_had";
        if std::env::var_os(CHILD).is_none() {
            let output =
                atomos_testkit::run::Run::new(std::env::current_exe().expect("the test binary"))
                    .args(["--exact", name, "--test-threads=1"])
                    .env(CHILD, "1")
                    .timeout(atomos_testkit::timeout::Timeout::Answer)
                    .stderr_to_stdout()
                    .output()
                    .expect("the test again");
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stdout)
            );
            return;
        }
        let directory = tempfile::tempdir().expect("a directory");
        let listener =
            std::os::unix::net::UnixListener::bind(directory.path().join("socket")).expect("bound");
        listener.set_nonblocking(true).expect("made not to wait");
        let nowhere = std::path::PathBuf::from("/nonexistent");
        let running = Running {
            offset: nowhere.clone(),
            look: None,
            idle: Duration::ZERO,
            callers: Vec::new(),
            peers: atomos_peer::Roots {
                groups: nowhere.clone(),
                users: nowhere.clone(),
                sessions: nowhere,
            },
        };
        let (mut held, mut next) = (BTreeMap::new(), 0);
        let mut accepting = Accepting::default();
        let mut journal: Vec<u8> = Vec::new();
        // Out of descriptors, nothing waiting: a failure, said.
        let mut full = atomos_testkit::descriptors::Full::held();
        accepted(
            &listener,
            (&mut held, &mut next),
            (&running, &mut accepting),
            &mut journal,
        );
        // A descriptor free, and nothing waiting: the run's end, said.
        full.free();
        accepted(
            &listener,
            (&mut held, &mut next),
            (&running, &mut accepting),
            &mut journal,
        );
        drop(full);
        let said = String::from_utf8(journal).expect("text");
        let lines: Vec<&str> = said.lines().collect();
        assert_eq!(lines.len(), 2, "{said}");
        assert!(
            lines[0].contains(": a connection could not be accepted, 1 time(s) in a row: ")
                && lines[0].contains("(os error 24)"),
            "{said}"
        );
        assert!(
            lines[1].ends_with(": accepting again, after 1 failure(s) in a row"),
            "{said}"
        );
        assert!(held.is_empty());
    }
}
