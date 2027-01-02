// SPDX-License-Identifier: Apache-2.0

//! The program around [`crate::service::Service`]: the socket systemd hands
//! it, the connections on it, the lookups made on a thread of their own so
//! that no session waits for the network, the machine's offset kept on the
//! disk, and the end once nobody has asked for [`IDLE`].
//!
//! **One thread waits, in poll(2)**, on the socket, every connection,
//! the pipe a lookup's thread writes to when its answer came, and the
//! events of the machine's revocation lists, which it renews the source its
//! lookups' TLS is judged by at ([`atomos_revocation::machine::Renewal`]);
//! it wakes for nothing else but what [`crate::service::Service::wake`]
//! names while a session runs. With no connection it waits for one, at most [`IDLE`],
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
//! process's or the machine's -- takes the socket out of the wait for a
//! pause that doubles with each failure in a row, while the connections
//! held are served, as every accepting socket of atomos's
//! ([`atomos_serving::accepting::Polled`]); its run is said at every
//! doubling, and its end once.
//!
//! **One call at a time per connection.** `Watch` and `Uses` answer for as
//! long as the caller listens; a connection that calls again while it is
//! answered, sends what is no call, or a message longer than
//! [`crate::interface::LONGEST`], is ended. At most [`CONNECTIONS`] are
//! held; one more is closed at once.

use std::collections::BTreeMap;
use std::io::{PipeReader, PipeWriter, Read as _, Write as _};
use std::os::fd::BorrowedFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender};
use std::time::{Duration, Instant, SystemTime};

use atomos_cryptography::tls::revocation::Checked;
use atomos_error::said;
use atomos_journal::Priority;
use atomos_journal::message::location::{
    LOCATION_CALLER_REFUSED, LOCATION_LOOKUP_FAILED, LOCATION_LOOKUP_WITHOUT_SERVICE,
    LOCATION_OFFSET_DRAWN_AFRESH, LOCATION_OFFSET_NOT_MOVED, LOCATION_SERVICE_STARTED,
    LOCATION_SERVICE_STOPPED, LOCATION_SESSION_STARTED,
};
use atomos_revocation::machine::Renewal;
use atomos_secret::SecretString;
use atomos_serving::accepting::{Accepted, Polled};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::replacement::{Attributes, Existing, replace};
use atomos_varlink::connection::{Connection, Descriptors, Filled};
use atomos_varlink::message::{Message, Reply};
use atomos_varlink::service::{Failure, Info};

use crate::coarsening::Offset;
use crate::interface::{self, LONGEST, Request, TOO_MANY};
use crate::lookup::Answer;
use crate::ranking::Ask;
use crate::service::{Full, Out, Outcome, Service};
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
pub const LOOKUP: Duration = atomos_http_agent::policy::LOCATION.deadline();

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
/// nobody asked for `idle` ([`IDLE`] on a machine): the exit status. Its
/// lookups' TLS judges each chain as `checked` says -- the machine's
/// revocation source, made once in its `main` --, and its loop renews that
/// source by `renewal`, where it is handed one ([`serve`]).
pub fn run(
    listener: Option<UnixListener>,
    places: &Places,
    idle: Duration,
    (checked, renewal): (Checked, Option<Renewal>),
    journal: &mut dyn atomos_journal::Journal,
) -> u8 {
    let Some(listener) = listener else {
        crate::journal::not_started(
            journal,
            "it is started by its socket alone, and systemd handed it none",
        );
        return 1;
    };
    let settings = match std::fs::read(&places.settings)
        .map_err(|error| said(&error))
        .and_then(|text| crate::settings::Settings::read(&text).map_err(|error| said(&error)))
    {
        Ok(settings) => settings,
        Err(why) => {
            crate::journal::not_started(
                journal,
                format_args!("the location's settings could not be read: {why}"),
            );
            return 1;
        }
    };
    let lookup = &settings.lookup;
    let key = if lookup.service.keyed() {
        match credential(places.credentials.as_deref()) {
            Ok(key) => Some(key),
            Err(unkeyed) => {
                crate::journal::not_started(journal, said(&unkeyed));
                return 1;
            }
        }
    } else {
        None
    };
    let client = atomos_https::Client::new(atomos_http_agent::policy::LOCATION, checked)
        .reaching(&lookup.url);
    let asker = crate::asking::Asker::new(
        client,
        &lookup.url,
        key.as_ref().map(SecretString::expose_secret),
    );
    let look: Look = Arc::new(move |body: &[u8]| asker.ask(body));
    let offset = match kept_offset(&places.offset, hour_of(SystemTime::now()), journal) {
        Ok(offset) => offset,
        Err(error) => {
            crate::journal::not_started(
                journal,
                format_args!("the offset could not be kept: {}", said(&error)),
            );
            return 1;
        }
    };
    // Said once nothing more can keep it from serving.
    journal.say(Priority::Info, &LOCATION_SERVICE_STARTED, settings.said());
    let running = Running {
        offset: places.offset.clone(),
        look: Some(look),
        idle,
        callers: settings.callers.clone(),
        peers: places.peers.clone(),
    };
    serve(listener, Service::new(offset), &running, renewal, journal)
}

/// A lookup: the request's body in, the service's answer out.
pub type Look = Arc<dyn Fn(&[u8]) -> Result<Answer, crate::asking::Error> + Send + Sync>;

/// A lookup's answer, as its thread hands it to the loop.
type Answered = (Ask, Result<Answer, crate::asking::Error>);

/// The offset kept at `path`, moved on to `hour` (`moved_on`); or, where
/// none is kept or what is kept does not read, one drawn afresh and kept
/// there -- the latter said in `journal`, since an application could
/// average the answers of two offsets. A fresh one is served only once it
/// is kept, so that a start after a write refused cannot draw a second
/// offset; one that was kept is served whether or not it could be moved,
/// so that a start on a full place needs no room (startsonfullplace).
///
/// # Errors
///
/// What the machine's randomness, the file's read other than its absence,
/// or a fresh offset's write fails with.
pub fn kept_offset(
    path: &std::path::Path,
    hour: u64,
    journal: &mut dyn atomos_journal::Journal,
) -> Result<Offset, std::io::Error> {
    let entropy = entropy()?;
    let unread = match std::fs::read_to_string(path) {
        Ok(text) => match Offset::read(&text) {
            Ok(kept) => return Ok(moved_on(kept, hour, entropy, path, journal)),
            Err(error) => Some(error),
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    let offset = Offset::drawn(hour, entropy);
    keep(path, &offset)?;
    // Said once it answers: a fresh offset not kept answers nobody.
    if let Some(error) = unread {
        journal.say(
            Priority::Warning,
            &LOCATION_OFFSET_DRAWN_AFRESH,
            format_args!("the kept offset is drawn afresh: {}", said(&error)),
        );
    }
    Ok(offset)
}

/// `kept`, the offset kept at `path`, moved on to `hour` by `entropy` and
/// kept there where it moved -- nothing written where it stands as it is.
/// Where the moved one cannot be kept, that is said in `journal` and `kept`
/// goes on standing, unmoved, until the next hour tries again
/// ([`Offset::standing_at`]): an application is answered by the offset it
/// was answered by before, never by one the disk does not hold, which a
/// start after it could not find again.
fn moved_on(
    kept: Offset,
    hour: u64,
    entropy: [u8; 16],
    path: &std::path::Path,
    journal: &mut dyn atomos_journal::Journal,
) -> Offset {
    let moved = kept.at(hour, entropy);
    if moved == kept {
        return kept;
    }
    match keep(path, &moved) {
        Ok(()) => moved,
        Err(error) => {
            journal.say(
                Priority::Warning,
                &LOCATION_OFFSET_NOT_MOVED,
                format_args!(
                    "the offset stands unmoved, since it could not be kept: {}",
                    said(&error)
                ),
            );
            kept.standing_at(hour)
        }
    }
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
    /// The lookup of the service the settings name: the program's always;
    /// a loop a test starts may run without one, and finds nothing.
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
    Info::of("atomos-location", &[interface::DEFINITION])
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
    /// The machine's randomness, which moves the offset on to the hour,
    /// could not be read.
    #[error("the offset could not be moved on")]
    Moved(#[source] std::io::Error),
    /// The wait for the socket, the pipe and the connections failed.
    #[error("the wait for its socket failed")]
    Wait(#[source] atomos_syscall_process::Errno),
    /// The loop that accepts the socket's connections could not be made,
    /// or its look failed.
    #[error("the accepting of its socket failed")]
    Accept(#[source] atomos_serving::Error),
}

/// Serve `listener` with `service` until nobody has asked for the idle
/// time: the exit status, 0 at that end, and 1 where it [`Stopped`] --
/// said in `journal`. The machine's revocation source is renewed by
/// `renewal` at each event of its lists, waited for in the same poll(2);
/// a loop a test starts may run without one.
pub fn serve(
    listener: UnixListener,
    service: Service,
    running: &Running,
    renewal: Option<Renewal>,
    journal: &mut dyn atomos_journal::Journal,
) -> u8 {
    match served(listener, service, running, renewal, journal) {
        Ok(()) => 0,
        Err(stopped) => {
            journal.say(Priority::Error, &LOCATION_SERVICE_STOPPED, said(&stopped));
            1
        }
    }
}

/// [`serve`]'s loop, until the idle time passed or it [`Stopped`].
fn served(
    listener: UnixListener,
    mut service: Service,
    running: &Running,
    mut renewal: Option<Renewal>,
    journal: &mut dyn atomos_journal::Journal,
) -> Result<(), Stopped> {
    let (reader, writer) = std::io::pipe().map_err(Stopped::Pipe)?;
    let waker = Arc::new(writer);
    listener.set_nonblocking(true).map_err(Stopped::Blocking)?;
    let mut polled = Polled::new(atomos_serving::accepting::Accepting::new(listener, SOCKET))
        .map_err(|error| Stopped::Accept(error.into()))?;
    let callers = rules(running);
    let (answers, answered) = std::sync::mpsc::channel();
    let mut held: BTreeMap<u64, Held> = BTreeMap::new();
    let mut next = 0_u64;
    let mut accepting = Accepting::default();
    let mut last = Instant::now();
    loop {
        let now = Instant::now();
        let boot = boot_time();
        let hour = hour_of(SystemTime::now());
        if hour > service.offset().hour() {
            let entropy = entropy().map_err(Stopped::Moved)?;
            let moved = moved_on(*service.offset(), hour, entropy, &running.offset, journal);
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
        // A pause of the socket's bounds the wait too: its end watches the
        // socket again.
        let timeout = [idle_left, service.wake(boot), polled.left(now)]
            .into_iter()
            .flatten()
            .min();
        let lists = renewal.as_ref().and_then(Renewal::events);
        let (woken, readable, renewed) =
            wait(&polled, &reader, &held, lists, timeout).map_err(Stopped::Wait)?;
        if renewed && let Some(renewal) = &mut renewal {
            renewal.renew();
        }
        if woken {
            took(&reader, &answered, &mut service, journal);
        }
        accepted(
            &mut polled,
            (&mut held, &mut next),
            (running, &callers, &mut accepting),
            journal,
        )?;
        held.retain(|id, connection| {
            let kept = !readable.contains(id) || read(*id, connection, &mut service, journal);
            if !kept {
                service.ended(*id);
            }
            kept
        });
    }
}

/// Wait for the socket's accepting, the lookups' pipe, every connection
/// and the revocation lists' events, `lists`, where there are any, at most
/// `timeout`: whether a lookup answered, which connections are ready, and
/// whether the lists changed. What the socket brought is taken after every
/// wait, ready or not ([`accepted`]).
#[expect(
    clippy::disallowed_methods,
    reason = "a wait of its own over poll(2), standing when the row came, granted until lane servingusers3 takes it onto the event loop, by 2027-03-26 (ci/owners.tsv, decision 0149)"
)]
fn wait(
    polled: &Polled<UnixListener>,
    wakes: &PipeReader,
    held: &BTreeMap<u64, Held>,
    lists: Option<BorrowedFd<'_>>,
    timeout: Option<Duration>,
) -> Result<(bool, Vec<u64>, bool), atomos_syscall_process::Errno> {
    let mut descriptors = vec![
        PollFd::new(polled, PollFlags::IN),
        PollFd::new(wakes, PollFlags::IN),
    ];
    let ids: Vec<u64> = held.keys().copied().collect();
    for connection in held.values() {
        descriptors.push(PollFd::new(
            &connection.connection,
            connection.connection.interest(),
        ));
    }
    // The lists' events last, after every connection's.
    if let Some(lists) = &lists {
        descriptors.push(PollFd::new(lists, PollFlags::IN));
    }
    let timeout = timeout.map(Timespec::from);
    atomos_syscall::event::poll(&mut descriptors, timeout.as_ref())?;
    let ready = |descriptor: &PollFd<'_>| !descriptor.revents().is_empty();
    let renewed = lists.is_some() && descriptors.last().is_some_and(ready);
    Ok((
        ready(&descriptors[1]),
        ids.into_iter()
            .zip(&descriptors[2..])
            .filter(|(_, descriptor)| ready(descriptor))
            .map(|(id, _)| id)
            .collect(),
        renewed,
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
                // The program is always told the service its settings
                // name (`Settings::lookup`, which every file writes); a
                // loop started without one -- a test's -- finds nothing.
                journal.say(
                    Priority::Error,
                    &LOCATION_LOOKUP_WITHOUT_SERVICE,
                    "a lookup was asked of no service",
                );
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
                journal.say(
                    Priority::Warning,
                    &LOCATION_LOOKUP_FAILED,
                    format_args!("a lookup failed: {}", said(&error)),
                );
                Outcome::Failed
            }
        };
        service.answered(ask, outcome, now);
    }
}

/// What the accepting of connections keeps from one to the next: how many
/// were refused.
#[derive(Debug, Default)]
struct Accepting {
    refused: u64,
}

impl Accepting {
    /// A connection refused for `refusal`: counted, and said in `journal`
    /// at the first refusal, the second, the fourth and on, so that a
    /// caller that connects without end fills no journal.
    fn refused(
        &mut self,
        refusal: &atomos_peer::Refusal,
        journal: &mut dyn atomos_journal::Journal,
    ) {
        self.refused = self.refused.saturating_add(1);
        if self.refused.is_power_of_two() {
            journal.say(
                Priority::Warning,
                &LOCATION_CALLER_REFUSED,
                format_args!(
                    "a connection is refused, {} so far: {}",
                    self.refused,
                    said(refusal)
                ),
            );
        }
    }
}

/// Who may call, as the one admission rule says it: a process of each unit
/// `running`'s settings name, its person logged in, in their order.
fn rules(running: &Running) -> Vec<atomos_peer::Rule<'_>> {
    running
        .callers
        .iter()
        .map(|caller| {
            atomos_peer::Rule::PersonUnit(atomos_peer::UserUnit {
                slice: SLICE,
                name: &caller.unit,
            })
        })
        .collect()
}

/// What the socket brought since the last wait, taken without a wait: each
/// connection judged and held ([`admitted`]), and each line of a run of
/// failures to accept, of its end or of the socket's, said.
///
/// # Errors
///
/// [`Stopped::Accept`], where the look of the socket's loop failed.
fn accepted(
    polled: &mut Polled<UnixListener>,
    (held, next): (&mut BTreeMap<u64, Held>, &mut u64),
    (running, callers, accepting): (&Running, &[atomos_peer::Rule<'_>], &mut Accepting),
    journal: &mut dyn atomos_journal::Journal,
) -> Result<(), Stopped> {
    let taken = polled
        .taken()
        .map_err(|error| Stopped::Accept(error.into()))?;
    for accepted in taken {
        match accepted {
            Accepted::Connection(stream) => {
                admitted(stream, (held, next), (running, callers, accepting), journal);
            }
            Accepted::Resumed((priority, message, line))
            | Accepted::Refused {
                said: Some((priority, message, line)),
                ..
            }
            | Accepted::Shut((priority, message, line)) => journal.say(priority, message, line),
            // A failure of a run's that is not said.
            Accepted::Refused { said: None, .. } => {}
        }
    }
    Ok(())
}

/// The connection `stream`, judged, and held while its person has room; a
/// caller that may not call is closed and counted ([`Accepting::refused`]).
fn admitted(
    stream: UnixStream,
    (held, next): (&mut BTreeMap<u64, Held>, &mut u64),
    (running, callers, accepting): (&Running, &[atomos_peer::Rule<'_>], &mut Accepting),
    journal: &mut dyn atomos_journal::Journal,
) {
    let judged = match judged(&stream, &running.peers, callers) {
        Ok(judged) => judged,
        Err(refusal) => {
            accepting.refused(&refusal, journal);
            return;
        }
    };
    if !has_room(held, judged.user().uid()) {
        return;
    }
    held.insert(*next, holding(&judged, stream, running));
    *next += 1;
}

/// A connection of a caller `judged`, held: its calls are its user's, and
/// may be what the unit it was judged as may call.
fn holding(judged: &atomos_peer::Admitted, stream: UnixStream, running: &Running) -> Held {
    Held {
        connection: Connection::new(stream, LONGEST, Descriptors::Refused),
        role: Role::Calling,
        person: judged.user().uid(),
        may: running.callers[judged.rule()].methods.clone(),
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

/// The caller at the other end of `stream`, judged: admitted by one of
/// `callers` -- a process of a logged-in person, in one of the units of
/// that person's service manager the settings name; the verdict its index
/// --, as the kernel names it.
fn judged(
    stream: &UnixStream,
    peers: &atomos_peer::Roots,
    callers: &[atomos_peer::Rule<'_>],
) -> Result<atomos_peer::Admitted, atomos_peer::Refusal> {
    atomos_peer::Caller::of(stream)?.admitted(peers, callers)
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

/// What `connection` sent, read and answered: whether it is kept.
fn read(
    id: u64,
    connection: &mut Held,
    service: &mut Service,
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
                            journal.say(
                                Priority::Info,
                                &LOCATION_SESSION_STARTED,
                                format_args!("{application} asks where the machine is"),
                            );
                            continue;
                        }
                        Err(Full(_)) => Reply::failed(TOO_MANY, atomos_json::Map::new()),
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
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use atomos_journal::message::location::LOCATION_CALLER_REFUSED;
    use atomos_journal::{Priority, Recording};
    use atomos_serving::accepting::{Accepting as Listening, FIRST_PAUSE, Polled};
    use atomos_testkit::timeout::Timeout;
    use atomos_varlink::connection::{Connection, Descriptors};

    use super::{
        Accepting, CONNECTIONS, Held, IDLE, Role, Running, SOCKET, accepted, act, has_room, rules,
    };
    use crate::accuracy::{Accuracy, Grant};
    use crate::interface::LONGEST;
    use crate::service::Out;
    use crate::settings::{Caller, Method};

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
        let mut journal = Recording::default();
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
        assert_eq!(journal, Recording::default());
    }

    /// Requirement: a caller refused again and again fills no journal (the
    /// module's comment, rulebook R22.35): its refusals are counted, and
    /// said at the first, the second, the fourth, the eighth and on.
    /// Technique: boundary values, a refusal before and after each power of
    /// two up to the ninth. Oracle: the entries of the message a recording
    /// kept after each refusal -- counted, never read for their prose -- each
    /// a warning that names the refusal.
    #[test]
    fn refusals_are_said_at_the_first_the_second_the_fourth_and_on() {
        let mut accepting = Accepting::default();
        let mut journal = Recording::default();
        let refusal = atomos_peer::Refusal::Unnamable {
            unit: "no/unit".to_owned(),
        };
        let mut counted = Vec::new();
        for _ in 0..9 {
            accepting.refused(&refusal, &mut journal);
            counted.push(journal.of(&LOCATION_CALLER_REFUSED).len());
        }
        assert_eq!(counted, [1, 2, 2, 3, 3, 3, 3, 4, 4]);
        assert_eq!(journal.said(), [LOCATION_CALLER_REFUSED.id; 4]);
        let named = atomos_error::said(&refusal);
        for entry in &journal.entries {
            assert_eq!(entry.priority, Priority::Warning);
            assert!(entry.text.ends_with(&format!(": {named}")), "{entry:?}");
        }
    }

    /// The test that runs alone in a child, its table of descriptors full.
    const CHILD: &str = "ATOMOS_LOCATION_PROGRAM_CHILD";

    /// A connection the service has no descriptor for: refused and said at
    /// the error level by a look that returns at once, the socket out of
    /// the loop's wait for the first pause, which bounds that wait; the
    /// pause past and a descriptor free, the waiting connection taken and
    /// judged -- a caller of no unit the settings name, refused -- and the
    /// run's end said.
    #[test]
    fn out_of_descriptors_the_socket_leaves_the_wait_for_its_pause_and_takes_the_freed_one() {
        let name = "program::tests::out_of_descriptors_the_socket_leaves_the_wait_for_its_pause_and_takes_the_freed_one";
        if std::env::var_os(CHILD).is_none() {
            let output =
                atomos_testkit::run::Run::new(std::env::current_exe().expect("the test binary"))
                    .args(["--exact", name, "--test-threads=1"])
                    .env(CHILD, "1")
                    .timeout(Timeout::Answer)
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
        // Shallow enough for a socket's address (§5d rule 31).
        let directory = atomos_testkit::shallow::directory("location").expect("a directory");
        let path = directory.path().join("socket");
        let listener = UnixListener::bind(&path).expect("bound");
        listener.set_nonblocking(true).expect("made not to wait");
        let mut polled = Polled::new(Listening::new(listener, SOCKET)).expect("held");
        let running = Running {
            offset: "/nonexistent/offset".into(),
            look: None,
            idle: IDLE,
            callers: vec![Caller {
                unit: "atomos-portal.service".to_owned(),
                methods: vec![Method::Watch],
            }],
            peers: atomos_peer::Roots {
                groups: "/nonexistent/groups".into(),
                users: "/nonexistent/users".into(),
                sessions: "/nonexistent/sessions".into(),
            },
        };
        let callers = rules(&running);
        let (mut held, mut next, mut accepting) = (BTreeMap::new(), 0_u64, Accepting::default());
        let mut journal = Recording::default();
        let _client = UnixStream::connect(&path).expect("connected");
        let mut full = atomos_testkit::descriptors::Full::held();
        assert!(atomos_testkit::peers::readable(&polled, Timeout::Answer));
        accepted(
            &mut polled,
            (&mut held, &mut next),
            (&running, &callers, &mut accepting),
            &mut journal,
        )
        .expect("looked");
        let [failed] = journal.entries.as_slice() else {
            panic!("one failure said: {journal:?}");
        };
        assert_eq!(failed.priority, Priority::Error, "{journal:?}");
        assert!(
            failed.text.starts_with(&format!(
                "{SOCKET}: a connection could not be accepted, 1 time(s) in a row: "
            )) && failed.text.contains("(os error 24); asked again in 10 ms"),
            "{journal:?}"
        );
        assert_eq!((held.len(), accepting.refused), (0, 0));
        // Nothing slept: the pause is ahead, and bounds the loop's wait,
        // out of which the socket is while it runs, though the connection
        // waits.
        let left = polled
            .left(Instant::now())
            .expect("the pause bounds the wait");
        assert!(left <= FIRST_PAUSE, "{left:?}");
        assert!(!atomos_testkit::peers::readable_within(&polled, left));
        full.free();
        // The pause past: the socket is watched again, and nothing more is
        // said yet.
        accepted(
            &mut polled,
            (&mut held, &mut next),
            (&running, &callers, &mut accepting),
            &mut journal,
        )
        .expect("looked");
        assert_eq!(polled.left(Instant::now()), None);
        assert_eq!(journal.entries.len(), 1, "{journal:?}");
        assert!(atomos_testkit::peers::readable(&polled, Timeout::Answer));
        accepted(
            &mut polled,
            (&mut held, &mut next),
            (&running, &callers, &mut accepting),
            &mut journal,
        )
        .expect("looked");
        let [_, resumed, judged] = journal.entries.as_slice() else {
            panic!("the run's end and the connection judged: {journal:?}");
        };
        assert_eq!(resumed.priority, Priority::Info);
        assert_eq!(
            resumed.text,
            format!("{SOCKET}: accepting again, after 1 failure(s) in a row")
        );
        assert_eq!(judged.priority, Priority::Warning);
        assert_eq!(journal.of(&LOCATION_CALLER_REFUSED).len(), 1, "{journal:?}");
        assert_eq!((held.len(), accepting.refused), (0, 1));
        drop(full);
    }
}
