// SPDX-License-Identifier: Apache-2.0

//! The program: the person's store opened under the session's key, the
//! name `org.freedesktop.secrets` taken on the person's session bus, and
//! every call on it answered by [`crate::service`] on one thread, in order
//! -- no executor, no thread of its own (decision 0242) --, all of it
//! waited for on the serving loop ([`atomos_serving`]).
//!
//! **One way in.** The session bus, for every client of the API, each
//! secret on it encrypted to its caller's session ([`crate::transfer`]).
//!
//! **Who asks.** Every caller is told by its process, never by what it
//! says of itself: the pidfd the bus hands over for a sender
//! (`GetConnectionCredentials`' `ProcessFD`, [`Connection::credentials`]),
//! placed by `atomos_peer::unit::placed` in the unit of the person's
//! service manager it runs in, and still alive once read (decision 0216).
//! A sender is told once, at its first call, and forgotten when its name
//! leaves the bus. A bus that hands over no pidfd tells nothing, and is
//! never trusted by a process number.
//!
//! **What it says.** Every secret handed out or kept, by its item's number
//! in its collection and to which program by its unit -- never the secret,
//! and never its label, which an app writes for the person and is their
//! content (CONTRIBUTING §12d) -- so that the journal tells the person
//! which program read what.
//!
//! **Nothing read is left unanswered.** The loop waits on the bus only
//! once its connection holds no message read already -- one that came
//! while a call waited, or in the bytes last read -- which its descriptor
//! would never say again: the connection is a source of the loop that the
//! loop asks before it waits ([`atomos_dbus::waiting`]).
//!
//! **Its end.** The session bus gone ends it, as the session ends; and
//! systemd's word to stop, `SIGTERM`, which the person's service manager
//! sends it as the session ends, before the bus it is ordered after: read
//! by the loop's own source of signals, between two rounds, so that a call
//! in hand is answered and a change kept whole before it ends, said, and
//! the manager told it stops.
//!
//! **What it leaves.** The provider makes itself undumpable at its start:
//! no core of its memory is written, and no other process of the person's
//! may trace it or read its memory -- because the service manager executes
//! it in the machine's user namespace: in one of the person's own she would
//! hold the capability the kernel asks of a tracer.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, SystemTime};

use atomos_dbus::address::{self, Bus};
use atomos_dbus::connection::{self, Connection, Credentials, REPLY_TIMEOUT};
use atomos_dbus::matching::{self, MatchRule};
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::specified::{BUS, BUS_PATH};
use atomos_dbus::value::Value;
use atomos_dbus::waiting::Source;
use atomos_directories::{Base, Directories};
use atomos_error::said;
use atomos_event_loop::PostAction;
use atomos_journal::entry::Entry;
use atomos_journal::message::secret_service::{
    SECRET_SERVICE_CHANGE_UNDONE, SECRET_SERVICE_SERVING, SECRET_STORE_LOST,
};
use atomos_journal::notify::Supervisor;
use atomos_journal::{Journal, Priority};
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_peer::unit::Placement;
use atomos_serving::Ended;
use atomos_syscall_process::kept::Directory;
use atomos_syscall_process::process::Signal;

use crate::service::{Caller, Outcome, Program, Service};
use crate::store;
use crate::transfer::Peer;
use crate::unlock;

/// The name the provider takes on the session bus: the specification's.
pub const NAME: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.secrets");

/// The provider's directory, under the person's data directory.
pub const DIRECTORY: &str = "atomos-secret-service";

/// How long a call to the bus, or the sending of an answer, is waited on:
/// every D-Bus library's patience by default, [`REPLY_TIMEOUT`].
const PATIENCE: Duration = REPLY_TIMEOUT;

/// The most senders on the bus told and remembered at once; one past it is
/// told again at each call.
pub const MOST_KNOWN: usize = 4096;

/// `RequestName`'s flag: no queue -- another provider holds the name, or
/// this one does.
const DO_NOT_QUEUE: u32 = 4;

/// Where the program keeps and finds things.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Places {
    /// The person's directory of the provider: the store and its key.
    pub data: PathBuf,
    /// The session bus's address.
    pub bus: String,
}

/// Why the provider did not start, or stopped serving.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The process could not be made undumpable.
    #[error("the provider could not be made undumpable")]
    Undumpable(#[source] std::io::Error),
    /// A directory of the provider's is not the person's alone, or could
    /// not be made so ([`atomos_syscall::fs::alone`]). Named by its role,
    /// never by its path: the data directory is below the person's home,
    /// which the journal does not hold (CONTRIBUTING §12d).
    #[error("the provider's {role} directory could not be taken as the person's alone")]
    Directory {
        /// Which: `data`, its one directory.
        role: &'static str,
        /// Why.
        #[source]
        source: atomos_syscall::fs::NotAlone,
    },
    /// A directory of the provider's, the person's alone, could not be
    /// opened as its kept place ([`atomos_syscall_process::kept`]); named
    /// by its role, as [`Error::Directory`] is.
    #[error("the provider's {role} directory could not be opened as its kept place")]
    Kept {
        /// Which: `data`, its one directory.
        role: &'static str,
        /// What the kernel said.
        #[source]
        source: std::io::Error,
    },
    /// The store's key could not be had.
    #[error("the store's key could not be had")]
    Key(#[from] unlock::Error),
    /// The store could not be opened.
    #[error("the secrets' store could not be opened")]
    Store(#[from] store::Error),
    /// The session bus could not be reached.
    #[error("the session bus {address} could not be reached")]
    Unreached {
        /// Its address.
        address: String,
        /// Why.
        #[source]
        source: connection::Error,
    },
    /// The name could not be asked for.
    #[error("{NAME} could not be asked for")]
    Unasked(#[source] connection::Error),
    /// Another program holds the name.
    #[error(
        "another program holds {NAME} on the session bus: one provider of a person's secrets at a \
         time"
    )]
    Taken,
    /// The rule the bus's signals are asked for by is none.
    #[error("the rule of the bus's signals is none")]
    Rule(#[source] matching::Error),
    /// The bus's signals could not be asked for.
    #[error("the bus's signals could not be asked for")]
    Unmatched(#[source] connection::Error),
    /// The bus could not be made a source of the loop.
    #[error("the bus could not be waited for")]
    Unwaited(#[source] atomos_dbus::waiting::Error),
    /// The serving loop, with its source of the stop signals, could not be
    /// made: another thread runs, among the causes.
    #[error("the provider's loop could not be made")]
    Unmade(#[source] atomos_serving::Error),
    /// The serving loop failed.
    #[error(transparent)]
    Loop(#[from] atomos_serving::Error),
    /// The loop ended with nothing failed, which no stop asks of it.
    #[error("the provider's loop ended")]
    Ended,
    /// The session bus went away: the session's end.
    #[error("the session bus went away")]
    Gone(#[source] connection::Error),
}

impl Error {
    /// What [`unlock::kept`] could not have: the store, as
    /// [`Error::Store`] -- a store lost among them ([`store::Error::Lost`])
    /// -- and the key otherwise, as [`Error::Key`].
    fn had(error: unlock::Error) -> Self {
        match error {
            unlock::Error::Store(store) => Self::Store(*store),
            key => Self::Key(key),
        }
    }
}

/// Why a caller's program could not be told.
#[derive(Debug, thiserror::Error)]
pub enum Unidentified {
    /// The bus did not say who it is: it was not asked, did not answer,
    /// refused, or handed over no pidfd of it.
    #[error("the bus did not say who it is")]
    Unasked(#[source] connection::Error),
    /// It is not admitted: of another user than the person
    /// ([`CALLERS`]).
    #[error("it may not call")]
    Unadmitted(#[source] atomos_peer::Refusal),
    /// Where its process runs could not be read.
    #[error("where its process runs could not be read")]
    Unplaced(#[source] atomos_peer::Refusal),
}

/// Why the program could not find its places.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unplaced {
    /// The session names no home, where it names no data directory.
    #[error("the session names no home (HOME): the provider runs in a person's session")]
    Home,
    /// The session names no session bus, or its variable holds what is no
    /// text.
    #[error(transparent)]
    Bus(#[from] address::Unnamed),
}

impl Places {
    /// The places of the session whose environment `variable` reads: the
    /// XDG base directories' data directory, as the person's service
    /// manager sets it, and the session bus where atomos-dbus finds it
    /// ([`atomos_dbus::address::of`]).
    ///
    /// # Errors
    ///
    /// [`Unplaced`] where the session names no home where it names no data
    /// directory, names no session bus, or its bus's variable holds what is
    /// no text.
    pub fn of_the_session(variable: &dyn Fn(&str) -> Option<OsString>) -> Result<Self, Unplaced> {
        let directories = Directories::of(|name| variable(name.word()));
        let data = directories.base(Base::Data).map_err(|_| Unplaced::Home)?;
        let bus = address::of(Bus::Session, variable)?;
        Ok(Self {
            data: data.join(DIRECTORY),
            bus,
        })
    }
}

/// What an answer says, said to the journal before the answer is sent: a
/// change that could not be kept as an error, and every secret handed out
/// or kept as an audit record (decision 0256 §3), at info, said whole
/// however often a client asks, never left out for its number.
fn said_of(outcome: &Outcome, journal: &mut dyn Journal) {
    if let Some(failed) = &outcome.failed {
        journal.say(Priority::Error, &SECRET_SERVICE_CHANGE_UNDONE, failed);
    }
    for audit in &outcome.said {
        journal.record(
            &Entry::new(Priority::Info, audit.message, &audit.text)
                .with(&audit.fields)
                .audited(),
        );
    }
}

/// The seconds since the epoch.
fn now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// Serves the person's secrets until the session bus goes away or one of
/// `stop_on` comes -- `SIGTERM`, the service manager's word to stop --:
/// 0 where a stop signal ended it, said; 1 where the bus went, as where
/// the store or the bus could not be had at the start -- either said.
/// `supervisor` is told it is ready once it serves, and that it stops.
///
/// Every caller's process is read under `processes`: `/proc` on a machine.
pub fn serve(
    places: &Places,
    processes: &Path,
    supervisor: &mut dyn Supervisor,
    journal: &mut dyn Journal,
    stop_on: &[Signal],
) -> u8 {
    let why = match serving(places, processes, supervisor, journal, stop_on) {
        Ok(signal) => {
            crate::journal::ended(
                journal,
                Priority::Notice,
                format!("ends, as {signal} asked"),
            );
            return 0;
        }
        Err(why) => why,
    };
    // The session bus gone is how the provider ends at the session's end,
    // and a loop that cannot go on ends it too; anything else kept it from
    // starting.
    if matches!(
        why,
        Error::Gone(_) | Error::Unwaited(_) | Error::Loop(_) | Error::Ended
    ) {
        crate::journal::ended(journal, Priority::Error, said(&why));
    } else if matches!(why, Error::Store(store::Error::Lost)) {
        // What the person kept is lost: said as such, never an empty store.
        journal.say(Priority::Error, &SECRET_STORE_LOST, said(&why));
    } else {
        crate::journal::not_started(journal, said(&why));
    }
    1
}

/// The provider's state while it serves.
struct Provider {
    processes: PathBuf,
    service: Service,
    /// The session bus, shared with its source in the loop.
    bus: Rc<RefCell<Connection>>,
    changes: MatchRule,
    /// The senders on the bus told, by their unique names.
    known: BTreeMap<String, Program>,
    uid: u32,
    /// Whether the bus was readable since the last round, as its source
    /// in the loop says.
    bus_ready: bool,
    /// Why the provider cannot go on, once something said so.
    failed: Option<Error>,
}

/// The start, and the loop: the stop signal that ended it, or why it
/// ended, or never began.
fn serving(
    places: &Places,
    processes: &Path,
    supervisor: &mut dyn Supervisor,
    journal: &mut dyn Journal,
    stop_on: &[Signal],
) -> Result<Signal, Error> {
    // The stop signals blocked first, while the program runs its one
    // thread: one that comes while the store opens waits for the loop.
    let serving = atomos_serving::Service::new(stop_on).map_err(Error::Unmade)?;
    // No core of the person's secrets is ever written, and no other process
    // of the person's may trace the provider or read its memory.
    atomos_syscall::process::set_dumpable(false)
        .map_err(std::io::Error::from)
        .map_err(Error::Undumpable)?;
    let kept = made(&places.data, "data")?;
    let (key, store) = unlock::kept(&kept, &places.data, now()).map_err(Error::had)?;
    let mut bus = Connection::open(&places.bus, PATIENCE).map_err(|source| Error::Unreached {
        address: places.bus.clone(),
        source,
    })?;
    let taken = bus
        .request_name(NAME, DO_NOT_QUEUE, PATIENCE)
        .map_err(Error::Unasked)?;
    if taken != 1 {
        return Err(Error::Taken);
    }
    // Every unique name's departure, which closes its sessions: a peer's
    // lifetime, not one well-known name's owner, so no follower of a name
    // (`atomos_dbus::owner`) but the bus's word of every name, its sender
    // the bus alone.
    let changes = MatchRule::new()
        .kind(Kind::Signal)
        .sender(BUS.word())
        .and_then(|rule| rule.interface(BUS.word()))
        .and_then(|rule| rule.member(atomos_dbus::owner::NAME_OWNER_CHANGED))
        .and_then(|rule| rule.path(BUS_PATH))
        .map_err(Error::Rule)?;
    bus.add_match(&changes, PATIENCE)
        .map_err(Error::Unmatched)?;
    // The key twice: the service seals each secret under it, and keeping
    // seals the whole, once the key is proven on the disk.
    let sealing = atomos_secret::SecretBox::copied(key.key().expose_secret());
    let keep = keeping(places.data.clone(), kept, key);
    let provider = Provider {
        processes: processes.to_owned(),
        service: Service::new(store, sealing, keep),
        bus: Rc::new(RefCell::new(bus)),
        changes,
        known: BTreeMap::new(),
        uid: atomos_syscall::process::getuid().as_raw(),
        bus_ready: false,
        failed: None,
    };
    let store = provider.service.store();
    journal.say(
        Priority::Info,
        &SECRET_SERVICE_SERVING,
        format!(
            "serves the person's {} secrets in {} collections, as {NAME} on the session bus",
            store.items(),
            store.collections.len(),
        ),
    );
    provider.run(serving, supervisor, journal)
}

/// How the store in `data`, the kept place `kept`, is kept under `key`:
/// each change sealed whole under it and written, the key proven on the
/// disk before the first change ([`unlock::Kept::proven`]) -- a key whose
/// proof fails, as on a full home, seals nothing, and the change is
/// refused and undone as any change that cannot be kept.
fn keeping(
    data: PathBuf,
    kept: Directory,
    mut key: unlock::Kept,
) -> impl FnMut(&[u8]) -> Result<(), store::Error> + 'static {
    move |bytes: &[u8]| store::keep(bytes, &data, key.proven(&kept)?)
}

/// `directory`, the provider's `role` directory, the person's alone: made
/// so where it is not there, and where it is, read and never written
/// ([`atomos_syscall::fs::alone`]) -- the provider starts on a home that
/// takes no write, a full one, as it needs nothing written to start; and a
/// directory somebody opened to others, or gave to somebody else, is
/// refused with what differs, never set back by the provider. Then opened
/// as the provider's kept place ([`atomos_syscall_process::kept`]).
fn made(directory: &Path, role: &'static str) -> Result<Directory, Error> {
    atomos_syscall::fs::alone(directory, atomos_syscall::process::geteuid())
        .map_err(|source| Error::Directory { role, source })?;
    Directory::handed(directory).map_err(|source| Error::Kept { role, source })
}

impl Provider {
    /// The loop, `serving`: every message on the bus answered, until the
    /// bus goes or a stop signal comes -- which one.
    fn run(
        mut self,
        mut serving: atomos_serving::Service<Self>,
        supervisor: &mut dyn Supervisor,
        journal: &mut dyn Journal,
    ) -> Result<Signal, Error> {
        let handle = serving.handle();
        let bus = Source::new(Rc::clone(&self.bus)).map_err(Error::Unwaited)?;
        handle
            .insert_source(bus, |(), provider: &mut Self| {
                provider.bus_ready = true;
                PostAction::Continue
            })
            .map_err(atomos_serving::Error::from)?;
        let stop = serving.stop();
        let ended = serving.serve(&mut self, supervisor, |provider| {
            let turned = provider.round(journal);
            provider.failed = provider.failed.take().or(turned.err());
            if provider.failed.is_some() {
                stop.stop();
            }
            None
        })?;
        // A failure of the dispatch the signal came in is the run's end.
        match ended {
            Ended::Signalled(signal) if self.failed.is_none() => Ok(signal),
            _ => Err(self.failed.take().unwrap_or(Error::Ended)),
        }
    }

    /// One round before each wait: the next message that came on the bus
    /// answered. A connection that still holds a message read already --
    /// what came on the bus while a call waited, or in the bytes last read
    /// -- has the loop look rather than wait, and is told again at once.
    fn round(&mut self, journal: &mut dyn Journal) -> Result<(), Error> {
        if std::mem::take(&mut self.bus_ready) {
            self.heard_on_the_bus(journal)?;
        }
        Ok(())
    }

    /// The next message on the bus, handled: the end where the bus went.
    fn heard_on_the_bus(&mut self, journal: &mut dyn Journal) -> Result<(), Error> {
        // Nothing whole yet, where the bus has written part of a message.
        let received = (self.bus.borrow_mut())
            .receive(Duration::ZERO)
            .map_err(Error::Gone)?;
        received.map_or(Ok(()), |message| {
            self.on_the_bus(&message, journal).map_err(Error::Gone)
        })
    }

    /// `message` from the bus handled: a call answered, a name that left
    /// followed.
    fn on_the_bus(
        &mut self,
        message: &Message,
        journal: &mut dyn Journal,
    ) -> Result<(), connection::Error> {
        match message.kind() {
            Kind::Signal if self.changes.matches(message) => {
                // A unique name that lost its owner: its sessions close.
                let body = message.body().unwrap_or_default();
                let left = (
                    body.first().and_then(Value::string),
                    body.get(2).and_then(Value::string),
                );
                if let (Some(name), Some("")) = left
                    && name.starts_with(':')
                {
                    self.service.left(&Peer(name.to_owned()));
                    self.known.remove(name);
                }
                Ok(())
            }
            Kind::MethodCall => {
                let sender = message
                    .sender()
                    .map_or_else(String::new, ToString::to_string);
                let program = self.program_on_the_bus(&sender);
                let caller = Caller {
                    peer: Peer(sender),
                    program,
                };
                let outcome = self.service.answer(message, &caller, now());
                said_of(&outcome, journal);
                let reply = outcome.reply.as_ref();
                reply.map_or(Ok(()), |reply| {
                    self.bus.borrow_mut().send(reply, PATIENCE).map(drop)
                })?;
                self.signalled(&outcome)
            }
            _ => Ok(()),
        }
    }

    /// The signals an answer causes, on the bus once it is sent.
    fn signalled(&mut self, outcome: &Outcome) -> Result<(), connection::Error> {
        for signal in &outcome.signals {
            self.bus.borrow_mut().send(signal, PATIENCE)?;
        }
        Ok(())
    }

    /// The program the bus's `sender` is: told at its first call, and
    /// remembered until its name leaves the bus.
    fn program_on_the_bus(&mut self, sender: &str) -> Program {
        if let Some(program) = self.known.get(sender) {
            return program.clone();
        }
        let program = told(
            (self.bus.borrow_mut())
                .credentials(sender, PATIENCE)
                .map_err(Unidentified::Unasked)
                .and_then(|credentials| identified(&credentials, self.uid, &self.processes)),
        );
        // Remembered while there is room, and only what was told: what
        // could not be -- a bus slow to answer, a file not read -- is asked
        // again at the next call.
        let remembered =
            self.known.len() < MOST_KNOWN && matches!(program, Program::Unit(_) | Program::Outside);
        self.known
            .extend(remembered.then(|| (sender.to_owned(), program.clone())));
        program
    }
}

/// Who may call the provider on the bus (decision 0242): any process of the
/// person it serves -- a rule of atomos-peer's
/// ([`atomos_peer::Rule::AnyUser`], decision 0216 as amended on
/// 2026-12-23) bound to the person ([`atomos_peer::PersonService`], the
/// person's-user bound), which reads nothing of the process: the user the
/// bus names the caller's.
pub const CALLERS: [atomos_peer::Rule<'static>; 1] = [atomos_peer::Rule::AnyUser];

/// Where the process the bus's `credentials` of a caller name runs
/// ([`Connection::credentials`]): a process admitted as the person `uid`'s
/// ([`CALLERS`]), placed by its pidfd with its files under `processes`, and
/// still there -- `None` outside the person's service manager.
///
/// # Errors
///
/// [`Unidentified::Unadmitted`] for a process of another user, and
/// [`Unidentified::Unplaced`] where it runs could not be read.
pub fn identified(
    credentials: &Credentials,
    uid: u32,
    processes: &Path,
) -> Result<Option<Placement>, Unidentified> {
    // A rule of the user alone reads no file: the machine's places are
    // never opened.
    atomos_peer::PersonService::new(uid, &CALLERS)
        .admitted_pidfd(
            &credentials.process,
            credentials.uid,
            &atomos_peer::Roots::machine(),
        )
        .map_err(Unidentified::Unadmitted)?;
    atomos_peer::unit::placed(&credentials.process, uid, processes).map_err(Unidentified::Unplaced)
}

/// The program a caller is, from what telling it came to.
#[must_use]
pub fn told(identified: Result<Option<Placement>, Unidentified>) -> Program {
    match identified {
        Ok(Some(placement)) => Program::Unit(placement),
        Ok(None) => Program::Outside,
        // Whose process the bus could not say is never served as the
        // person's: refused as one of another user is.
        Err(why @ (Unidentified::Unadmitted(_) | Unidentified::Unasked(_))) => {
            Program::Unadmitted(said(&why))
        }
        Err(why) => Program::Untold(said(&why)),
    }
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::kept::Directory;
    use atomos_syscall_process::replacement::injected;

    use super::keeping;
    use crate::store::{self, Store};
    use crate::unlock;

    /// Verifies: REQ-FILE-2. Technique: fault injection -- the syncs of a
    /// key found and of the store's next write failed in turn, through the
    /// replacement's seam. Oracle: specification (assurance-r6-1,
    /// secretsroom) -- the key is proven on the disk before the first change
    /// is sealed under it: where its proof fails, as on a full home, the
    /// store is not written and the change is refused; where the store's own
    /// write fails after the proof held, it is not either; the proof is made
    /// once per process, and the store then kept opens under the key.
    #[test]
    fn no_change_is_kept_under_a_key_not_proven_on_the_disk() {
        let dir = tempfile::tempdir().expect("a directory");
        let directory = || Directory::handed(dir.path()).expect("handed");
        // The person's first start: the key and the first store, made once.
        let (made, _) = unlock::kept(&directory(), dir.path(), 0).expect("made");
        let made = made.key().expose_secret().to_vec();
        let sealed = dir.path().join(store::FILE);
        let first = std::fs::read(&sealed).expect("the first store");
        let (found, _) = unlock::kept(&directory(), dir.path(), 1).expect("found");
        let mut keep = keeping(dir.path().to_owned(), directory(), found);
        let bytes = Store::first(1).bytes();
        // The key's first sync fails: unproven, nothing sealed under it.
        let failing = injected::syncs_failing(0, 1);
        let refused = keep(&bytes).expect_err("unproven");
        drop(failing);
        assert!(
            matches!(
                &refused,
                store::Error::Unproven(unlock::Error::File {
                    doing: "proven",
                    ..
                })
            ),
            "{}",
            atomos_error::said(&refused)
        );
        assert_eq!(std::fs::read(&sealed).expect("read"), first);
        // The key's two syncs pass, the store's first fails: proven first,
        // and the store not written.
        let failing = injected::syncs_failing(2, 1);
        let unkept = keep(&bytes).expect_err("the store's write failed");
        drop(failing);
        assert!(
            matches!(unkept, store::Error::File { .. }),
            "{}",
            atomos_error::said(&unkept)
        );
        assert_eq!(std::fs::read(&sealed).expect("read"), first);
        // Proven once: the next change syncs the store alone.
        let counted = injected::syncs_counted();
        keep(&bytes).expect("kept");
        assert_eq!(counted.taken(), 2, "the store's sync and its directory's");
        drop(counted);
        assert_eq!(
            std::fs::read(dir.path().join(unlock::FILE)).expect("read"),
            made
        );
        let (_, opened) = unlock::kept(&directory(), dir.path(), 2).expect("found again");
        assert_eq!(opened.bytes(), bytes);
    }
}
