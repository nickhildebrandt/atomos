// SPDX-License-Identifier: Apache-2.0

//! The operations service: the long work of every app of a person, and
//! of the person's own programs, run beyond the process that asked for
//! it, so that the app may close or crash while it runs (decision 0335;
//! the owner's Q-602, Q-629 and D-20261224-0145-2).
//!
//! **Who it answers.** The person's own programs -- those of a login's
//! session and the shells a terminal starts -- and each app it serves
//! ([`Setting::serves`], [`asks_the_service`]), in the app's own unit,
//! each told by the kernel -- the bus hands over a pidfd of the caller's
//! process, whose control group `atomos-peer` reads -- never by what the
//! caller says ([`Caller`]). An app sees and acts on its own work alone;
//! the person's own programs on all of it. A caller of another user is
//! refused, and so is an app it does not serve and one placed anywhere
//! else (fail closed), each said to the journal once a connection.
//!
//! **What it reaches.** Nothing of the person's by itself: every piece of
//! work arrives with the descriptors of the folders it reads and writes,
//! which the service holds ([`Files`]), keeps in the service manager's
//! store so that they outlive its own crash ([`Store`]), and hands to the
//! job's confined helper (`running`).
//!
//! **What it keeps.** Each piece of work has its journal in the service's
//! folder of journals (`journals`), made before the app is answered. At
//! its start the service reads every journal ([`Service::recover`]):
//! work its own crash cut off goes on by itself, once, with the
//! descriptors the service manager kept; work a restart of the machine
//! or the end of the session cut off waits for the person, who is told by
//! a notification in its app's name ([`notification`]), and goes on when
//! the app hands its folders again; ended work is shown until the person
//! dismisses it, with the folder it wrote into, so that nothing it left is
//! silent.
//!
//! **How the app follows it.** `Watch` answers what `List` does and
//! subscribes the caller to `Changed` and `Removed` of the work it sees,
//! sent to it alone, at most ten times a second for each work ([`running::TICK`](crate::running::TICK)),
//! until its connection goes.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::io;
use std::os::fd::{AsFd, AsRawFd as _, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStringExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{Flags, Kind as MessageKind, Message};
use atomos_dbus::signature::Type;
use atomos_dbus::specified::{self, BUS, BUS_PATH};
use atomos_dbus::value::{Array, Value};
use atomos_event_loop::Ping;
use atomos_journal::Priority;
use atomos_journal::message::Message as JournalMessage;
use atomos_journal::message::operations::{
    OPERATIONS_CALLER_REFUSED, OPERATIONS_FOLDERS_UNKEPT, OPERATIONS_JOURNAL_FAULT,
    OPERATIONS_RUN_BROKEN, OPERATIONS_WORK_FOUND,
};
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_syscall::fs::{CWD, FileType, Mode, OFlags};
use atomos_syscall::io::Access;
use atomos_syscall_process::Errno;

use crate::copying::{Control, End, Progress, Settings};
use crate::executor::{self, Queues};
use crate::interface::{self, CHANGED, Description, Handles, INTERFACE, PATH, REMOVED, Shown};
use crate::journal::{self, Boot, Cause, Outcome, Owner, Record};
use crate::journal_store::Journals;
use crate::recovery::{self, Disposition, Interruption, Phase};
use crate::running::{Handed, Ran, Request, Runner};
use crate::work::{Kind, Work};

/// How many connections watch at once at the most.
pub const WATCHERS: usize = 16;

/// How many connections of one caller -- the person's own programs, or
/// one app -- watch at once at the most: half of [`WATCHERS`], so that no
/// caller takes every place and another is still told.
pub const WATCHERS_OF_A_CALLER: usize = WATCHERS / 2;

/// How many pieces of work one caller holds at once at the most -- until
/// it dismisses ended ones: each holds a descriptor of its destination and
/// of each folder its sources are in, up to 253 ([`work::FOLDERS`]), and
/// its journal, so that one app's calls cannot take the descriptors every
/// other app's work needs.
///
/// [`work::FOLDERS`]: crate::work::FOLDERS
pub const WORKS: usize = 64;

/// The interface of the notifications the service sends: GLib's, whose
/// actions the notification server activates in the app (`org.gtk.Notifications`).
pub const NOTIFICATIONS: ReverseDomainName =
    ReverseDomainName::standard(Standard::Gtk, "org.gtk.Notifications");

/// Its object.
pub const NOTIFICATIONS_PATH: &str = "/org/gtk/Notifications";

/// The app's action that shows its work.
pub const SHOW: &str = "app.show-operations";

/// The app's action that resumes a piece of work, its id the target.
pub const RESUME: &str = "app.resume-operation";

/// The app's action that discards a piece of work, its id the target.
pub const DISCARD: &str = "app.discard-operation";

/// Where the service keeps and reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Places {
    /// Its folder of journals.
    pub journals: PathBuf,
    /// The processes' files: `/proc` on a machine.
    pub processes: PathBuf,
}

/// Who called, as the kernel said.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Caller {
    /// A program of the person's own -- in a login's session, or started
    /// from a terminal --, which runs as no app: it sees and acts on all of
    /// the person's work.
    Person,
    /// The app of this identifier: it sees and acts on its own work.
    App(String),
}

impl Caller {
    /// Whether it sees work of `owner`'s.
    #[must_use]
    pub fn sees(&self, owner: &Owner) -> bool {
        match (self, owner) {
            (Self::Person, _) => true,
            (Self::App(caller), Owner::App(owner)) => caller == owner,
            (Self::App(_), Owner::Person) => false,
        }
    }

    /// Whose the work it hands over is.
    #[must_use]
    pub fn owner(&self) -> Owner {
        match self {
            Self::Person => Owner::Person,
            Self::App(app) => Owner::App(app.clone()),
        }
    }
}

/// The folders a piece of work was handed: the destination, and each
/// folder its sources are in.
#[derive(Debug)]
pub struct Files {
    /// The destination.
    pub destination: OwnedFd,
    /// The source folders, in [`Copy::folders`]' order.
    ///
    /// [`Copy::folders`]: crate::work::Copy::folders
    pub folders: Vec<OwnedFd>,
}

/// The service manager's store of descriptors (`FileDescriptorStoreMax=`,
/// `sd_pid_notify_with_fds(3)`): each piece of work's folders kept there,
/// each under a name of its own -- the work's id and the folder's place,
/// `<id>.0` the destination and `<id>.1` on each source folder in
/// [`Copy::folders`]' order ([`stored`]) --, so that a start after the
/// service's own crash is handed them again (`LISTEN_FDNAMES`) and knows
/// each by its name: the store keeps no order, and hands its descriptors
/// back newest first. Without a socket -- a start by no service manager
/// -- nothing is kept, and work the crash cut off waits for the person.
///
/// [`Copy::folders`]: crate::work::Copy::folders
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Store {
    socket: Option<String>,
}

impl Store {
    /// The store at `socket`, `NOTIFY_SOCKET`'s value.
    #[must_use]
    pub fn at(socket: Option<String>) -> Self {
        Self {
            socket: socket.filter(|socket| !socket.is_empty()),
        }
    }

    /// `message`, with `descriptors`, said to the service manager.
    fn said(&self, message: &str, descriptors: &[BorrowedFd<'_>]) -> Result<(), io::Error> {
        let Some(socket) = &self.socket else {
            return Ok(());
        };
        let address = match socket.strip_prefix('@') {
            Some(name) => atomos_syscall::net::SocketAddrUnix::new_abstract_name(name.as_bytes())?,
            None => atomos_syscall::net::SocketAddrUnix::new(socket)?,
        };
        let sender = std::os::unix::net::UnixDatagram::unbound()?;
        atomos_syscall::net::sendmsg_to(&sender, message.as_bytes(), descriptors, &address)?;
        Ok(())
    }

    /// Work `id`'s `files` kept, each under its name: each folder opened
    /// again through itself, as a description of its own, since the
    /// service manager keeps one description once alone, under the first
    /// name it was handed with -- the same folder handed twice, or for two
    /// works, would be missing.
    fn keep(&self, id: &str, files: &Files) -> Result<(), io::Error> {
        let folders = std::iter::once(&files.destination).chain(&files.folders);
        for (place, folder) in folders.enumerate() {
            let name = stored(id, place);
            self.said(
                &format!("FDSTORE=1\nFDNAME={name}"),
                &[again(folder)?.as_fd()],
            )?;
        }
        Ok(())
    }

    /// The descriptors kept under `names` no longer kept.
    fn release(&self, names: &[String]) -> Result<(), io::Error> {
        for name in names {
            self.said(&format!("FDSTOREREMOVE=1\nFDNAME={name}"), &[])?;
        }
        Ok(())
    }
}

/// The name work `id`'s folder at `place` is kept under: `<id>.<place>`,
/// the destination's place 0 and each source folder's after it.
#[must_use]
pub fn stored(id: &str, place: usize) -> String {
    format!("{id}.{place}")
}

/// The names work `id`'s `count` folders are kept under.
fn names(id: &str, count: usize) -> Vec<String> {
    (0..count).map(|place| stored(id, place)).collect()
}

/// How many folders work `work` holds: its destination and each folder
/// its sources are in.
fn folders(work: &Work) -> usize {
    let Kind::Copy(copy) = &work.kind;
    1 + copy.folders().len()
}

/// The folder `folder` opened again through itself: the same folder, a
/// description of its own.
fn again(folder: &OwnedFd) -> Result<OwnedFd, io::Error> {
    Ok(atomos_syscall::fs::openat(
        folder,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY,
        Mode::empty(),
    )?)
}

/// A step of a work that could not be recorded in its journal.
#[derive(Debug, thiserror::Error)]
#[error("recording in {}", .path.display())]
struct Unrecorded {
    /// The journal.
    path: PathBuf,
    /// What the kernel said.
    #[source]
    source: io::Error,
}

/// A piece of work the service holds.
#[derive(Debug)]
struct Held {
    owner: Owner,
    work: Work,
    shown: Shown,
    control: Arc<Control>,
    /// The device its queue is, where it is queued or runs.
    device: u64,
    /// Whether it goes on after an interruption -- by the service itself,
    /// or by the person -- once it runs.
    resumed: Option<bool>,
    failure: Option<String>,
    /// What was told of it last.
    told: Option<(Shown, Progress)>,
    /// Its folders, where it holds them.
    files: Option<Arc<Files>>,
    /// Whether what it wrote may be left under its staging names in its
    /// folder: it stays until a `Discard`, handed the folder, removes it.
    left: bool,
    /// Whether its run removes what an ended work staged.
    cleaning: bool,
}

/// How a run ended, sent by its thread.
#[derive(Debug)]
struct Ended {
    id: String,
    ran: Ran,
    /// Whether the run was a discard's, and whether it removed the work's
    /// staging and then its journal.
    discard: Option<bool>,
}

/// How the service runs.
#[derive(Debug)]
pub struct Setting<R: Runner> {
    /// How its jobs run.
    pub runner: Arc<R>,
    /// Where it keeps and reads.
    pub places: Places,
    /// The service manager's store of descriptors.
    pub store: Store,
    /// The boot it runs in.
    pub boot: Boot,
    /// The user it runs as.
    pub uid: u32,
    /// How long a copy's barrier waits between two checkpoints.
    pub barrier: Option<Duration>,
    /// What tells it that a run ended.
    pub ping: Ping,
    /// Whether it serves the app of an identifier: [`asks_the_service`] on
    /// a machine.
    pub serves: fn(&str) -> bool,
}

/// How many callers' refusals the service remembers having said: a
/// connection refused again is not said again, until this many others
/// were.
pub const REFUSALS_SAID: usize = 256;

/// Whether the app `app` asks the service, as atomos's one table of its
/// programs says (`atomos_programs`): an app of atomos's own whose program
/// needs the service -- its need edge, declared with its crate. Only such
/// an app is served. That none of them is confined by a view of the files
/// before roadmap M22.3, its part 3, lays that view on the work's helper
/// is held by a test, not here: no app asks the service yet (the
/// coordinator's ruling of 2026-12-30 on the service's proof of a read).
#[must_use]
pub fn asks_the_service(app: &str) -> bool {
    atomos_programs::PROGRAMS.iter().any(|program| {
        program
            .identifier
            .is_some_and(|identifier| identifier.word() == app)
            && program
                .needs
                .iter()
                .any(|needed| needed.name == atomos_programs::OPERATIONS.name)
    })
}

/// A journal entry the service says: an instance of a message of its
/// catalogue (`atomos_journal::message::operations`, CONTRIBUTING §5d
/// rule 27), with its priority and its text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Said {
    /// Its priority.
    pub priority: Priority,
    /// The message it is an instance of.
    pub message: &'static JournalMessage,
    /// What it says.
    pub text: String,
}

/// The service.
#[derive(Debug)]
pub struct Service<R: Runner> {
    runner: Arc<R>,
    journals: Journals,
    places: Places,
    store: Store,
    boot: Boot,
    uid: u32,
    barrier: Option<Duration>,
    works: BTreeMap<String, Held>,
    queues: Queues,
    /// How many runs have begun and not yet said how they ended: those of
    /// the queues, and those that remove what an ended work left.
    runs: usize,
    watchers: BTreeMap<String, Caller>,
    sender: mpsc::Sender<Ended>,
    receiver: mpsc::Receiver<Ended>,
    ping: Ping,
    stopping: bool,
    said: Vec<Said>,
    /// Signals made outside a turn's telling, sent with the next.
    pending: Vec<Message>,
    serves: fn(&str) -> bool,
    /// The connections whose refusal was said, [`REFUSALS_SAID`] at most.
    refused: BTreeSet<String>,
}

/// What one call made: the messages to send, and the connection to
/// follow, where one began to watch.
#[derive(Debug, Default)]
pub struct Answer {
    /// The reply first, then signals.
    pub messages: Vec<Message>,
    /// The unique name of a connection that began to watch.
    pub watching: Option<String>,
}

impl<R: Runner> Service<R> {
    /// The service `setting` says.
    #[must_use]
    pub fn new(setting: Setting<R>) -> Self {
        let (sender, receiver) = mpsc::channel();
        Self {
            runner: setting.runner,
            journals: Journals::new(setting.places.journals.clone()),
            places: setting.places,
            store: setting.store,
            boot: setting.boot,
            uid: setting.uid,
            barrier: setting.barrier,
            works: BTreeMap::new(),
            queues: Queues::default(),
            runs: 0,
            watchers: BTreeMap::new(),
            sender,
            receiver,
            ping: setting.ping,
            stopping: false,
            said: Vec::new(),
            pending: Vec::new(),
            serves: setting.serves,
            refused: BTreeSet::new(),
        }
    }

    /// Whether it serves the app `app`.
    #[must_use]
    pub fn serves(&self, app: &str) -> bool {
        (self.serves)(app)
    }

    /// The user it runs as.
    #[must_use]
    pub const fn uid(&self) -> u32 {
        self.uid
    }

    /// The processes' files.
    #[must_use]
    pub fn processes(&self) -> &Path {
        &self.places.processes
    }

    /// Whether the session ends.
    #[must_use]
    pub const fn stopping(&self) -> bool {
        self.stopping
    }

    /// What it said since it was last asked, for its journal.
    pub fn said(&mut self) -> Vec<Said> {
        std::mem::take(&mut self.said)
    }

    /// Whether work runs or waits in a queue, or a run removes what an
    /// ended work left.
    #[must_use]
    pub fn busy(&self) -> bool {
        self.runs > 0 || self.queues.busy()
    }

    /// Every journal read, as the service starts, with the folders the
    /// service manager kept, `kept` by their names: what it does with
    /// each, and the notifications to send for the work that waits for
    /// the person.
    pub fn recover(&mut self, kept: Vec<(String, OwnedFd)>) -> Vec<Message> {
        // Each work's folders by their places, as their names say them;
        // a name that says none is no work's, and let go.
        let mut files: BTreeMap<String, BTreeMap<usize, OwnedFd>> = BTreeMap::new();
        let mut strangers = Vec::new();
        for (name, descriptor) in kept {
            match name
                .rsplit_once('.')
                .and_then(|(id, place)| Some((id, place.parse().ok()?)))
            {
                Some((id, place)) => {
                    files
                        .entry(id.to_owned())
                        .or_default()
                        .insert(place, descriptor);
                }
                None => strangers.push(name),
            }
        }
        if !strangers.is_empty() {
            self.released("no work", &strangers);
        }
        let ids = self.journals.ids().unwrap_or_else(|error| {
            let said = said("reading the journals", self.journals.folder(), &error);
            self.say(Priority::Error, &OPERATIONS_JOURNAL_FAULT, said);
            Vec::new()
        });
        let mut notices = Vec::new();
        for id in ids {
            let Some(state) = self.read(&id) else {
                continue;
            };
            // Kept whole -- a folder at each of its places, and no more --,
            // or let go.
            let count = folders(&state.work);
            let files = files.remove(&id).and_then(|kept| {
                if kept.keys().copied().eq(0..count) {
                    let mut kept = kept.into_values();
                    let destination = kept.next()?;
                    Some(Arc::new(Files {
                        destination,
                        folders: kept.collect(),
                    }))
                } else {
                    let names: Vec<String> =
                        kept.into_keys().map(|place| stored(&id, place)).collect();
                    self.released(&id, &names);
                    None
                }
            });
            let disposition = match recovery::disposition(&state, self.boot) {
                Disposition::Resume if files.is_none() => Disposition::Ask(Interruption::Released),
                disposition => disposition,
            };
            self.say(
                Priority::Info,
                &OPERATIONS_WORK_FOUND,
                match &disposition {
                    Disposition::Resume => format!("{id}: goes on by itself"),
                    Disposition::Ask(interruption) => {
                        format!("{id}: waits for the person: {}", interruption.word())
                    }
                    Disposition::Show(_) => format!("{id}: ended"),
                },
            );
            let (shown, failure) = match &disposition {
                Disposition::Resume => (Shown::Queued, None),
                Disposition::Ask(interruption) => {
                    notices.extend(notification(&id, &state.owner, &state.work));
                    (Shown::Interrupted(*interruption), None)
                }
                Disposition::Show(outcome) => shown(outcome),
            };
            let control = Arc::new(Control::default());
            if let Phase::Writing(checkpoint) = &state.phase {
                control.restored(checkpoint.bytes);
            }
            let held = Held {
                owner: state.owner.clone(),
                work: state.work.clone(),
                shown,
                control,
                device: 0,
                // Recorded as gone on with by itself as it runs; ended work
                // and work that waits for the person are not.
                resumed: (disposition == Disposition::Resume).then_some(true),
                failure,
                told: None,
                files,
                left: false,
                cleaning: false,
            };
            match (disposition, held.files.clone()) {
                (Disposition::Resume, Some(_)) => self.enqueue(id, held),
                // What an ended work left under its staging names is
                // removed again, where its folders were kept.
                (Disposition::Show(_), Some(files)) => self.clean_up(id, held, &files),
                _ => {
                    self.works.insert(id, held);
                }
            }
        }
        // Folders kept for work that is gone are let go.
        for (id, kept) in files {
            let names: Vec<String> = kept.into_keys().map(|place| stored(&id, place)).collect();
            self.released(&id, &names);
        }
        notices
    }

    /// What work `id`'s journal says, its torn tail cut off; none where it
    /// says no work, which is removed -- such a journal's app was never
    /// answered --, or holds a record no crash leaves, which is kept as it
    /// is: its work is not run, nor anything of it begun again from a
    /// guess.
    fn read(&mut self, id: &str) -> Option<recovery::State> {
        let path = self.journals.path(id);
        let bytes = match self.journals.read(id) {
            Ok(bytes) => bytes,
            Err(error) => {
                self.say(
                    Priority::Error,
                    &OPERATIONS_JOURNAL_FAULT,
                    said("reading", &path, &error),
                );
                return None;
            }
        };
        let journal = match journal::read(&bytes) {
            Ok(journal) => journal,
            Err(journal::Error::Unbegun) => {
                self.say(
                    Priority::Warning,
                    &OPERATIONS_JOURNAL_FAULT,
                    format!("{} records no work, and is removed", path.display()),
                );
                if let Err(error) = self.journals.remove(id) {
                    self.say(
                        Priority::Error,
                        &OPERATIONS_JOURNAL_FAULT,
                        said("removing", &path, &error),
                    );
                }
                return None;
            }
            Err(damaged) => {
                self.say(
                    Priority::Error,
                    &OPERATIONS_JOURNAL_FAULT,
                    format!(
                        "{} is kept as it is, and its work is not run: {}",
                        path.display(),
                        atomos_error::said(&damaged)
                    ),
                );
                return None;
            }
        };
        if journal.length < bytes.len() {
            let length = u64::try_from(journal.length).unwrap_or(u64::MAX);
            if let Err(error) = self.journals.truncate(id, length) {
                self.say(
                    Priority::Error,
                    &OPERATIONS_JOURNAL_FAULT,
                    said("cutting the torn end of", &path, &error),
                );
            }
        }
        recovery::state(&journal.records)
    }

    /// `call`, carrying `descriptors`, from a caller `judged`, answered.
    pub fn answer(
        &mut self,
        call: &Message,
        descriptors: Vec<OwnedFd>,
        judged: Result<Caller, String>,
    ) -> Answer {
        let (interface, member) = match (call.interface(), call.member()) {
            (Some(interface), Some(member)) => (interface.as_ref(), member.as_ref()),
            _ => ("", ""),
        };
        let arguments = call.body().unwrap_or_default();
        let mut answer = Answer::default();
        let mut descriptors: Vec<Option<OwnedFd>> = descriptors.into_iter().map(Some).collect();
        let outcome = match (interface == INTERFACE.word(), judged) {
            (false, _) => Err(Refused::UnknownMethod),
            (true, Err(why)) => {
                self.refusal_said(call, &why);
                Err(Refused::AccessDenied(why))
            }
            (true, Ok(caller)) => match member {
                "Copy" => self.copy(&caller, arguments, &mut descriptors),
                "List" => Ok(vec![interface::listed(&self.described(&caller))]),
                "Watch" => self.watch(call, caller, &mut answer),
                "Resume" => interface::resumption(arguments)
                    .map_err(|_| Refused::InvalidArgs)
                    .and_then(|(id, handles)| {
                        let files = taken(&mut descriptors, &handles)?;
                        self.resume(&caller, &id, files)
                    }),
                "Discard" => interface::discarding(arguments)
                    .map_err(|_| Refused::InvalidArgs)
                    .and_then(|(id, handles)| {
                        let files = taken(&mut descriptors, &handles)?;
                        self.discard(&caller, &id, files)
                    }),
                "Cancel" | "Dismiss" => match arguments {
                    [Value::String(id)] => self.asked(&caller, member, id),
                    _ => Err(Refused::InvalidArgs),
                },
                _ => Err(Refused::UnknownMethod),
            },
        };
        let reply = match outcome {
            Ok(body) => Message::method_return(call).and_then(|reply| reply.with_body(body)),
            Err(refused) => Message::error(call, refused.word(), &refused.text(member)),
        };
        if !call.flags().contains(Flags::NO_REPLY_EXPECTED) {
            answer.messages.extend(reply);
        }
        answer.messages.extend(self.told());
        answer
    }

    /// `Copy`: the work started, or queued.
    fn copy(
        &mut self,
        caller: &Caller,
        arguments: &[Value],
        descriptors: &mut [Option<OwnedFd>],
    ) -> Result<Vec<Value>, Refused> {
        if self.stopping {
            return Err(Refused::Stopping);
        }
        let owner = caller.owner();
        if self
            .works
            .values()
            .filter(|held| held.owner == owner)
            .count()
            >= WORKS
        {
            return Err(Refused::Works);
        }
        let (work, handles) = interface::read(arguments).map_err(|_| Refused::InvalidArgs)?;
        let files = taken(descriptors, &handles)?;
        // 64 random bits; where the kernel has none to give, the process's
        // number, which no other running service has: the journal's file,
        // made only where its name is free, refuses a token twice.
        let mut bytes = [0; 8];
        let token = atomos_syscall_process::random::fill(&mut bytes)
            .map_or(u64::from(std::process::id()), |()| {
                u64::from_le_bytes(bytes)
            });
        let id = format!("{token:016x}");
        let begun = Record::Begun {
            boot: self.boot,
            token,
            owner: owner.clone(),
            work: work.clone(),
        }
        .framed()
        .map_err(io::Error::other)
        .and_then(|record| self.journals.begin(&id, &record));
        if let Err(error) = begun {
            return Err(Refused::Failed(said(
                "beginning",
                &self.journals.path(&id),
                &error,
            )));
        }
        self.kept(&id, &files);
        self.enqueue(
            id.clone(),
            Held {
                owner,
                work,
                shown: Shown::Queued,
                control: Arc::new(Control::default()),
                device: 0,
                resumed: None,
                failure: None,
                told: None,
                files: Some(Arc::new(files)),
                left: false,
                cleaning: false,
            },
        );
        Ok(vec![id.into()])
    }

    /// `Watch`: what `List` answers, and the caller followed.
    fn watch(
        &mut self,
        call: &Message,
        caller: Caller,
        answer: &mut Answer,
    ) -> Result<Vec<Value>, Refused> {
        let sender = call
            .sender()
            .map(|sender| sender.as_ref().to_owned())
            .ok_or(Refused::InvalidArgs)?;
        if !self.watchers.contains_key(&sender) {
            if self.watchers.len() >= WATCHERS {
                return Err(Refused::Watchers);
            }
            if self
                .watchers
                .values()
                .filter(|watching| **watching == caller)
                .count()
                >= WATCHERS_OF_A_CALLER
            {
                return Err(Refused::CallerWatchers);
            }
            answer.watching = Some(sender.clone());
        }
        let listed = interface::listed(&self.described(&caller));
        self.watchers.insert(sender, caller);
        Ok(vec![listed])
    }

    /// Work `id` as `caller` may see it, taken out to act on.
    fn taken_out(&mut self, caller: &Caller, id: &str) -> Result<Held, Refused> {
        let held = self.works.remove(id).ok_or(Refused::Unknown)?;
        if caller.sees(&held.owner) {
            Ok(held)
        } else {
            self.works.insert(id.to_owned(), held);
            Err(Refused::Unknown)
        }
    }

    /// `Resume` of work `id`, its folders handed again as `files`.
    fn resume(&mut self, caller: &Caller, id: &str, files: Files) -> Result<Vec<Value>, Refused> {
        let mut held = self.taken_out(caller, id)?;
        let Kind::Copy(copy) = &held.work.kind;
        let fits = files.folders.len() == copy.folders().len();
        let id = id.to_owned();
        match (held.shown, fits) {
            (Shown::Interrupted(_), true) if !self.stopping => {
                // What the service manager kept of it after the service's
                // own crash let go first: the store holds one set of its
                // folders, which a start after the next crash takes whole.
                self.released(&id, &names(&id, folders(&held.work)));
                self.kept(&id, &files);
                held.files = Some(Arc::new(files));
                held.resumed = Some(false);
                held.shown = Shown::Queued;
                self.enqueue(id, held);
                Ok(Vec::new())
            }
            (_, false) => {
                self.works.insert(id, held);
                Err(Refused::InvalidArgs)
            }
            (shown, true) => {
                self.works.insert(id, held);
                Err(Refused::State(shown.word()))
            }
        }
    }

    /// `Discard` of work `id`, which waits for the person or ended without
    /// its result: its end recorded where it is not, what it staged
    /// removed beneath the destination handed as `files` by a thread, and
    /// then its journal; gone from here once that removal succeeded, and
    /// shown as left in its folder where it did not.
    fn discard(&mut self, caller: &Caller, id: &str, files: Files) -> Result<Vec<Value>, Refused> {
        let mut held = self.taken_out(caller, id)?;
        let id = id.to_owned();
        let record = match held.shown {
            Shown::Interrupted(_) => Some(Record::Ended(Outcome::Cancelled)),
            Shown::Failed | Shown::Cancelled => None,
            shown => {
                self.works.insert(id, held);
                return Err(Refused::State(shown.word()));
            }
        };
        if let Some(Err(error)) = record.map(|record| self.record(&id, &record)) {
            // Where its end cannot be recorded, it stays as it is: a run
            // of it would go on with it.
            self.works.insert(id, held);
            return Err(Refused::Failed(atomos_error::said(&error)));
        }
        held.resumed = None;
        held.shown = Shown::Finishing;
        self.start(id, held, &Arc::new(files), true);
        Ok(Vec::new())
    }

    /// `Cancel` or `Dismiss` of work `id`.
    fn asked(&mut self, caller: &Caller, member: &str, id: &str) -> Result<Vec<Value>, Refused> {
        let mut held = self.taken_out(caller, id)?;
        let id = id.to_owned();
        match (member, held.shown, held.files.clone()) {
            ("Cancel", Shown::Running | Shown::Finishing, _) => {
                held.control.cancel();
                self.works.insert(id, held);
            }
            ("Cancel", Shown::Queued, Some(files)) => {
                // Recorded as cancelled, and run as ended work is: what an
                // earlier run left under its staging names is removed.
                let outcome = Outcome::Cancelled;
                if let Err(error) = self.record(&id, &Record::Ended(outcome.clone())) {
                    self.works.insert(id, held);
                    return Err(Refused::Failed(atomos_error::said(&error)));
                }
                self.queues.left(held.device, &id);
                held.resumed = None;
                held.failure = None;
                self.clean_up(id, held, &files);
            }
            ("Dismiss", Shown::Failed | Shown::Cancelled, _) if held.left => {
                // What it left in its folder is not let go silently.
                self.works.insert(id, held);
                return Err(Refused::State(
                    "left in its folder until it is discarded there",
                ));
            }
            ("Dismiss", Shown::Finished | Shown::Failed | Shown::Cancelled, _) => {
                if let Err(error) = self.journals.remove(&id) {
                    let said = said("removing", &self.journals.path(&id), &error);
                    self.say(Priority::Error, &OPERATIONS_JOURNAL_FAULT, said);
                }
                self.released(&id, &names(&id, folders(&held.work)));
                self.removed(&id, &held.owner);
            }
            (_, shown, _) => {
                self.works.insert(id, held);
                return Err(Refused::State(shown.word()));
            }
        }
        Ok(Vec::new())
    }

    /// `record` appended to work `id`'s journal.
    fn record(&self, id: &str, record: &Record) -> Result<(), Unrecorded> {
        record
            .framed()
            .map_err(io::Error::other)
            .and_then(|framed| self.journals.append(id, &framed))
            .map_err(|source| Unrecorded {
                path: self.journals.path(id),
                source,
            })
    }

    /// Work `id`'s `files` kept in the service manager's store; a failure
    /// said, as the work runs on without it.
    fn kept(&mut self, id: &str, files: &Files) {
        if let Err(error) = self.store.keep(id, files) {
            self.say(
                Priority::Warning,
                &OPERATIONS_FOLDERS_UNKEPT,
                format!(
                    "{id}: the service manager keeps none of its folders: {}",
                    atomos_error::said(&error)
                ),
            );
        }
    }

    /// Work `id`'s folders, kept under `names`, let go from the service
    /// manager's store.
    fn released(&mut self, id: &str, names: &[String]) {
        if let Err(error) = self.store.release(names) {
            self.say(
                Priority::Warning,
                &OPERATIONS_FOLDERS_UNKEPT,
                format!(
                    "{id}: the service manager was not told to let its folders go: {}",
                    atomos_error::said(&error)
                ),
            );
        }
    }

    /// Work `id` of `owner`'s gone from the service: those who see it told.
    fn removed(&mut self, id: &str, owner: &Owner) {
        let messages: Vec<Message> = self
            .watchers
            .iter()
            .filter(|(_, caller)| caller.sees(owner))
            .filter_map(|(watcher, _)| {
                Message::signal(PATH, INTERFACE, REMOVED)
                    .and_then(|signal| signal.with_destination(watcher))
                    .and_then(|signal| signal.with_body(vec![id.into()]))
                    .ok()
            })
            .collect();
        self.pending.extend(messages);
    }

    /// Work `id`, held as `held`, queued on the device its destination is
    /// on, and run where the device is free.
    fn enqueue(&mut self, id: String, mut held: Held) {
        held.device = held
            .files
            .as_ref()
            .and_then(|files| atomos_syscall::fs::fstat(&files.destination).ok())
            .map_or(0, |status| status.st_dev);
        match held.files.clone() {
            Some(files) if self.queues.queued(held.device, id.clone()) => {
                self.start(id, held, &files, false);
            }
            _ => {
                self.works.insert(id, held);
            }
        }
    }

    /// Ended work `id`, held as `held`, run on `files` to remove what it
    /// staged: finishing while it runs, and so neither dismissed nor
    /// discarded before.
    fn clean_up(&mut self, id: String, mut held: Held, files: &Arc<Files>) {
        held.shown = Shown::Finishing;
        held.cleaning = true;
        self.start(id, held, files, false);
    }

    /// Work `id`, held as `held`, run on `files` by a thread of its own
    /// from where its journal says it is, and held; where `discarded`, its
    /// journal removed after a run that removed its staging.
    fn start(&mut self, id: String, mut held: Held, files: &Arc<Files>, discarded: bool) {
        if held.shown == Shown::Queued {
            held.shown = Shown::Running;
        }
        let request = Request {
            resumed: held.resumed.take(),
            settings: Settings {
                streams: executor::streams(held.device),
                barrier: self.barrier,
            },
            boot: self.boot,
        };
        let control = Arc::clone(&held.control);
        let runner = Arc::clone(&self.runner);
        let journals = self.journals.clone();
        let files = Arc::clone(files);
        let (sender, ping, ran) = (self.sender.clone(), self.ping.clone(), id.clone());
        self.runs += 1;
        std::thread::spawn(move || {
            let ended = match journals.opened(&ran) {
                Ok(journal) => {
                    let folders: Vec<BorrowedFd<'_>> =
                        files.folders.iter().map(|folder| folder.as_fd()).collect();
                    runner.run(
                        &Handed {
                            journal: journal.as_fd(),
                            destination: files.destination.as_fd(),
                            folders: &folders,
                        },
                        &request,
                        &control,
                    )
                }
                Err(error) => {
                    Ran::Broken(said("opening its journal", &journals.path(&ran), &error))
                }
            };
            // A removal that fails leaves the journal, and the work shown.
            let discard = discarded.then(|| {
                matches!(ended, Ran::Ended(End::Ended(_))) && journals.remove(&ran).is_ok()
            });
            // A service that is gone reads no ends.
            let _ = sender.send(Ended {
                id: ran,
                ran: ended,
                discard,
            });
            ping.ping();
        });
        self.works.insert(id, held);
    }

    /// The runs that ended since it was last asked, taken in: what to tell.
    pub fn runs_ended(&mut self) -> Vec<Message> {
        while let Ok(Ended { id, ran, discard }) = self.receiver.try_recv() {
            self.runs = self.runs.saturating_sub(1);
            self.ended(&id, ran, discard);
        }
        self.told()
    }

    /// Work `id`'s run ended as `ran`: the next of its device runs. A
    /// discarded work whose staging and journal the run removed is gone.
    fn ended(&mut self, id: &str, ran: Ran, discard: Option<bool>) {
        // Held while it runs: neither dismissed nor discarded then.
        let works = &mut self.works;
        let Some(held) = works.remove(id) else { return };
        if discard == Some(true) {
            self.released(id, &names(id, folders(&held.work)));
            self.removed(id, &held.owner);
        } else {
            self.ran(id, held, ran, discard.is_some());
        }
    }

    /// Work `id`, held as `held`, whose run ended as `ran` -- a discard's
    /// run where `discarding`, which did not remove it -- held again, its
    /// staging removed where it failed, and the next of its device run.
    fn ran(&mut self, id: &str, mut held: Held, ran: Ran, discarding: bool) {
        let ended_before = std::mem::take(&mut held.cleaning);
        let mut clean = None;
        match ran {
            Ran::Ended(End::Ended(_)) if discarding => {
                let why = "its journal could not be removed";
                self.left(id, &mut held, why);
            }
            Ran::Ended(End::Ended(outcome)) => {
                (held.shown, held.failure) = shown(&outcome);
                held.left = false;
            }
            Ran::Ended(End::Interrupted) => {
                held.shown = Shown::Interrupted(Interruption::SessionEnd);
            }
            Ran::Ended(End::Left(why)) => self.left(id, &mut held, &why),
            Ran::Broken(why) if ended_before || discarding => {
                self.left(id, &mut held, &why);
            }
            Ran::Broken(why) => {
                self.say(
                    Priority::Error,
                    &OPERATIONS_RUN_BROKEN,
                    format!("{id}: {why}"),
                );
                // The helper may have recorded its end before it broke.
                let outcome =
                    if let Some(Phase::Ended(outcome)) = self.read(id).map(|state| state.phase) {
                        clean.clone_from(&held.files);
                        outcome
                    } else {
                        let outcome = Outcome::Failed(why);
                        match self.record(id, &Record::Ended(outcome.clone())) {
                            Ok(()) => clean.clone_from(&held.files),
                            Err(error) => self.say(
                                Priority::Error,
                                &OPERATIONS_RUN_BROKEN,
                                atomos_error::said(&error),
                            ),
                        }
                        outcome
                    };
                (held.shown, held.failure) = shown(&outcome);
            }
        }
        let device = held.device;
        match clean {
            Some(files) => self.clean_up(id.to_owned(), held, &files),
            None => {
                self.works.insert(id.to_owned(), held);
            }
        }
        let next = self
            .queues
            .left(device, id)
            .and_then(|next| self.works.remove_entry(&next))
            .and_then(|(next, held)| held.files.clone().map(|files| (next, held, files)));
        if let Some((next, held, files)) = next {
            self.start(next, held, &files, false);
        }
    }

    /// Work `id`, held as `held`, ended and may have left what it wrote in
    /// its folder, which could not be removed as `why` says: shown so,
    /// until a `Discard` handed the folder removes it.
    fn left(&mut self, id: &str, held: &mut Held, why: &str) {
        self.say(
            Priority::Error,
            &OPERATIONS_RUN_BROKEN,
            format!("{id}: {why}"),
        );
        let Kind::Copy(copy) = &held.work.kind;
        let left = format!(
            "what it wrote may be left under hidden names in {}: {why}",
            copy.destination.display()
        );
        held.left = true;
        held.shown = Shown::Failed;
        held.failure = Some(match held.failure.take() {
            Some(failure) => format!("{failure}; {left}"),
            None => left,
        });
    }

    /// The session ends: every running work stops at its next step, and
    /// every waiting one is recorded as interrupted.
    pub fn stop(&mut self) {
        self.stopping = true;
        for held in self.works.values() {
            if matches!(held.shown, Shown::Running | Shown::Finishing) {
                held.control.stop();
            }
        }
        let waiting: Vec<String> = self.queues.waiting().map(str::to_owned).collect();
        let waiting: Vec<(String, Held)> = waiting
            .iter()
            .filter_map(|id| self.works.remove_entry(id))
            .collect();
        for (id, mut held) in waiting {
            self.queues.left(held.device, &id);
            if let Err(error) = self.record(&id, &Record::Interrupted(Cause::SessionEnd)) {
                // Its journal says it waits, as the service's crash leaves
                // it: the next start goes on with it by itself.
                self.say(
                    Priority::Error,
                    &OPERATIONS_JOURNAL_FAULT,
                    atomos_error::said(&error),
                );
            }
            held.shown = Shown::Interrupted(Interruption::SessionEnd);
            self.works.insert(id, held);
        }
    }

    /// A connection that is gone: no longer told.
    pub fn gone(&mut self, name: &str) -> Option<MatchRule> {
        self.watchers.remove(name).and_then(|_| watched(name))
    }

    /// What changed since it was last told, told to every watcher that
    /// sees it.
    pub fn told(&mut self) -> Vec<Message> {
        let mut messages = std::mem::take(&mut self.pending);
        let mut changed = Vec::new();
        for (id, held) in &mut self.works {
            let mut now = (held.shown, held.control.progress());
            if now.0 == Shown::Running && now.1.finishing {
                now.0 = Shown::Finishing;
                held.shown = Shown::Finishing;
            }
            if held.told != Some(now) {
                held.told = Some(now);
                changed.push((held.owner.clone(), description(id, held)));
            }
        }
        for (owner, description) in changed {
            for (watcher, _) in self
                .watchers
                .iter()
                .filter(|(_, caller)| caller.sees(&owner))
            {
                messages.extend(
                    Message::signal(PATH, INTERFACE, CHANGED)
                        .and_then(|signal| signal.with_destination(watcher))
                        .and_then(|signal| {
                            signal.with_body(vec![interface::described(&description)])
                        }),
                );
            }
        }
        messages
    }

    /// The work `caller` sees, described.
    fn described(&self, caller: &Caller) -> Vec<Description> {
        self.works
            .iter()
            .filter(|(_, held)| caller.sees(&held.owner))
            .map(|(id, held)| description(id, held))
            .collect()
    }

    /// `why` the sender of `call` is refused, said to the journal once a
    /// connection, so that a caller refused call after call fills no
    /// journal.
    fn refusal_said(&mut self, call: &Message, why: &str) {
        let sender = call.sender().map(|sender| sender.as_ref().to_owned());
        let sender = sender.unwrap_or_default();
        if self.refused.contains(&sender) {
            return;
        }
        if self.refused.len() >= REFUSALS_SAID {
            self.refused.clear();
        }
        self.refused.insert(sender);
        self.say(
            Priority::Warning,
            &OPERATIONS_CALLER_REFUSED,
            format!("a caller is refused: {why}"),
        );
    }

    fn say(&mut self, priority: Priority, message: &'static JournalMessage, text: String) {
        self.said.push(Said {
            priority,
            message,
            text,
        });
    }
}

/// The folders `handles` name, taken out of `descriptors`, each once, and
/// held to what the work needs of them (decision 0335): each folder opened
/// for reading ([`readable`]), and the destination proven writable
/// ([`writable`]). Neither is a right to what is beneath a folder: the
/// helper reads and writes beneath it by the person's rights, for the
/// callers the service serves (`crate::interface`'s "Who is served").
fn taken(descriptors: &mut [Option<OwnedFd>], handles: &Handles) -> Result<Files, Refused> {
    let mut take = |handle: u32| {
        usize::try_from(handle)
            .ok()
            .and_then(|index| descriptors.get_mut(index))
            .and_then(Option::take)
            .ok_or(Refused::InvalidArgs)
    };
    let destination = take(handles.destination)?;
    let proof = take(handles.proof)?;
    let folders = handles
        .folders
        .iter()
        .map(|&handle| take(handle))
        .collect::<Result<Vec<_>, _>>()?;
    let denied = |error: Unproven| Refused::AccessDenied(atomos_error::said(&error));
    for folder in std::iter::once(&destination).chain(&folders) {
        readable(folder).map_err(denied)?;
    }
    writable(&destination, &proof).map_err(denied)?;
    Ok(Files {
        destination,
        folders,
    })
}

/// Why a descriptor a call hands is not taken: it is not handed as the
/// work needs it (decision 0335).
#[derive(Debug, thiserror::Error)]
enum Unproven {
    /// A descriptor's flags could not be read.
    #[error("a handed descriptor's flags could not be read")]
    Flags(#[source] Errno),
    /// A descriptor could not be looked at.
    #[error("a handed descriptor could not be looked at")]
    Looked(#[source] Errno),
    /// A descriptor's name could not be read.
    #[error("a handed descriptor's name could not be read")]
    Unnamed(#[source] Errno),
    /// A folder opened as a path alone.
    #[error(
        "a folder handed as a path alone (O_PATH), which says nothing of what the app may read there"
    )]
    PathAlone,
    /// A file handed as a folder.
    #[error("a file handed as a folder")]
    NoFolder,
    /// The proof is not open for writing: its access mode, read whole,
    /// is no writing.
    #[error("the destination is not proven writable: its proof is not open for writing")]
    NotWriting,
    /// The proof is a named file, or none on the destination's file system.
    #[error(
        "the destination is not proven writable: its proof is no unnamed file on its file system"
    )]
    Named,
    /// The proof was made in another folder.
    #[error("the destination is not proven writable: its proof was made in another folder")]
    Elsewhere,
}

/// Whether `folder` is a folder opened to read: why not, where it was
/// opened as a path alone (`O_PATH`) or is no folder. A look at the
/// descriptor, never at what its opener may read beneath it: a process
/// that may list a folder may be refused its files.
fn readable(folder: &OwnedFd) -> Result<(), Unproven> {
    let flags = atomos_syscall::fs::fcntl_getfl(folder).map_err(Unproven::Flags)?;
    if flags.contains(OFlags::PATH) {
        return Err(Unproven::PathAlone);
    }
    let status = atomos_syscall::fs::fstat(folder).map_err(Unproven::Looked)?;
    if FileType::from_raw_mode(status.st_mode) == FileType::Directory {
        Ok(())
    } else {
        Err(Unproven::NoFolder)
    }
}

/// Whether `proof` proves that the app may write files beneath
/// `destination`: an unnamed file (`O_TMPFILE`) open for writing, made in
/// that very folder -- the kernel names such a file `#<inode> (deleted)`
/// in the folder it was made in (`d_tmpfile`), which the service's own
/// `/proc/self/fd` reads, as it reads the folder's name --; why not
/// where it does not.
///
/// Its writing is read from its access mode whole
/// (`atomos_syscall::io::Access::of`, `O_ACCMODE`'s two bits, never one
/// of them alone): the mode `3`, which open(2) judges as reading and
/// writing and which reads and writes nothing -- a domain of Landlock's
/// judges it as asking neither --, is no proof of writing (decision 0335
/// §3, amended 2026-12-29).
fn writable(destination: &OwnedFd, proof: &OwnedFd) -> Result<(), Unproven> {
    let flags = atomos_syscall::fs::fcntl_getfl(proof).map_err(Unproven::Flags)?;
    if !matches!(Access::of(flags), Some(Access::Write | Access::ReadWrite)) {
        return Err(Unproven::NotWriting);
    }
    let status = atomos_syscall::fs::fstat(proof).map_err(Unproven::Looked)?;
    let folder = atomos_syscall::fs::fstat(destination).map_err(Unproven::Looked)?;
    if FileType::from_raw_mode(status.st_mode) != FileType::RegularFile
        || status.st_nlink != 0
        || status.st_dev != folder.st_dev
    {
        return Err(Unproven::Named);
    }
    // The root's name ends in its `/` already.
    let name = named(destination)?.into_vec();
    let mut expected = name.strip_suffix(b"/").unwrap_or(&name).to_vec();
    expected.extend_from_slice(format!("/#{} (deleted)", status.st_ino).as_bytes());
    if named(proof)?.into_vec() == expected {
        Ok(())
    } else {
        Err(Unproven::Elsewhere)
    }
}

/// The name the kernel gives the file `file` is, as the service's own
/// `/proc/self/fd` reads it.
fn named(file: &OwnedFd) -> Result<OsString, Unproven> {
    let link = format!("/proc/self/fd/{}", file.as_raw_fd());
    let path = atomos_syscall::fs::readlinkat(CWD, link.as_str()).map_err(Unproven::Unnamed)?;
    Ok(path.into_os_string())
}

/// Why a call is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Refused {
    /// A method the service does not serve.
    UnknownMethod,
    /// Arguments not of the method's signature, descriptors that are not
    /// one for each folder, or a work that may not start.
    InvalidArgs,
    /// A caller that is not the person's.
    AccessDenied(String),
    /// No work of that id the caller sees.
    Unknown,
    /// The work is not where the method asks it: its state.
    State(&'static str),
    /// The session ends.
    Stopping,
    /// As many watch as may.
    Watchers,
    /// As many of the caller's connections watch as may.
    CallerWatchers,
    /// The caller holds as much work as it may.
    Works,
    /// The work's journal could not be begun or written: why.
    Failed(String),
}

impl Refused {
    /// The error's name on the bus: the D-Bus specification's, or the
    /// interface's own, within atomos's namespace (decision 0319).
    const fn word(&self) -> ReverseDomainName {
        match self {
            Self::UnknownMethod => specified::UNKNOWN_METHOD,
            Self::InvalidArgs => specified::INVALID_ARGS,
            Self::AccessDenied(_) => specified::ACCESS_DENIED,
            Self::Unknown => atomos_namespace::name!("Operations1", "Error", "NoSuchWork"),
            Self::State(_) => atomos_namespace::name!("Operations1", "Error", "WrongState"),
            Self::Stopping => atomos_namespace::name!("Operations1", "Error", "Stopping"),
            Self::Watchers | Self::CallerWatchers | Self::Works => specified::LIMITS_EXCEEDED,
            Self::Failed(_) => specified::FAILED,
        }
    }

    /// What the error says of a call of `method`.
    fn text(&self, method: &str) -> String {
        match self {
            Self::UnknownMethod => format!("{method} is no method of the service's"),
            Self::InvalidArgs => format!("{method} is not answered with these arguments"),
            Self::AccessDenied(why) => format!("{method} is refused: {why}"),
            Self::Unknown => format!("{method} names no work of the caller's"),
            Self::State(state) => format!("{method} does not apply to work that is {state}"),
            Self::Stopping => "the session ends, and no work starts".to_owned(),
            Self::Watchers => format!("{WATCHERS} connections watch already"),
            Self::CallerWatchers => {
                format!("{WATCHERS_OF_A_CALLER} connections of the caller's watch already")
            }
            Self::Works => format!(
                "the caller holds {WORKS} pieces of work already: ended ones are dismissed first"
            ),
            Self::Failed(why) => why.clone(),
        }
    }
}

/// How the app is shown an ended work, and why it failed.
fn shown(outcome: &Outcome) -> (Shown, Option<String>) {
    match outcome {
        Outcome::Finished => (Shown::Finished, None),
        Outcome::Failed(why) => (Shown::Failed, Some(why.clone())),
        Outcome::Cancelled => (Shown::Cancelled, None),
    }
}

/// Work `id`, held as `held`, described.
fn description(id: &str, held: &Held) -> Description {
    let progress = held.control.progress();
    let Kind::Copy(copy) = &held.work.kind;
    Description {
        id: id.to_owned(),
        kind: held.work.kind.word(),
        title: held.work.words.title.clone(),
        shown: held.shown,
        done: progress.done,
        total: progress.total,
        failure: held.failure.clone(),
        folder: copy.destination.clone(),
    }
}

/// `error`, said whole after what was done to `path`.
fn said(doing: &str, path: &Path, error: &io::Error) -> String {
    format!("{doing} {}: {}", path.display(), atomos_error::said(error))
}

/// The rule the bus tells by that connection `name` is gone: none for a
/// name that is no bus name.
#[must_use]
pub fn watched(name: &str) -> Option<MatchRule> {
    MatchRule::new()
        .sender(BUS.word())
        .and_then(|rule| rule.interface(BUS.word()))
        .and_then(|rule| rule.member("NameOwnerChanged"))
        .and_then(|rule| rule.path(BUS_PATH))
        .and_then(|rule| rule.argument(0, name))
        .ok()
}

/// The name that `message`, the bus's `NameOwnerChanged`, says is gone:
/// a unique name whose owner left.
#[must_use]
pub fn left(message: &Message) -> Option<String> {
    if message.kind() != MessageKind::Signal
        || message.member().map(AsRef::as_ref) != Some("NameOwnerChanged")
        || message.sender().map(AsRef::as_ref) != Some(BUS.word())
    {
        return None;
    }
    match message.body().ok()? {
        [Value::String(name), Value::String(_), Value::String(new)] if new.is_empty() => {
            Some(name.clone())
        }
        _ => None,
    }
}

/// The notification that work `id` of `owner`'s waits for the person:
/// shown in its app's name, its words the app's, its buttons the app's
/// actions that resume or discard it -- the app hands its folders again
/// -- and the app shown with its work where it is clicked, each activated
/// in the app by the notification server (`org.freedesktop.Application`),
/// which D-Bus activation starts where it does not run. None for the
/// person's own work, which no app takes up: it waits in the list of the
/// person's long work.
#[must_use]
pub fn notification(id: &str, owner: &Owner, work: &Work) -> Option<Message> {
    let Owner::App(app) = owner else {
        return None;
    };
    let button = |label: &str, action: &str| {
        Value::Array(Array::variant_dictionary([
            ("label".to_owned(), label.into()),
            ("action".to_owned(), action.into()),
            ("target".to_owned(), id.into()),
        ]))
    };
    let buttons = Array::new(
        Type::Array(Box::new(Type::DictEntry(
            Box::new(Type::String),
            Box::new(Type::Variant),
        ))),
        vec![
            button(&work.words.resume, RESUME),
            button(&work.words.discard, DISCARD),
        ],
    )
    .ok()?;
    let notification = Array::variant_dictionary([
        ("title".to_owned(), work.words.interrupted.as_str().into()),
        ("default-action".to_owned(), SHOW.into()),
        ("buttons".to_owned(), Value::Array(buttons)),
    ]);
    Message::method_call(NOTIFICATIONS_PATH, "AddNotification")
        .and_then(|call| call.with_interface(NOTIFICATIONS))
        .and_then(|call| call.with_destination(NOTIFICATIONS.word()))
        .and_then(|call| {
            call.with_body(vec![
                app.as_str().into(),
                id.into(),
                Value::Array(notification),
            ])
        })
        .map(|call| call.with_flags(Flags::NO_REPLY_EXPECTED))
        .ok()
}
