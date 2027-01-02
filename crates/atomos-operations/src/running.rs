// SPDX-License-Identifier: Apache-2.0

//! How a job runs: in a helper of its own (decision 0335), a process
//! confined to the descriptors it was handed -- the job's journal, open
//! for appending, the destination folder and each source -- by the
//! layers every atomos helper confines itself by (decision 0139), with
//! Landlock's grants beneath those descriptors and nothing else.
//!
//! The service starts it ([`Helpers`]) as every desktop program starts a
//! helper (`atomos_confinement::parent`, decision 0350): the job's
//! journal its input, its end of the one framed channel, the service's
//! standard error, and the destination and each source folder after
//! them. On the channel ([`Orders`]) the service tells it once how to run
//! ([`Order::Run`]) and then a cancel or a stop, each at once, as the
//! person's cancel or the session's stop rings the wait
//! (`Control::wake`); the helper says how far it is ten times a second
//! and, last, how the run ended ([`Reports`]), and waits until the
//! service ends it. A helper that ends without saying how -- a crash, the
//! kernel's end of it -- is a broken run ([`Ran::Broken`]): its journal
//! says no more than its disk holds, and the service records the failure
//! and has what it staged removed.
//!
//! The run itself, in the helper or in a test's process, is [`perform`]:
//! the journal read, the work's paths anchored to the descriptors
//! ([`Anchored`]), and the copy run.

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::num::NonZeroUsize;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::Duration;

use atomos_confinement::channel::{Messages, Serving};
use atomos_confinement::helper::{self, Given};
use atomos_confinement::layers::{self, Beneath, Confinement, FolderGrant, Limits};
use atomos_confinement::parent::{self, Deadline, Heard, Start, Started};
use atomos_confinement::system_calls::{AllowList, Condition, Restriction};
use atomos_syscall::fs::FileType;
use atomos_syscall::io::Kind as Handing;
use atomos_syscall::landlock::AccessFs;
use atomos_syscall::seccomp::{Argument, SystemCall};

use crate::copying::{self, Control, End, Progress, Settings, Task};
use crate::journal::{self, Boot, Outcome};
use crate::proof;
use crate::recovery::{self, Phase, State};
use crate::storage::Anchored;
use crate::work::Kind;

/// The copy's helper, as what the service says of it names it.
pub const NAME: &str = "the copy's helper";

atomos_error::error! {
    /// Why a job could not be run in its helper, or the helper not be believed.
    #[derive(Debug)]
    pub enum Error {
        /// The helper failed: it could not be started, its channel failed, it
        /// ended without saying how its run did, or it said what is no
        /// report. It was ended.
        #[error(transparent)]
        Helper(#[from] parent::Failure<Unreported>),
    }
}

atomos_error::error! {
    /// What the helper said that is no report: the helper is not to be
    /// believed.
    #[error("it said what is no report: {0:02x?}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unreported(pub Vec<u8>);
}

atomos_error::error! {
    /// What the service said that is no order: the service is not to be
    /// believed, and the helper ends.
    #[error("it was told what is no order: {0:02x?}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unordered(pub Vec<u8>);
}

/// The logical path the job's journal is anchored at: no work's path, as
/// every one of those is absolute.
pub const JOURNAL: &str = "journal";

/// How often a run's progress is told.
pub const TICK: Duration = Duration::from_millis(100);

/// The helper's limits: a copy's buffers and streams in a quarter of a
/// gibibyte; files as large as the kernel takes (a copy writes them);
/// its descriptors -- the handed ones, a folder open for each level of
/// the walk and each stream's two files -- within 4096; and a week of
/// processor time, which no copy reaches, as the bound of one whose
/// service is gone.
pub const LIMITS: Limits = Limits {
    address_space: 1 << 30,
    file_size: i64::MAX.cast_unsigned(),
    descriptors: 4096,
    processor_seconds: 7 * 24 * 3600,
};

/// The helper's list of system calls, compiled in: the trace of its
/// reference work (`tests/confined.rs` makes it again with
/// `ATOMOS_BLESS=1`).
pub const SYSTEM_CALLS: &str = include_str!("../data/copy-system-calls");

/// What a copy does beneath the destination: it lists it, makes folders,
/// files and links, writes them, reads them back to keep their
/// permissions, cuts a file it goes on with to its checkpoint, gives each
/// root its name by a rename within the destination -- which removes the
/// staging name, and needs no right to move between folders (`REFER`) --
/// and removes what it staged: what every proof proves together
/// ([`proof`]). Its run is granted this of what the app proved, and
/// cutting only where it goes on from the middle of a file ([`granted`]).
pub const DESTINATION: AccessFs = proof::LISTING
    .union(proof::FILE)
    .union(proof::FOLDER)
    .union(proof::LINK);

/// What a run that removes what an ended work staged does beneath the
/// destination: lists it and removes.
pub const CLEANING: AccessFs = AccessFs::READ_DIR
    .union(AccessFs::REMOVE_DIR)
    .union(AccessFs::REMOVE_FILE);

/// What a copy does beneath a source folder: lists it and reads its files.
///
/// The helper is granted it by the rule an app's confinement grants a
/// folder for reading by ([`FolderGrant::Reading`]): the app shows
/// listing a source folder by opening it for reading, and nothing shows
/// reading the files beneath it -- Landlock judges that at each file's
/// open, in the app's own domain, and a file the app read shows that file
/// alone. That an app that may list a folder may read its files holds by
/// the one rule an app's confinement grants a folder by, for reading whole
/// or for writing whole, never a part ([`FolderGrant`]; decision 0335 §3,
/// REQ-PERM-288, roadmap M22.3). It is the one helper granted by an app's
/// rule, and so the one exception to a helper's being granted what its
/// work takes alone: it holds while that rule grants what a copy does
/// beneath a source and no more, which the build asserts.
pub const SOURCE: AccessFs = AccessFs::READ_FILE.union(AccessFs::READ_DIR);

// The copy helper reads a source by the app's rule for reading a folder:
// only while that rule is what a copy does there, so that a right added
// to it for apps never widens the helper unseen.
const _: () = assert!(
    FolderGrant::Reading.access().bits() == SOURCE.bits(),
    "the app's rule for reading a folder grants more than a copy does beneath a source"
);

/// What a run does, and so what its helper is granted beneath what it was
/// handed: never more than the operation takes, and never more than the
/// app proved ([`proof`], [`granted`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Operation {
    /// A copy: run from where its journal says, its staging removed where
    /// it ends without its result.
    Copy,
    /// The staging an ended work left removed, nothing written.
    Clean,
}

impl Operation {
    /// Every operation.
    pub const ALL: [Self; 2] = [Self::Copy, Self::Clean];

    /// The word the helper is started with for it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Copy => COPY,
            Self::Clean => CLEAN,
        }
    }

    /// The operation of `word`: none for any other.
    #[must_use]
    pub fn of(word: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|operation| operation.word() == word)
    }

    /// What it does beneath the destination: a copy [`DESTINATION`], a
    /// cleaning [`CLEANING`].
    #[must_use]
    pub const fn destination(self) -> AccessFs {
        match self {
            Self::Copy => DESTINATION,
            Self::Clean => CLEANING,
        }
    }

    /// What it does beneath a source folder: a copy reads by the app's
    /// rule for reading a folder ([`SOURCE`]); a cleaning nothing.
    #[must_use]
    pub const fn source(self) -> AccessFs {
        match self {
            Self::Copy => SOURCE,
            Self::Clean => AccessFs::empty(),
        }
    }
}

/// What the helper of a run of `operation` is granted beneath the
/// destination, the app having `proven` what it may there ([`proof`]) and
/// the run's journal saying `state`: what the operation does there of
/// what was proven ([`Operation::destination`]), and cutting a file --
/// which a copy does only to the file it goes on with from the middle
/// after an interruption (`storage::Anchored`'s `copy_file`) -- only where
/// the journal says the run goes on from the middle of a file. Whether
/// the copy there still holds what the checkpoint says the run learns only
/// beneath the destination; where it does not, the file is written anew
/// and the right goes unused.
#[must_use]
pub fn granted(state: &State, operation: Operation, proven: AccessFs) -> AccessFs {
    let cuts = matches!(
        &state.phase,
        Phase::Writing(checkpoint) if checkpoint.offset > 0
    );
    let granted = operation.destination().intersection(proven);
    if cuts {
        granted
    } else {
        granted.difference(AccessFs::TRUNCATE)
    }
}

/// How a run ended, as the service learns it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ran {
    /// As the run recorded it.
    Ended(End),
    /// Without its end recorded: why.
    Broken(String),
}

/// How the service asks a run to go: once, as it starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Request {
    /// What it does: what its helper was started, and granted, to do.
    pub operation: Operation,
    /// After an interruption: by the service itself, or by the person.
    pub resumed: Option<bool>,
    /// How it runs.
    pub settings: Settings,
    /// The boot it runs in.
    pub boot: Boot,
}

/// How long a request is, written.
pub const REQUEST: usize = 1 + 4 + 8 + 16 + 1;

impl Request {
    /// It, written.
    #[must_use]
    pub fn bytes(&self) -> [u8; REQUEST] {
        let mut bytes = [0; REQUEST];
        bytes[0] = match self.resumed {
            None => 0,
            Some(true) => 1,
            Some(false) => 2,
        };
        let streams = u32::try_from(self.settings.streams.get()).unwrap_or(u32::MAX);
        bytes[1..5].copy_from_slice(&streams.to_le_bytes());
        let barrier = self.settings.barrier.map_or(0, |barrier| {
            u64::try_from(barrier.as_millis()).unwrap_or(u64::MAX)
        });
        bytes[5..13].copy_from_slice(&barrier.to_le_bytes());
        bytes[13..29].copy_from_slice(&self.boot.0);
        bytes[29] = match self.operation {
            Operation::Copy => 0,
            Operation::Clean => 1,
        };
        bytes
    }

    /// The request `bytes` write: none where they are none.
    #[must_use]
    pub fn read(bytes: &[u8; REQUEST]) -> Option<Self> {
        let resumed = match bytes[0] {
            0 => None,
            1 => Some(true),
            2 => Some(false),
            _ => return None,
        };
        let streams = u32::from_le_bytes(bytes[1..5].try_into().ok()?);
        let barrier = u64::from_le_bytes(bytes[5..13].try_into().ok()?);
        let operation = match bytes[29] {
            0 => Operation::Copy,
            1 => Operation::Clean,
            _ => return None,
        };
        Some(Self {
            operation,
            resumed,
            settings: Settings {
                streams: NonZeroUsize::new(usize::try_from(streams).ok()?)?,
                barrier: (barrier > 0).then(|| Duration::from_millis(barrier)),
            },
            boot: Boot(bytes[13..29].try_into().ok()?),
        })
    }
}

/// What the helper says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Report {
    /// How far it is.
    Progress(Progress),
    /// How the run ended.
    Ran(Ran),
}

/// What the service tells the helper: once how to run, and then the
/// person's cancel or the session's stop, each at most once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Order {
    /// How to run: the first order, and the only one of its kind.
    Run(Request),
    /// The person cancelled the work.
    Cancel,
    /// The session ends.
    Stop,
}

/// The byte a cancel is told by, and a stop's.
const CANCEL: u8 = b'c';
const STOP: u8 = b's';

impl Order {
    /// It, written.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        match self {
            Self::Run(request) => request.bytes().to_vec(),
            Self::Cancel => vec![CANCEL],
            Self::Stop => vec![STOP],
        }
    }
}

/// The service's orders on the channel, each a message of its own.
#[derive(Debug)]
pub struct Orders;

impl Messages for Orders {
    const LONGEST: usize = REQUEST;
    type Message<'a> = Order;
    type Malformed = Unordered;

    fn read(bytes: &[u8]) -> Result<Order, Unordered> {
        match bytes {
            [CANCEL] => Ok(Order::Cancel),
            [STOP] => Ok(Order::Stop),
            _ => <&[u8; REQUEST]>::try_from(bytes)
                .ok()
                .and_then(Request::read)
                .map(Order::Run)
                .ok_or_else(|| Unordered(bytes.to_vec())),
        }
    }

    fn descriptors(_: &Order) -> &'static [FileType] {
        &[]
    }
}

/// The longest failure a report carries.
const FAILURE: usize = 64 << 10;

/// The helper's reports on the channel, each a message of its own.
#[derive(Debug)]
pub struct Reports;

impl Messages for Reports {
    const LONGEST: usize = 6 + FAILURE;
    type Message<'a> = Report;
    type Malformed = Unreported;

    fn read(bytes: &[u8]) -> Result<Report, Unreported> {
        Report::read(bytes)
    }

    fn descriptors(_: &Report) -> &'static [FileType] {
        &[]
    }
}

impl Report {
    /// It, written.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        match self {
            Self::Progress(progress) => {
                let mut bytes = vec![b'p'];
                bytes.extend_from_slice(&progress.done.to_le_bytes());
                bytes.extend_from_slice(&progress.total.to_le_bytes());
                bytes.push(u8::from(progress.finishing));
                bytes
            }
            Self::Ran(Ran::Ended(End::Ended(Outcome::Finished))) => vec![b'e', 1],
            Self::Ran(Ran::Ended(End::Ended(Outcome::Failed(why)))) => said(2, why),
            Self::Ran(Ran::Ended(End::Ended(Outcome::Cancelled))) => vec![b'e', 3],
            Self::Ran(Ran::Ended(End::Interrupted)) => vec![b'e', 4],
            Self::Ran(Ran::Broken(why)) => said(5, why),
            Self::Ran(Ran::Ended(End::Left(why))) => said(6, why),
        }
    }

    /// The report `bytes` are, whole: one message of the channel.
    ///
    /// # Errors
    ///
    /// Bytes that are no report: the helper is not to be believed.
    pub fn read(bytes: &[u8]) -> Result<Self, Unreported> {
        let unknown = || Unreported(bytes.to_vec());
        let report = match bytes {
            [b'p', numbers @ .., finishing] if numbers.len() == 16 => {
                let number =
                    |at: usize| numbers[at..at + 8].try_into().map_or(0, u64::from_le_bytes);
                let finishing = match finishing {
                    0 => false,
                    1 => true,
                    _ => return Err(unknown()),
                };
                Self::Progress(Progress {
                    done: number(0),
                    total: number(8),
                    finishing,
                })
            }
            [b'e', 1] => Self::Ran(Ran::Ended(End::Ended(Outcome::Finished))),
            [b'e', 3] => Self::Ran(Ran::Ended(End::Ended(Outcome::Cancelled))),
            [b'e', 4] => Self::Ran(Ran::Ended(End::Interrupted)),
            [b'e', kind @ (2 | 5 | 6), length @ ..] if length.len() >= 4 => {
                let (length, why) = length.split_at(4);
                let length = length.try_into().map_or(usize::MAX, |length| {
                    usize::try_from(u32::from_le_bytes(length)).unwrap_or(usize::MAX)
                });
                if length > FAILURE || why.len() != length {
                    return Err(unknown());
                }
                let why = String::from_utf8_lossy(why).into_owned();
                Self::Ran(match kind {
                    2 => Ran::Ended(End::Ended(Outcome::Failed(why))),
                    5 => Ran::Broken(why),
                    _ => Ran::Ended(End::Left(why)),
                })
            }
            _ => return Err(unknown()),
        };
        Ok(report)
    }
}

/// An end of kind `kind` that says `why`, written: at most [`FAILURE`]
/// bytes of it, cut where a character begins.
fn said(kind: u8, why: &str) -> Vec<u8> {
    let mut end = why.len().min(FAILURE);
    while !why.is_char_boundary(end) {
        end -= 1;
    }
    let why = &why.as_bytes()[..end];
    let mut bytes = vec![b'e', kind];
    bytes.extend_from_slice(&u32::try_from(why.len()).unwrap_or(0).to_le_bytes());
    bytes.extend_from_slice(why);
    bytes
}

/// What a job is handed: its journal, open for appending, the destination
/// folder and each folder its sources are in, in [`Copy::folders`]' order
/// -- none for a run that only removes what an ended one staged --, and
/// what the app proved it may do beneath the destination.
///
/// [`Copy::folders`]: crate::work::Copy::folders
#[derive(Debug, Clone, Copy)]
pub struct Handed<'a> {
    /// The journal.
    pub journal: BorrowedFd<'a>,
    /// The destination folder.
    pub destination: BorrowedFd<'a>,
    /// The source folders.
    pub folders: &'a [BorrowedFd<'a>],
    /// What the app proved beneath the destination ([`proof::proven`]).
    pub proven: AccessFs,
}

/// Why a run is broken whose journal could not be read.
const UNREAD: &str = "its journal could not be read, or its files not held";

/// What the journal handed as `journal` says of its work: none where it
/// cannot be read or says none.
#[must_use]
pub fn state_of(journal: BorrowedFd<'_>) -> Option<State> {
    let file = File::from(journal.try_clone_to_owned().ok()?);
    let mut bytes = Vec::new();
    let mut part = vec![0; 1 << 16];
    loop {
        let offset = u64::try_from(bytes.len()).ok()?;
        match file.read_at(&mut part, offset).ok()? {
            0 => break,
            read => bytes.extend_from_slice(&part[..read]),
        }
    }
    recovery::state(&journal::read(&bytes).ok()?.records)
}

/// The files of `state`'s work, as `handed` hands them, each under its
/// path: the journal under [`JOURNAL`].
///
/// # Errors
///
/// What the kernel said where a descriptor could not be copied.
pub fn anchored(handed: &Handed<'_>, state: &State) -> Result<Anchored, io::Error> {
    let Kind::Copy(copy) = &state.work.kind;
    let mut anchors = vec![
        (PathBuf::from(JOURNAL), handed.journal.try_clone_to_owned()?),
        (
            copy.destination.clone(),
            handed.destination.try_clone_to_owned()?,
        ),
    ];
    for (path, folder) in copy.folders().into_iter().zip(handed.folders) {
        anchors.push((path.to_owned(), folder.try_clone_to_owned()?));
    }
    Ok(Anchored::new(anchors))
}

/// The job `handed` names run as `request` says, its progress kept in and
/// its cancel and stop read from `control`.
#[must_use]
pub fn perform(handed: &Handed<'_>, request: &Request, control: &Control) -> Ran {
    // A descriptor not copied is one beyond the helper's limit.
    let Some((state, storage)) = state_of(handed.journal).and_then(|state| {
        anchored(handed, &state)
            .ok()
            .map(|storage| (state, storage))
    }) else {
        return Ran::Broken(UNREAD.to_owned());
    };
    if request.operation == Operation::Clean && !matches!(state.phase, Phase::Ended(_)) {
        return Ran::Broken(
            "it was asked to remove what an ended work staged, and its journal says the work goes on"
                .to_owned(),
        );
    }
    Ran::Ended(copying::run(
        &Task {
            storage: &storage,
            journal: Path::new(JOURNAL),
            state: &state,
            boot: request.boot,
            control,
            settings: request.settings,
        },
        request.resumed,
    ))
}

/// How a job runs, as the service starts it.
pub trait Runner: Send + Sync + 'static {
    /// The job `handed` names run as `request` says, on the calling
    /// thread, until it ends: its progress kept in `control`, and the
    /// person's cancel and the session's stop read from it.
    fn run(&self, handed: &Handed<'_>, request: &Request, control: &Control) -> Ran;
}

/// The jobs run by the service's own program, `program`, started again
/// as the helper of the run's operation ([`COPY`], [`CLEAN`]): one program, which confines itself
/// first thing where it is started so, before it reads a byte of what it
/// was handed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Helpers {
    /// The service's program.
    pub program: PathBuf,
}

/// The argument that starts the service's program as a copy's helper;
/// after it the count of the folders it was handed, the service's process
/// ID, and what it is granted beneath the destination ([`granted`]),
/// Landlock's bits in decimal.
pub const COPY: &str = "copy";

/// The argument that starts it as the helper that removes what an ended
/// work staged ([`Operation::Clean`]), the same three after it.
pub const CLEAN: &str = "clean";

impl Runner for Helpers {
    fn run(&self, handed: &Handed<'_>, request: &Request, control: &Control) -> Ran {
        match self.ran(handed, request, control) {
            Ok(ran) => ran,
            Err(error) => Ran::Broken(atomos_error::said(&error)),
        }
    }
}

impl Helpers {
    /// The helper started, asked and followed; ended as the value its
    /// start made is dropped, as every helper is ended by its parent.
    fn ran(&self, handed: &Handed<'_>, request: &Request, control: &Control) -> Result<Ran, Error> {
        let count = (1 + handed.folders.len()).to_string();
        let service = std::process::id().to_string();
        // What its run is granted is read from the journal, of what the
        // app proved: a journal the service cannot read is no run's, and
        // starts no helper.
        let Some(state) = state_of(handed.journal) else {
            return Ok(Ran::Broken(UNREAD.to_owned()));
        };
        let granted = granted(&state, request.operation, handed.proven)
            .bits()
            .to_string();
        let mut further = vec![handed.destination];
        further.extend_from_slice(handed.folders);
        let mut helper = Started::start(&Start {
            name: NAME,
            program: &self.program,
            arguments: &[
                OsStr::new(request.operation.word()),
                OsStr::new(&count),
                OsStr::new(&service),
                OsStr::new(&granted),
            ],
            input: Some(handed.journal),
            further: &further,
        })?;
        followed(&mut helper, request, control)
    }
}

/// `helper` asked as `request` says and followed until it says how its run
/// ended, `control`'s cancel and stop handed on as they come: the wait
/// for its next report has no deadline -- a copy runs as long as its
/// files take, and says how far it is ten times a second -- and ends at
/// the helper's report, its end, or `control`'s wake, which the person's
/// cancel and the session's stop ring.
///
/// # Errors
///
/// [`Error::Helper`], with why: a helper that panicked ends as a panic ends
/// any program, and is said by its end; the crash is the crash handler's.
fn followed(helper: &mut Started, request: &Request, control: &Control) -> Result<Ran, Error> {
    let deadline = Deadline::never();
    helper.send(&Order::Run(*request).bytes(), &[], &deadline, None)?;
    let (mut cancelled, mut stopped) = (false, false);
    let mut buffer = Vec::new();
    loop {
        if control.cancelled() && !cancelled {
            cancelled = true;
            helper.send(&Order::Cancel.bytes(), &[], &deadline, None)?;
        }
        if control.stopping() && !stopped {
            stopped = true;
            helper.send(&Order::Stop.bytes(), &[], &deadline, None)?;
        }
        let heard =
            match helper.heard::<Reports, Unreported>(&mut buffer, &deadline, control.wake()) {
                Ok(heard) => heard,
                // Ended: by its end, or by the kernel's after a panic.
                Err(failure) => return Err(Error::Helper(failure)),
            };
        match heard {
            Heard::Woken => {}
            Heard::Message(received) => match received.message {
                Report::Progress(progress) => control.report(progress),
                Report::Ran(ran) => return Ok(ran),
            },
        }
    }
}

/// What a run's helper is handed beside its journal, its channel and
/// standard error (`atomos_confinement::parent`'s one map): `count`
/// folders, the destination and each source folder after it.
#[must_use]
pub fn kinds(count: usize) -> Vec<Handing> {
    vec![Handing::Folder; count]
}

/// The helper's descriptors taken, as the service hands them ([`kinds`]):
/// the journal its input, its channel, and the `count` folders -- the
/// destination first -- as `further`.
///
/// # Errors
///
/// What the kernel said where one could not be taken, or one that is not
/// as it must be.
pub fn given(count: usize) -> Result<Given, io::Error> {
    helper::given(&kinds(count))
}

/// The helper's list: [`SYSTEM_CALLS`] with its restriction laid, in its
/// own code (`AllowList::restricted`): `fcntl` runs with two commands
/// alone -- `F_GETFD`, the standard library's check that a descriptor it
/// closes is open, and `F_DUPFD_CLOEXEC`, the copies of its channel, its
/// journal and its folders its threads and its storage hold --, so that a
/// lock or a lease on a person's file, a status flag set, a seal or a
/// pipe's size ends the helper (decisions 0139 and 0247, as amended
/// 2026-12-23). A list not made holds why, and the helper's start ends
/// with it (`AllowList::made`); the tests read it, so that none ships.
#[must_use]
pub fn system_calls() -> AllowList {
    let fcntl = "fcntl".parse::<SystemCall>().ok().map(|call| Restriction {
        call,
        conditions: vec![Condition {
            argument: Argument::Second,
            values: [
                atomos_syscall::io::F_GETFD,
                atomos_syscall::io::F_DUPFD_CLOEXEC,
            ]
            .into_iter()
            .map(|command| u64::from(command.unsigned_abs()))
            .collect(),
        }],
    });
    AllowList::made(SYSTEM_CALLS, [fcntl])
}

/// The grants beneath what the helper of `operation` was handed: the
/// destination's first -- what the operation does there of what the
/// service `granted` its run ([`granted`]) --, and each source folder's
/// after it: for a copy by the rule an app's confinement grants a folder
/// for reading by ([`SOURCE`]); a folder the operation does nothing
/// beneath is granted nothing.
#[must_use]
pub fn grants(files: &[OwnedFd], operation: Operation, granted: AccessFs) -> Vec<Beneath<'_>> {
    files
        .iter()
        .enumerate()
        .filter_map(|(index, file)| {
            if index == 0 {
                Some(Beneath {
                    descriptor: file.as_fd(),
                    access: operation.destination().intersection(granted),
                })
            } else {
                (operation == Operation::Copy).then(|| FolderGrant::Reading.rule(file.as_fd()))
            }
        })
        .filter(|grant| !grant.access.is_empty())
        .collect()
}

/// The helper of `operation` confined, for good, to what the operation
/// does of what the service `granted` its run: first thing after
/// [`given`], while it has one thread. A layer that cannot be laid ends
/// it.
pub fn confine(given: &Given, operation: Operation, granted: AccessFs) {
    layers::confine(&Confinement {
        limits: LIMITS,
        system_calls: &system_calls(),
        beneath: &grants(&given.further, operation, granted),
    });
}

/// The helper's work on what it was handed, `granted` what its run does
/// beneath the destination of what the app proved: the request read --
/// one of the `operation` it was started and granted for, or it ends --,
/// the job run with its progress told ten times a second and its cancel and stop
/// heard, its end told, and the channel waited on until the service ends
/// the helper. It never returns: where the channel closes -- before the
/// request, during the run or after it -- the helper ends at once, which
/// confined is a call off its list: its filter ends it there (decision
/// 0139).
pub fn serve(given: &mut Given, operation: Operation, granted: AccessFs) -> ! {
    // A request of another operation than the helper was started and
    // granted for is none: the helper ends.
    let Some(request) =
        first_order(&given.channel).filter(|request| request.operation == operation)
    else {
        std::process::exit(0)
    };
    let control = &Control::default();
    let channel = &given.channel;
    // Dropped as the run ends: the thread that tells how far it is wakes
    // at once, rather than at its next tick.
    let (done, ended) = mpsc::channel::<()>();
    std::thread::scope(|scope| {
        // The channel's end -- or an order that is none -- ends the helper
        // at once, whatever it does, and records nothing more: the service
        // that closed it is gone, or done with the run, and a run that
        // goes on with the work may begin.
        scope.spawn(move || {
            let _ = helper::serve::<Orders>(channel, |received| {
                match received.message {
                    Order::Cancel => control.cancel(),
                    Order::Stop => control.stop(),
                    // Asked to run again: it runs once, as it was asked
                    // first.
                    Order::Run(_) => {}
                }
                Ok(())
            });
            std::process::exit(0)
        });
        let told = scope.spawn(move || {
            while let Err(RecvTimeoutError::Timeout) = ended.recv_timeout(TICK) {
                tell(channel, &Report::Progress(control.progress()));
            }
        });
        let ran = given.further.split_first().map_or_else(
            || Ran::Broken("it was handed no destination".to_owned()),
            |(destination, folders)| {
                let folders: Vec<BorrowedFd<'_>> = folders.iter().map(AsFd::as_fd).collect();
                perform(
                    &Handed {
                        journal: given.input.as_fd(),
                        destination: destination.as_fd(),
                        folders: &folders,
                        proven: granted,
                    },
                    &request,
                    control,
                )
            },
        );
        drop(done);
        // Its last progress told before its end, never after it.
        let _ = told.join();
        tell(channel, &Report::Progress(control.progress()));
        tell(channel, &Report::Ran(ran));
        // Its parent ends it, or the channel's end does: until then it
        // waits.
        loop {
            std::thread::park();
        }
    })
}

/// The service's first order, how to run, read from `channel`: none where
/// the channel failed or ended first, or the first order is another.
fn first_order(channel: &dyn Serving) -> Option<Request> {
    let mut buffer = vec![0; Orders::LONGEST];
    let frame = channel.request(&mut buffer).ok()??;
    match frame.read::<Orders>(&buffer).ok()?.message {
        Order::Run(request) => Some(request),
        Order::Cancel | Order::Stop => None,
    }
}

/// `report` said on `channel`, one message whole; a service that is gone
/// hears nothing.
fn tell(channel: &dyn Serving, report: &Report) {
    let _ = channel.answer(&report.bytes(), &[]);
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroUsize;
    use std::os::fd::OwnedFd;

    use atomos_confinement::channel::{Channel, FRAMED, Messages as _, pair};
    use atomos_confinement::layers::FolderGrant;
    use atomos_syscall::landlock::AccessFs;

    use super::{
        CLEANING, DESTINATION, End, FAILURE, Operation, Order, Orders, REQUEST, Ran, Report,
        Reports, Request, SOURCE, Unordered, Unreported, first_order, granted, grants, kinds,
    };
    use crate::copying::{Progress, Settings};
    use crate::journal::{Boot, Checkpoint, Outcome};
    use crate::recovery::{Phase, State};

    /// Verifies: REQ-OPS-5. Technique: exhaustive (every operation, and
    /// every set of rights beneath the destination the service may grant
    /// of those a copy uses). Oracle: specification -- what each operation
    /// does, written out: a copy no right to move between folders, a
    /// cleaning listing and removing alone; each helper granted exactly
    /// that of what it was granted beneath the destination, and beneath
    /// each source folder, for a copy alone, the rule the app's
    /// confinement grants a folder for reading by (REQ-PERM-288).
    #[test]
    fn a_helper_is_granted_what_its_operation_does_of_what_the_app_proved() {
        let copying = AccessFs::READ_FILE
            | AccessFs::READ_DIR
            | AccessFs::WRITE_FILE
            | AccessFs::TRUNCATE
            | AccessFs::MAKE_REG
            | AccessFs::MAKE_DIR
            | AccessFs::MAKE_SYM
            | AccessFs::REMOVE_FILE
            | AccessFs::REMOVE_DIR;
        let cleaning = AccessFs::READ_DIR | AccessFs::REMOVE_FILE | AccessFs::REMOVE_DIR;
        assert_eq!(DESTINATION, copying);
        assert_eq!(CLEANING, cleaning);
        assert_eq!(Operation::Copy.destination(), copying);
        assert_eq!(Operation::Clean.destination(), cleaning);
        assert_eq!(SOURCE, AccessFs::READ_FILE | AccessFs::READ_DIR);
        assert_eq!(FolderGrant::Reading.access(), SOURCE);
        assert_eq!(Operation::Copy.source(), SOURCE);
        assert_eq!(Operation::Clean.source(), AccessFs::empty());
        for operation in Operation::ALL {
            assert_eq!(Operation::of(operation.word()), Some(operation));
        }
        assert_eq!(Operation::of("move"), None);
        let files: Vec<OwnedFd> = (0..3)
            .map(|_| OwnedFd::from(std::fs::File::open("/").expect("opened")))
            .collect();
        let rights: Vec<AccessFs> = (copying | AccessFs::REFER).iter().collect();
        for subset in 0_u32..1 << rights.len() {
            let given = rights
                .iter()
                .enumerate()
                .filter(|(bit, _)| subset & (1 << bit) != 0)
                .fold(AccessFs::empty(), |given, (_, right)| given | *right);
            for operation in Operation::ALL {
                let laid: Vec<AccessFs> = grants(&files, operation, given)
                    .iter()
                    .map(|grant| grant.access)
                    .collect();
                let expected: Vec<AccessFs> =
                    std::iter::once(operation.destination().intersection(given))
                        .chain([operation.source(); 2])
                        .filter(|access| !access.is_empty())
                        .collect();
                assert_eq!(laid, expected, "{operation:?} of {given:?}");
            }
        }
    }

    /// Verifies: REQ-OPS-5. Technique: decision-table (each phase a
    /// journal says a work is in, a checkpoint in the middle of a file and
    /// between two; each operation; what the app proved whole, and in
    /// part). Oracle: specification -- a copy cuts the one file it goes on
    /// with from its middle and no other (`storage::Anchored`'s
    /// `copy_file`), so its helper is granted cutting there alone, and
    /// every other right a copy uses beneath the destination always, each
    /// of what the app proved and no more; a cleaning cuts nothing.
    #[test]
    fn a_helper_may_cut_a_file_only_where_its_run_goes_on_from_the_middle_of_one() {
        use crate::work::{Conflict, Copy, Kind, Words, Work};
        let state = |phase| State {
            token: 9,
            owner: crate::journal::Owner::Person,
            work: Work {
                kind: Kind::Copy(Copy {
                    sources: vec!["/from/a".into()],
                    destination: "/to".into(),
                    conflict: Conflict::Refuse,
                }),
                words: Words {
                    title: "t".to_owned(),
                    interrupted: "i".to_owned(),
                    resume: "r".to_owned(),
                    discard: "d".to_owned(),
                },
            },
            identities: None,
            phase,
            boot: Boot([7; 16]),
            automatic: 0,
            interrupted: None,
            claims: std::collections::BTreeMap::new(),
        };
        let checkpoint = |offset| {
            Phase::Writing(Checkpoint {
                items: 3,
                offset,
                bytes: 9,
            })
        };
        let uncut = DESTINATION.difference(AccessFs::TRUNCATE);
        let table = [
            (state(checkpoint(5)), DESTINATION),
            (state(checkpoint(0)), uncut),
            (state(Phase::Staged(vec![1])), uncut),
            (state(Phase::Published), uncut),
            (state(Phase::Ended(Outcome::Cancelled)), uncut),
        ];
        // Proven whole, the rights of every proof -- and more, which no
        // operation takes --, and the file proof's and listing alone.
        let files = crate::proof::LISTING | crate::proof::FILE;
        for (state, expected) in table {
            for proven in [DESTINATION, AccessFs::all()] {
                assert_eq!(
                    granted(&state, Operation::Copy, proven),
                    expected,
                    "{state:?}"
                );
            }
            assert_eq!(
                granted(&state, Operation::Copy, files),
                expected.intersection(files),
                "{state:?}"
            );
            assert_eq!(
                granted(&state, Operation::Clean, AccessFs::all()),
                CLEANING,
                "{state:?}"
            );
        }
    }

    /// A request of the tests'.
    fn request() -> Request {
        Request {
            operation: Operation::Copy,
            resumed: None,
            settings: Settings {
                streams: NonZeroUsize::MIN,
                barrier: None,
            },
            boot: Boot([7; 16]),
        }
    }

    /// Verifies: REQ-OPS-5. Technique: equivalence partitioning (each way
    /// a run is asked to go). Oracle: round trip.
    #[test]
    fn a_request_reads_as_it_was_written_and_an_unknown_one_not_at_all() {
        for operation in Operation::ALL {
            for resumed in [None, Some(true), Some(false)] {
                for barrier in [None, Some(crate::copying::BARRIER)] {
                    let request = Request {
                        operation,
                        resumed,
                        settings: Settings {
                            streams: NonZeroUsize::MIN.saturating_add(3),
                            barrier,
                        },
                        boot: Boot([7; 16]),
                    };
                    assert_eq!(Request::read(&request.bytes()), Some(request));
                }
            }
        }
        let mut unknown = request().bytes();
        unknown[0] = 3;
        assert_eq!(Request::read(&unknown), None);
        unknown[0] = 0;
        unknown[1..5].copy_from_slice(&0_u32.to_le_bytes());
        assert_eq!(Request::read(&unknown), None);
        unknown[1..5].copy_from_slice(&1_u32.to_le_bytes());
        unknown[29] = 2;
        assert_eq!(Request::read(&unknown), None, "no operation");
    }

    /// Verifies: REQ-OPS-5, decision 0350. Technique: equivalence
    /// partitioning (each order, and what is none). Oracle: round trip;
    /// the service is not believed beyond what it says.
    #[test]
    fn an_order_reads_as_it_was_written_and_what_is_none_not_at_all() {
        for order in [Order::Run(request()), Order::Cancel, Order::Stop] {
            assert_eq!(Orders::read(&order.bytes()), Ok(order));
            assert_eq!(Orders::descriptors(&order), []);
        }
        assert_eq!(Orders::LONGEST, REQUEST);
        let mut unknown = request().bytes().to_vec();
        unknown[0] = 3;
        for none in [&b"x"[..], &[], &unknown, &request().bytes()[1..]] {
            assert_eq!(Orders::read(none), Err(Unordered(none.to_vec())));
        }
    }

    /// Verifies: REQ-OPS-5. Technique: equivalence partitioning (each
    /// report, whole, cut short, longer, and what is none). Oracle: round
    /// trip; the helper is not believed beyond what it says -- a message
    /// is one report whole, neither less nor more.
    #[test]
    fn a_report_reads_as_it_was_written_and_cut_short_longer_or_else_not_at_all() {
        let reports = [
            Report::Progress(Progress {
                done: 3,
                total: 9,
                finishing: true,
            }),
            Report::Progress(Progress::default()),
            Report::Ran(Ran::Ended(End::Ended(Outcome::Finished))),
            Report::Ran(Ran::Ended(End::Ended(Outcome::Failed("full".to_owned())))),
            Report::Ran(Ran::Ended(End::Ended(Outcome::Cancelled))),
            Report::Ran(Ran::Ended(End::Interrupted)),
            Report::Ran(Ran::Ended(End::Left("in the way".to_owned()))),
            Report::Ran(Ran::Broken("gone".to_owned())),
        ];
        for report in reports {
            let bytes = report.bytes();
            assert!(bytes.len() <= Reports::LONGEST);
            assert_eq!(Reports::read(&bytes), Ok(report.clone()));
            assert_eq!(Reports::descriptors(&report), []);
            for cut in 0..bytes.len() {
                assert_eq!(
                    Report::read(&bytes[..cut]),
                    Err(Unreported(bytes[..cut].to_vec())),
                    "{report:?} at {cut}"
                );
            }
            let mut longer = bytes.clone();
            longer.push(0);
            assert!(Report::read(&longer).is_err(), "{report:?} and a byte");
        }
        // A failure longer than a report carries, cut where a character
        // begins.
        let long = "\u{20ac}".repeat(FAILURE);
        let bytes = Report::Ran(Ran::Broken(long.clone())).bytes();
        assert!(bytes.len() <= Reports::LONGEST);
        let Ok(Report::Ran(Ran::Broken(said))) = Report::read(&bytes) else {
            panic!("not read");
        };
        assert!(
            said.len() <= FAILURE && long.starts_with(&said),
            "{}",
            said.len()
        );
        // What is none: another kind, a flag that is no flag, an end that
        // is none, and a length beyond what a report carries.
        let mut beyond = vec![b'e', 2];
        beyond.extend_from_slice(&u32::try_from(FAILURE + 1).unwrap_or(0).to_le_bytes());
        beyond.resize(6 + FAILURE + 1, b'x');
        let mut flag = Report::Progress(Progress::default()).bytes();
        flag[17] = 2;
        for none in [&b"x"[..], &flag, &[b'e', 9], &beyond] {
            assert!(Report::read(none).is_err(), "{none:?}");
        }
        assert_eq!(
            Unreported(vec![1]).to_string(),
            "it said what is no report: [01]"
        );
        assert_eq!(
            Unordered(vec![1]).to_string(),
            "it was told what is no order: [01]"
        );
    }

    /// The first order `sent` reads as, sent on a channel of the test's,
    /// whose end is closed after them.
    fn first(sent: &[&[u8]]) -> Option<Request> {
        let (ours, theirs) = pair().expect("a channel");
        for order in sent {
            ours.send_now(order, &[]).expect("sent");
        }
        drop(ours);
        first_order(&Channel::of(theirs, FRAMED).expect("a channel"))
    }

    #[test]
    fn the_helper_runs_only_as_the_first_order_says() {
        let run = Order::Run(request()).bytes();
        assert_eq!(first(&[&run]), Some(request()));
        assert_eq!(first(&[&Order::Cancel.bytes(), &run]), None);
        assert_eq!(first(&[b"x"]), None);
        // An order over the bound is none, refused by its length.
        let mut long = run.clone();
        long.push(0);
        assert_eq!(first(&[&long]), None);
        assert_eq!(first(&[]), None);
        assert_eq!(kinds(2).len(), 2);
    }
}
