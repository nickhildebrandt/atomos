// SPDX-License-Identifier: Apache-2.0

//! How a job runs: in a helper of its own (decision 0335), a process
//! confined to the descriptors it was handed -- the job's journal, open
//! for appending, the destination folder and each source -- by the
//! layers every atomos helper confines itself by (decision 0139), with
//! Landlock's grants beneath those descriptors and nothing else.
//!
//! The service starts it ([`Helpers`]), tells it once how to run
//! ([`Request`]) and then, a byte each, a cancel or a stop; the helper
//! says how far it is ten times a second and, last, how the run ended
//! ([`Report`]), and waits until the service ends it. A helper that ends
//! without saying how -- a crash, the kernel's end of it -- is a broken
//! run ([`Ran::Broken`]): its journal says no more than its disk holds,
//! and the service records the failure and has what it staged removed.
//!
//! The run itself, in the helper or in a test's process, is [`perform`]:
//! the journal read, the work's paths anchored to the descriptors
//! ([`Anchored`]), and the copy run.

use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::num::NonZeroUsize;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::FileExt as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use atomos_confinement::launch::{self, Helper, Program};
use atomos_confinement::layers::{self, Beneath, Confinement, Limits};
use atomos_confinement::system_calls::{AllowList, Condition, Restriction};
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::io::{Access, COUNTED, Inheritance};
use atomos_syscall::landlock::AccessFs;
use atomos_syscall::seccomp::{Argument, SystemCall};
use atomos_syscall::time::Timespec;

use crate::copying::{self, Control, End, Progress, Settings, Task};
use crate::journal::{self, Boot, Outcome};
use crate::proof;
use crate::recovery::{self, Phase, State};
use crate::storage::Anchored;
use crate::work::Kind;

/// Why a job could not be run in its helper, or the helper not be believed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The helper said what is no report.
    #[error("the helper said what is no report: {0:02x?}")]
    Unreported(Vec<u8>),
    /// The channel to the helper could not be made.
    #[error("its channel could not be made")]
    Channel(#[source] io::Error),
    /// The helper could not be started.
    #[error("the copy's helper could not be started")]
    Started(#[source] launch::Error),
    /// The helper could not be written to or read from.
    #[error("the copy's helper could not be talked to")]
    Talked(#[source] io::Error),
    /// The helper ended without saying how its run did.
    #[error("the copy's helper ended unasked: {0}")]
    Ended(launch::Ending),
    /// The helper closed its channel without saying how its run did.
    #[error("the copy's helper closed its channel unasked")]
    Closed,
}

/// The logical path the job's journal is anchored at: no work's path, as
/// every one of those is absolute.
pub const JOURNAL: &str = "journal";

/// How often a run's progress is told, and how often the service looks at
/// a cancel or a stop to hand on.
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

/// What a folder an app handed to be read is taken to allow beneath it:
/// listing it, which opening it for reading proves, and reading the files
/// beneath it, which no descriptor proves -- Landlock checks it at each
/// file's open, in the app's own domain -- and which holds by the rule
/// the app's confinement keeps: a folder is granted for reading whole,
/// never to list alone (decision 0335 §3, roadmap M22.3).
pub const READING: AccessFs = AccessFs::READ_FILE.union(AccessFs::READ_DIR);

/// What a run does, and so what its helper is granted beneath what it was
/// handed: never more than the operation takes, and never more than the
/// app proved ([`proof`], [`READING`]).
///
/// [`proof`]: crate::proof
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

    /// What it does beneath the destination. A copy lists, makes folders,
    /// files and links, writes them, reads them back to keep their
    /// permissions, cuts a file it goes on with to its checkpoint, gives
    /// each root its name by a rename within the destination -- which
    /// removes the staging name, and needs no right to move between
    /// folders (`REFER`) -- and removes what it staged: what every proof
    /// proves together; a cleaning lists and removes alone. Its helper is
    /// granted this of what the app proved ([`grants`]).
    #[must_use]
    pub const fn destination(self) -> AccessFs {
        match self {
            Self::Copy => proof::LISTING
                .union(proof::FILE)
                .union(proof::FOLDER)
                .union(proof::LINK),
            Self::Clean => AccessFs::READ_DIR
                .union(AccessFs::REMOVE_DIR)
                .union(AccessFs::REMOVE_FILE),
        }
    }

    /// What it may do beneath a source folder: a copy reads; a cleaning
    /// nothing.
    #[must_use]
    pub const fn source(self) -> AccessFs {
        match self {
            Self::Copy => READING,
            Self::Clean => AccessFs::empty(),
        }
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
const REQUEST: usize = 1 + 4 + 8 + 16 + 1;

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

/// The byte a cancel is handed on by, and a stop's.
const CANCEL: u8 = b'c';
const STOP: u8 = b's';

/// The longest failure a report carries.
const FAILURE: usize = 64 << 10;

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

    /// The first report `bytes` hold, and how many bytes it took: none
    /// where they hold no whole one yet; an error where they hold none.
    ///
    /// # Errors
    ///
    /// Bytes that are no report: the helper is not to be believed.
    pub fn read(bytes: &[u8]) -> Result<Option<(Self, usize)>, Error> {
        let unknown = || Err(Error::Unreported(bytes.to_vec()));
        let Some(&kind) = bytes.first() else {
            return Ok(None);
        };
        match (kind, bytes.get(1)) {
            (b'p', _) if bytes.len() < 18 => Ok(None),
            (b'p', _) => {
                let number = |at: usize| bytes[at..at + 8].try_into().map_or(0, u64::from_le_bytes);
                let finishing = match bytes[17] {
                    0 => false,
                    1 => true,
                    _ => return unknown(),
                };
                Ok(Some((
                    Self::Progress(Progress {
                        done: number(1),
                        total: number(9),
                        finishing,
                    }),
                    18,
                )))
            }
            (b'e', None) => Ok(None),
            (b'e', Some(1)) => Ok(Some((
                Self::Ran(Ran::Ended(End::Ended(Outcome::Finished))),
                2,
            ))),
            (b'e', Some(3)) => Ok(Some((
                Self::Ran(Ran::Ended(End::Ended(Outcome::Cancelled))),
                2,
            ))),
            (b'e', Some(4)) => Ok(Some((Self::Ran(Ran::Ended(End::Interrupted)), 2))),
            (b'e', Some(2 | 5 | 6)) if bytes.len() < 6 => Ok(None),
            (b'e', Some(&kind @ (2 | 5 | 6))) => {
                let length = bytes[2..6]
                    .try_into()
                    .map(u32::from_le_bytes)
                    .map_or(usize::MAX, |length| {
                        usize::try_from(length).unwrap_or(usize::MAX)
                    });
                if length > FAILURE {
                    return unknown();
                }
                let Some(why) = bytes.get(6..6 + length) else {
                    return Ok(None);
                };
                let why = String::from_utf8_lossy(why).into_owned();
                let ran = match kind {
                    2 => Ran::Ended(End::Ended(Outcome::Failed(why))),
                    5 => Ran::Broken(why),
                    _ => Ran::Ended(End::Left(why)),
                };
                Ok(Some((Self::Ran(ran), 6 + length)))
            }
            _ => unknown(),
        }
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
    ///
    /// [`proof::proven`]: crate::proof::proven
    pub proven: AccessFs,
}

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
        return Ran::Broken("its journal could not be read, or its files not held".to_owned());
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
/// as the copy's helper ([`COPY`]): one program, which confines itself
/// first thing where it is started so, before it reads a byte of what it
/// was handed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Helpers {
    /// The service's program.
    pub program: PathBuf,
}

/// The argument that starts the service's program as a copy's helper;
/// after it the count of the folders it was handed, the service's process
/// ID, and what the app proved beneath the destination, Landlock's bits
/// in decimal.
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
    /// The helper started, asked, followed and ended.
    fn ran(&self, handed: &Handed<'_>, request: &Request, control: &Control) -> Result<Ran, Error> {
        let (mut channel, theirs) = UnixStream::pair().map_err(Error::Channel)?;
        // Its descriptors from 3 on counted for it: the journal, the
        // channel, the destination and each source folder.
        let mut environment = launch::environment();
        environment.push(format!("{}={}", COUNTED, 3 + handed.folders.len()).into());
        let environment: Vec<&std::ffi::OsStr> = environment
            .iter()
            .map(std::ffi::OsString::as_os_str)
            .collect();
        #[expect(
            clippy::disallowed_methods,
            reason = "the parent hands its confined helper fd 2, so that the one line of decision 0139 reaches the journal; nothing here writes to it (CONTRIBUTING.md §6b)"
        )]
        let standard_error = io::stderr();
        let count = (1 + handed.folders.len()).to_string();
        let service = std::process::id().to_string();
        let proven = handed.proven.bits().to_string();
        let mut descriptors = vec![
            (standard_error.as_fd(), 2),
            (handed.journal, 3),
            (theirs.as_fd(), 4),
            (handed.destination, 5),
        ];
        for (folder, number) in handed.folders.iter().zip(6..) {
            descriptors.push((*folder, number));
        }
        let mut helper = Helper::start(&Program {
            path: &self.program,
            arguments: &[
                std::ffi::OsStr::new(request.operation.word()),
                std::ffi::OsStr::new(&count),
                std::ffi::OsStr::new(&service),
                std::ffi::OsStr::new(&proven),
            ],
            descriptors: &descriptors,
            environment: &environment,
        })
        .map_err(Error::Started)?;
        drop(theirs);
        let ran = followed(&mut channel, request, control);
        // Ended by its parent, as every helper is; one that closed its
        // channel unasked is given a moment to end, and how it ended is
        // what a broken run says.
        let ending = match ran {
            Ok(None) => helper.wait_within(TICK).ok().flatten().map(launch::Ending),
            _ => None,
        };
        let _ = helper.end();
        match (ran, ending) {
            (Ok(Some(ran)), _) => Ok(ran),
            (Ok(None), Some(ending)) => Err(Error::Ended(ending)),
            (Ok(None), None) => Err(Error::Closed),
            (Err(error), _) => Err(error),
        }
    }
}

/// The helper on `channel` asked as `request` says and followed until it
/// says how its run ended -- none where it closed the channel first --,
/// `control`'s cancel and stop handed on. The channel is read once it is
/// ready, looked at every [`TICK`]; it has no timeout of its own, which a
/// signal would turn into a failed read (§5d rule 38).
fn followed(
    channel: &mut UnixStream,
    request: &Request,
    control: &Control,
) -> Result<Option<Ran>, Error> {
    channel.write_all(&request.bytes()).map_err(Error::Talked)?;
    let tick = Timespec::from(TICK);
    let (mut cancelled, mut stopped) = (false, false);
    let mut held = Vec::new();
    let mut part = [0; 4096];
    loop {
        if control.cancelled() && !cancelled {
            cancelled = true;
            channel.write_all(&[CANCEL]).map_err(Error::Talked)?;
        }
        if control.stopping() && !stopped {
            stopped = true;
            channel.write_all(&[STOP]).map_err(Error::Talked)?;
        }
        // Nothing yet, or a signal first: looked at again. A poll of its
        // own channel fails for nothing else.
        let mut ready = [PollFd::new(&*channel, PollFlags::IN)];
        if !matches!(poll(&mut ready, Some(&tick)), Ok(1)) {
            continue;
        }
        match channel.read(&mut part).map_err(Error::Talked)? {
            0 => return Ok(None),
            read => held.extend_from_slice(&part[..read]),
        }
        while let Some((report, taken)) = Report::read(&held)? {
            held.drain(..taken);
            match report {
                Report::Progress(progress) => control.report(progress),
                Report::Ran(ran) => return Ok(Some(ran)),
            }
        }
    }
}

/// What the helper was handed, each by its own number from 3 on, taken
/// while a descriptor may still be copied: its journal (3), its channel
/// (4), the destination (5) and `count - 1` source folders after it.
/// Standard input and output are none of them: a helper speaks on its
/// channel alone.
#[derive(Debug)]
pub struct Given {
    /// The journal.
    pub journal: OwnedFd,
    /// The channel to the service.
    pub channel: UnixStream,
    /// The destination, then each source folder.
    pub files: Vec<OwnedFd>,
}

/// The helper's descriptors taken from 3 on, as its parent counted them
/// ([`atomos_syscall::io::COUNTED`]), each of the kind it must be: its
/// journal, a file open for reading and writing; its channel, a socket;
/// and `count` folders opened to be read, as its argument says.
///
/// # Errors
///
/// [`Inheritance`]: why nothing was taken -- another count than the
/// parent's, or a descriptor of another kind.
pub fn given(count: usize) -> Result<Given, Inheritance> {
    let kinds: Vec<atomos_syscall::io::Kind> = [
        atomos_syscall::io::Kind::File(Access::ReadWrite),
        atomos_syscall::io::Kind::Socket,
    ]
    .into_iter()
    .chain(std::iter::repeat_n(atomos_syscall::io::Kind::Folder, count))
    .collect();
    // One for each kind, in their order.
    let mut taken = atomos_syscall::io::take_counted(&kinds)?.into_iter();
    let (journal, channel) = taken.next().zip(taken.next()).ok_or(Inheritance::Count {
        count: 0,
        kinds: kinds.len(),
    })?;
    Ok(Given {
        journal,
        channel: UnixStream::from(channel),
        files: taken.collect(),
    })
}

/// The helper's list: [`SYSTEM_CALLS`] read, and `fcntl` on it restricted
/// to the two commands the helper makes (`descriptors_copied`), so that
/// a lock or a lease on a file it copies, a file's status flags read or
/// changed, seals or pipe sizes set end the helper (decision 0139). The
/// restriction is laid here, in the helper's code, as every program lays
/// its own (`AllowList::restricted`). A list not made holds why, and the
/// helper's start ends with it (`AllowList::made`).
#[must_use]
pub fn system_calls() -> AllowList {
    AllowList::made(SYSTEM_CALLS, [descriptors_copied()])
}

/// `fcntl` run only with the two commands the helper makes:
/// `F_DUPFD_CLOEXEC`, the standard library's copy of a descriptor
/// (`try_clone`, `try_clone_to_owned`) -- the journal and the folders
/// anchored for a run, the channel for the threads that hear the service
/// and tell it how far the run is, a folder emptied to be removed --, and
/// `F_GETFD`, its check in a build with debug assertions that a descriptor
/// it closes is open. None where `fcntl` has no name, and the helper's
/// start ends.
fn descriptors_copied() -> Option<Restriction> {
    Some(Restriction {
        call: "fcntl".parse::<SystemCall>().ok()?,
        conditions: vec![Condition {
            argument: Argument::Second,
            values: [
                atomos_syscall::io::F_DUPFD_CLOEXEC,
                atomos_syscall::io::F_GETFD,
            ]
            .into_iter()
            .map(|command| u64::from(command.unsigned_abs()))
            .collect(),
        }],
    })
}

/// The grants beneath what the helper of `operation` was handed: the
/// destination's first -- what the operation does there of what the app
/// `proven` --, and each source folder's after it; a folder the operation
/// does nothing beneath is granted nothing.
#[must_use]
pub fn grants(files: &[OwnedFd], operation: Operation, proven: AccessFs) -> Vec<Beneath<'_>> {
    files
        .iter()
        .enumerate()
        .map(|(index, file)| Beneath {
            descriptor: file.as_fd(),
            access: if index == 0 {
                operation.destination().intersection(proven)
            } else {
                operation.source()
            },
        })
        .filter(|grant| !grant.access.is_empty())
        .collect()
}

/// The helper of `operation` confined, for good, to what the operation
/// does of what the app `proven`: first thing after [`given`], while it
/// has one thread. A layer that cannot be laid ends it.
pub fn confine(given: &Given, operation: Operation, proven: AccessFs) {
    layers::confine(&Confinement {
        limits: LIMITS,
        system_calls: &system_calls(),
        beneath: &grants(&given.files, operation, proven),
    });
}

/// The helper's work on what it was handed, the app having `proven` what
/// it may beneath the destination: the request read -- one of the
/// `operation` it was started for --, the job
/// run with its progress told ten times a second and its cancel and stop
/// heard, its end told, and the channel waited on until the service ends
/// the helper. It never returns: where the channel closes -- before the
/// request, during the run or after it -- the helper ends at once, which
/// confined is a call off its list: its filter ends it there (decision
/// 0139).
pub fn serve(given: &mut Given, operation: Operation, proven: AccessFs) -> ! {
    let mut request = [0; REQUEST];
    // A request of another operation than the helper was started and
    // granted for is none: the helper ends.
    let Some(request) = given
        .channel
        .read_exact(&mut request)
        .ok()
        .and_then(|()| Request::read(&request))
        .filter(|request| request.operation == operation)
    else {
        std::process::exit(0)
    };
    let control = Arc::new(Control::default());
    let channel = Arc::new(Mutex::new(given.channel.try_clone().ok()));
    // Dropped as the run ends: the thread that tells how far it is wakes
    // at once, rather than at its next tick.
    let (done, ended) = mpsc::channel::<()>();
    // The channel's end ends the helper at once, whatever it does, and
    // records nothing more: the service that closed it is gone, or done
    // with the run, and a run that goes on with the work may begin.
    let heard = given.channel.try_clone().ok().map(|mut channel| {
        let control = Arc::clone(&control);
        std::thread::spawn(move || {
            let mut byte = [0; 1];
            // Any other byte is none of the service's, and let be.
            while matches!(channel.read(&mut byte), Ok(1)) {
                if byte[0] == CANCEL {
                    control.cancel();
                } else if byte[0] == STOP {
                    control.stop();
                }
            }
            std::process::exit(0)
        })
    });
    let told = {
        let (control, channel) = (Arc::clone(&control), Arc::clone(&channel));
        std::thread::spawn(move || {
            #[expect(
                clippy::disallowed_methods,
                reason = "the work's progress told every tick until it ends: the tick is the report's pace"
            )]
            while let Err(RecvTimeoutError::Timeout) = ended.recv_timeout(TICK) {
                tell(&channel, &Report::Progress(control.progress()));
            }
        })
    };
    let ran = given.files.split_first().map_or_else(
        || Ran::Broken("it was handed no destination".to_owned()),
        |(destination, folders)| {
            let folders: Vec<BorrowedFd<'_>> = folders.iter().map(AsFd::as_fd).collect();
            perform(
                &Handed {
                    journal: given.journal.as_fd(),
                    destination: destination.as_fd(),
                    folders: &folders,
                    proven,
                },
                &request,
                &control,
            )
        },
    );
    drop(done);
    let _ = told.join();
    tell(&channel, &Report::Progress(control.progress()));
    tell(&channel, &Report::Ran(ran));
    // Its parent ends it, or the channel's end does: until then it waits.
    let _heard = heard;
    loop {
        std::thread::park();
    }
}

/// `report` said on `channel`; a service that is gone hears nothing.
fn tell(channel: &Mutex<Option<UnixStream>>, report: &Report) {
    let mut channel = channel.lock().unwrap_or_else(PoisonError::into_inner);
    let _ = channel
        .as_mut()
        .map(|channel| channel.write_all(&report.bytes()));
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroUsize;
    use std::os::fd::OwnedFd;

    use atomos_syscall::landlock::AccessFs;

    use super::{End, FAILURE, Operation, READING, Ran, Report, Request, grants};
    use crate::copying::{Progress, Settings};
    use crate::journal::{Boot, Outcome};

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
        let mut unknown = Request {
            operation: Operation::Copy,
            resumed: None,
            settings: Settings {
                streams: NonZeroUsize::MIN,
                barrier: None,
            },
            boot: Boot([7; 16]),
        }
        .bytes();
        unknown[0] = 3;
        assert_eq!(Request::read(&unknown), None);
        unknown[0] = 0;
        unknown[1..5].copy_from_slice(&0_u32.to_le_bytes());
        assert_eq!(Request::read(&unknown), None);
        unknown[1..5].copy_from_slice(&1_u32.to_le_bytes());
        unknown[29] = 2;
        assert_eq!(Request::read(&unknown), None, "no operation");
    }

    /// Verifies: REQ-OPS-5. Technique: exhaustive (every operation, and
    /// every set of rights beneath the destination the app may have
    /// proven of those a copy uses). Oracle: specification -- what each
    /// operation does, written out, and the helper granted exactly that of
    /// what was proven, beneath the destination, and reading beneath each
    /// source folder for a copy alone.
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
        assert_eq!(Operation::Copy.destination(), copying);
        assert_eq!(Operation::Clean.destination(), cleaning);
        assert_eq!(Operation::Copy.source(), READING);
        assert_eq!(Operation::Clean.source(), AccessFs::empty());
        for operation in Operation::ALL {
            assert_eq!(Operation::of(operation.word()), Some(operation));
        }
        assert_eq!(Operation::of("move"), None);
        let folders: Vec<OwnedFd> = (0..3)
            .map(|_| OwnedFd::from(std::fs::File::open("/").expect("opened")))
            .collect();
        let rights: Vec<AccessFs> = copying.iter().collect();
        for subset in 0_u32..1 << rights.len() {
            let proven = rights
                .iter()
                .enumerate()
                .filter(|(bit, _)| subset & (1 << bit) != 0)
                .fold(AccessFs::empty(), |proven, (_, right)| proven | *right);
            for operation in Operation::ALL {
                let laid: Vec<AccessFs> = grants(&folders, operation, proven)
                    .iter()
                    .map(|grant| grant.access)
                    .collect();
                let expected: Vec<AccessFs> =
                    std::iter::once(operation.destination().intersection(proven))
                        .chain([operation.source(); 2])
                        .filter(|access| !access.is_empty())
                        .collect();
                assert_eq!(laid, expected, "{operation:?} of {proven:?}");
            }
        }
    }

    /// Verifies: REQ-OPS-5. Technique: specification-based. Oracle:
    /// fcntl(2) -- `F_GETFD` is 1, `F_DUPFD_CLOEXEC` 1030 -- and the rule
    /// of decision 0139 that a list holding `fcntl` says how it is
    /// restricted.
    ///
    /// The helper's list is made, says each commanded call it holds, and
    /// lets `fcntl` run with the two commands the helper makes alone.
    #[test]
    fn the_helper_s_list_lets_fcntl_copy_a_descriptor_and_read_its_flags_alone() {
        let list = super::system_calls();
        assert_eq!(list.unmade(), None);
        assert_eq!(list.unsaid(), None);
        let fcntl = "fcntl".parse().expect("fcntl is named");
        assert_eq!(
            list.restriction(fcntl),
            Some(
                &[super::Condition {
                    argument: super::Argument::Second,
                    values: [1, 1030].into(),
                }][..]
            )
        );
    }

    /// Verifies: REQ-OPS-5. Technique: equivalence partitioning (each
    /// report, whole, cut short, and what is none). Oracle: round trip;
    /// the helper is not believed beyond what it says.
    #[test]
    fn a_report_reads_as_it_was_written_cut_short_as_none_yet_and_else_not_at_all() {
        let reports = [
            Report::Progress(Progress {
                done: 3,
                total: 9,
                finishing: true,
            }),
            Report::Ran(Ran::Ended(End::Ended(Outcome::Finished))),
            Report::Ran(Ran::Ended(End::Ended(Outcome::Failed("full".to_owned())))),
            Report::Ran(Ran::Ended(End::Ended(Outcome::Cancelled))),
            Report::Ran(Ran::Ended(End::Interrupted)),
            Report::Ran(Ran::Ended(End::Left("in the way".to_owned()))),
            Report::Ran(Ran::Broken("gone".to_owned())),
        ];
        for report in reports {
            let bytes = report.bytes();
            assert_eq!(
                Report::read(&bytes).ok(),
                Some(Some((report.clone(), bytes.len())))
            );
            for cut in 0..bytes.len() {
                assert_eq!(
                    Report::read(&bytes[..cut]).ok(),
                    Some(None),
                    "{report:?} at {cut}"
                );
            }
        }
        // A failure longer than a report carries, cut where a character
        // begins.
        let long = "\u{20ac}".repeat(FAILURE);
        let bytes = Report::Ran(Ran::Broken(long.clone())).bytes();
        let Ok(Some((Report::Ran(Ran::Broken(said)), _))) = Report::read(&bytes) else {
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
        let mut flag = Report::Progress(Progress::default()).bytes();
        flag[17] = 2;
        for none in [&b"x"[..], &flag, &[b'e', 9], &beyond] {
            assert!(Report::read(none).is_err(), "{none:?}");
        }
    }
}
