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

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::num::NonZeroUsize;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::fs::FileExt as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use atomos_confinement::launch::{self, Helper, Program};
use atomos_confinement::layers::{self, Beneath, Confinement, FolderGrant, Limits};
use atomos_confinement::system_calls::{AllowList, Condition, Restriction};
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::io::{Access, COUNTED, Kind as Handing};
use atomos_syscall::landlock::AccessFs;
use atomos_syscall::seccomp::{Argument, SystemCall};
use atomos_syscall::time::Timespec;

use crate::copying::{self, Control, End, Progress, Settings, Task};
use crate::journal::{self, Boot, Outcome};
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
    /// The null device, which the helper's standard streams are open on,
    /// could not be opened.
    #[error("the null device could not be opened for the copy's helper")]
    Null(#[source] io::Error),
    /// The helper panicked: where, and never what it said, which may hold
    /// a person's file's name or content.
    #[error("the copy's helper panicked at {file}:{line}")]
    Panicked {
        /// The source file of the place.
        file: String,
        /// Its line.
        line: u32,
    },
}

/// The null device: what a helper's standard streams are open on.
const NULL: &str = "/dev/null";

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

/// What may be done beneath the destination: everything a copy does --
/// folders, files and links made, written, read back to keep their
/// permissions, cut, removed and renamed among one another. Its run is
/// granted cutting only where it goes on from the middle of a file
/// ([`granted`]).
pub const DESTINATION: AccessFs = AccessFs::READ_FILE
    .union(AccessFs::READ_DIR)
    .union(AccessFs::WRITE_FILE)
    .union(AccessFs::MAKE_DIR)
    .union(AccessFs::MAKE_REG)
    .union(AccessFs::MAKE_SYM)
    .union(AccessFs::REMOVE_DIR)
    .union(AccessFs::REMOVE_FILE)
    .union(AccessFs::TRUNCATE)
    .union(AccessFs::REFER);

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

/// What the helper of a run is granted beneath the destination, its
/// journal saying `state`: what a copy does there ([`DESTINATION`]), and
/// cutting a file -- which a copy does only to the file it goes on with
/// from the middle after an interruption (`storage::Anchored`'s
/// `copy_file`) -- only where the journal says the run goes on from the
/// middle of a file. Whether the copy there still holds what the
/// checkpoint says the run learns only beneath the destination; where it
/// does not, the file is written anew and the right goes unused.
#[must_use]
pub fn granted(state: &State) -> AccessFs {
    let cuts = matches!(
        &state.phase,
        Phase::Writing(checkpoint) if checkpoint.offset > 0
    );
    if cuts {
        DESTINATION
    } else {
        DESTINATION.difference(AccessFs::TRUNCATE)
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
    /// After an interruption: by the service itself, or by the person.
    pub resumed: Option<bool>,
    /// How it runs.
    pub settings: Settings,
    /// The boot it runs in.
    pub boot: Boot,
}

/// How long a request is, written.
const REQUEST: usize = 1 + 4 + 8 + 16;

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
        bytes[13..].copy_from_slice(&self.boot.0);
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
        Some(Self {
            resumed,
            settings: Settings {
                streams: NonZeroUsize::new(usize::try_from(streams).ok()?)?,
                barrier: (barrier > 0).then(|| Duration::from_millis(barrier)),
            },
            boot: Boot(bytes[13..].try_into().ok()?),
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
    /// Where it panicked: the source's place alone, never what the panic
    /// said ([`hook`]).
    Panicked {
        /// The source file, at most [`PLACE`] bytes of it.
        file: String,
        /// Its line.
        line: u32,
    },
}

/// The longest source file a panic's place carries.
pub const PLACE: usize = 256;

/// A panic's record: its kind, its line, its file's length and the file.
const PANICKED: usize = 1 + 4 + 2 + PLACE;

/// A panic at `file`, `line` written into `record`, which is as long as
/// the longest: how much of it is the record. Nothing is allocated, so
/// that a helper whose allocator failed still says where.
fn panicked(record: &mut [u8; PANICKED], file: &str, line: u32) -> usize {
    let mut end = file.len().min(PLACE);
    while !file.is_char_boundary(end) {
        end -= 1;
    }
    record[0] = b'a';
    record[1..5].copy_from_slice(&line.to_le_bytes());
    record[5..7].copy_from_slice(&u16::try_from(end).unwrap_or(0).to_le_bytes());
    record[7..7 + end].copy_from_slice(&file.as_bytes()[..end]);
    7 + end
}

/// The helper's panic hook, laid as it takes its descriptors: a panic's
/// place -- its source file and line, never its message, which may hold
/// a person's file's name or content -- sent to the service on `channel`,
/// a copy of the helper's own, by one write of a record made on the
/// stack. A send that fails changes nothing: the helper ends as a panic
/// ends it, and the service says its end.
pub fn hook(channel: UnixStream) {
    std::panic::set_hook(Box::new(move |info| {
        if let Some(place) = info.location() {
            let mut record = [0; PANICKED];
            let length = panicked(&mut record, place.file(), place.line());
            let _ = (&channel).write(&record[..length]);
        }
    }));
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
            Self::Panicked { file, line } => {
                let mut record = [0; PANICKED];
                let length = panicked(&mut record, file, *line);
                record[..length].to_vec()
            }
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
            (b'a', _) if bytes.len() < 7 => Ok(None),
            (b'a', _) => {
                let line = bytes[1..5].try_into().map_or(0, u32::from_le_bytes);
                let length =
                    usize::from(bytes[5..7].try_into().map_or(u16::MAX, u16::from_le_bytes));
                if length > PLACE {
                    return unknown();
                }
                let Some(file) = bytes.get(7..7 + length) else {
                    return Ok(None);
                };
                let file = String::from_utf8_lossy(file).into_owned();
                Ok(Some((Self::Panicked { file, line }, 7 + length)))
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
/// -- none for a run that only removes what an ended one staged.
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
/// ID, and what it is granted beneath the destination ([`granted`]),
/// Landlock's bits in decimal.
pub const COPY: &str = "copy";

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
        let null = File::options()
            .read(true)
            .write(true)
            .open(NULL)
            .map_err(Error::Null)?;
        let count = (1 + handed.folders.len()).to_string();
        let mut files = vec![handed.destination];
        files.extend_from_slice(handed.folders);
        let (descriptors, counted) = handing(null.as_fd(), theirs.as_fd(), handed.journal, &files);
        let mut environment = launch::environment();
        environment.push(counted);
        let environment: Vec<&std::ffi::OsStr> = environment
            .iter()
            .map(std::ffi::OsString::as_os_str)
            .collect();
        let service = std::process::id().to_string();
        // What its run is granted is read from the journal: a journal the
        // service cannot read is no run's, and starts no helper.
        let Some(state) = state_of(handed.journal) else {
            return Ok(Ran::Broken(UNREAD.to_owned()));
        };
        let granted = granted(&state).bits().to_string();
        let mut helper = Helper::start(&Program {
            path: &self.program,
            arguments: &[
                std::ffi::OsStr::new(COPY),
                std::ffi::OsStr::new(&count),
                std::ffi::OsStr::new(&service),
                std::ffi::OsStr::new(&granted),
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
    // A panic it said: its run broke there, however it ends after.
    let mut broke = None;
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
        let read = match channel.read(&mut part) {
            // Closed: by its end, or by the kernel's after a panic.
            Ok(0) | Err(_) if broke.is_some() => 0,
            read => read.map_err(Error::Talked)?,
        };
        if read == 0 {
            return broke.map_or(Ok(None), Err);
        }
        held.extend_from_slice(&part[..read]);
        while let Some((report, taken)) = Report::read(&held)? {
            held.drain(..taken);
            match report {
                Report::Progress(progress) => control.report(progress),
                Report::Ran(ran) => return broke.map_or(Ok(Some(ran)), Err),
                Report::Panicked { file, line } => {
                    broke.get_or_insert(Error::Panicked { file, line });
                }
            }
        }
    }
}

/// The descriptors a copy's helper is handed, each at its number, and the
/// variable that counts them (`ATOMOS_HANDED`): from
/// [`atomos_syscall::io::INHERITED_START`] on, its channel to the service,
/// the job's journal -- open for reading and appending -- and `files`,
/// the destination first and each source folder after it. Its standard
/// streams are open on `null`, the null device, and never closed, so that
/// no descriptor it opens takes their numbers: its channel is a socket it
/// is handed and takes by number ([`given`]), and what it has to say goes
/// on the channel to the service, which says it in the journal -- a panic
/// too ([`hook`]).
#[must_use]
pub fn handing<'a>(
    null: BorrowedFd<'a>,
    channel: BorrowedFd<'a>,
    journal: BorrowedFd<'a>,
    files: &[BorrowedFd<'a>],
) -> (Vec<(BorrowedFd<'a>, RawFd)>, OsString) {
    let counted: Vec<(BorrowedFd<'a>, RawFd)> = [channel, journal]
        .into_iter()
        .chain(files.iter().copied())
        .zip(atomos_syscall::io::INHERITED_START..)
        .collect();
    let variable = OsString::from(format!("{COUNTED}={}", counted.len()));
    let descriptors = [(null, 0), (null, 1), (null, 2)]
        .into_iter()
        .chain(counted)
        .collect();
    (descriptors, variable)
}

/// What the helper was handed, taken while a descriptor may still be
/// copied ([`handing`]): its channel, its journal, the destination and
/// `count - 1` source folders after it.
#[derive(Debug)]
pub struct Given {
    /// The journal.
    pub journal: OwnedFd,
    /// The channel to the service.
    pub channel: UnixStream,
    /// The destination, then each source folder.
    pub files: Vec<OwnedFd>,
}

/// The helper's descriptors taken, as [`handing`] hands them: its
/// channel, a socket; its journal, a file open for reading and writing;
/// and `count` folders, each opened to be read -- counted by the service
/// in `ATOMOS_HANDED`, and nothing else (`atomos_syscall::io::take_counted`).
///
/// # Errors
///
/// What the kernel said where one could not be taken, or one that is not
/// as it must be.
pub fn given(count: usize) -> Result<Given, io::Error> {
    let mut kinds = vec![Handing::Socket, Handing::File(Access::ReadWrite)];
    kinds.extend(std::iter::repeat_n(Handing::Folder, count));
    let mut taken = atomos_syscall::io::take_counted(&kinds)
        .map_err(io::Error::other)?
        .into_iter();
    let (Some(channel), Some(journal)) = (taken.next(), taken.next()) else {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    };
    Ok(Given {
        journal,
        channel: UnixStream::from(channel),
        files: taken.collect(),
    })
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

/// The grants beneath what the helper was handed: the destination's
/// first -- what a copy does there of what the service `granted` its run
/// ([`granted`]) --, and each source folder's after it, by the rule an
/// app's confinement grants a folder for reading by ([`SOURCE`]).
#[must_use]
pub fn grants(files: &[OwnedFd], granted: AccessFs) -> Vec<Beneath<'_>> {
    files
        .iter()
        .enumerate()
        .map(|(index, file)| {
            if index == 0 {
                Beneath {
                    descriptor: file.as_fd(),
                    access: DESTINATION.intersection(granted),
                }
            } else {
                FolderGrant::Reading.rule(file.as_fd())
            }
        })
        .collect()
}

/// The helper confined, for good, to what a copy does of what the
/// service `granted` its run: first thing after [`given`], while it has
/// one thread. A layer that cannot be laid ends it.
pub fn confine(given: &Given, granted: AccessFs) {
    layers::confine(&Confinement {
        limits: LIMITS,
        system_calls: &system_calls(),
        beneath: &grants(&given.files, granted),
    });
}

/// The helper's work on what it was handed: the request read, the job
/// run with its progress told ten times a second and its cancel and stop
/// heard, its end told, and the channel waited on until the service ends
/// the helper. It never returns: where the channel closes -- before the
/// request, during the run or after it -- the helper ends at once, which
/// confined is a call off its list: its filter ends it there (decision
/// 0139).
pub fn serve(given: &mut Given) -> ! {
    let mut request = [0; REQUEST];
    let Some(request) = given
        .channel
        .read_exact(&mut request)
        .ok()
        .and_then(|()| Request::read(&request))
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

    use atomos_confinement::layers::FolderGrant;
    use atomos_syscall::landlock::AccessFs;

    use super::{DESTINATION, End, FAILURE, PLACE, Ran, Report, Request, SOURCE, granted, grants};
    use crate::copying::{Progress, Settings};
    use crate::journal::{Boot, Checkpoint, Outcome};
    use crate::recovery::{Phase, State};

    /// Verifies: REQ-OPS-5. Technique: specification-based (the
    /// destination and two source folders, and each grant beneath the
    /// destination the service may hand). Oracle: specification -- a copy
    /// what it does beneath the destination of what it was granted, and
    /// beneath each source folder the rule the app's confinement grants a
    /// folder for reading by (REQ-PERM-288).
    #[test]
    fn a_helper_is_granted_what_a_copy_does_and_each_source_by_the_app_s_rule() {
        let copying = AccessFs::READ_FILE
            | AccessFs::READ_DIR
            | AccessFs::WRITE_FILE
            | AccessFs::MAKE_DIR
            | AccessFs::MAKE_REG
            | AccessFs::MAKE_SYM
            | AccessFs::REMOVE_DIR
            | AccessFs::REMOVE_FILE
            | AccessFs::TRUNCATE
            | AccessFs::REFER;
        assert_eq!(DESTINATION, copying);
        assert_eq!(SOURCE, AccessFs::READ_FILE | AccessFs::READ_DIR);
        assert_eq!(FolderGrant::Reading.access(), SOURCE);
        let files: Vec<OwnedFd> = (0..3)
            .map(|_| OwnedFd::from(std::fs::File::open("/").expect("opened")))
            .collect();
        for granted in [
            AccessFs::all(),
            DESTINATION,
            DESTINATION.difference(AccessFs::TRUNCATE),
        ] {
            let laid: Vec<AccessFs> = grants(&files, granted)
                .iter()
                .map(|grant| grant.access)
                .collect();
            assert_eq!(
                laid,
                vec![DESTINATION.intersection(granted), SOURCE, SOURCE],
                "{granted:?}"
            );
        }
    }

    /// Verifies: REQ-OPS-5. Technique: decision-table (each phase a
    /// journal says a work is in, a checkpoint in the middle of a file and
    /// between two). Oracle: specification -- a copy cuts the one file it
    /// goes on with from its middle and no other (`storage::Anchored`'s
    /// `copy_file`), so its helper is granted cutting there alone, and
    /// every other right a copy uses beneath the destination always.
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
        for (state, expected) in table {
            assert_eq!(granted(&state), expected, "{state:?}");
        }
    }

    /// Verifies: REQ-OPS-5. Technique: equivalence partitioning (each way
    /// a run is asked to go). Oracle: round trip.
    #[test]
    fn a_request_reads_as_it_was_written_and_an_unknown_one_not_at_all() {
        for resumed in [None, Some(true), Some(false)] {
            for barrier in [None, Some(crate::copying::BARRIER)] {
                let request = Request {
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
        let mut unknown = Request {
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
            Report::Panicked {
                file: "src/main.rs".to_owned(),
                line: 7,
            },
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
        // A panic's place longer than a report carries, cut likewise.
        let file = "\u{20ac}".repeat(PLACE);
        let bytes = Report::Panicked {
            file: file.clone(),
            line: 9,
        }
        .bytes();
        let Ok(Some((
            Report::Panicked {
                file: said,
                line: 9,
            },
            _,
        ))) = Report::read(&bytes)
        else {
            panic!("not read");
        };
        assert!(
            said.len() <= PLACE && file.starts_with(&said),
            "{}",
            said.len()
        );
        // What is none: another kind, a flag that is no flag, an end that
        // is none, and a length beyond what a report carries.
        let mut beyond = vec![b'e', 2];
        beyond.extend_from_slice(&u32::try_from(FAILURE + 1).unwrap_or(0).to_le_bytes());
        let mut place = vec![b'a', 9, 0, 0, 0];
        place.extend_from_slice(&u16::try_from(PLACE + 1).unwrap_or(0).to_le_bytes());
        let mut flag = Report::Progress(Progress::default()).bytes();
        flag[17] = 2;
        for none in [&b"x"[..], &flag, &[b'e', 9], &beyond, &place] {
            assert!(Report::read(none).is_err(), "{none:?}");
        }
    }
}
