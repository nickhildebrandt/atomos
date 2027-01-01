// SPDX-License-Identifier: Apache-2.0

//! The index kept current on a thread of its own (decision 0205, roadmap
//! M22.48): the home walked whole beside the index held -- which answers
//! meanwhile, from the file kept at the last session -- then followed by
//! its changes as they become readable, and kept in the person's cache.
//!
//! The changes come from the feed the privileged service relays for a
//! home dataset, or from a group of the person's own for any other home
//! ([`Source`]); a home neither can follow is walked at the start alone,
//! and said to be. Events lost walk the home whole again, beside the index
//! held, as at the start. Every wait is `poll(2)`'s, on the changes, on the
//! asks to catch up and on the descriptor that ends the follower, never a
//! sleep.
//!
//! **Caught up** ([`CatchingUp`]): a caller that has just changed the home
//! -- a file saved, then searched for -- asks the service to catch up with
//! it (`CatchUp` on the bus, [`crate::serving`]), and is answered once the
//! follower has read its changes after the ask and taken in every one that
//! waited, until a reading takes in none. The kernel queues a change in the
//! call that makes it, so every change made before the ask is then in the
//! index; the caller waits for that answer, and never asks the search again
//! and again. The ask carries nothing but its number, and the answer
//! nothing at all: no name of the home is told.
//!
//! **Kept** (decision 0205, point 7): once the walk is done, then
//! [`KEPT_AFTER`] after the first change since the file was last written,
//! and once more as the follower ends -- the session's end -- with the
//! changes that wait then, where anything changed since; a file of a million names is written in about a
//! tenth of a second (measurement 0151), under the read lock, so that the
//! index answers while it is written.

use std::fs::File;
use std::io::Write as _;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{PoisonError, RwLock};
use std::time::{Duration, Instant};

use atomos_journal::Priority;
use atomos_journal::entry::FieldName;
use atomos_journal::field::{Field, Personal};
use atomos_journal::message::Message;
use atomos_journal::message::search::{
    SEARCH_CHANGES_LOST, SEARCH_DIRECTORIES_UNMARKED, SEARCH_FEED_GRANTED, SEARCH_FEED_NOT_GRANTED,
    SEARCH_HOME_UNFOLLOWED, SEARCH_HOME_WALKED, SEARCH_INDEX_KEPT, SEARCH_INDEX_NOT_KEPT,
};
use atomos_search_feed_interface::client::{Feed, Granted};
use atomos_syscall::event::{EventfdFlags, PollFd, PollFlags};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;

use crate::home::Home;
use crate::index::{self, Changes, Index, OwnGroup};
use crate::store;

/// How long after the first change since it was last written the index is
/// written again: what a session that ends without its follower's end --
/// the machine's power gone -- loses at most is walked again at the next
/// start anyway.
pub const KEPT_AFTER: Duration = Duration::from_secs(300);

/// The path a line names -- the index's file, the home, or a directory of
/// it the walk could not list -- personal detail, which no line's text
/// holds: only fields are pseudonymised when an entry leaves the machine
/// (decision 0352; the coordinator's ruling on coretech-r107 E-3).
pub const PATH: FieldName = FieldName::new("ATOMOS_PATH");

/// The asks that the index catch up with the home: made by the thread that
/// serves the bus, met by the follower, each side woken by an
/// `eventfd(2)` it waits on beside the rest. An ask is a number, the asks
/// made before it and itself; the follower meets every ask made before it
/// read the changes it then took in.
#[derive(Debug)]
pub struct CatchingUp {
    /// Readable while an ask waits for the follower.
    asked: File,
    /// Readable once the follower met asks.
    met: File,
    /// The asks made so far.
    made: AtomicU64,
    /// The asks met so far: every one whose number is at most this.
    caught_up: AtomicU64,
}

impl CatchingUp {
    /// No ask made, and none met.
    ///
    /// # Errors
    ///
    /// What the kernel answered.
    pub fn new() -> Result<Self, Errno> {
        let woken = || -> Result<File, Errno> {
            atomos_syscall::event::eventfd(0, EventfdFlags::NONBLOCK).map(File::from)
        };
        Ok(Self {
            asked: woken()?,
            met: woken()?,
            made: AtomicU64::new(0),
            caught_up: AtomicU64::new(0),
        })
    }

    /// An ask made, and the follower woken: its number, met once
    /// [`Self::met`] reaches it.
    pub fn ask(&self) -> u64 {
        let number = self.made.fetch_add(1, Ordering::SeqCst) + 1;
        woken(&self.asked);
        number
    }

    /// The asks met so far, the descriptor that told it emptied: every one
    /// whose number is at most this.
    pub fn met(&self) -> u64 {
        emptied(&self.met);
        self.caught_up.load(Ordering::SeqCst)
    }

    /// The asks made so far, read by the follower before it reads the
    /// changes, the descriptor that told it emptied.
    fn asks(&self) -> u64 {
        emptied(&self.asked);
        self.made.load(Ordering::SeqCst)
    }

    /// The asks up to `asks` met, and whoever waits for them woken.
    fn caught_up(&self, asks: u64) {
        self.caught_up.fetch_max(asks, Ordering::SeqCst);
        woken(&self.met);
    }
}

impl AsFd for CatchingUp {
    /// Readable once the follower met asks, until [`CatchingUp::met`] is
    /// read.
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.met.as_fd()
    }
}

/// `eventfd` written once, so that whoever waits on it wakes. A write the
/// kernel refuses -- its counter full, after 2^64 - 2 writes nobody read --
/// leaves it readable all the same.
fn woken(eventfd: &File) {
    let _ = (&*eventfd).write_all(&1_u64.to_ne_bytes());
}

/// `eventfd` read to nought, where anything was written to it.
fn emptied(eventfd: &File) {
    let _ = atomos_syscall::io::read(eventfd.as_fd(), &mut [0_u8; 8]);
}

/// Where a home's changes come from.
#[derive(Debug)]
pub enum Source {
    /// The feed the privileged service relays: a home dataset's.
    Relayed(Feed),
    /// A group of the person's own: any other home's.
    Own(OwnGroup),
}

impl AsFd for Source {
    fn as_fd(&self) -> BorrowedFd<'_> {
        match self {
            Self::Relayed(feed) => feed.as_fd(),
            Self::Own(group) => group.as_fd(),
        }
    }
}

impl Changes for Source {
    fn waiting(&mut self) -> Result<Vec<Vec<u8>>, atomos_search_feed_interface::Error> {
        match self {
            Self::Relayed(feed) => Changes::waiting(feed),
            Self::Own(group) => group.waiting(),
        }
    }
}

/// The home `home` and where its changes come from, `asked` the feed's
/// service's answer: the feed, where it granted it -- the home a home
/// dataset -- with the datasets beneath the home it marks; otherwise a
/// group of the person's own, made by `own`; none where neither can be
/// had, the home then walked at the start alone. Each said.
pub fn followed(
    home: OwnedFd,
    asked: Result<Granted, atomos_search_feed_interface::Error>,
    own: impl FnOnce() -> Result<OwnGroup, Errno>,
    say: Say<'_>,
) -> (Home, Option<Source>) {
    let refused = match asked {
        Ok(granted) => {
            say(
                Priority::Info,
                &SEARCH_FEED_GRANTED,
                &format!(
                    "the feed was granted, for the home and {} datasets beneath it",
                    granted.datasets.len()
                ),
                &[],
            );
            return (
                Home::with_datasets(home, &granted.datasets),
                Some(Source::Relayed(granted.feed)),
            );
        }
        Err(refused) => refused,
    };
    say(
        Priority::Notice,
        &SEARCH_FEED_NOT_GRANTED,
        &format!(
            "the home is followed by the service's own marks, the feed not granted: {}",
            atomos_error::said(&refused)
        ),
        &[],
    );
    match own() {
        Ok(group) => (
            Home::with_own_marks(home, group.group()),
            Some(Source::Own(group)),
        ),
        Err(errno) => {
            say(
                Priority::Warning,
                &SEARCH_HOME_UNFOLLOWED,
                &format!(
                    "the home is walked at the start alone, no group of the service's own made: \
                     {}",
                    atomos_error::said(&errno)
                ),
                &[],
            );
            (Home::new(home), None)
        }
    }
}

atomos_error::error! {
    /// Why the follower ended before it was asked to.
    #[derive(Debug)]
    pub enum Error {
        /// The changes could not be read or applied.
        #[error("the home's changes could not be followed")]
        Followed(#[source] index::Error),
        /// The kernel refused to wait.
        #[error("the follower could not wait for the home's changes")]
        Waited(#[source] Errno),
    }
}

/// What the follower says, how loud, as which message of the catalogue
/// and with which fields of its own: to the journal, as the program says
/// every line.
pub type Say<'a> = &'a (dyn Fn(Priority, &'static Message, &str, &[Field]) + Sync);

/// The index `index` walked whole, then followed by `source` -- where
/// there is one -- and kept at `kept`, `kept_after` after the first change
/// since it was last written ([`KEPT_AFTER`]), until `stop` is readable:
/// the file written once more, with the changes that wait then, where
/// anything changed since. Each ask of `catching_up` is met once the walk
/// is done and every change that waited after the ask is taken in; a home
/// with no source is caught up with by its walk.
///
/// # Errors
///
/// [`Error`] where the changes could not be followed: the index is then
/// as the changes before made it, and the file written where it changed.
pub fn follow(
    index: &RwLock<Index>,
    mut source: Option<Source>,
    stop: BorrowedFd<'_>,
    catching_up: &CatchingUp,
    kept: &Path,
    kept_after: Duration,
    say: Say<'_>,
) -> Result<(), Error> {
    walked_whole(index, say, "walked");
    keep(index, kept, say);
    let mut unmarked = said_unmarked(index, 0, say);
    let mut changed_since: Option<Instant> = None;
    // The feed passes nothing on before it is first asked (decision 0205
    // point 6): what changed during the walk is asked for at once, and
    // what changes after is passed on as it comes.
    let mut unasked = true;
    let ended = loop {
        let due = changed_since.map(|first| first + kept_after);
        let readable = match source.as_mut() {
            Some(source) if std::mem::take(&mut unasked) => Readable::Changes(source),
            source => waited(source, stop, catching_up.asked.as_fd(), due)?,
        };
        match readable {
            Readable::Stop => {
                // What changed until the end is followed and kept with
                // the rest.
                if let Some(source) = source.as_mut()
                    && let Ok(followed) = index
                        .write()
                        .unwrap_or_else(PoisonError::into_inner)
                        .follow(source)
                    && followed.events > 0
                {
                    changed_since.get_or_insert_with(Instant::now);
                }
                break Ok(());
            }
            Readable::Due => {
                keep(index, kept, say);
                changed_since = None;
            }
            Readable::Changes(source) => {
                if let Err(error) = taken_in(index, source, &mut unmarked, &mut changed_since, say)
                {
                    break Err(error);
                }
            }
            Readable::Asked(source) => {
                // Read before the changes are: every ask made by then is
                // met by what is read after. One reading takes the
                // kernel's queue whole ([`atomos_search_feed_interface::READS`]), so
                // that a home written to without a pause is caught up with
                // all the same: what is written after the ask is no part
                // of it.
                let asks = catching_up.asks();
                if let Some(source) = source
                    && let Err(error) =
                        taken_in(index, source, &mut unmarked, &mut changed_since, say)
                {
                    break Err(error);
                }
                catching_up.caught_up(asks);
            }
        }
    };
    if changed_since.is_some() {
        keep(index, kept, say);
    }
    ended
}

/// What `source` holds taken into `index`: every change that waits
/// applied, or the home walked again where changes were lost; `unmarked`
/// and `changed_since` brought up to date, as the follower keeps them.
fn taken_in(
    index: &RwLock<Index>,
    source: &mut Source,
    unmarked: &mut usize,
    changed_since: &mut Option<Instant>,
    say: Say<'_>,
) -> Result<(), Error> {
    let followed = index
        .write()
        .unwrap_or_else(PoisonError::into_inner)
        .follow(source)
        .map_err(Error::Followed)?;
    if followed.lost {
        say(
            Priority::Notice,
            &SEARCH_CHANGES_LOST,
            "the kernel's queue of changes overflowed: the home is walked again",
            &[],
        );
        walked_whole(index, say, "walked again");
        *unmarked = 0;
    }
    // An answer of nothing -- the first ask's, where nothing changed
    // during the walk -- changes nothing to keep.
    if followed.events > 0 {
        changed_since.get_or_insert_with(Instant::now);
    }
    *unmarked = said_unmarked(index, *unmarked, say);
    Ok(())
}

/// What became readable.
enum Readable<'a> {
    /// The changes, of this source.
    Changes(&'a mut Source),
    /// An ask to catch up, with the changes where there are any.
    Asked(Option<&'a mut Source>),
    /// The follower is to end.
    Stop,
    /// Nothing, and the file is due.
    Due,
}

/// Waits until `changes` -- where there are any -- `asked` or `stop` is
/// readable, or `due` passed: which, `stop` before an ask and an ask before
/// the changes. A signal makes it wait again for what is left.
#[expect(
    clippy::disallowed_methods,
    reason = "a wait of its own over poll(2), standing when the row came, granted until 08-onebackoff takes it onto `poll_until`, by 2027-03-26 (ci/owners.tsv, decision 0149)"
)]
fn waited<'a>(
    changes: Option<&'a mut Source>,
    stop: BorrowedFd<'_>,
    asked: BorrowedFd<'_>,
    due: Option<Instant>,
) -> Result<Readable<'a>, Error> {
    let readable = {
        let mut ready = vec![
            PollFd::new(&stop, PollFlags::IN),
            PollFd::new(&asked, PollFlags::IN),
        ];
        ready.extend(
            changes
                .as_deref()
                .map(|changes| PollFd::new(changes, PollFlags::IN)),
        );
        let left = due.map(|due| Timespec::from(due.saturating_duration_since(Instant::now())));
        let readable =
            atomos_syscall::event::poll(&mut ready, left.as_ref()).map_err(Error::Waited)?;
        (readable > 0).then(|| (ready[0].revents().is_empty(), ready[1].revents().is_empty()))
    };
    Ok(match (readable, changes) {
        (None, _) => Readable::Due,
        (Some((true, false)), changes) => Readable::Asked(changes),
        (Some((true, true)), Some(changes)) => Readable::Changes(changes),
        (Some(_), _) => Readable::Stop,
    })
}

/// The home walked whole beside the index, which then holds it; said as
/// `done`.
fn walked_whole(index: &RwLock<Index>, say: Say<'_>, done: &str) {
    let started = Instant::now();
    let (names, walked) = index
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .walked_afresh();
    let held = names.len();
    let first = walked
        .first_unlisted
        .as_ref()
        .map_or_default(|(path, errno)| {
            // Which directory is a person's content (CONTRIBUTING §12d):
            // whether it is the home itself, and what the kernel answered.
            let place = if path.is_empty() {
                "the home"
            } else {
                "a directory below the home"
            };
            format!(" ({place} first: {})", atomos_error::said(errno))
        });
    // The directory of the home that could not be listed, personal detail:
    // a field of its own.
    let fields: Vec<Field> = walked
        .first_unlisted
        .iter()
        .filter(|(path, _)| !path.is_empty())
        .map(|(path, _)| Field::new(PATH, &Personal(&*String::from_utf8_lossy(path))))
        .collect();
    say(
        Priority::Info,
        &SEARCH_HOME_WALKED,
        &format!(
            "{done}: {held} names, {} directories listed, {} held closed, {} not listed{first}, \
             in {} ms",
            walked.listed,
            walked.closed,
            walked.unlisted,
            started.elapsed().as_millis()
        ),
        &fields,
    );
    index
        .write()
        .unwrap_or_else(PoisonError::into_inner)
        .replace(names, walked);
}

/// The directories the kernel refused to mark, said where there are more
/// than `before`: how many there are now.
fn said_unmarked(index: &RwLock<Index>, before: usize, say: Say<'_>) -> usize {
    let now = index
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .home()
        .unmarked();
    if now > before {
        say(
            Priority::Warning,
            &SEARCH_DIRECTORIES_UNMARKED,
            &format!(
                "{now} directories could not be marked -- the kernel's limit of marks a person \
                 holds -- so changes in them are found at the next session's walk"
            ),
            &[],
        );
    }
    now
}

/// The index written to `kept`, its directory made the person's alone
/// where it is not there; what failed said.
fn keep(index: &RwLock<Index>, kept: &Path, say: Say<'_>) {
    let directory = kept.parent().map_or_else(PathBuf::new, Path::to_path_buf);
    let written = std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&directory)
        .and_then(|()| {
            store::keep(
                index.read().unwrap_or_else(PoisonError::into_inner).names(),
                kept,
            )
        });
    let place = [Field::new(PATH, &Personal(kept))];
    match written {
        Ok(()) => say(Priority::Info, &SEARCH_INDEX_KEPT, "kept the index", &place),
        Err(error) => say(
            Priority::Warning,
            &SEARCH_INDEX_NOT_KEPT,
            &format!(
                "the index could not be kept: {}",
                atomos_error::said(&error)
            ),
            &place,
        ),
    }
}
