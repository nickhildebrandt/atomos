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
//! held, as at the start. Every wait is `poll(2)`'s, on the changes and on
//! the descriptor that ends the follower, never a sleep.
//!
//! **Kept** (decision 0205, point 7): once the walk is done, then
//! [`KEPT_AFTER`] after the first change since the file was last written,
//! and once more as the follower ends -- the session's end -- with the
//! changes that wait then, where anything changed since; a file of a million names is written in about a
//! tenth of a second (measurement 0151), under the read lock, so that the
//! index answers while it is written.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::sync::{PoisonError, RwLock};
use std::time::{Duration, Instant};

use atomos_journal::Priority;
use atomos_search_feed::client::{Feed, Granted};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::io::retry_on_intr;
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
    fn waiting(&mut self) -> Result<Vec<Vec<u8>>, atomos_search_feed::Error> {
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
    asked: Result<Granted, atomos_search_feed::Error>,
    own: impl FnOnce() -> Result<OwnGroup, Errno>,
    say: Say<'_>,
) -> (Home, Option<Source>) {
    let refused = match asked {
        Ok(granted) => {
            say(
                Priority::Info,
                &format!(
                    "the feed was granted, for the home and {} datasets beneath it",
                    granted.datasets.len()
                ),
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
        &format!(
            "the home is followed by the service's own marks, the feed not granted: {}",
            atomos_error::said(&refused)
        ),
    );
    match own() {
        Ok(group) => (
            Home::with_own_marks(home, group.group()),
            Some(Source::Own(group)),
        ),
        Err(errno) => {
            say(
                Priority::Warning,
                &format!(
                    "the home is walked at the start alone, no group of the service's own made: \
                     {}",
                    atomos_error::said(&errno)
                ),
            );
            (Home::new(home), None)
        }
    }
}

/// Why the follower ended before it was asked to.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The changes could not be read or applied.
    #[error("the home's changes could not be followed")]
    Followed(#[source] index::Error),
    /// The kernel refused to wait.
    #[error("the follower could not wait for the home's changes")]
    Waited(#[source] Errno),
}

/// What the follower says, and how loud: to the journal, as the program
/// says every line.
pub type Say<'a> = &'a (dyn Fn(Priority, &str) + Sync);

/// The index `index` walked whole, then followed by `source` -- where
/// there is one -- and kept at `kept`, `kept_after` after the first change
/// since it was last written ([`KEPT_AFTER`]), until `stop` is readable:
/// the file written once more, with the changes that wait then, where
/// anything changed since.
///
/// # Errors
///
/// [`Error`] where the changes could not be followed: the index is then
/// as the changes before made it, and the file written where it changed.
pub fn follow(
    index: &RwLock<Index>,
    mut source: Option<Source>,
    stop: BorrowedFd<'_>,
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
            source => waited(source, stop, due)?,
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
                let followed = index
                    .write()
                    .unwrap_or_else(PoisonError::into_inner)
                    .follow(source);
                let followed = match followed {
                    Ok(followed) => followed,
                    Err(error) => break Err(Error::Followed(error)),
                };
                if followed.lost {
                    say(
                        Priority::Notice,
                        "the kernel's queue of changes overflowed: the home is walked again",
                    );
                    walked_whole(index, say, "walked again");
                    unmarked = 0;
                }
                // An answer of nothing -- the first ask's, where nothing
                // changed during the walk -- changes nothing to keep.
                if followed.events > 0 {
                    changed_since.get_or_insert_with(Instant::now);
                }
                unmarked = said_unmarked(index, unmarked, say);
            }
        }
    };
    if changed_since.is_some() {
        keep(index, kept, say);
    }
    ended
}

/// What became readable.
enum Readable<'a> {
    /// The changes, of this source.
    Changes(&'a mut Source),
    /// The follower is to end.
    Stop,
    /// Nothing, and the file is due.
    Due,
}

/// Waits until `changes` -- where there are any -- or `stop` is readable,
/// or `due` passed: which, `stop` before the changes. A signal makes it
/// wait again for what is left.
fn waited<'a>(
    changes: Option<&'a mut Source>,
    stop: BorrowedFd<'_>,
    due: Option<Instant>,
) -> Result<Readable<'a>, Error> {
    let readable = {
        let mut ready = vec![PollFd::new(&stop, PollFlags::IN)];
        ready.extend(
            changes
                .as_deref()
                .map(|changes| PollFd::new(changes, PollFlags::IN)),
        );
        let readable = retry_on_intr(|| {
            let left = due.map(|due| {
                let left = due.saturating_duration_since(Instant::now());
                Timespec {
                    tv_sec: i64::try_from(left.as_secs()).unwrap_or(i64::MAX),
                    tv_nsec: i64::from(left.subsec_nanos()),
                }
            });
            atomos_syscall::event::poll(&mut ready, left.as_ref())
        })
        .map_err(Error::Waited)?;
        (readable > 0).then(|| ready[0].revents().is_empty())
    };
    Ok(match (readable, changes) {
        (None, _) => Readable::Due,
        (Some(true), Some(changes)) => Readable::Changes(changes),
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
            let path = String::from_utf8_lossy(path);
            let place = if path.is_empty() { "the home" } else { &path };
            format!(" ({place} first: {})", atomos_error::said(errno))
        });
    say(
        Priority::Info,
        &format!(
            "{done}: {held} names, {} directories listed, {} held closed, {} not listed{first}, \
             in {} ms",
            walked.listed,
            walked.closed,
            walked.unlisted,
            started.elapsed().as_millis()
        ),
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
            &format!(
                "{now} directories could not be marked -- the kernel's limit of marks a person \
                 holds -- so changes in them are found at the next session's walk"
            ),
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
    match written {
        Ok(()) => say(
            Priority::Info,
            &format!("kept the index at {}", kept.display()),
        ),
        Err(error) => say(
            Priority::Warning,
            &format!(
                "the index could not be kept at {}: {}",
                kept.display(),
                atomos_error::said(&error)
            ),
        ),
    }
}
