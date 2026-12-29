// SPDX-License-Identifier: Apache-2.0

//! The corpora's files on a machine: a directory that keeps each file by
//! its SHA-256, `sha256/<first two digits>/<digest>`, holding nothing whose
//! size and digest are not a pin's.
//!
//! Every byte comes through the workspace's one fetch scheduler
//! (`atomos_oci::fetch`): a file is asked for by its digest and size, many
//! at once, kept in its place only once it is the file pinned, and resumed
//! where a transfer was cut short. The stage's preparation lays them
//! ([`Store::lay`]) before any test starts: within the bound the bytes it
//! lacks give at the scheduler's settings, or the job's own where that is
//! shorter, saying where it stands each time [`SAID_EVERY`] passes while
//! it runs on, so that a slow lay is said while it runs and one past its
//! bound says where it stood. A file of the right size in its place is
//! passed over, so that a warm lay reads no file whole; the gate's read
//! holds each to its digest ([`crate::laid`]).

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use atomos_oci::fetch::{Scheduler, Settings, Wanted};
use atomos_suites::Suite;
use atomos_syscall_process::replacement::{Attributes, Existing, replace};

/// The command that lays the corpora, which a failure to find a file names.
pub const LAY: &str = "cargo xtask corpora lay";

/// How many files are asked for at once: the scheduler's own number of
/// connections to a host, so that one host's files keep its connections
/// busy and no more wait on them.
pub const ASKING: usize = atomos_oci::fetch::controller::MOST;

/// How often a lay that has not ended says where it stands: a minute, as
/// long as a person who watches a job's log waits before asking whether it
/// moves.
pub const SAID_EVERY: Duration = Duration::from_mins(1);

/// A file pinned: what it is, where it is fetched from, its SHA-256 and
/// its size.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pinned {
    /// What it is, as a failure names it: a collection's name.
    pub name: String,
    /// The URL it is fetched from.
    pub origin: String,
    /// Its SHA-256.
    pub sha256: [u8; 32],
    /// Its bytes.
    pub size: u64,
}

impl From<&Suite> for Pinned {
    /// A collection's archive as its row pins it.
    fn from(suite: &Suite) -> Self {
        Self {
            name: suite.name.clone(),
            origin: suite.origin(),
            sha256: suite.sha256,
            size: suite.size,
        }
    }
}

/// Why a file could not be laid or read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Its place could not be read.
    #[error("reading {}", path.display())]
    File {
        /// The place.
        path: PathBuf,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
    /// Its origin could not be had, or answered another file: the
    /// source's outage or change, never the tree's -- the store holds what
    /// it was given before, so only a file it lacks reaches the source.
    #[error(
        "{name}: its publisher's server, at {url}, did not give the file pinned -- the source's outage, not the tree's"
    )]
    Fetched {
        /// What it is.
        name: String,
        /// The URL.
        url: String,
        /// Why, as the scheduler says it.
        #[source]
        source: atomos_oci::fetch::Error,
    },
    /// A file a test reads is not in the laid store: the preparation did
    /// not lay it.
    #[error("{name} is not laid in {}: `{LAY}` lays the corpora there", store.display())]
    Unlaid {
        /// What it is.
        name: String,
        /// The store.
        store: PathBuf,
    },
    /// No laid store is named to the test.
    #[error(
        "{variable} names no laid store: `{LAY}` lays the corpora and says their place, which {variable} is set to",
        variable = atomos_suites::VARIABLE
    )]
    Unnamed,
    /// No collection of that name is pinned.
    #[error("no collection named {0} is pinned in atomos-suites' table")]
    Unpinned(String),
    /// The table of collections could not be read.
    #[error("the table of collections could not be read")]
    Table(#[source] atomos_suites::Error),
    /// A file in its place is not the pinned one: damaged where it lies.
    /// The lay passes over a file of the right size, so the damaged one
    /// goes by hand, and the lay lays it again (detect and warn, never
    /// repair).
    #[error(
        "{} holds {size} bytes of SHA-256 {found}, where {name} is pinned at {expected_size} bytes of {expected}; remove it, and `{LAY}` lays it again",
        place.display()
    )]
    Damaged {
        /// What it is.
        name: String,
        /// Its place.
        place: PathBuf,
        /// The bytes there.
        size: u64,
        /// Their digest.
        found: String,
        /// The pinned size.
        expected_size: u64,
        /// The pinned digest.
        expected: String,
    },
    /// The lay did not end within its bound: where it stood.
    #[error(
        "the corpora were not laid within their bound: {0}; laid again, the lay goes on where it stopped"
    )]
    Overran(Progress),
    /// A file taken from elsewhere is none the table pins: its SHA-256
    /// and size are no pin's.
    #[error("{} holds {size} bytes of SHA-256 {found}, which no collection is pinned at", path.display())]
    Untaken {
        /// The file.
        path: PathBuf,
        /// Its bytes.
        size: u64,
        /// Their digest.
        found: String,
    },
    /// A fetch ended without saying how: its thread is gone, and the lay
    /// with it, short of the files it lacked.
    #[error("the corpora's fetches ended short of every file, unsaid: {0}")]
    Unended(Progress),
}

/// The directory the corpora's files are kept in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Store {
    root: PathBuf,
}

/// What a lay did.
#[derive(Debug, Default)]
pub struct Filled {
    /// The files that were there already.
    pub present: usize,
    /// The files fetched and kept.
    pub fetched: usize,
    /// The files that could not be had, each with why.
    pub failed: Vec<Error>,
}

/// What a store lacks of the files a lay asks for: what its bound is sized
/// from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Lacking {
    /// How many files.
    pub files: usize,
    /// Their bytes.
    pub bytes: u64,
}

impl Lacking {
    /// The longest a lay of these files may take through a scheduler of
    /// `settings`: what the scheduler gives one fetch of all their bytes
    /// ([`Settings::longest`]) -- one request lost and asked again, one
    /// answered, and the bytes at the slowest line it waits out, which its
    /// transfers share, however many at once.
    #[must_use]
    pub fn bound(&self, settings: &Settings) -> Duration {
        settings.longest(self.bytes)
    }
}

/// Where a lay stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Progress {
    /// The files it has ended, kept or known not to be had.
    pub files: usize,
    /// The files it lacked.
    pub of_files: usize,
    /// The bytes of those ended.
    pub bytes: u64,
    /// The bytes it lacked.
    pub of_bytes: u64,
    /// How long it has taken.
    pub after: Duration,
    /// How long it may take.
    pub bound: Duration,
}

impl std::fmt::Display for Progress {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{} of {} files, {} of {} bytes, after {} s of {} s",
            self.files,
            self.of_files,
            self.bytes,
            self.of_bytes,
            self.after.as_secs(),
            self.bound.as_secs()
        )
    }
}

impl Store {
    /// The store in `root`, made where it is first written.
    #[must_use]
    pub fn at(root: &Path) -> Self {
        Self {
            root: root.to_owned(),
        }
    }

    /// Where it is.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Where the file of `sha256` is kept.
    #[must_use]
    pub fn place(&self, sha256: &[u8; 32]) -> PathBuf {
        let written = hex::encode(sha256);
        self.root.join("sha256").join(&written[..2]).join(written)
    }

    /// The file at `file`, had from its publisher before, kept in its
    /// place where it is one of `pinned` -- held to that pin's SHA-256 and
    /// size, written beside its place and renamed into it -- so that a lay
    /// finds it held and asks its publisher no more: a file the caller
    /// fetched already is not fetched twice. What it is, by name.
    ///
    /// # Errors
    ///
    /// [`Error::File`]: the file could not be read or kept;
    /// [`Error::Untaken`]: it is none of `pinned`.
    pub fn take(&self, file: &Path, pinned: &[Pinned]) -> Result<String, Error> {
        let failed = |path: &Path| {
            let path = path.to_owned();
            move |source| Error::File { path, source }
        };
        let bytes = std::fs::read(file).map_err(failed(file))?;
        let sha256 = atomos_cryptography::digest::content(&bytes);
        let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let Some(one) = pinned
            .iter()
            .find(|pinned| pinned.sha256 == sha256 && pinned.size == size)
        else {
            return Err(Error::Untaken {
                path: file.to_owned(),
                size,
                found: hex::encode(sha256),
            });
        };
        let place = self.place(&one.sha256);
        let parent = place.parent().unwrap_or(&self.root);
        std::fs::create_dir_all(parent).map_err(failed(parent))?;
        // Written whole beside its place and only then named, so that a
        // file in its place is always whole (§5d rule 52).
        replace(
            &place,
            Attributes::masked(0o666),
            Existing::Replaced,
            |mut file| file.write_all(&bytes),
        )
        .map_err(failed(&place))?;
        Ok(one.name.clone())
    }

    /// Whether `pinned`'s place holds a file of its size: what a lay
    /// trusts, since the scheduler names nothing there but a whole, checked
    /// file.
    #[must_use]
    pub fn holds(&self, pinned: &Pinned) -> bool {
        std::fs::metadata(self.place(&pinned.sha256)).is_ok_and(|meta| meta.len() == pinned.size)
    }

    /// What the store lacks of `pinned`.
    #[must_use]
    pub fn lacking(&self, pinned: &[Pinned]) -> Lacking {
        pinned.iter().filter(|pinned| !self.holds(pinned)).fold(
            Lacking::default(),
            |lacking, pinned| Lacking {
                files: lacking.files + 1,
                bytes: lacking.bytes.saturating_add(pinned.size),
            },
        )
    }

    /// Every file of `pinned` the store lacks fetched through `scheduler`
    /// and kept, within the bound the bytes it lacks give at the
    /// scheduler's settings ([`Lacking::bound`]) or within `most`,
    /// whichever is the shorter: the deadline of the job that lays it, so
    /// that the lay says where it stood before its job is ended. `said` is
    /// told where it stands each time `every` passes with files still to
    /// come -- [`SAID_EVERY`], where a person waits. A file that cannot be
    /// had is said in [`Filled::failed`], and the rest are laid all the
    /// same: each is asked for by a fetcher of its own, [`ASKING`] at
    /// once, as the scheduler stops a fetcher at the first file it cannot
    /// have. A store that lacks nothing is laid at once, nothing fetched.
    ///
    /// # Errors
    ///
    /// [`Error::Overran`], where it stood, where the bound passed first:
    /// what was kept stays, and a transfer cut short is resumed by the
    /// next lay; [`Error::Unended`], where a fetch's thread ended without
    /// saying how its file ended -- never an answer short of a file unsaid.
    pub fn lay(
        &self,
        pinned: &[Pinned],
        scheduler: &Scheduler,
        (most, every): (Duration, Duration),
        said: &mut dyn FnMut(&Progress),
    ) -> Result<Filled, Error> {
        let started = Instant::now();
        let lacking = self.lacking(pinned);
        let present = pinned.len() - lacking.files;
        if lacking.files == 0 {
            return Ok(Filled {
                present,
                ..Filled::default()
            });
        }
        let bound = lacking.bound(scheduler.settings()).min(most);
        let wanted: Vec<Pinned> = pinned
            .iter()
            .filter(|pinned| !self.holds(pinned))
            .cloned()
            .collect();
        let (told, ends) = mpsc::channel();
        let store = self.clone();
        let scheduler = scheduler.clone();
        // Threads of their own, not a scope's: a lay past its bound is
        // answered at once, its transfers ended with the program.
        let next = std::sync::Arc::new(AtomicUsize::new(0));
        let wanted = std::sync::Arc::new(wanted);
        for _ in 0..ASKING.min(lacking.files) {
            let (told, store, scheduler, next, wanted) = (
                told.clone(),
                store.clone(),
                scheduler.clone(),
                std::sync::Arc::clone(&next),
                std::sync::Arc::clone(&wanted),
            );
            std::thread::spawn(move || {
                while let Some(pinned) = wanted.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let had = store.fetched(pinned, &scheduler);
                    // The lay's end gone: past its bound, it is told no more.
                    if told.send((pinned.size, had)).is_err() {
                        return;
                    }
                }
            });
        }
        drop(told);
        let mut filled = Filled {
            present,
            ..Filled::default()
        };
        let mut progress = Progress {
            files: 0,
            of_files: lacking.files,
            bytes: 0,
            of_bytes: lacking.bytes,
            after: Duration::ZERO,
            bound,
        };
        let mut notes = Notes::every(every, bound);
        loop {
            progress.after = started.elapsed();
            if progress.after >= bound {
                return Err(Error::Overran(progress));
            }
            if notes.due(progress.after) {
                said(&progress);
            }
            match ends.recv_timeout(notes.wait(progress.after)) {
                Ok((size, had)) => {
                    progress.files += 1;
                    progress.bytes = progress.bytes.saturating_add(size);
                    match had {
                        Ok(()) => filled.fetched += 1,
                        Err(error) => filled.failed.push(error),
                    }
                }
                // A wait its period ended: said, where it is due, above.
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => return ended(filled, progress),
            }
        }
    }

    /// `pinned` fetched into its place through `scheduler`.
    fn fetched(&self, pinned: &Pinned, scheduler: &Scheduler) -> Result<(), Error> {
        scheduler
            .fetcher()
            .have(&Wanted {
                sources: vec![pinned.origin.clone()],
                sha256: hex::encode(pinned.sha256),
                size: pinned.size,
                into: self.place(&pinned.sha256),
                need: 1,
            })
            .map(drop)
            .map_err(|source| Error::Fetched {
                name: pinned.name.clone(),
                url: pinned.origin.clone(),
                source,
            })
    }
}

/// When a lay says where it stands next: each `every` that passes before
/// its bound, once, however many passed while it waited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Notes {
    /// How often.
    every: Duration,
    /// The bound, at which no more is said: the lay ends.
    bound: Duration,
    /// When next.
    next: Duration,
}

impl Notes {
    /// Every `every` before `bound`; `every` is at least a nanosecond.
    pub(crate) fn every(every: Duration, bound: Duration) -> Self {
        let every = every.max(Duration::from_nanos(1));
        Self {
            every,
            bound,
            next: every,
        }
    }

    /// How long to wait, `after` this long, for the next note or the
    /// bound, whichever comes first.
    pub(crate) fn wait(&self, after: Duration) -> Duration {
        self.next.min(self.bound).saturating_sub(after)
    }

    /// Whether a note is due `after` this long: the next has passed, and
    /// the bound has not. If so the one after is waited for: the first
    /// period's end past `after`, reckoned at once, never period by period.
    pub(crate) fn due(&mut self, after: Duration) -> bool {
        if after < self.next || after >= self.bound {
            return false;
        }
        let passed = after.as_nanos() / self.every.as_nanos();
        let next = passed
            .saturating_add(1)
            .saturating_mul(self.every.as_nanos());
        self.next = u64::try_from(next).map_or(Duration::MAX, Duration::from_nanos);
        true
    }
}

/// What a lay `filled` answers once every fetcher has ended, where it
/// stood at `progress`: what it did, where every file it lacked was said;
/// [`Error::Unended`] where a fetcher ended without saying how its file
/// ended -- a thread gone in a panic.
fn ended(filled: Filled, progress: Progress) -> Result<Filled, Error> {
    if progress.files == progress.of_files {
        Ok(filled)
    } else {
        Err(Error::Unended(progress))
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use proptest::prelude::*;

    use super::{Error, Filled, Notes, Progress, ended};

    /// Verifies: REQ-CI-6180. Technique: boundary. Oracle: the lay's
    /// definition -- its fetchers all ended, it answers what it did where
    /// every file it lacked was said, and an error where one was not.
    #[test]
    fn a_lay_whose_fetchers_ended_short_of_a_file_is_no_answer() {
        let progress = |files| Progress {
            files,
            of_files: 2,
            bytes: 0,
            of_bytes: 20,
            after: Duration::from_secs(1),
            bound: Duration::from_secs(60),
        };
        let whole = ended(
            Filled {
                fetched: 2,
                ..Filled::default()
            },
            progress(2),
        )
        .expect("every file said");
        assert_eq!(whole.fetched, 2);
        let short = ended(Filled::default(), progress(1)).expect_err("a file unsaid");
        assert!(
            matches!(short, Error::Unended(at) if at.files == 1 && at.of_files == 2),
            "{short:?}"
        );
        let said = atomos_error::said(&short);
        assert!(
            said.starts_with(
                "the corpora's fetches ended short of every file, unsaid: 1 of 2 files"
            ),
            "{said}"
        );
    }

    /// Verifies: REQ-CI-6180. Technique: boundary value analysis. Oracle:
    /// the notes' definition -- the first at one period, none at or past
    /// the bound, the next one period past the last said.
    #[test]
    fn a_note_is_due_each_period_before_the_bound_and_never_at_it() {
        let mut notes = Notes::every(Duration::from_secs(60), Duration::from_secs(150));
        assert_eq!(notes.wait(Duration::ZERO), Duration::from_secs(60));
        assert!(!notes.due(Duration::from_secs(59)));
        assert!(notes.due(Duration::from_secs(61)));
        assert_eq!(notes.wait(Duration::from_secs(61)), Duration::from_secs(59));
        assert!(!notes.due(Duration::from_secs(119)));
        assert!(notes.due(Duration::from_secs(120)));
        assert_eq!(
            notes.wait(Duration::from_secs(120)),
            Duration::from_secs(30)
        );
        assert!(!notes.due(Duration::from_secs(150)));
        assert_eq!(
            Notes::every(Duration::ZERO, Duration::from_secs(1)).every,
            Duration::from_nanos(1)
        );
    }

    /// Verifies: REQ-CI-6180. Technique: boundary value analysis. Oracle:
    /// arithmetic -- however many periods passed while the lay waited,
    /// the next note is the first period's end past now, reckoned at once.
    #[test]
    fn the_next_note_is_reckoned_at_once_however_many_periods_passed() {
        let mut notes = Notes::every(Duration::from_nanos(1), Duration::from_secs(3600));
        assert!(notes.due(Duration::from_secs(600)));
        assert_eq!(
            notes.next,
            Duration::from_secs(600) + Duration::from_nanos(1)
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-CI-6180. Technique: property-based testing.
        /// Oracle: the notes' definition -- a note said at `after` is
        /// before the bound, and the next is the first period's end past
        /// it.
        #[test]
        fn a_note_said_is_before_the_bound_and_the_next_past_it(
            every in 1_u64..1_000_000,
            bound in 1_u64..10_000_000,
            after in 0_u64..10_000_000,
        ) {
            let mut notes = Notes::every(Duration::from_nanos(every), Duration::from_nanos(bound));
            if notes.due(Duration::from_nanos(after)) {
                prop_assert!(after < bound && after >= every);
                prop_assert_eq!(notes.next.as_nanos() % u128::from(every), 0);
                prop_assert!(notes.next > Duration::from_nanos(after));
                prop_assert!(notes.next <= Duration::from_nanos(after + every));
            } else {
                prop_assert!(after < every || after >= bound);
            }
        }
    }
}
