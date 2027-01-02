// SPDX-License-Identifier: Apache-2.0

//! The pinned corpora's files on a machine: one directory a host keeps
//! across checkouts, which keeps each file by its SHA-256,
//! `sha256/<first two digits>/<digest>`, and holds nothing whose size and
//! digest are not a pin's -- the public test collections of
//! `atomos-suites`' table (decision 0442) and the PDF engine's corpus of
//! `atomos-pdf-lab`'s (decision 0254 section 8), each a [`Pinned`] file.
//!
//! Every byte comes through the workspace's one fetch scheduler
//! (`atomos_oci::fetch`): a file fetched whole from its origin is asked
//! for by its digest and size, many at once, kept in its place only once
//! it is the file pinned, and resumed where a transfer was cut short. A
//! file inside a ZIP or tar archive is read from the archive, fetched once
//! for every file of it the store lacks, by atomos's own readers
//! (`atomos-archive-read`) under their bounds, held to its size and digest,
//! written beside its place and renamed into it, so that a file in its
//! place is always whole. A file read back is held to its digest again:
//! what the store hands out is the pinned file or an error, never anything
//! else.
//!
//! A test never fetches (CONTRIBUTING §5d rule 33): the stage's
//! preparation lays the files the tests read before any starts
//! ([`Store::lay`], `cargo xtask setup corpora`) -- within the bound the
//! bytes it lacks give at the scheduler's settings, or the job's own where
//! that is shorter, saying where it stands each time [`SAID_EVERY`] passes
//! while it runs on -- and the tests read them as they were laid, offline
//! ([`crate::laid`]). A file of the right size in its place is passed over,
//! so that a warm lay reads no file whole; an outage of a publisher then
//! reaches only a file the store lacks, and is said as the source's, not
//! the tree's.

use std::collections::BTreeMap;
use std::io::{Cursor, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError, mpsc};
use std::time::{Duration, Instant};

use atomos_archive_decoder::{Bounds, Decoder, PRESET_MEMORY};
use atomos_archive_methods::Gzip;
use atomos_oci::fetch::{Scheduler, Settings, Wanted};
use atomos_suites::Suite;
use atomos_syscall_process::replacement::{Attributes, Existing, replace};

/// The command that lays the corpora, which a failure to find a file names.
pub const LAY: &str = "cargo xtask setup corpora";

/// How many files are asked for at once: the scheduler's own number of
/// connections to a host, so that one host's files keep its connections
/// busy and no more wait on them.
pub const ASKING: usize = atomos_oci::fetch::controller::MOST;

/// The most bytes an archive the store fetches may have: the largest
/// archive a pin names is a SafeDocs ZIP of a thousand files.
pub const MOST_ARCHIVE_BYTES: u64 = 8 << 30;

/// How often a lay that has not ended says where it stands: a minute, as
/// long as a person who watches a job's log waits before asking whether it
/// moves.
pub const SAID_EVERY: Duration = Duration::from_mins(1);

/// A file pinned: what it is, where it is fetched from, its SHA-256 and
/// its size.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pinned {
    /// What it is, as a failure names it: a collection's name, a corpus
    /// file's path.
    pub name: String,
    /// The URL it, or the archive holding it, is fetched from.
    pub origin: String,
    /// Its path inside the archive at `origin`; none where `origin` is the
    /// file itself.
    pub member: Option<String>,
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
            member: None,
            sha256: suite.sha256,
            size: suite.size,
        }
    }
}

/// How an archive that holds a pinned file is packed, by its URL's end:
/// what the store, and the PDF lab's survey, read a member out of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Packing {
    /// A ZIP archive: `.zip`.
    Zip,
    /// A tar archive packed with gzip: `.tar.gz` or `.tgz`.
    TarGz,
}

impl Packing {
    /// How the archive at `url` is packed, or none where its end names no
    /// packing the store reads.
    #[must_use]
    pub fn of(url: &str) -> Option<Self> {
        let lower = url.to_ascii_lowercase();
        let extension = lower.rsplit_once('.').map(|(_, extension)| extension);
        match extension {
            Some("zip") => Some(Self::Zip),
            Some("tgz") => Some(Self::TarGz),
            Some("gz") if lower.ends_with(".tar.gz") => Some(Self::TarGz),
            _ => None,
        }
    }
}

atomos_error::error! {
    /// Why a file could not be laid or read.
    #[derive(Debug)]
    pub enum Error {
        /// A place of the store could not be read or written.
        #[error("{doing} {}", path.display())]
        File {
            /// What was being done.
            doing: &'static str,
            /// The place.
            path: PathBuf,
            /// What the system said.
            #[source]
            source: std::io::Error,
        },
        /// Its origin, or its archive's, could not be had, or answered
        /// another file: the source's outage or change, never the tree's --
        /// the store holds what it was given before, so only a file it lacks
        /// reaches the source.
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
        /// The archive at its origin does not read, or lacks it.
        #[error("{name}: {url}, {member}: {why}")]
        Archive {
            /// What it is.
            name: String,
            /// The archive's URL.
            url: String,
            /// The member asked for.
            member: String,
            /// Why.
            why: String,
        },
        /// What was had, or what lies in its place, is not the pinned file.
        #[error(
            "{name}: {size} bytes of SHA-256 {found}, where its pin is {expected_size} bytes of {expected}"
        )]
        Mismatch {
            /// What it is.
            name: String,
            /// How many bytes were had.
            size: u64,
            /// Their digest.
            found: String,
            /// The pinned size.
            expected_size: u64,
            /// The pinned digest.
            expected: String,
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
        /// A file taken from elsewhere is none of the pins: its SHA-256 and
        /// size are no pin's.
        #[error("{} holds {size} bytes of SHA-256 {found}, which nothing is pinned at", path.display())]
        Untaken {
            /// The file.
            path: PathBuf,
            /// Its bytes.
            size: u64,
            /// Their digest.
            found: String,
        },
    }
}

/// The directory the corpora's files are kept in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Store {
    root: PathBuf,
}

/// What filling the store did, file by file.
#[derive(Debug, Default)]
pub struct Filled {
    /// The files that were there already.
    pub present: usize,
    /// The files fetched and kept.
    pub fetched: usize,
    /// The files that could not be had, each by its name, with why.
    pub failed: Vec<(String, Error)>,
}

/// What a store lacks of the files a lay asks for, before it is filled:
/// what its bound is sized from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Lacking {
    /// How many files.
    pub files: usize,
    /// The bytes a fill of them fetches ([`Store::lacking`]). An archive
    /// is counted at the bytes of the files pinned of it: a PDF file
    /// compresses little, and an archive's other members are not known
    /// before it is fetched -- its own fetch the scheduler bounds by
    /// [`MOST_ARCHIVE_BYTES`].
    pub bytes: u64,
}

impl Lacking {
    /// The longest a lay of these files may take through a scheduler of
    /// `settings`: what the scheduler gives one fetch of all their bytes
    /// ([`Settings::longest`]) -- one request lost and asked again, one
    /// answered, and the bytes at the slowest line it waits out, which its
    /// transfers share, however many at once. The files' own answers
    /// arrive beside the others' bodies.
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

/// The length of `bytes` as a size.
fn size_of(bytes: &[u8]) -> u64 {
    u64::try_from(bytes.len()).unwrap_or(u64::MAX)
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
        let written = atomos_hexadecimal::encode(sha256);
        self.root.join("sha256").join(&written[..2]).join(written)
    }

    /// Whether `pinned`'s place holds a file of its size: what filling
    /// trusts, since nothing but a whole, checked file is renamed there.
    #[must_use]
    pub fn holds(&self, pinned: &Pinned) -> bool {
        std::fs::metadata(self.place(&pinned.sha256)).is_ok_and(|meta| meta.len() == pinned.size)
    }

    /// `pinned`'s bytes, held to its size and digest.
    ///
    /// # Errors
    ///
    /// [`Error::File`] where its place cannot be read, [`Error::Mismatch`]
    /// where what it holds is not the pinned file.
    pub fn read(&self, pinned: &Pinned) -> Result<Vec<u8>, Error> {
        let place = self.place(&pinned.sha256);
        let bytes = std::fs::read(&place).map_err(|source| Error::File {
            doing: "reading",
            path: place,
            source,
        })?;
        checked(pinned, bytes)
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
        let bytes = std::fs::read(file).map_err(|source| Error::File {
            doing: "reading",
            path: file.to_owned(),
            source,
        })?;
        let sha256 = atomos_cryptography::digest::content(&bytes);
        let size = size_of(&bytes);
        let Some(one) = pinned
            .iter()
            .find(|pinned| pinned.sha256 == sha256 && pinned.size == size)
        else {
            return Err(Error::Untaken {
                path: file.to_owned(),
                size,
                found: atomos_hexadecimal::encode(sha256),
            });
        };
        self.keep(one, &bytes)?;
        Ok(one.name.clone())
    }

    /// What the scheduler is asked for to have `pinned`, a file fetched
    /// whole, in its place.
    fn wanted(&self, pinned: &Pinned) -> Wanted {
        Wanted {
            sources: vec![pinned.origin.clone()],
            sha256: atomos_hexadecimal::encode(pinned.sha256),
            size: pinned.size,
            into: self.place(&pinned.sha256),
            need: 1,
        }
    }

    /// Every file of `pinned` the store lacks fetched through `scheduler`
    /// and kept; a file that cannot be had is said in [`Filled::failed`] --
    /// the files fetched by themselves first, by name, then the archives'
    /// members, by archive -- and the rest are filled all the same.
    ///
    /// Each file is asked for by a fetcher of its own, [`ASKING`] at once:
    /// the scheduler stops a fetcher at the first file it cannot have, as
    /// a build needs every file it asks for, where the corpora want every
    /// other file all the same. `ended` is told each file the store lacked
    /// as soon as it is kept or known not to be had, from the thread that
    /// fetched it.
    pub fn fill(
        &self,
        pinned: &[Pinned],
        scheduler: &Scheduler,
        ended: &(dyn Fn(&Pinned) + Sync),
    ) -> Filled {
        let mut filled = Filled::default();
        let mut whole = Vec::new();
        let mut archives: BTreeMap<&str, Vec<&Pinned>> = BTreeMap::new();
        for one in pinned {
            if self.holds(one) {
                filled.present += 1;
            } else if one.member.is_some() {
                archives.entry(one.origin.as_str()).or_default().push(one);
            } else {
                whole.push(one);
            }
        }
        let next = AtomicUsize::new(0);
        let had = Mutex::new(Vec::new());
        std::thread::scope(|scope| {
            for _ in 0..ASKING {
                scope.spawn(|| {
                    // Ordering: Relaxed -- a counter that hands out distinct indices; the
                    // read-modify-write alone makes them unique, `whole` is shared read-only,
                    // and what is had goes through its mutex, read once the scope has joined.
                    while let Some(one) = whole.get(next.fetch_add(1, Ordering::Relaxed)) {
                        let fetched = scheduler
                            .fetcher()
                            .have(&self.wanted(one))
                            .map(drop)
                            .map_err(|source| Error::Fetched {
                                name: one.name.clone(),
                                url: one.origin.clone(),
                                source,
                            });
                        ended(one);
                        had.lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .push((*one, fetched));
                    }
                });
            }
        });
        let mut had = had.into_inner().unwrap_or_else(PoisonError::into_inner);
        had.sort_by(|a, b| a.0.name.cmp(&b.0.name));
        for (one, fetched) in had {
            filled.record(one, fetched);
        }
        let fetcher = scheduler.fetcher();
        for (url, wanted) in archives {
            match fetcher.bytes(url, MOST_ARCHIVE_BYTES) {
                Ok(archive) => {
                    for one in wanted {
                        let kept = member(url, &archive, one).and_then(|bytes| {
                            let bytes = checked(one, bytes)?;
                            self.keep(one, &bytes)
                        });
                        ended(one);
                        filled.record(one, kept);
                    }
                }
                Err(source) => {
                    for one in wanted {
                        ended(one);
                        filled.record(
                            one,
                            Err(Error::Fetched {
                                name: one.name.clone(),
                                url: url.to_owned(),
                                source: source.clone(),
                            }),
                        );
                    }
                }
            }
        }
        filled
    }

    /// What the store lacks of `pinned`: the files it does not hold
    /// ([`Store::holds`]), and the bytes a fill of them fetches -- each such
    /// file fetched by itself, and each archive that holds one at the bytes
    /// of every file of it `pinned` names, as it is fetched whole.
    #[must_use]
    pub fn lacking(&self, pinned: &[Pinned]) -> Lacking {
        let mut lacking = Lacking::default();
        let mut archives: BTreeMap<&str, (bool, u64)> = BTreeMap::new();
        for one in pinned {
            let held = self.holds(one);
            lacking.files += usize::from(!held);
            if one.member.is_some() {
                let archive = archives.entry(one.origin.as_str()).or_default();
                archive.0 |= !held;
                archive.1 = archive.1.saturating_add(one.size);
            } else if !held {
                lacking.bytes = lacking.bytes.saturating_add(one.size);
            }
        }
        for (_, bytes) in archives.values().filter(|(lacked, _)| *lacked) {
            lacking.bytes = lacking.bytes.saturating_add(*bytes);
        }
        lacking
    }

    /// Every file of `pinned` the store lacks fetched through `scheduler`
    /// and kept, as [`Store::fill`] does, within the bound the bytes it
    /// fetches give at the scheduler's settings ([`Lacking::bound`]) or
    /// within `most`, whichever is the shorter: the deadline of the job
    /// that lays it, so that the lay says where it stood before its job is
    /// ended. `said` is told where the lay stands each time `every` passes
    /// with files still to come -- [`SAID_EVERY`], where a person waits --
    /// so that a lay that is slow is said while it runs, and one that ends
    /// sooner says nothing on the way. A store that lacks nothing is laid
    /// at once, nothing fetched.
    ///
    /// # Errors
    ///
    /// [`Error::Overran`], where it stood, where the bound passed first:
    /// what was kept stays, a file fetched by itself is resumed where its
    /// transfer was cut by the next lay, and an archive fetched again.
    pub fn lay(
        &self,
        pinned: &[Pinned],
        scheduler: &Scheduler,
        (most, every): (Duration, Duration),
        said: &mut dyn FnMut(&Progress),
    ) -> Result<Filled, Error> {
        let bound = self.lacking(pinned).bound(scheduler.settings()).min(most);
        self.lay_within(pinned, scheduler, (bound, every), said)
    }

    /// [`Store::lay`] within `bound`, where it stands said every `every`.
    fn lay_within(
        &self,
        pinned: &[Pinned],
        scheduler: &Scheduler,
        (bound, every): (Duration, Duration),
        said: &mut dyn FnMut(&Progress),
    ) -> Result<Filled, Error> {
        let started = Instant::now();
        let lacking = self.lacking(pinned);
        if lacking.files == 0 {
            return Ok(Filled {
                present: pinned.len(),
                ..Filled::default()
            });
        }
        let (told, ends) = mpsc::channel();
        let (store, scheduler) = (self.clone(), scheduler.clone());
        let owned = pinned.to_vec();
        // A thread of its own, not a scope's: a lay past its bound is
        // answered at once, its transfers ended with the program.
        let filling = std::thread::spawn(move || {
            store.fill(&owned, &scheduler, &|one| {
                // The lay's end gone: past its bound, it is told no more.
                let _ = told.send(one.size);
            })
        });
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
                Ok(size) => {
                    progress.files += 1;
                    progress.bytes = progress.bytes.saturating_add(size);
                }
                // A wait its period ended: said, where it is due, above.
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        Ok(ended(filling))
    }

    /// `bytes`, held to `pinned` already, kept in its place: written beside
    /// it, synced, then named it, by the workspace's one replacement of a
    /// file's content (§5d rule 52), so that a file in its place is always
    /// whole.
    fn keep(&self, pinned: &Pinned, bytes: &[u8]) -> Result<(), Error> {
        let place = self.place(&pinned.sha256);
        let directory = place.parent().unwrap_or(&self.root);
        let failed = |doing, path: &Path| {
            let path = path.to_owned();
            move |source| Error::File {
                doing,
                path,
                source,
            }
        };
        std::fs::create_dir_all(directory).map_err(failed("making", directory))?;
        replace(
            &place,
            Attributes::masked(0o666),
            Existing::Replaced,
            |mut file| file.write_all(bytes),
        )
        .map_err(failed("writing", &place))
    }
}

/// What a tar packed with gzip may decode to, by the one bounded decoder
/// (roadmap M4.80): as much as `limits` let its members' data expand to,
/// beside their headers and metadata; a stream that decodes past it is
/// refused at the byte past it, never read on.
#[must_use]
pub fn unpacking(limits: &atomos_archive_read::limits::Limits) -> Bounds {
    let headers = u64::try_from(limits.entries)
        .unwrap_or(u64::MAX)
        .saturating_mul(3 * 512);
    Bounds {
        expanded_bytes: limits
            .expanded_bytes
            .saturating_add(headers)
            .saturating_add(limits.metadata_bytes),
        memory_bytes: PRESET_MEMORY,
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

impl Filled {
    /// What became of `pinned`.
    fn record(&mut self, pinned: &Pinned, had: Result<(), Error>) {
        match had {
            Ok(()) => self.fetched += 1,
            Err(error) => self.failed.push((pinned.name.clone(), error)),
        }
    }
}

/// The fill a lay started, ended: what it did, or its panic raised again
/// on the lay's thread, as a scope raises its threads' panics.
fn ended(filling: std::thread::JoinHandle<Filled>) -> Filled {
    match filling.join() {
        Ok(filled) => filled,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

/// `bytes` where they are `pinned`'s file.
fn checked(pinned: &Pinned, bytes: Vec<u8>) -> Result<Vec<u8>, Error> {
    let found = atomos_cryptography::digest::content(&bytes);
    if size_of(&bytes) != pinned.size || found != pinned.sha256 {
        return Err(Error::Mismatch {
            name: pinned.name.clone(),
            size: size_of(&bytes),
            found: atomos_hexadecimal::encode(found),
            expected_size: pinned.size,
            expected: atomos_hexadecimal::encode(pinned.sha256),
        });
    }
    Ok(bytes)
}

/// The member `pinned` names of the archive `url`, which is `archive`.
fn member(url: &str, archive: &[u8], pinned: &Pinned) -> Result<Vec<u8>, Error> {
    let name = pinned.member.clone().unwrap_or_default();
    let refused = |why: String| Error::Archive {
        name: pinned.name.clone(),
        url: url.to_owned(),
        member: name.clone(),
        why,
    };
    let limits = atomos_archive_read::limits::Limits::default();
    match Packing::of(url) {
        Some(Packing::Zip) => {
            let mut input = Cursor::new(archive);
            let read = atomos_archive_read::zip::read(&mut input, &limits)
                .map_err(|error| refused(atomos_error::said(&error)))?;
            let found = read
                .entries
                .iter()
                .find(|candidate| candidate.name == name)
                .ok_or_else(|| refused("no such member".to_owned()))?;
            found
                .contents(&mut input)
                .map_err(|error| refused(atomos_error::said(&error)))
        }
        Some(Packing::TarGz) => {
            let mut reader = atomos_archive_read::tar::Reader::bounded(
                Decoder::new(Gzip::default(), Cursor::new(archive), unpacking(&limits)),
                limits,
            );
            while let Some(found) = reader
                .next_member()
                .map_err(|error| refused(atomos_error::said(&error)))?
            {
                if found.name == name.as_bytes() {
                    return reader
                        .contents(pinned.size)
                        .map_err(|error| refused(atomos_error::said(&error)));
                }
            }
            Err(refused("no such member".to_owned()))
        }
        None => Err(refused(
            "an archive of a kind the store does not read".to_owned(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_cryptography::tls::revocation::{Checked, Unchecked};
    use atomos_oci::fetch::{Scheduler, Settings};
    use atomos_testkit::hosted::{Fault, Hosted};
    use atomos_testkit::timeout::Timeout;
    use proptest::prelude::*;

    use super::{Error, Filled, Notes, Packing, Pinned, Progress, Store, ended};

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

    /// Verifies: REQ-PDF-27. Technique: equivalence partitioning. Oracle:
    /// the packings the store reads, by their URL's end, in any case.
    #[test]
    fn an_archive_s_packing_is_its_url_s_end() {
        for (url, packing) in [
            ("https://e.org/a.zip", Some(Packing::Zip)),
            ("https://e.org/A.ZIP", Some(Packing::Zip)),
            ("https://e.org/a.tgz", Some(Packing::TarGz)),
            ("https://e.org/a.tar.gz", Some(Packing::TarGz)),
            ("https://e.org/a.gz", None),
            ("https://e.org/a.7z", None),
            ("https://e.org/a", None),
        ] {
            assert_eq!(Packing::of(url), packing, "{url}");
        }
    }

    /// The pin of `bytes`, fetched by itself from `url`.
    fn pinned(bytes: &[u8], url: String) -> Pinned {
        Pinned {
            name: "s/slow.pdf".to_owned(),
            origin: url,
            member: None,
            sha256: atomos_cryptography::digest::content(bytes),
            size: u64::try_from(bytes.len()).expect("a size"),
        }
    }

    /// What a lay says, kept in `said`, in the order said.
    fn kept(said: &mut Vec<Progress>) -> impl FnMut(&Progress) + '_ {
        |progress| said.push(*progress)
    }

    /// Verifies: REQ-PDF-247. Technique: fault injection. Oracle: the
    /// lay's definition -- a lay whose bound has passed ends with where it
    /// stood, and one that ends within it says where it stands at each
    /// period it passed on the way, before the file arrives whole.
    #[test]
    fn a_lay_says_where_it_stands_while_slow_and_ends_at_its_bound() {
        let host = Hosted::start();
        let bytes = vec![b'%'; 64];
        // Two seconds a file: past the periods below, well within its
        // bound.
        host.host(
            "/slow.pdf",
            bytes.clone(),
            Fault {
                slow: Some(32),
                ..Fault::default()
            },
        );
        let directory = tempfile::tempdir().expect("a directory");
        let store = Store::at(directory.path());
        let slow = pinned(&bytes, host.url("/slow.pdf"));
        let scheduler = Scheduler::new(Settings::default(), Checked::Not(Unchecked::TestAuthority));
        let mut said = Vec::new();
        // A bound that passes before the first note is due: nothing said,
        // and where it stood when it passed the error.
        let overran = store.lay_within(
            std::slice::from_ref(&slow),
            &scheduler,
            (Duration::from_millis(400), Timeout::Answer.duration()),
            &mut kept(&mut said),
        );
        assert!(
            matches!(
                overran,
                Err(Error::Overran(Progress {
                    files: 0,
                    of_files: 1,
                    bytes: 0,
                    of_bytes: 64,
                    ..
                }))
            ),
            "{overran:?}"
        );
        assert_eq!(said, []);
        // The lay past its bound goes on fetching its file in its own
        // thread: the lay within its bound takes a file of its own, so that
        // it never ends by the other's transfer, however late the machine's
        // load let the first answer.
        let own = vec![b'&'; 64];
        host.host(
            "/slower.pdf",
            own.clone(),
            Fault {
                slow: Some(32),
                ..Fault::default()
            },
        );
        let slower = pinned(&own, host.url("/slower.pdf"));
        let laid = store
            .lay_within(
                std::slice::from_ref(&slower),
                &scheduler,
                (Timeout::Answer.duration(), Duration::from_millis(400)),
                &mut kept(&mut said),
            )
            .expect("laid within its bound");
        assert_eq!((laid.present, laid.fetched), (0, 1));
        assert!(!said.is_empty(), "nothing said of a lay of two seconds");
        for progress in &said {
            assert_eq!((progress.files, progress.of_files), (0, 1), "{progress}");
            assert!(progress.after < Timeout::Answer.duration(), "{progress}");
        }
        assert_eq!(store.read(&slower).expect("laid"), own);
    }

    /// Verifies: REQ-PDF-247. Technique: fault injection. Oracle: a
    /// scope's rule -- a panic of the fill's thread is raised again on the
    /// lay's, with its own payload, never taken for a fill that ended.
    #[test]
    fn a_fill_that_panicked_panics_the_lay_with_its_own_payload() {
        let filling = std::thread::spawn(|| -> Filled { std::panic::panic_any("the fill's own") });
        let raised = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| ended(filling)));
        let payload = raised.expect_err("raised again");
        assert_eq!(payload.downcast_ref::<&str>(), Some(&"the fill's own"));
        let filling = std::thread::spawn(Filled::default);
        assert_eq!(ended(filling).fetched, 0);
    }
}
