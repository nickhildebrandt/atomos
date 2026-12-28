// SPDX-License-Identifier: Apache-2.0

//! The corpus files on a machine: a directory that keeps each file by its
//! SHA-256, `sha256/<first two digits>/<digest>`, filled from each file's
//! origin and holding nothing whose size and digest are not the
//! manifest's (decision 0254 section 8, roadmap M22.193).
//!
//! Every byte comes through the workspace's one fetch scheduler
//! (`atomos_oci::fetch`): a file fetched whole from its origin is asked
//! for by its digest and size, many at once, kept in its place only once
//! it is the file named, and resumed where a transfer was cut short. A
//! file inside a ZIP or tar archive is read from the archive, fetched once
//! for every file of it the store lacks, by atomos's own readers
//! (`atomos-archive`) under their bounds, held to its size and digest,
//! written beside its place and renamed into it, so that a file in its
//! place is always whole. A file read back is held to its digest again:
//! what the store hands out is the manifest's file or an error, never
//! anything else.
//!
//! A gate's run never fetches (decision 0254 section 8; CONTRIBUTING §5d
//! rule 33): the stage's preparation lays the files the gate reads before
//! any test starts ([`Store::lay`], `cargo xtask setup corpus`), and the
//! gate reads them as they were laid, offline ([`Laid`]) -- a file not
//! there or not the manifest's is a failure that names the preparation,
//! never a fetch and never a skip. A lay is bounded by the bytes it has to
//! fetch ([`Lacking::bound`]) and says where it stands each minute it runs
//! on ([`SAID_EVERY`]), so that a slow one is said while it runs.
//!
//! The store is every lab's (decision 0254 section 8; the picture lab of
//! roadmap M22.685): it keeps any file a manifest pins ([`Pinned`]), a
//! PDF lab's corpus entry or a picture lab's alike, so that no lab has a
//! fetcher or a store of its own.

use std::collections::BTreeMap;
use std::io::{Cursor, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError, mpsc};
use std::time::{Duration, Instant};

use atomos_archive_decoder::{Bounds, Decoder, PRESET_MEMORY};
use atomos_archive_methods::Gzip;
use atomos_oci::fetch::{Scheduler, Settings, Wanted};
use atomos_syscall_process::replacement::{Attributes, Existing, replace};

use crate::manifest::{Digest, Entry, Packing};

/// The most bytes an archive the store fetches may have: the largest
/// archive a source names is a SafeDocs ZIP of a thousand files.
pub const MOST_ARCHIVE_BYTES: u64 = 8 << 30;

/// How many files are asked for at once: the scheduler's own number of
/// connections to a host, so that one host's files keep its connections
/// busy and no more wait on them.
pub const ASKING: usize = atomos_oci::fetch::controller::MOST;

/// The command that lays the corpus a gate reads, which a failure to find
/// a file names.
pub const LAY: &str = "cargo xtask setup corpus";

/// The variable that names the laid store to the gate that reads it
/// ([`Laid::named`]): the place [`LAY`] says on its standard output.
pub const VARIABLE: &str = "ATOMOS_PDF_CORPUS";

/// A file a lab's manifest pins: what the store fetches, keeps and hands
/// out, whatever the lab.
pub trait Pinned {
    /// Its path in the corpus, `<source>/<name>`.
    fn path(&self) -> &str;
    /// Its SHA-256.
    fn digest(&self) -> Digest;
    /// Its size in bytes.
    fn size(&self) -> u64;
    /// The URL it, or the archive holding it, is fetched from.
    fn origin(&self) -> &str;
    /// Its path inside the archive at its origin; none where the origin is
    /// the file itself.
    fn member(&self) -> Option<&str>;
}

impl<P: Pinned + ?Sized> Pinned for &P {
    fn path(&self) -> &str {
        (**self).path()
    }

    fn digest(&self) -> Digest {
        (**self).digest()
    }

    fn size(&self) -> u64 {
        (**self).size()
    }

    fn origin(&self) -> &str {
        (**self).origin()
    }

    fn member(&self) -> Option<&str> {
        (**self).member()
    }
}

impl Pinned for Entry {
    fn path(&self) -> &str {
        &self.path
    }

    fn digest(&self) -> Digest {
        self.digest
    }

    fn size(&self) -> u64 {
        self.size
    }

    fn origin(&self) -> &str {
        &self.origin
    }

    fn member(&self) -> Option<&str> {
        self.member.as_deref()
    }
}

/// The directory the corpus files are kept in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Store {
    root: PathBuf,
}

/// Why a file could not be had.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The store's directory could not be read or written.
    #[error("{doing} {path}")]
    File {
        /// What was being done.
        doing: &'static str,
        /// The path.
        path: PathBuf,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
    /// Its origin, or its archive's, could not be had.
    #[error("{url} could not be had")]
    Fetched {
        /// The URL.
        url: String,
        /// Why, as the scheduler says it.
        #[source]
        source: atomos_oci::fetch::Error,
    },
    /// The archive at its origin does not read, or lacks it.
    #[error("{url}, {member}: {why}")]
    Archive {
        /// The archive's URL.
        url: String,
        /// The member asked for.
        member: String,
        /// Why.
        why: String,
    },
    /// A file the gate reads is not in the laid store: the preparation
    /// did not lay it.
    #[error("{path} is not laid in {}: `{LAY}` lays the corpus there", store.display())]
    Unlaid {
        /// The file's path in the corpus.
        path: String,
        /// The store.
        store: PathBuf,
    },
    /// No laid store is named to the gate.
    #[error(
        "{VARIABLE} names no laid corpus: `{LAY}` lays it and says its place, which {VARIABLE} is set to"
    )]
    Unnamed,
    /// The lay did not end within its bound: where it stood.
    #[error(
        "the corpus was not laid within its bound: {0}; laid again, it goes on where it stopped"
    )]
    Overran(Progress),
    /// A file laid in the store is not the manifest's: damaged where it
    /// lies. A lay passes over a file of the right size in its place, so
    /// that a warm lay reads no file whole; the damaged one goes by hand,
    /// and the lay lays it again (detect and warn, never repair).
    #[error("{} holds no file the manifest pins; remove it, and `{LAY}` lays it again", place.display())]
    Damaged {
        /// The file's place in the store.
        place: PathBuf,
        /// What it holds, against what the manifest pins.
        #[source]
        source: Box<Error>,
    },
    /// What was had is not the manifest's file.
    #[error(
        "{path}: {size} bytes of SHA-256 {digest}, where the manifest pins {expected_size} bytes of {expected}"
    )]
    Mismatch {
        /// The file's path in the corpus.
        path: String,
        /// How many bytes were had.
        size: u64,
        /// Their digest.
        digest: Digest,
        /// The manifest's size.
        expected_size: u64,
        /// The manifest's digest.
        expected: Digest,
    },
}

/// What filling the store did, file by file.
#[derive(Debug, Default)]
pub struct Filled {
    /// The files that were there already.
    pub present: usize,
    /// The files fetched and kept.
    pub fetched: usize,
    /// The files that could not be had, each with why.
    pub failed: Vec<(String, Error)>,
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

    /// Where the file of `digest` is kept.
    #[must_use]
    pub fn place(&self, digest: &Digest) -> PathBuf {
        let written = digest.to_string();
        self.root.join("sha256").join(&written[..2]).join(written)
    }

    /// Whether `entry`'s place holds a file of its size: what filling
    /// trusts, since nothing but a whole, checked file is renamed there.
    #[must_use]
    pub fn holds(&self, entry: &impl Pinned) -> bool {
        std::fs::metadata(self.place(&entry.digest())).is_ok_and(|meta| meta.len() == entry.size())
    }

    /// `entry`'s bytes, held to its size and digest.
    ///
    /// # Errors
    ///
    /// [`Error::File`] where its place cannot be read, [`Error::Mismatch`]
    /// where what it holds is not the manifest's file.
    pub fn read(&self, entry: &impl Pinned) -> Result<Vec<u8>, Error> {
        let place = self.place(&entry.digest());
        let bytes = std::fs::read(&place).map_err(|source| Error::File {
            doing: "reading",
            path: place,
            source,
        })?;
        checked(entry, bytes)
    }

    /// What the scheduler is asked for to have `entry`, a file fetched
    /// whole, in its place.
    fn wanted(&self, entry: &impl Pinned) -> Wanted {
        Wanted {
            sources: vec![entry.origin().to_owned()],
            sha256: entry.digest().to_string(),
            size: entry.size(),
            into: self.place(&entry.digest()),
            need: 1,
        }
    }

    /// Every file of `entries` the store lacks fetched through `scheduler`
    /// and kept; a file that cannot be had is said in [`Filled::failed`] --
    /// the files fetched by themselves first, by path, then the archives'
    /// members, by archive -- and the rest are filled all the same.
    ///
    /// Each file is asked for by a fetcher of its own, [`ASKING`] at once:
    /// the scheduler stops a fetcher at the first file it cannot have, as
    /// a build needs every file it asks for, where the corpus wants every
    /// other file all the same. `ended` is told each file the store lacked
    /// as soon as it is kept or known not to be had, from the thread that
    /// fetched it.
    pub fn fill<P: Pinned + Sync>(
        &self,
        entries: &[&P],
        scheduler: &Scheduler,
        ended: &(dyn Fn(&P) + Sync),
    ) -> Filled {
        let mut filled = Filled::default();
        let mut whole = Vec::new();
        let mut archives: BTreeMap<&str, Vec<&P>> = BTreeMap::new();
        for entry in entries {
            if self.holds(*entry) {
                filled.present += 1;
            } else if entry.member().is_some() {
                archives.entry(entry.origin()).or_default().push(*entry);
            } else {
                whole.push(*entry);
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
                    while let Some(entry) = whole.get(next.fetch_add(1, Ordering::Relaxed)) {
                        let one = scheduler
                            .fetcher()
                            .have(&self.wanted(*entry))
                            .map(drop)
                            .map_err(|source| Error::Fetched {
                                url: entry.origin().to_owned(),
                                source,
                            });
                        ended(entry);
                        had.lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .push((*entry, one));
                    }
                });
            }
        });
        let mut had = had.into_inner().unwrap_or_else(PoisonError::into_inner);
        had.sort_by(|a, b| a.0.path().cmp(b.0.path()));
        for (entry, one) in had {
            filled.record(entry, one);
        }
        let fetcher = scheduler.fetcher();
        for (url, wanted) in archives {
            match fetcher.bytes(url, MOST_ARCHIVE_BYTES) {
                Ok(archive) => {
                    for entry in wanted {
                        let had =
                            member(url, &archive, entry).and_then(|bytes| self.keep(entry, bytes));
                        ended(entry);
                        filled.record(entry, had);
                    }
                }
                Err(source) => {
                    for entry in wanted {
                        ended(entry);
                        filled.record(
                            entry,
                            Err(Error::Fetched {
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

    /// What the store lacks of `entries`: the files it does not hold
    /// ([`Store::holds`]), and the bytes a fill of them fetches -- each such
    /// file fetched by itself, and each archive that holds one at the bytes
    /// of every file of it `entries` name, as it is fetched whole.
    #[must_use]
    pub fn lacking(&self, entries: &[&Entry]) -> Lacking {
        let mut lacking = Lacking::default();
        let mut archives: BTreeMap<&str, (bool, u64)> = BTreeMap::new();
        for entry in entries {
            let held = self.holds(entry);
            lacking.files += usize::from(!held);
            if entry.member.is_some() {
                let archive = archives.entry(entry.origin.as_str()).or_default();
                archive.0 |= !held;
                archive.1 = archive.1.saturating_add(entry.size);
            } else if !held {
                lacking.bytes = lacking.bytes.saturating_add(entry.size);
            }
        }
        for (_, bytes) in archives.values().filter(|(lacked, _)| *lacked) {
            lacking.bytes = lacking.bytes.saturating_add(*bytes);
        }
        lacking
    }

    /// Every file of `entries` the store lacks fetched through `scheduler`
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
        entries: &[&Entry],
        scheduler: &Scheduler,
        (most, every): (Duration, Duration),
        said: &mut dyn FnMut(&Progress),
    ) -> Result<Filled, Error> {
        let bound = self.lacking(entries).bound(scheduler.settings()).min(most);
        self.lay_within(entries, scheduler, (bound, every), said)
    }

    /// [`Store::lay`] within `bound`, where it stands said every `every`.
    fn lay_within(
        &self,
        entries: &[&Entry],
        scheduler: &Scheduler,
        (bound, every): (Duration, Duration),
        said: &mut dyn FnMut(&Progress),
    ) -> Result<Filled, Error> {
        let started = Instant::now();
        let lacking = self.lacking(entries);
        if lacking.files == 0 {
            return Ok(Filled {
                present: entries.len(),
                ..Filled::default()
            });
        }
        let (told, ends) = mpsc::channel();
        let (store, scheduler) = (self.clone(), scheduler.clone());
        let owned: Vec<Entry> = entries.iter().map(|entry| (*entry).clone()).collect();
        // A thread of its own, not a scope's: a lay past its bound is
        // answered at once, its transfers ended with the program.
        let filling = std::thread::spawn(move || {
            let entries: Vec<&Entry> = owned.iter().collect();
            store.fill(&entries, &scheduler, &|entry| {
                // The lay's end gone: past its bound, it is told no more.
                let _ = told.send(entry.size);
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
            match ends.recv_timeout(notes.wait(progress.after)) {
                Ok(size) => {
                    progress.files += 1;
                    progress.bytes = progress.bytes.saturating_add(size);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    progress.after = started.elapsed();
                    if notes.due(progress.after) {
                        said(&progress);
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        Ok(ended(filling))
    }

    /// `bytes` held to `entry` and kept in its place: written beside it,
    /// synced, then named it, by the workspace's one replacement of a
    /// file's content (§5d rule 52).
    fn keep(&self, entry: &impl Pinned, bytes: Vec<u8>) -> Result<(), Error> {
        let bytes = checked(entry, bytes)?;
        let place = self.place(&entry.digest());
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
            |mut file| file.write_all(&bytes),
        )
        .map_err(failed("writing", &place))
    }
}

/// What a tar packed with gzip may decode to, by the one bounded decoder
/// (roadmap M4.80): as much as `limits` let its members' data expand to,
/// beside their headers and metadata; a stream that decodes past it is
/// refused at the byte past it, never read on.
pub(crate) fn unpacking(limits: &atomos_archive_read::limits::Limits) -> Bounds {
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

/// What a store lacks of the files a lay asks for, before it is filled:
/// what its bound is sized from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Lacking {
    /// How many files.
    pub files: usize,
    /// The bytes a fill of them fetches ([`Store::lacking`]). An archive
    /// is counted at the bytes of the files the manifest takes of it: a
    /// PDF file compresses little, and an archive's other members are
    /// not known before it is fetched -- its own fetch the scheduler
    /// bounds by [`MOST_ARCHIVE_BYTES`].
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

/// How often a lay that has not ended says where it stands: a minute, as
/// long as a person who watches a job's log waits before asking whether it
/// moves.
pub const SAID_EVERY: Duration = Duration::from_mins(1);

/// When a lay says where it stands next: each `every` that passes before
/// its bound, once, however many passed while it waited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Notes {
    /// How often.
    every: Duration,
    /// The bound, at which no more is said: the lay ends.
    bound: Duration,
    /// When next.
    next: Duration,
}

impl Notes {
    /// Every `every` before `bound`; `every` is at least a nanosecond.
    fn every(every: Duration, bound: Duration) -> Self {
        let every = every.max(Duration::from_nanos(1));
        Self {
            every,
            bound,
            next: every,
        }
    }

    /// How long to wait, `after` this long, for the next note or the
    /// bound, whichever comes first.
    fn wait(&self, after: Duration) -> Duration {
        self.next.min(self.bound).saturating_sub(after)
    }

    /// Whether a note is due `after` this long: the next has passed, and
    /// the bound has not. If so the one after is waited for: the first
    /// period's end past `after`, reckoned at once, never period by period.
    fn due(&mut self, after: Duration) -> bool {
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

/// The corpus as the stage's preparation laid it, read offline: nothing of
/// it fetches, so that a gate that reads it asks no host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Laid {
    store: Store,
}

impl Laid {
    /// The store laid in `root`.
    #[must_use]
    pub fn at(root: &Path) -> Self {
        Self {
            store: Store::at(root),
        }
    }

    /// The store `named` names: [`VARIABLE`]'s value, as
    /// `std::env::var_os` reads it.
    ///
    /// # Errors
    ///
    /// [`Error::Unnamed`]: the variable is not set, or empty.
    pub fn named(named: Option<std::ffi::OsString>) -> Result<Self, Error> {
        named
            .filter(|named| !named.is_empty())
            .map(|named| Self::at(Path::new(&named)))
            .ok_or(Error::Unnamed)
    }

    /// Where it is.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.store.root
    }

    /// `entry`'s bytes as they were laid, held to its size and digest.
    ///
    /// # Errors
    ///
    /// [`Error::Unlaid`] where its place holds nothing, which names the
    /// lay; [`Error::Damaged`] where what it holds is not the manifest's
    /// file, which names the place to remove before the lay; [`Error::File`]
    /// where its place cannot be read.
    pub fn read(&self, entry: &Entry) -> Result<Vec<u8>, Error> {
        self.store.read(entry).map_err(|error| match error {
            Error::File { source, .. } if source.kind() == std::io::ErrorKind::NotFound => {
                Error::Unlaid {
                    path: entry.path.clone(),
                    store: self.store.root.clone(),
                }
            }
            mismatch @ Error::Mismatch { .. } => Error::Damaged {
                place: self.store.place(&entry.digest),
                source: Box::new(mismatch),
            },
            other => other,
        })
    }
}

impl Filled {
    /// What became of `entry`.
    fn record(&mut self, entry: &impl Pinned, had: Result<(), Error>) {
        match had {
            Ok(()) => self.fetched += 1,
            Err(error) => self.failed.push((entry.path().to_owned(), error)),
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

/// `bytes` where they are `entry`'s file.
fn checked(entry: &impl Pinned, bytes: Vec<u8>) -> Result<Vec<u8>, Error> {
    let digest = Digest::of(&bytes);
    if size_of(&bytes) != entry.size() || digest != entry.digest() {
        return Err(Error::Mismatch {
            path: entry.path().to_owned(),
            size: size_of(&bytes),
            digest,
            expected_size: entry.size(),
            expected: entry.digest(),
        });
    }
    Ok(bytes)
}

/// The member `entry` names of the archive `url`, which is `archive`.
fn member(url: &str, archive: &[u8], entry: &impl Pinned) -> Result<Vec<u8>, Error> {
    let name = entry.member().unwrap_or_default().to_owned();
    let refused = |why: String| Error::Archive {
        url: url.to_owned(),
        member: name.clone(),
        why,
    };
    let limits = atomos_archive_read::limits::Limits::default();
    if Packing::of(url) == Some(Packing::Zip) {
        let mut input = Cursor::new(archive);
        let read = atomos_archive_read::zip::read(&mut input, &limits)
            .map_err(|error| refused(atomos_error::said(&error)))?;
        let found = read
            .entries
            .iter()
            .find(|candidate| candidate.name == name)
            .ok_or_else(|| refused("no such member".to_owned()))?;
        return found
            .contents(&mut input)
            .map_err(|error| refused(atomos_error::said(&error)));
    }
    if Packing::of(url) == Some(Packing::TarGz) {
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
                    .contents(entry.size())
                    .map_err(|error| refused(atomos_error::said(&error)));
            }
        }
        return Err(refused("no such member".to_owned()));
    }
    Err(refused(
        "an archive of a kind the store does not read".to_owned(),
    ))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_cryptography::tls::revocation::{Checked, Unchecked};
    use atomos_oci::fetch::{Scheduler, Settings};
    use atomos_testkit::hosted::{Fault, Hosted};
    use atomos_testkit::timeout::Timeout;

    use super::{Error, Filled, Notes, Progress, Store, ended};
    use crate::manifest::{Digest, Entry, Gate};

    /// Verifies: REQ-PDF-247. Technique: boundary value analysis.
    /// Oracle: the lay's definition -- a note at each `every` that passes,
    /// those passed together said once, and none at or past the bound.
    #[test]
    fn a_note_is_due_at_each_period_once_and_never_at_the_bound() {
        let bound = Timeout::Answer.duration();
        let every = bound / 4;
        let mut notes = Notes::every(every, bound);
        assert_eq!(notes.wait(Duration::ZERO), every);
        assert!(!notes.due(every / 2));
        assert!(notes.due(every));
        assert!(!notes.due(every));
        assert_eq!(notes.wait(every), every);
        // The second and the third passed together: said once.
        assert!(notes.due(every * 3));
        assert!(!notes.due(every * 3));
        assert_eq!(notes.wait(every * 3), every);
        // The bound comes before the next note: waited for, never said.
        assert!(!notes.due(bound));
        assert_eq!(Notes::every(bound * 2, bound).wait(Duration::ZERO), bound);
        // No period at all is the least there is: a wait always ends.
        assert!(Notes::every(Duration::ZERO, bound).wait(Duration::ZERO) > Duration::ZERO);
    }

    /// Verifies: REQ-PDF-247. Technique: boundary value analysis. Oracle:
    /// the notes' definition -- the next note is the first period's end
    /// past the time asked, reckoned at once: at the least period, a
    /// nanosecond, ten minutes on is 600 thousand million periods, which a
    /// note reckoned period by period would take minutes over.
    #[test]
    fn the_next_note_is_reckoned_at_once_however_many_periods_passed() {
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let after = Timeout::Build.duration();
            let mut notes = Notes::every(Duration::ZERO, Timeout::Acceptance.duration());
            let due = notes.due(after);
            let _ = sender.send((due, notes.wait(after)));
        });
        let reckoned = receiver.recv_timeout(Timeout::Answer.duration());
        assert_eq!(reckoned, Ok((true, Duration::from_nanos(1))));
    }

    /// The entry of `bytes`, fetched by itself from `url`.
    fn entry(bytes: &[u8], url: String) -> Entry {
        Entry {
            path: "s/slow.pdf".to_owned(),
            digest: Digest::of(bytes),
            size: u64::try_from(bytes.len()).expect("a size"),
            origin: url,
            member: None,
            gates: [Gate::Parse].into(),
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
        let slow = entry(&bytes, host.url("/slow.pdf"));
        let scheduler = Scheduler::new(Settings::default(), Checked::Not(Unchecked::TestAuthority));
        let mut said = Vec::new();
        // A bound that passes before the first note is due: nothing said,
        // and where it stood when it passed the error.
        let overran = store.lay_within(
            &[&slow],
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
        let slower = entry(&own, host.url("/slower.pdf"));
        let laid = store
            .lay_within(
                &[&slower],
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
