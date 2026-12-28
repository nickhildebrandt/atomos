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
//! The store is every lab's (decision 0254 section 8; the picture lab of
//! roadmap M22.685): it keeps any file a manifest pins ([`Pinned`]), a
//! PDF lab's corpus entry or a picture lab's alike, so that no lab has a
//! fetcher or a store of its own.

use std::collections::BTreeMap;
use std::io::{Cursor, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

use atomos_archive_decoder::{Bounds, Decoder, Gzip, PRESET_MEMORY};
use atomos_oci::fetch::{Scheduler, Wanted};
use atomos_syscall_process::replacement::{Attributes, Existing, replace};

use crate::manifest::{Digest, Entry, Packing};

/// The most bytes an archive the store fetches may have: the largest
/// archive a source names is a SafeDocs ZIP of a thousand files.
pub const MOST_ARCHIVE_BYTES: u64 = 8 << 30;

/// How many files are asked for at once: the scheduler's own number of
/// connections to a host, so that one host's files keep its connections
/// busy and no more wait on them.
pub const ASKING: usize = atomos_oci::fetch::controller::MOST;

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
    /// other file all the same.
    pub fn fill<P: Pinned + Sync>(&self, entries: &[&P], scheduler: &Scheduler) -> Filled {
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
                    while let Some(entry) = whole.get(next.fetch_add(1, Ordering::Relaxed)) {
                        let one = scheduler
                            .fetcher()
                            .have(&self.wanted(*entry))
                            .map(drop)
                            .map_err(|source| Error::Fetched {
                                url: entry.origin().to_owned(),
                                source,
                            });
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
                        filled.record(entry, had);
                    }
                }
                Err(source) => {
                    for entry in wanted {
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

impl Filled {
    /// What became of `entry`.
    fn record(&mut self, entry: &impl Pinned, had: Result<(), Error>) {
        match had {
            Ok(()) => self.fetched += 1,
            Err(error) => self.failed.push((entry.path().to_owned(), error)),
        }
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
            Decoder::new(Gzip, Cursor::new(archive), unpacking(&limits)),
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
