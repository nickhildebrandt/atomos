// SPDX-License-Identifier: Apache-2.0

//! The files modules download from publishers that sign nothing, pinned in
//! the project's lock list ([`atomos_modulekit::download`],
//! [a pinned download](../../../docs/build/packages.md#a-download-pinned-in-the-lock-list)):
//! resolved once, after every module planned and before any step is keyed,
//! and given to a step as it runs.
//!
//! - **Resolved** ([`resolved`]). Where the lock list pins a download's name
//!   at an address its module can want, that file is taken as it is. Where
//!   it does not, a build held to it (`--locked`) refuses the step that
//!   wants it, naming the step and the command that pins it; any other build
//!   fetches it now -- for an address that names the month, this month's
//!   first and the month before's after it, where the publisher has not
//!   posted this month's yet (a 404 or a 410; any other failure fails the
//!   build) --
//!   reads no more than its module takes, keeps it in the blob store by its
//!   SHA-256, the store pinned sources are kept in ([`crate::facility`]), and
//!   pins it. `atomos lock update` builds on a lock list that pins nothing,
//!   so it fetches every download afresh.
//! - **Keyed** ([`pinned`]). The pin is the step's input `download.<name>`:
//!   the plan is derived again with it, and a step whose file changed runs
//!   again while one whose file is the same is taken from the cache.
//! - **Given** ([`Fetching::bytes`]). The blob from the store, or fetched
//!   again from the address pinned where the store has it no more -- as
//!   every file of a known hash is, through the fetch scheduler, streamed,
//!   in ranges and resumed (`facility::fetched`) -- held to the
//!   pin's SHA-256 and size, and refused otherwise.
//!
//! - **One file of an archive** ([`Fetching::entry`], [`entry_of`]). Where
//!   a publisher releases a file only inside an archive -- a release's ZIP,
//!   or its gzipped tar -- the pin names the archive, and the module the file in it
//!   ([`atomos_modulekit::download::Entry`]). The archive is read from the
//!   store's file, never whole into memory: held to the pin's SHA-256 and
//!   size before any entry is read, its entry found by its whole name --
//!   compared, never used as a path -- and streamed out held to the size the
//!   module pins, then to the file's own SHA-256.
//!
//! - **One object of a Git repository** ([`Fetching::object`]). Where a
//!   project publishes a file in its repository alone, the module pins the
//!   object ([`atomos_modulekit::download::GitObject`]): pinned, the path is
//!   walked from the tag once ([`crate::git_object::walked`]); given, the
//!   object is taken from the store, or fetched by its name alone into the
//!   store's arriving file and held to its SHA-256 and size before anything
//!   reads it. Its pin's address is the repository's.
//!
//! The lock list a build leaves pins what it resolved for the image
//! ([`crate::lock::held`]), and says what it added, as it says the packages.

use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};
use std::time::{Duration, SystemTime};

use atomos_archive::tar::Kind;
use atomos_archive_decoder::{Bounds, Decoder, PRESET_MEMORY};
use atomos_archive_methods::Gzip;
use atomos_archive_read::limits::Limits;
use atomos_archive_read::tar;
use atomos_composition::resource::Reviewed;
use atomos_journal::entry::FieldName;
use atomos_modulekit::download::{Entry, GitObject, Pin, Wanted};
use atomos_modulekit::module::ModuleId;
use atomos_modulekit::registry::Registry;
use atomos_modulekit::sandbox::Refusal;
use atomos_oci::digest::Digest;

use crate::lock::{Locking, Mode, Unlocked};
use crate::plan::{Auxiliary, Plan, Planned};
use crate::store::{Cache, Retention, Undownloaded};
use crate::upstream::Unfetched;

/// The debug line of a download taken as the lock list pins it: the
/// download ([`DOWNLOAD`]) and the address it is pinned at ([`ADDRESS`]).
pub const DOWNLOAD_SOURCE_PINNED: &str = "a download taken as the lock list pins it";

/// The debug line of a download's address that has no file, the next one
/// tried: the download ([`DOWNLOAD`]) and the address ([`ADDRESS`]).
const DOWNLOAD_NOT_THERE: &str = "a download not there";

/// A download, by its name.
pub const DOWNLOAD: FieldName = FieldName::new("ATOMOS_DOWNLOAD");

/// The address a line tells of: where a download is fetched from, a
/// mirror's file or its root ([`crate::mirror`]).
pub const ADDRESS: FieldName = FieldName::new("ATOMOS_ADDRESS");

atomos_error::error! {
    /// Why a download could not be pinned.
    #[derive(Debug)]
    pub enum Error {
        /// The publisher could not be asked, or answered other than with the
        /// file or a 404 or 410.
        #[error("the download {name} of {module}, at {url}")]
        Unfetched {
            /// The download, by its name.
            name: String,
            /// The module that wants it.
            module: ModuleId,
            /// Where it was asked for.
            url: String,
            /// What the fetch said.
            #[source]
            source: Unfetched,
        },
        /// Every address it may be published at answered 404 or 410.
        #[error(
            "the download {name} of {module} is published at none of {}: each answered that it has \
             not got it (404 or 410) -- the publisher has posted nothing there yet, or has moved it",
            tried.join(" and ")
        )]
        Unpublished {
            /// The download, by its name.
            name: String,
            /// The module that wants it.
            module: ModuleId,
            /// Each address asked, in the order it was.
            tried: Vec<String>,
        },
        /// The file is larger than its module takes.
        #[error(
            "the download {name} of {module}, at {url}, is larger than the {most} bytes its module \
             takes"
        )]
        TooLarge {
            /// The download, by its name.
            name: String,
            /// The module that wants it.
            module: ModuleId,
            /// Where it was fetched from.
            url: String,
            /// The most bytes it may be.
            most: u64,
        },
        /// The one object of a Git repository could not be walked to, or had
        /// as its module pins it.
        #[error("the download {name} of {module}, one object of a Git repository: {why}")]
        Object {
            /// The download, by its name.
            name: String,
            /// The module that wants it.
            module: ModuleId,
            /// Why, said whole.
            why: String,
        },
        /// The file is not the release its module pins (decision 0148).
        #[error(
            "the download {name} of {module}, at {url}, has the SHA-256 {sha256}, where its module \
             pins the release it names there as {pinned}: the publisher serves another file at that \
             address than the one reviewed"
        )]
        NotTheRelease {
            /// The download, by its name.
            name: String,
            /// The module that wants it.
            module: ModuleId,
            /// Where it was fetched from.
            url: String,
            /// The SHA-256 of what was fetched.
            sha256: String,
            /// The SHA-256 its module pins.
            pinned: String,
        },
        /// The lock list pins a declared download with another SHA-256 than
        /// the one its module declares reviewed (decision 0275 as amended
        /// 2026-12-28): refused before anything is fetched, whatever the build
        /// is told -- `--upgrade` included.
        #[error(
            "the lock list pins the download {name} of {module} with the SHA-256 {locked}, where \
             {module} declares the bytes reviewed as {reviewed}: a build takes no file the review did \
             not see. The lock list's pin was edited, or is older than the review: drop its entry, \
             and `atomos lock update` pins the reviewed file"
        )]
        Unreviewed {
            /// The download, by its name.
            name: String,
            /// The module that declares it.
            module: ModuleId,
            /// The SHA-256 the lock list pins.
            locked: String,
            /// The SHA-256 its module declares reviewed.
            reviewed: String,
        },
        /// A declared download, fetched to be pinned, is not the file its
        /// module declares reviewed (decision 0275 as amended 2026-12-28).
        #[error(
            "the download {name} of {module}, at {url}, has the SHA-256 {sha256}, where {module} \
             declares the bytes reviewed as {reviewed}: the publisher serves another file at that \
             address than the one reviewed, and a build takes no file the review did not see"
        )]
        NotAsReviewed {
            /// The download, by its name.
            name: String,
            /// The module that declares it.
            module: ModuleId,
            /// Where it was fetched from.
            url: String,
            /// The SHA-256 of what was fetched.
            sha256: String,
            /// The SHA-256 its module declares reviewed.
            reviewed: String,
        },
    }
}

/// The most bytes a declared download is read to before the lock pins it:
/// a declared download (`atomos_composition::resource::Download`) names its
/// name and address, never a size, so its first fetch -- the one that pins
/// it -- is bounded by this, and every later one by the size its pin says.
/// More than four times the largest file a module of atomos's own declares
/// today, Noto Serif CJK's collection of 57 MB.
pub const DECLARED_MOST: u64 = 256 << 20;

/// A download a step asks for, as the build resolves it: a legacy step's,
/// as its module wants it ([`Wanted`]), or one a module declares, by the
/// name the lock pins it under, its one address and its review (roadmap
/// M15.79).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Asked<'a> {
    /// A legacy step's.
    Wanted(&'a Wanted),
    /// A declared action's.
    Declared(&'a atomos_composition::resource::Download),
}

impl Asked<'_> {
    /// Its name, by which the lock pins it.
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::Wanted(wanted) => wanted.name,
            Self::Declared(download) => download.name.text(),
        }
    }

    /// Whether `url` is an address it may be pinned at.
    fn admits(&self, url: &str) -> bool {
        match self {
            Self::Wanted(wanted) => wanted.admits(url),
            Self::Declared(download) => url == download.url.text(),
        }
    }

    /// Whether `pin` may be taken for it: at an address it admits, and for
    /// a release its module pins, of that release's SHA-256.
    fn takes(&self, pin: &Pin) -> bool {
        match self {
            Self::Wanted(wanted) => wanted.takes(pin),
            Self::Declared(_) => self.admits(&pin.url),
        }
    }

    /// Whether its address names the month.
    fn monthly(&self) -> bool {
        matches!(self, Self::Wanted(wanted) if wanted.monthly())
    }

    /// The addresses it is fetched from as of `now`, in order.
    fn addresses(&self, now: SystemTime) -> Vec<String> {
        match self {
            Self::Wanted(wanted) if wanted.monthly() => crate::moment::months(now)
                .iter()
                .map(|month| wanted.address(month))
                .collect(),
            Self::Wanted(wanted) => vec![wanted.template.to_owned()],
            Self::Declared(download) => vec![download.url.text().to_owned()],
        }
    }

    /// The most bytes its first fetch reads.
    fn most(&self) -> u64 {
        match self {
            Self::Wanted(wanted) => wanted.most,
            Self::Declared(_) => DECLARED_MOST,
        }
    }

    /// The SHA-256 of the release its module pins, where it pins one: for
    /// a declared download, the one it declares reviewed.
    fn release(&self) -> Option<String> {
        match self {
            Self::Wanted(wanted) => wanted.sha256.map(str::to_owned),
            Self::Declared(download) => match download.reviewed {
                Reviewed::Sha256(digest) => Some(atomos_hexadecimal::encode(digest)),
                Reviewed::Unreviewed => None,
            },
        }
    }
}

/// What a build gives a step that takes a pinned download, and resolves the
/// downloads with: the blob store, a fetch of a file no pin names yet of at
/// most so many bytes, and what has a pinned file in its place.
pub struct Fetching<'a> {
    /// Where a download is kept by its SHA-256.
    pub cache: &'a Cache,
    /// Fetching a file no pin names yet, of at most this many bytes.
    pub fetch: &'a crate::run::Download<'a>,
    /// What has a pinned file in its place.
    pub files: &'a dyn crate::pool::Fetcher,
}

impl<'a> Fetching<'a> {
    /// Fetching by `fetch` and `files`, keeping in `cache`.
    #[must_use]
    pub fn new(
        cache: &'a Cache,
        (fetch, files): (&'a crate::run::Download<'a>, &'a dyn crate::pool::Fetcher),
    ) -> Self {
        Self {
            cache,
            fetch,
            files,
        }
    }

    /// The same, keeping in `cache` and noting through it: a step's own,
    /// whose stores note into the step's scope
    /// ([`Cache::noting_through`]).
    #[must_use]
    pub fn noting_in<'b>(&self, cache: &'b Cache) -> Fetching<'b>
    where
        'a: 'b,
    {
        Fetching {
            cache,
            fetch: self.fetch,
            files: self.files,
        }
    }
}

impl std::fmt::Debug for Fetching<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Fetching")
            .field("cache", self.cache)
            .finish_non_exhaustive()
    }
}

impl Fetching<'_> {
    /// The file `pin` names: from the blob store, where an earlier build kept
    /// it, or fetched again from its address and kept -- held to its SHA-256
    /// and size either way.
    ///
    /// # Errors
    ///
    /// A [`Refusal`]: a SHA-256 that is none, a file that could not be
    /// fetched, or one that is not the file pinned.
    pub fn bytes(&self, pin: &Pin) -> Result<Vec<u8>, Refusal> {
        crate::facility::fetched(
            self.cache,
            self.files,
            (&pin.url, &pin.sha256, pin.size),
            &digest_of(pin)?,
        )
    }
}

impl Fetching<'_> {
    /// The object `object` of the repository `repository`, of the SHA-256
    /// `sha256` and of `size` bytes where the pin says its size: from the
    /// blob store, where an earlier build kept it, or fetched by its name
    /// alone into the store's arriving file, within `most` bytes, and kept
    /// ([`crate::git_object::fetched`]) -- held to its SHA-256 and size
    /// either way, and held for this build while it is fetched, so that two
    /// builds that want it at once fetch it once.
    ///
    /// # Errors
    ///
    /// A [`Refusal`]: a SHA-256 that is none, a build that keeps no cache, an
    /// object that could not be fetched, and one that is not the file
    /// pinned.
    pub fn object(
        &self,
        (repository, object): (&str, &GitObject),
        (sha256, size): (&str, Option<u64>),
        most: u64,
    ) -> Result<Vec<u8>, Refusal> {
        let place = format!("{repository}, {} at {}", object.path, object.tag);
        let digest = Digest::read(&format!("sha256:{sha256}"))
            .map_err(|error| Refusal(format!("{place}: {}", atomos_error::said(&error))))?;
        let _making = self
            .cache
            .blob_making(&digest)
            .map_err(|error| Refusal(format!("{place}: {}", atomos_error::said(&error))))?;
        let had = self
            .cache
            .download(Retention::Collected, &digest, size, || {
                let into = self
                    .cache
                    .arriving(Retention::Collected, &digest)
                    .ok_or_else(|| {
                        Refusal(format!(
                            "{place}: a build that keeps no cache has no place to fetch it into"
                        ))
                    })?;
                let fetched = written(&into, |file| {
                    crate::git_object::fetched(self.files, (repository, object.object), most, file)
                        .map(|_| ())
                        .map_err(|error| Refusal(atomos_error::said(&error)))
                })
                .map_err(|Refusal(why)| Refusal(format!("{place}: {why}")));
                let _ = std::fs::remove_file(&into);
                fetched
            });
        match had {
            Ok(downloaded) => Ok(downloaded.said(repository)),
            Err(Undownloaded::Unfetched(refusal)) => Err(refusal),
            Err(Undownloaded::Mismatched {
                length,
                sha256: found,
            }) => Err(Refusal(format!(
                "{place} is {length} bytes with the SHA-256 {found}, and its module pins {} with \
                 {sha256}",
                size.map_or_else(|| "it".to_owned(), |size| format!("{size} bytes"))
            ))),
        }
    }

    /// `entry`, one file of the archive `pin` names ([`entry_of`]): the
    /// archive read from the blob store's file where an earlier build kept
    /// it, or fetched from its address into the store first -- streamed
    /// there and kept, never read whole -- and then read from there.
    ///
    /// # Errors
    ///
    /// A [`Refusal`]: a SHA-256 that is none, a build that keeps no cache, an
    /// archive that could not be fetched, and what [`entry_of`] refuses.
    pub fn entry(&self, pin: &Pin, entry: &Entry) -> Result<Vec<u8>, Refusal> {
        let digest = digest_of(pin)?;
        if let Some(mut kept) = self.cache.blob_reader(&digest) {
            atomos_journal::event!(
                Debug,
                fields = &[(crate::store::DIGEST, digest.to_string().as_str())],
                crate::store::STORED_FILE_READ
            );
            return entry_of(&mut kept, pin, entry);
        }
        let into = self
            .cache
            .arriving(crate::store::Retention::Collected, &digest)
            .ok_or_else(|| {
                Refusal(format!(
                    "{}: a build that keeps no cache has no place to fetch it into",
                    pin.url
                ))
            })?;
        let wanted = atomos_oci::fetch::Wanted {
            sources: vec![pin.url.clone()],
            sha256: pin.sha256.clone(),
            size: pin.size,
            into: into.clone(),
            need: 0,
        };
        let taken = self
            .files
            .have(&wanted)
            .map_err(|error| Refusal(atomos_error::said(&error)))
            .and_then(|mut file| {
                let kept = file
                    .seek(SeekFrom::Start(0))
                    .map_err(|error| Refusal(atomos_error::said(&error)))
                    .and_then(|_| {
                        self.cache
                            .keep_blob_from(&digest, &mut file)
                            .map_err(|error| Refusal(atomos_error::said(&error)))
                    });
                match kept.map(|()| self.cache.blob_reader(&digest)) {
                    Ok(Some(mut reader)) => entry_of(&mut reader, pin, entry),
                    unkept => {
                        if let Err(refusal) = unkept {
                            atomos_journal::event!(
                                Info,
                                &atomos_journal::message::build::FETCHED_NOT_KEPT,
                                "{}: not kept, so fetched again next time: {}",
                                pin.url,
                                refusal.0
                            );
                        }
                        entry_of(&mut file, pin, entry)
                    }
                }
            });
        let _ = std::fs::remove_file(&into);
        taken
    }
}

/// What `write` writes into a file of its own at `into`, made anew there,
/// read back whole: the one object a repository gave, streamed to its file
/// as it arrived, and the bytes a step is given.
fn written(
    into: &std::path::Path,
    write: impl FnOnce(&mut std::fs::File) -> Result<(), Refusal>,
) -> Result<Vec<u8>, Refusal> {
    let unwritten = |error: std::io::Error| {
        Refusal(format!(
            "{}: {}",
            into.display(),
            atomos_error::said(&error)
        ))
    };
    let mut file = std::fs::File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(into)
        .map_err(unwritten)?;
    write(&mut file)?;
    let mut bytes = Vec::new();
    file.seek(SeekFrom::Start(0))
        .and_then(|_| file.read_to_end(&mut bytes))
        .map_err(unwritten)?;
    Ok(bytes)
}

/// `entry`, one file of `archive`, the archive `pin` names: the archive
/// read through once, in pieces, and held to the pin's size and SHA-256
/// before any entry of it is read; then read as what its first bytes say
/// it is -- a gzip stream (`1f 8b`, RFC 1952), a tar in it (`tarred`),
/// and otherwise a ZIP (`zipped`) --; the one entry whose name is the
/// entry's, compared whole and never used as a path; its size as the archive
/// says it held to the size the module pins before it is read, and its data
/// streamed out no further than that size, then held to the file's own
/// SHA-256. The archive is never held in memory, the file alone is.
///
/// # Errors
///
/// A [`Refusal`] naming the entry and the archive: an archive that cannot
/// be read, or is not the one pinned; one that is no ZIP or gzipped tar the
/// readers read; no entry of that name; an entry of another size, or whose
/// data is not what its archive says; a file that is not the one pinned.
pub fn entry_of(
    archive: &mut (impl Read + Seek),
    pin: &Pin,
    entry: &Entry,
) -> Result<Vec<u8>, Refusal> {
    let refused = |why: String| Refusal(format!("{}, in {}: {why}", entry.name, pin.url));
    let unread = |error: std::io::Error| refused(atomos_error::said(&error));
    archive.seek(SeekFrom::Start(0)).map_err(unread)?;
    let mut hashing = atomos_cryptography::digest::Hashing::content();
    let length = hashing.update_from(archive).map_err(unread)?;
    let sha256 = atomos_hexadecimal::encode(hashing.finish());
    if length != pin.size || sha256 != pin.sha256 {
        return Err(refused(format!(
            "the archive is {length} bytes with the SHA-256 {sha256}, and it is pinned as {} bytes \
             with {}: no entry of it is read",
            pin.size, pin.sha256
        )));
    }
    archive.seek(SeekFrom::Start(0)).map_err(unread)?;
    let mut first = [0u8; 2];
    let gzipped = archive.read_exact(&mut first).is_ok() && first == GZIP;
    archive.seek(SeekFrom::Start(0)).map_err(unread)?;
    let bytes = if gzipped {
        tarred(archive, entry)
    } else {
        zipped(archive, entry)
    }
    .map_err(|error| refused(atomos_error::said(&error)))?;
    let sha256 = atomos_hexadecimal::encode(atomos_cryptography::digest::content(&bytes));
    if u64::try_from(bytes.len()).ok() != Some(entry.size) || sha256 != entry.sha256 {
        return Err(refused(format!(
            "it is {} bytes with the SHA-256 {sha256}, and its module pins {} bytes with {}",
            bytes.len(),
            entry.size,
            entry.sha256
        )));
    }
    Ok(bytes)
}

/// The first two bytes of every gzip stream (RFC 1952, 2.3.1).
const GZIP: [u8; 2] = [0x1f, 0x8b];

/// The most a gzipped tar's stream may decode to before [`tarred`] gives
/// up on it: 4 GiB, some seventy times the one a module reads a file of --
/// etcd's release for amd64, 61,931,520 bytes decoded (v3.7.4, measured
/// 2026-12-31). A longer one is refused at the byte past it, by the one
/// bounded decoder.
const LARGEST_TAR: u64 = 4 << 30;

/// The bytes of `entry` in `archive`, a ZIP: its central directory read by
/// the one reader of ZIP (decision 0135); the one entry of the name, found
/// by [`atomos_archive_read::zip::Archive::named`]; its data no further than
/// the size the module pins -- the reader holds it to the size and the
/// CRC-32 the directory names.
///
/// # Errors
///
/// What is wrong, said: an archive the reader of ZIP refuses, no entry of
/// the name, an entry of another size, data that does not read.
fn zipped(archive: &mut (impl Read + Seek), entry: &Entry) -> Result<Vec<u8>, Unread> {
    let listed = atomos_archive_read::zip::read(archive, &Limits::default()).map_err(told)?;
    let found = listed.named(entry.name).ok_or(Unread::Absent)?;
    if found.size != entry.size {
        return Err(Unread::Size {
            found: found.size,
            pinned: entry.size,
        });
    }
    let mut bytes = Vec::with_capacity(usize::try_from(entry.size).unwrap_or(0));
    found
        .data(archive)
        .map_err(told)?
        .take(entry.size.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(told)?;
    Ok(bytes)
}

/// The bytes of `entry` in `archive`, a tar in a gzip stream, as the
/// publishers that release no ZIP release a program -- etcd's
/// `etcd-v3.7.4-linux-amd64.tar.gz`: decoded by the one bounded decoder,
/// within [`LARGEST_TAR`], and read by the one reader of tar (decision
/// 0135) member after member until the first regular file whose whole name
/// is the entry's; its data no further than the size the module pins.
///
/// # Errors
///
/// What is wrong, said: a stream that does not decode, a tar the reader
/// refuses, no regular file of the name, one of another size, data that
/// does not read.
fn tarred(archive: &mut impl Read, entry: &Entry) -> Result<Vec<u8>, Unread> {
    let bounds = Bounds {
        expanded_bytes: LARGEST_TAR,
        memory_bytes: PRESET_MEMORY,
    };
    let mut reader = tar::Reader::new(Decoder::new(Gzip::default(), archive, bounds));
    loop {
        let Some(member) = reader.next_member().map_err(told)? else {
            return Err(Unread::Absent);
        };
        if member.kind != Kind::Regular || member.name != entry.name.as_bytes() {
            continue;
        }
        if member.size != entry.size {
            return Err(Unread::Size {
                found: member.size,
                pinned: entry.size,
            });
        }
        let mut bytes = Vec::with_capacity(usize::try_from(entry.size).unwrap_or(0));
        reader
            .data()
            .take(entry.size.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(told)?;
        return Ok(bytes);
    }
}

atomos_error::error! {
    /// Why an entry of an archive was not read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Unread {
        /// No entry of the name.
        #[error("the archive holds no entry of that name")]
        Absent,
        /// The entry's size as the archive says it is not the pinned one.
        #[error("its entry is {found} bytes, and its module pins {pinned}: it is not read")]
        Size {
            /// What the archive says.
            found: u64,
            /// What the module pins.
            pinned: u64,
        },
        /// The archive or the entry's data did not read: the reader's refusal,
        /// said with its causes.
        #[error("{0}")]
        Unreadable(String),
    }
}

/// `error`, said with its causes, as a refusal says it.
fn told(error: impl std::error::Error) -> Unread {
    Unread::Unreadable(atomos_error::said(&error))
}

/// `bytes`, given for the file `pin` names by the sandbox of a test's build,
/// which gives its programs nothing ([`crate::run::Supplied`]), once they
/// are that file: its size and its SHA-256, as a file fetched is held to.
///
/// # Errors
///
/// A [`Refusal`]: a SHA-256 that is none, or bytes that are not the file
/// pinned.
pub(crate) fn held(pin: &Pin, bytes: Vec<u8>) -> Result<Vec<u8>, Refusal> {
    crate::facility::given((&pin.url, &pin.sha256, pin.size), &digest_of(pin)?, bytes)
}

/// The digest the blob store keeps the file `pin` names under.
fn digest_of(pin: &Pin) -> Result<Digest, Refusal> {
    Digest::read(&format!("sha256:{}", pin.sha256)).map_err(|error| {
        Refusal(format!(
            "the pinned SHA-256 of {}: {}",
            pin.url,
            atomos_error::said(&error)
        ))
    })
}

/// Keep `bytes`, the file `pin` names, in the blob store `cache`.
fn keep(cache: &Cache, pin: &Pin, bytes: &[u8]) -> Result<(), Refusal> {
    cache
        .keep_blob(&digest_of(pin)?, bytes)
        .map_err(|error| Refusal(atomos_error::said(&error)))
}

/// The plan, keyed with every download its steps want pinned: each resolved
/// ([`resolved`]) and recorded as its step's input, the plan derived again
/// with them from `aux`, of the answers `asked` it was derived of -- and the
/// pins, by name, for the lock list the build leaves.
///
/// # Errors
///
/// As [`resolved`]; and a plan that cannot be derived again, as
/// [`crate::plan::Answers::derive`].
pub fn pinned(
    (asked, registry): (&crate::plan::Answers, &Registry),
    (plan, mut aux): (&Plan, Auxiliary),
    locking: Option<&Locking>,
    fetching: &Fetching<'_>,
    now: SystemTime,
) -> Result<(Plan, BTreeMap<String, Pin>), crate::build::Error> {
    let pins = resolved(plan, locking, fetching, now)?;
    for (name, pin) in &pins {
        aux.pin(name, pin.clone());
    }
    Ok((asked.derive(registry, &aux)?, pins))
}

/// Every download a step of `plan` wants, pinned by name: as the lock list
/// of `locking` pins it, or fetched as of `now`.
///
/// # Errors
///
/// For a build held to the lock list, [`Unlocked`] naming the first step
/// whose download it does not pin; otherwise an [`Error`] of the first
/// download that could not be fetched.
pub fn resolved(
    plan: &Plan,
    locking: Option<&Locking>,
    fetching: &Fetching<'_>,
    now: SystemTime,
) -> Result<BTreeMap<String, Pin>, crate::build::Error> {
    let mut pins = BTreeMap::new();
    for (asked, planned) in plan.downloads() {
        let pin = match taken(asked, planned, locking)? {
            Some(pin) => {
                atomos_journal::event!(
                    Debug,
                    fields = &[(DOWNLOAD, asked.name()), (ADDRESS, pin.url.as_str())],
                    DOWNLOAD_SOURCE_PINNED
                );
                pin
            }
            None => fetched(asked, planned.module, fetching, now)?,
        };
        pins.insert(asked.name().to_owned(), pin);
    }
    Ok(pins)
}

/// The file the lock list of `locking` pins for `wanted`, which `planned`
/// wants, where the build takes it as it is: at an address its module can
/// want -- and, for a build held to it, pinned for the image. None where
/// the build fetches it now.
fn taken(
    wanted: Asked<'_>,
    planned: &Planned,
    locking: Option<&Locking>,
) -> Result<Option<Pin>, crate::build::Error> {
    let Some(locking) = locking else {
        return Ok(None);
    };
    // A declared download's review and the lock's pin must agree, before
    // anything is fetched (decision 0275 as amended 2026-12-28); a legacy
    // release its module pins is passed over instead, and fetched again.
    if let (Asked::Declared(_), Some(reviewed), Some(locked)) = (
        wanted,
        wanted.release(),
        locking.lock.download(wanted.name()),
    ) && locked.pin.sha256 != reviewed
    {
        return Err(Error::Unreviewed {
            name: wanted.name().to_owned(),
            module: planned.module,
            locked: locked.pin.sha256.clone(),
            reviewed,
        }
        .into());
    }
    let pinned = locking
        .lock
        .download(wanted.name())
        .filter(|pinned| wanted.takes(&pinned.pin));
    let image = &locking.image;
    match (locking.mode, pinned) {
        (Mode::Kept, pinned) => Ok(pinned.map(|pinned| pinned.pin.clone())),
        (Mode::Held, Some(pinned)) if pinned.images.contains(image) => Ok(Some(pinned.pin.clone())),
        (Mode::Held, pinned) => {
            let how = match (pinned, locking.lock.download(wanted.name())) {
                (Some(pinned), _) => format!(
                    "pins for {} and not for {image}",
                    pinned
                        .images
                        .iter()
                        .map(String::as_str)
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                (None, Some(other)) if wanted.admits(&other.pin.url) => format!(
                    "pins with the SHA-256 {}, which is not the release its module pins",
                    other.pin.sha256
                ),
                (None, Some(other)) => format!(
                    "pins at {}, an address its module does not ask for",
                    other.pin.url
                ),
                (None, None) => "does not pin".to_owned(),
            };
            let kept = locking
                .at
                .as_ref()
                .map_or_else(String::new, |at| format!(" at {}", at.display()));
            Err(Unlocked(format!(
                "step {:?} of {}{} downloads {}, which the lock list{kept} {how}: a build held to \
                 it (--locked) fetches nothing it does not pin for the image. `atomos build` \
                 without --locked, or `atomos lock update`, pins it",
                planned.step.summary,
                planned.module,
                crate::plan::declared_as(planned.step.declared.as_ref()),
                wanted.name()
            ))
            .into())
        }
    }
}

/// The longest pinning `wanted` takes, the stage that pins it given as
/// much ([`crate::progress`]): the longest the fetcher takes for a file of
/// its most bytes, all its attempts together
/// ([`atomos_oci::fetch::Settings::longest`], the one floor of speed both
/// share) -- and, for a download that names the month, the month before's
/// request, asked only once this month's answered that it is not there: an
/// answer without a body, and one request lost before it
/// ([`atomos_oci::fetch::Settings::answered`],
/// [`atomos_oci::fetch::Settings::unanswered`]). Each fetch ends by its own
/// longest, so a build that cannot have the file says the fetcher's reason,
/// never the stage's limit -- save where this month's 404 came only after
/// more than one request was lost, which the stage does not wait out. For
/// one object of a Git repository, the longest of each of its requests:
/// two advertisements, the tag's references, the commit and a tree for each
/// name of its path, each an answer of at most
/// [`crate::git_object::STRUCTURE_MOST`], and the object's.
pub(crate) fn within(wanted: Asked<'_>) -> Duration {
    let settings = atomos_oci::fetch::Settings::default();
    if let Asked::Wanted(Wanted {
        git: Some(object),
        most,
        ..
    }) = wanted
    {
        // Two advertisements, the tag's references, the commit and a tree
        // for each name of the path, and the object.
        let small = 4 + object.path.split('/').count();
        let structure = settings.longest(atomos_git_object::pack::answer_most(
            crate::git_object::STRUCTURE_MOST,
        ));
        return structure
            .saturating_mul(u32::try_from(small).unwrap_or(u32::MAX))
            .saturating_add(settings.longest(atomos_git_object::pack::answer_most(*most)));
    }
    let whole = settings.longest(wanted.most());
    if wanted.monthly() {
        whole
            .saturating_add(settings.unanswered())
            .saturating_add(settings.answered())
    } else {
        whole
    }
}

/// `wanted`, which `module` wants, fetched as of `now` and kept: where its
/// address names the month, this month's, and the month before's where this
/// month's is not there.
fn fetched(
    wanted: Asked<'_>,
    module: ModuleId,
    fetching: &Fetching<'_>,
    now: SystemTime,
) -> Result<Pin, Error> {
    if let Asked::Wanted(legacy) = wanted
        && let Some(object) = &legacy.git
    {
        return walked((legacy, object), module, fetching);
    }
    let addresses = wanted.addresses(now);
    let mut tried = Vec::with_capacity(addresses.len());
    for url in addresses {
        match (fetching.fetch)(&url, wanted.most()) {
            Ok(bytes) => return kept((wanted, module), fetching.cache, url, &bytes),
            Err(Unfetched::Archive(error)) if error.absent() => {
                atomos_journal::event!(
                    Debug,
                    fields = &[(DOWNLOAD, wanted.name()), (ADDRESS, url.as_str())],
                    DOWNLOAD_NOT_THERE
                );
                tried.push(url);
            }
            Err(source) => {
                return Err(Error::Unfetched {
                    name: wanted.name().to_owned(),
                    module,
                    url,
                    source,
                });
            }
        }
    }
    Err(Error::Unpublished {
        name: wanted.name().to_owned(),
        module,
        tried,
    })
}

/// `wanted`, one object of a Git repository, which `module` wants, pinned:
/// the way to it walked from its tag ([`crate::git_object::walked`]), the
/// object had into the blob store, and pinned as every download is
/// ([`kept`]) at the repository's address.
fn walked(
    (wanted, object): (&Wanted, &GitObject),
    module: ModuleId,
    fetching: &Fetching<'_>,
) -> Result<Pin, Error> {
    let refused = |why: String| Error::Object {
        name: wanted.name.to_owned(),
        module,
        why,
    };
    crate::git_object::walked(fetching.files, wanted.template, object)
        .map_err(|error| refused(atomos_error::said(&error)))?;
    let bytes = fetching
        .object(
            (wanted.template, object),
            (wanted.sha256.unwrap_or_default(), None),
            wanted.most,
        )
        .map_err(|Refusal(why)| refused(why))?;
    kept(
        (Asked::Wanted(wanted), module),
        fetching.cache,
        wanted.template.to_owned(),
        &bytes,
    )
}

/// `bytes`, fetched from `url` for `wanted`, pinned -- once they are no more
/// than its module takes -- and kept in the blob store by their SHA-256:
/// never fatal, a download not kept is fetched again when a step needs it.
fn kept(
    (wanted, module): (Asked<'_>, ModuleId),
    cache: &Cache,
    url: String,
    bytes: &[u8],
) -> Result<Pin, Error> {
    let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if size > wanted.most() {
        return Err(Error::TooLarge {
            name: wanted.name().to_owned(),
            module,
            url,
            most: wanted.most(),
        });
    }
    let pin = Pin {
        url,
        sha256: atomos_hexadecimal::encode(atomos_cryptography::digest::content(bytes)),
        size,
    };
    if let Some(pinned) = wanted.release().filter(|pinned| *pinned != pin.sha256) {
        let name = wanted.name().to_owned();
        return Err(match wanted {
            Asked::Wanted(_) => Error::NotTheRelease {
                name,
                module,
                url: pin.url,
                sha256: pin.sha256,
                pinned,
            },
            Asked::Declared(_) => Error::NotAsReviewed {
                name,
                module,
                url: pin.url,
                sha256: pin.sha256,
                reviewed: pinned,
            },
        });
    }
    if let Err(Refusal(why)) = keep(cache, &pin, bytes) {
        atomos_journal::event!(
            Info,
            &atomos_journal::message::build::DOWNLOAD_NOT_KEPT,
            "the download {}, {}: not kept, so fetched again when a step needs it: {why}",
            wanted.name(),
            pin.url
        );
    }
    atomos_journal::event!(
        Info,
        &atomos_journal::message::build::DOWNLOAD_FETCHED_AND_PINNED,
        "the download {}: {}, {size} bytes, SHA-256 {}, fetched and pinned",
        wanted.name(),
        pin.url,
        pin.sha256
    );
    Ok(pin)
}

#[cfg(test)]
mod tests {
    use atomos_composition::resource::{Download, Reviewed};
    use atomos_git_object::pack::answer_most;
    use atomos_modulekit::download::{GitObject, Pin, Wanted};
    use atomos_objects::{HttpsUrl, Name};

    use super::{Asked, DECLARED_MOST, held, within};
    use crate::git_object::STRUCTURE_MOST;

    /// Verifies: REQ-RESOURCE-39, REQ-CONFIG-722. Technique: partition --
    /// a declared download unreviewed and reviewed, beside a legacy one of
    /// each form (monthly, fixed, its release pinned). Oracle: decision
    /// 0275 as amended 2026-12-28 (a declared download's bytes held to the
    /// digest the lock pins for that name, and that digest to the review,
    /// where there is one) and roadmap M3.144: a declared download is had
    /// at its one address, by any pin there, read to at most
    /// [`DECLARED_MOST`] before it is pinned, and held to its review as a
    /// release is; a legacy one as its module wants it.
    #[test]
    fn a_declared_download_is_had_at_its_one_address_by_any_pin_there() {
        let noto = Download {
            name: Name::read("noto-sans")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            url: HttpsUrl::read("https://example.org/NotoSans.ttf")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            reviewed: Reviewed::Unreviewed,
        };
        let declared = Asked::Declared(&noto);
        let pin = |url: &str, sha256: &str| Pin {
            url: url.to_owned(),
            sha256: sha256.to_owned(),
            size: 1,
        };
        assert_eq!(declared.name(), "noto-sans");
        assert!(declared.admits("https://example.org/NotoSans.ttf"));
        assert!(!declared.admits("https://example.org/NotoSerif.ttf"));
        assert!(declared.takes(&pin("https://example.org/NotoSans.ttf", &"a".repeat(64))));
        assert!(!declared.takes(&pin("https://example.org/other.ttf", &"a".repeat(64))));
        assert!(!declared.monthly());
        assert_eq!(
            declared.addresses(std::time::SystemTime::UNIX_EPOCH),
            ["https://example.org/NotoSans.ttf"]
        );
        assert_eq!(declared.most(), DECLARED_MOST);
        assert_eq!(declared.release(), None, "unreviewed");
        let reviewed = Download {
            reviewed: Reviewed::Sha256([0xab; 32]),
            ..noto.clone()
        };
        assert_eq!(
            Asked::Declared(&reviewed).release(),
            Some("ab".repeat(32)),
            "its review, as the lock's pin names a SHA-256"
        );
        let release = "b".repeat(64);
        let wanted = Wanted {
            name: "k3s",
            template: "https://example.org/k3s",
            most: 7,
            sha256: Some(Box::leak(release.clone().into_boxed_str())),
            git: None,
        };
        let legacy = Asked::Wanted(&wanted);
        assert_eq!(legacy.name(), "k3s");
        assert!(legacy.takes(&pin("https://example.org/k3s", &release)));
        assert!(!legacy.takes(&pin("https://example.org/k3s", &"a".repeat(64))));
        assert_eq!(legacy.most(), 7);
        assert_eq!(legacy.release(), Some(release.clone()));
        assert_eq!(
            legacy.addresses(std::time::SystemTime::UNIX_EPOCH),
            ["https://example.org/k3s"]
        );
        let monthly = Wanted {
            template: "https://example.org/{month}.csv",
            sha256: None,
            ..wanted
        };
        let monthly = Asked::Wanted(&monthly);
        assert!(monthly.monthly());
        assert_eq!(
            monthly.addresses(std::time::SystemTime::UNIX_EPOCH),
            [
                "https://example.org/1970-01.csv",
                "https://example.org/1969-12.csv"
            ]
        );
    }

    /// Verifies: REQ-BUILD-797. Technique: partition. Oracle: specification.
    ///
    /// One object of a repository is given the time of each of its asks:
    /// two advertisements, the tag's references, the commit and a tree for
    /// each name of its path, each an answer of the structure's most, and
    /// the object's own -- a deeper path the longer.
    #[test]
    fn an_object_of_a_repository_is_given_the_time_of_each_of_its_asks() {
        let object = |path: &'static str| Wanted {
            name: "an-emoji-face",
            template: "https://github.com/faces/emoji.git",
            most: 5_038_236,
            sha256: None,
            git: Some(GitObject {
                tag: "v1",
                commit: "0123456789abcdef0123456789abcdef01234567",
                path,
                object: "d1c82373d26e6949d81bbaefa4323f1e19f77262",
            }),
        };
        let settings = atomos_oci::fetch::Settings::default();
        let structure = settings.longest(answer_most(STRUCTURE_MOST));
        let face = settings.longest(answer_most(5_038_236));
        assert_eq!(
            within(Asked::Wanted(&object("fonts/emoji.ttf"))),
            structure * 6 + face,
            "two advertisements, the references, the commit and two trees"
        );
        assert_eq!(
            within(Asked::Wanted(&object("2D/fonts/Noto-COLRv1.ttf"))),
            structure * 7 + face
        );
        let one_file = Wanted {
            git: None,
            ..object("fonts/emoji.ttf")
        };
        assert!(
            within(Asked::Wanted(&one_file)) < within(Asked::Wanted(&object("fonts/emoji.ttf")))
        );
    }

    #[test]
    fn what_a_test_s_sandbox_gives_is_held_to_the_pin() {
        let pin = Pin {
            url: "https://example.org/month.csv.gz".to_owned(),
            sha256: atomos_hexadecimal::encode(atomos_cryptography::digest::content(b"the month")),
            size: 9,
        };
        assert_eq!(
            held(&pin, b"the month".to_vec()).expect("held"),
            b"the month"
        );
        let other = held(&pin, b"the other".to_vec()).expect_err("refused");
        assert!(
            other
                .0
                .starts_with("https://example.org/month.csv.gz is 9 bytes with the SHA-256 "),
            "{}",
            other.0
        );
        let unhashed = Pin {
            sha256: "no hash".to_owned(),
            ..pin
        };
        let refused = held(&unhashed, b"the month".to_vec()).expect_err("refused");
        assert!(
            refused
                .0
                .starts_with("the pinned SHA-256 of https://example.org/month.csv.gz: "),
            "{}",
            refused.0
        );
    }
}
