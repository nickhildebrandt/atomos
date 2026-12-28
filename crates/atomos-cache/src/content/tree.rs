// SPDX-License-Identifier: Apache-2.0

//! A tree of files in its **normal form**: what is kept of a directory an
//! artefact was built into, or a source was unpacked into, so that two
//! keepings of the same tree -- on two machines, by two accounts, at two
//! times, on two filesystems -- are one manifest.
//!
//! What the normal form keeps, and what it leaves out, is in its types:
//!
//! - **The time** of every entry is the tree's [`Times`]: one moment for
//!   all, the recipe's `SOURCE_DATE_EPOCH`, for what was built; each
//!   entry's own for a source, whose times automake's rules read (a
//!   `configure` older than its `configure.ac` runs autoconf again).
//! - **The mode** is kept, the permission bits with setuid, setgid and the
//!   sticky bit; **the owner** is nobody's to say: an entry has no field
//!   for one, so every entry is root's, and a recipe that installs a file
//!   of another account says so in its declaration (atomos-recipe's
//!   outputs), never in the store.
//! - **Extended attributes** are not read at all. The one an artefact may
//!   carry, `security.capability`, is the recipe's to declare: [`Tree::read`]
//!   is handed the declared ones and sets each on its file's entry, and a
//!   declaration for a path that is no file is refused.
//! - **Hard links** are kept as links: a file reached under several names
//!   is one [`Kind::File`], under its first name in path order, and a
//!   [`Kind::Hardlink`] under each other.
//! - **Holes** are no part of a tree: where a filesystem keeps a hole is
//!   its own choice -- its block size, its compression, its preallocation
//!   -- and a manifest that said so would name one tree two ways. A file
//!   is its bytes, and laying it again leaves every block of zeros a hole
//!   (`Tree::lay`): a sparse file is sparse again, on any filesystem.
//! - **Nothing else is a tree's**: a device, a FIFO or a socket in a
//!   directory to be kept is refused, naming it.
//!
//! A file's content is named by its SHA-256 -- the name a download of it
//! would have -- and kept apart from the tree, once for every tree that
//! holds it ([`super::Contents`]).

use std::collections::BTreeMap;
use std::collections::btree_map::Entry as Slot;
use std::io::Read;
use std::os::fd::{AsFd as _, BorrowedFd};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use atomos_cryptography::digest::Hashing;
use atomos_syscall::fs::{self, AtFlags, CWD, Dir, FileType, Mode, OFlags, Stat, Timestamps};
use atomos_syscall::malformed::Unreadable;
use atomos_syscall::time::Timespec;

use super::Digest;
use crate::Streamed;

/// The permission bits a mode keeps: read, write and execute for the
/// owner, the group and others, with setuid, setgid and the sticky bit.
pub const MODE_BITS: u32 = 0o7777;

/// The bits that give a program another account's or group's powers,
/// which a tree laid as a build's input never carries.
const POWERS: u32 = 0o6000;

/// The longest path inside a tree, and the longest target of a link: the
/// kernel's `PATH_MAX`, less its NUL.
pub const LONGEST_PATH: usize = 4095;

/// The longest `security.capability`: the kernel's limit for one extended
/// attribute's value, `XATTR_SIZE_MAX`.
pub const LONGEST_CAPABILITY: usize = 65_536;

/// How much of a file a hole is reckoned in when a tree is laid: a page,
/// the block of every filesystem a cache is kept on.
const BLOCK: usize = 4096;

/// A path inside a tree: relative, its names separated by single slashes,
/// none of them empty, `.` or `..`, no NUL anywhere and no longer than
/// [`LONGEST_PATH`] -- so that it can never name anything outside the tree
/// it is laid into. Bytes, not text: a file's name on Linux is any bytes
/// but these.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RelativePath(Vec<u8>);

impl RelativePath {
    /// `bytes` as a path inside a tree, where they are one.
    ///
    /// # Errors
    ///
    /// [`Malformed`], saying what is wrong with them.
    pub fn new(bytes: Vec<u8>) -> Result<Self, Malformed> {
        if bytes.is_empty() || bytes.len() > LONGEST_PATH {
            return Err(Malformed("an empty path, or one longer than PATH_MAX"));
        }
        if bytes.contains(&0) {
            return Err(Malformed("a path with a NUL in it"));
        }
        if bytes
            .split(|byte| *byte == b'/')
            .any(|name| name.is_empty() || name == b"." || name == b"..")
        {
            return Err(Malformed(
                "a path that is absolute, ends in a slash, or has an empty name, . or .. in it",
            ));
        }
        Ok(Self(bytes))
    }

    /// Its bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// It as a path of the system, below `root`.
    #[must_use]
    pub fn below(&self, root: &Path) -> PathBuf {
        root.join(self.as_path())
    }

    /// It as a relative path of the system.
    fn as_path(&self) -> &Path {
        Path::new(std::ffi::OsStr::from_bytes(&self.0))
    }

    /// The directory it is in: none for a name directly in the tree's root.
    #[must_use]
    pub fn parent(&self) -> Option<Self> {
        let slash = self.0.iter().rposition(|byte| *byte == b'/')?;
        Some(Self(self.0[..slash].to_vec()))
    }
}

impl std::fmt::Display for RelativePath {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}", String::from_utf8_lossy(&self.0))
    }
}

/// Something that is not what a tree or a manifest may hold, said.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct Malformed(pub &'static str);

/// A moment, as a file's time is kept: whole seconds since the epoch and
/// the nanoseconds past them, below a second's worth.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Moment {
    /// Whole seconds since 1970-01-01 00:00 UTC; before it, negative.
    pub seconds: i64,
    /// Nanoseconds past them, below 10^9.
    pub nanoseconds: u32,
}

impl Moment {
    /// The moment `seconds` after the epoch, to the second: a
    /// `SOURCE_DATE_EPOCH`.
    #[must_use]
    pub const fn at(seconds: i64) -> Self {
        Self {
            seconds,
            nanoseconds: 0,
        }
    }

    /// Whether it is a moment: its nanoseconds below a second's worth --
    /// `utimensat(2)` reads the two values just past them as "leave it" and
    /// "now".
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.nanoseconds < 1_000_000_000
    }

    /// As `utimensat(2)` takes it.
    fn timespec(self) -> Timespec {
        Timespec {
            tv_sec: self.seconds,
            tv_nsec: i64::from(self.nanoseconds),
        }
    }
}

/// Whose time the entries of a tree have.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Times {
    /// One moment for every entry: what a recipe built, at its
    /// `SOURCE_DATE_EPOCH`.
    Epoch(Moment),
    /// Each entry its own, as the directory had them: a source, whose
    /// archive's times its build reads.
    Own,
}

/// One entry of a tree.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Entry {
    /// What it is.
    pub kind: Kind,
    /// Its time: the tree's one moment where it has one
    /// ([`Times::Epoch`]), else its own.
    pub time: Moment,
}

/// What an entry is.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Kind {
    /// A directory, with its mode.
    Directory {
        /// Its permission bits ([`MODE_BITS`]).
        mode: u32,
    },
    /// A file: its mode and what it holds.
    File {
        /// Its permission bits ([`MODE_BITS`]).
        mode: u32,
        /// The SHA-256 of what it holds.
        content: Digest,
        /// How long it is.
        length: u64,
        /// Its `security.capability`, as its recipe declares it.
        capability: Option<Vec<u8>>,
    },
    /// A symbolic link, and where it points: never followed.
    SymbolicLink {
        /// Its target, as it was written.
        target: Vec<u8>,
    },
    /// A further name of a file the tree holds under an earlier path.
    Hardlink {
        /// The path the file is kept under.
        file: RelativePath,
    },
}

/// A tree in its normal form: its times, and every entry by its path, in
/// the order of the paths' bytes -- so that a directory comes before
/// everything in it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Tree {
    times: Times,
    entries: BTreeMap<RelativePath, Entry>,
}

/// A tree as [`Tree::read`] took stock of it: the tree, and where on the
/// disk each content it names was found -- for its keeper to read where
/// the store does not hold it yet.
#[derive(Debug, Clone)]
pub struct Inventory {
    /// The tree.
    pub tree: Tree,
    /// One file for each content the tree names, by its digest.
    pub files: BTreeMap<Digest, PathBuf>,
}

/// Why a directory could not be kept, or a tree laid.
#[derive(Debug, thiserror::Error)]
pub enum Refused {
    /// The system refused to read or write something.
    #[error("{path}")]
    Io {
        /// Where.
        path: PathBuf,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
    /// An entry that is no part of a tree, a declaration that names none,
    /// or a file that changed while it was read.
    #[error("{path}: {why}")]
    Unkeepable {
        /// Where.
        path: PathBuf,
        /// What it is, and why it cannot be.
        why: String,
    },
    /// A directory read as a tree its reading makes malformed: a time or a
    /// capability out of its bounds.
    #[error("{path} is read as no tree")]
    Malformed {
        /// The tree's directory.
        path: PathBuf,
        /// What does not hold.
        #[source]
        source: Malformed,
    },
    /// A file whose content the store could not serve: a cache that cannot
    /// be read or marked, said as the store says it.
    #[error("{path}: the store could not serve its content")]
    Unserved {
        /// Where it was to be laid.
        path: PathBuf,
        /// What the store said.
        #[source]
        source: crate::Error,
    },
    /// A file whose content is not had whole: never laid.
    #[error("{path}: its content {content} is not kept whole")]
    Unlaid {
        /// Where it was to be laid.
        path: PathBuf,
        /// The content it names.
        content: Digest,
    },
}

/// What [`Tree::read`] is to make of a directory.
#[derive(Debug, Clone)]
pub struct Reading<'a> {
    /// Whose time the entries have.
    pub times: Times,
    /// The `security.capability` of each file its recipe declares one for.
    pub capabilities: &'a BTreeMap<RelativePath, Vec<u8>>,
}

impl Tree {
    /// A tree of `entries`, with `times`, where they hold together: every
    /// entry's directory is an entry before it and a directory; every
    /// entry's time is the tree's one moment where it has one, and every
    /// time is a moment; a mode has no bit beyond [`MODE_BITS`]; a
    /// link's target is no longer than [`LONGEST_PATH`] and a capability
    /// than [`LONGEST_CAPABILITY`]; and a hard link names a file kept under
    /// an earlier path.
    ///
    /// # Errors
    ///
    /// [`Malformed`], saying the first thing that does not hold.
    pub fn new(times: Times, entries: BTreeMap<RelativePath, Entry>) -> Result<Self, Malformed> {
        if let Times::Epoch(moment) = times
            && !moment.is_valid()
        {
            return Err(Malformed(
                "a time with a second's worth of nanoseconds or more",
            ));
        }
        for (path, entry) in &entries {
            if let Times::Epoch(moment) = times
                && entry.time != moment
            {
                return Err(Malformed(
                    "an entry whose time is not the one the tree has for all",
                ));
            }
            if !entry.time.is_valid() {
                return Err(Malformed(
                    "a time with a second's worth of nanoseconds or more",
                ));
            }
            if let Some(parent) = path.parent()
                && !matches!(
                    entries.get(&parent).map(|entry| &entry.kind),
                    Some(Kind::Directory { .. })
                )
            {
                return Err(Malformed(
                    "an entry whose directory is no entry of the tree",
                ));
            }
            match &entry.kind {
                Kind::Directory { mode } | Kind::File { mode, .. } if mode & !MODE_BITS != 0 => {
                    return Err(Malformed("a mode with bits beyond the permission bits"));
                }
                Kind::File {
                    capability: Some(capability),
                    ..
                } if capability.len() > LONGEST_CAPABILITY => {
                    return Err(Malformed("a capability longer than an attribute can be"));
                }
                Kind::SymbolicLink { target }
                    if target.is_empty() || target.len() > LONGEST_PATH || target.contains(&0) =>
                {
                    return Err(Malformed(
                        "a link to nothing, longer than PATH_MAX, or with a NUL in its target",
                    ));
                }
                Kind::Hardlink { file }
                    if file >= path
                        || !matches!(
                            entries.get(file).map(|entry| &entry.kind),
                            Some(Kind::File { .. })
                        ) =>
                {
                    return Err(Malformed(
                        "a hard link to no file kept under an earlier path",
                    ));
                }
                _ => {}
            }
        }
        Ok(Self { times, entries })
    }

    /// Whose time its entries have.
    #[must_use]
    pub fn times(&self) -> Times {
        self.times
    }

    /// Its entries, by path, in order.
    #[must_use]
    pub fn entries(&self) -> &BTreeMap<RelativePath, Entry> {
        &self.entries
    }

    /// Every content its files hold, once each, with its length.
    #[must_use]
    pub fn contents(&self) -> BTreeMap<Digest, u64> {
        self.entries
            .values()
            .filter_map(|entry| match &entry.kind {
                Kind::File {
                    content, length, ..
                } => Some((*content, *length)),
                _ => None,
            })
            .collect()
    }

    /// The directory at `root`, in its normal form as `reading` says, and
    /// where each content it names lies: everything below it, never
    /// following a link -- `root` itself included, which must be a
    /// directory. Every entry is looked at and opened by its one name in
    /// its directory, held open, without following a link (`fstatat(2)`
    /// and `openat(2)` with `O_NOFOLLOW`), so that nothing outside the tree
    /// is read into it, whatever is moved in it meanwhile; a directory's
    /// and a file's mode and time are those of what was opened, and a file
    /// is taken only where it is a regular file as long as it was when
    /// opened. The tree read is held to [`Tree::new`]'s rules, so that what
    /// is kept of it reads back.
    ///
    /// # Errors
    ///
    /// [`Refused`]: what the system said where something cannot be read; an
    /// entry no tree holds -- a device, a FIFO, a socket -- a file that
    /// changed while it was read, a declared capability for a path that is
    /// no file of it, or a tree its reading makes malformed: a time or a
    /// capability out of its bounds.
    pub fn read(root: &Path, reading: &Reading<'_>) -> Result<Inventory, Refused> {
        if !std::fs::symlink_metadata(root).map_err(io(root))?.is_dir() {
            return Err(Refused::Unkeepable {
                path: root.to_path_buf(),
                why: "is no directory: a tree is kept of a directory".to_owned(),
            });
        }
        let opened = atomos_syscall::fs::open(
            root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(said(root))?;
        let mut walk = Walk {
            root,
            reading,
            entries: BTreeMap::new(),
            files: BTreeMap::new(),
            read: BTreeMap::new(),
            linked: BTreeMap::new(),
        };
        walk.directory(opened.as_fd(), None)?;
        walk.linked_once();
        for path in reading.capabilities.keys() {
            if !matches!(
                walk.entries.get(path).map(|entry| &entry.kind),
                Some(Kind::File { .. })
            ) {
                return Err(Refused::Unkeepable {
                    path: path.below(root),
                    why: "has a capability declared, and is no file of the tree".to_owned(),
                });
            }
        }
        let tree = Self::new(reading.times, walk.entries).map_err(|source| Refused::Malformed {
            path: root.to_path_buf(),
            source,
        })?;
        Ok(Inventory {
            tree,
            files: walk.files,
        })
    }

    /// The tree laid into `root`, which must not be there yet, each file's
    /// content asked of `content` by its digest and length as a reader of
    /// it ([`crate::Store::streamed`]) -- written as it comes, so that a
    /// file of gigabytes is never held whole, and held to both: what is
    /// not is a broken entry, taken away. Every entry is made where nothing
    /// is, never through a link; every block of zeros of a file is left a
    /// hole; modes and times are
    /// set once everything is in place, a directory's after what it holds,
    /// so that a directory without write permission is filled first. A
    /// laying that fails takes away what it laid.
    ///
    /// Laid as the account that lays it, and without powers: a tree laid
    /// is a build's input -- a source, the headers it builds against --
    /// and a capability, a setuid or a setgid bit in a build's input would
    /// be a power in its sandbox. Neither is laid; the image's files take
    /// theirs from the manifest, as data.
    ///
    /// # Errors
    ///
    /// [`Refused`]: what the system said, what the store could not serve,
    /// or a content `content` does not have whole.
    pub(crate) fn lay<'s>(
        &self,
        root: &Path,
        content: impl Fn(&Digest, u64) -> Result<Option<Streamed<'s>>, crate::Error>,
    ) -> Result<(), Refused> {
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(root)
            .map_err(io(root))?;
        let laid = self.laid(root, content);
        if laid.is_err() {
            self.opened_to_be_removed(root);
            let _ = std::fs::remove_dir_all(root);
        }
        laid
    }

    /// Every directory of the tree laid at `root` opened to its owner
    /// again, where the second pass of [`Tree::laid`] closed it, so that a
    /// laying that failed can take all of it away. One that cannot be
    /// opened is left: the removal after it leaves what it cannot reach.
    fn opened_to_be_removed(&self, root: &Path) {
        for (path, entry) in &self.entries {
            if matches!(entry.kind, Kind::Directory { .. }) {
                let _ = given_mode(&path.below(root), 0o700);
            }
        }
    }

    /// [`Tree::lay`]'s work, into `root`, made already. Each laid entry
    /// takes the mode its manifest records, without its powers: a build's
    /// input as its tree had it.
    fn laid<'s>(
        &self,
        root: &Path,
        content: impl Fn(&Digest, u64) -> Result<Option<Streamed<'s>>, crate::Error>,
    ) -> Result<(), Refused> {
        for (path, entry) in &self.entries {
            let at = path.below(root);
            match &entry.kind {
                Kind::Directory { .. } => std::fs::DirBuilder::new()
                    .mode(0o700)
                    .create(&at)
                    .map_err(io(&at))?,
                Kind::File {
                    content: digest,
                    length,
                    ..
                } => {
                    let unlaid = || Refused::Unlaid {
                        path: at.clone(),
                        content: *digest,
                    };
                    let mut streamed = content(digest, *length)
                        .map_err(unserved(&at))?
                        .ok_or_else(unlaid)?;
                    if written(&at, &mut streamed, *length)? != Some(*digest) {
                        streamed.broken();
                        return Err(unlaid());
                    }
                    streamed.intact().map_err(unserved(&at))?;
                }
                Kind::SymbolicLink { target } => {
                    std::os::unix::fs::symlink(std::ffi::OsStr::from_bytes(target), &at)
                        .map_err(io(&at))?;
                }
                Kind::Hardlink { file } => {
                    std::fs::hard_link(file.below(root), &at).map_err(io(&at))?;
                }
            }
        }
        // Modes and times last, the deepest first: a directory's time is
        // its own once nothing more is made in it.
        for (path, entry) in self.entries.iter().rev() {
            let at = path.below(root);
            if let Kind::Directory { mode } | Kind::File { mode, .. } = &entry.kind {
                given_mode(&at, mode & !POWERS).map_err(io(&at))?;
            }
            timed(&at, entry.time).map_err(io(&at))?;
        }
        // The root of a tree that keeps each entry's time has none of its
        // own, and is left as it is made.
        if let Times::Epoch(moment) = self.times {
            timed(root, moment).map_err(io(root))?;
        }
        Ok(())
    }
}

/// What is at `path` given `mode`, a link followed: the one place a laid
/// tree's modes are set -- the store's trees, and the sandbox's of the
/// engine: the image's, a recipe's place, a kept tree.
///
/// # Errors
///
/// What the system said.
#[expect(
    clippy::disallowed_methods,
    reason = "a laid tree's entries take the modes their manifest, package or recipe records, \
              for the programs among them to run"
)]
pub fn given_mode(path: &Path, mode: u32) -> Result<(), std::io::Error> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

/// The file `at` written with what `content` reads -- no more than one
/// byte past `length` -- made where nothing is and never through a link:
/// only the runs of blocks that are not all zeros are written, and the rest
/// is left a hole. The digest of what was read where it is `length` bytes,
/// and none where it is not or its reader failed: a broken content.
fn written(at: &Path, content: &mut impl Read, length: u64) -> Result<Option<Digest>, Refused> {
    let file = std::fs::File::from(
        atomos_syscall::fs::open(
            at,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW,
            Mode::from_raw_mode(0o600),
        )
        .map_err(said(at))?,
    );
    let mut hash = Hashing::content();
    let mut buffer = vec![0u8; CHUNK];
    let mut reading = content.take(length.saturating_add(1));
    let mut done = 0_u64;
    loop {
        let Ok(got) = filled(&mut reading, &mut buffer) else {
            return Ok(None);
        };
        if got == 0 {
            break;
        }
        hash.update(&buffer[..got]);
        for (start, run) in data_runs(&buffer[..got]) {
            std::os::unix::fs::FileExt::write_all_at(&file, run, done + start as u64)
                .map_err(io(at))?;
        }
        done += got as u64;
    }
    file.set_len(done).map_err(io(at))?;
    Ok((done == length).then(|| Digest(hash.finish())))
}

/// How much of a file is laid at once: whole blocks, so that every run
/// [`data_runs`] finds in it starts on a block of the file.
const CHUNK: usize = 256 * BLOCK;

/// `buffer` filled from `reading` as far as it goes: short only at its end.
fn filled(reading: &mut impl Read, buffer: &mut [u8]) -> Result<usize, std::io::Error> {
    let mut got = 0;
    while got < buffer.len() {
        let read = reading.read(&mut buffer[got..])?;
        if read == 0 {
            break;
        }
        got += read;
    }
    Ok(got)
}

/// The runs of `bytes` that hold something other than zeros, reckoned in
/// whole [`BLOCK`]s from the start -- the last block as long as is left --
/// each with where it starts: what a file laid of them writes, so that
/// every block of zeros is a hole.
fn data_runs(bytes: &[u8]) -> Vec<(usize, &[u8])> {
    let mut runs: Vec<(usize, usize)> = Vec::new();
    for (index, block) in bytes.chunks(BLOCK).enumerate() {
        if block.iter().all(|byte| *byte == 0) {
            continue;
        }
        let start = index * BLOCK;
        let end = start + block.len();
        match runs.last_mut() {
            Some((_, last_end)) if *last_end == start => *last_end = end,
            _ => runs.push((start, end)),
        }
    }
    runs.into_iter()
        .map(|(start, end)| (start, &bytes[start..end]))
        .collect()
}

/// What the system said of `path`, as a refusal naming it.
fn io(path: &Path) -> impl FnOnce(std::io::Error) -> Refused + use<> {
    let path = path.to_path_buf();
    move |source| Refused::Io { path, source }
}

/// What the store said of the content of `path`, as a refusal naming it.
fn unserved(path: &Path) -> impl FnOnce(crate::Error) -> Refused + use<> {
    let path = path.to_path_buf();
    move |source| Refused::Unserved { path, source }
}

/// What the kernel answered of `path`, as a refusal naming it.
fn said<Answer: Into<std::io::Error>>(path: &Path) -> impl FnOnce(Answer) -> Refused + use<Answer> {
    let path = path.to_path_buf();
    move |answer| Refused::Io {
        path,
        source: answer.into(),
    }
}

/// The entry at `at` given `moment` as its time, never following a link.
fn timed(at: &Path, moment: Moment) -> Result<(), std::io::Error> {
    let time = moment.timespec();
    atomos_syscall::fs::utimensat(
        CWD,
        at,
        &Timestamps {
            last_access: time,
            last_modification: time,
        },
        AtFlags::SYMLINK_NOFOLLOW,
    )
    .map_err(std::io::Error::from)
}

/// A walk of a directory into a tree's entries.
struct Walk<'a> {
    root: &'a Path,
    reading: &'a Reading<'a>,
    entries: BTreeMap<RelativePath, Entry>,
    files: BTreeMap<Digest, PathBuf>,
    /// Each file read, by its device and inode: its content and length.
    read: BTreeMap<(u64, u64), (Digest, u64)>,
    /// Every name of a file with more than one: its device and inode, and
    /// its time.
    linked: BTreeMap<RelativePath, ((u64, u64), Moment)>,
}

impl Walk<'_> {
    /// Each file with several names in the tree kept once: under its first
    /// name in the order of the paths' bytes -- not the walk's, which goes
    /// into `a` before it reaches `a-b` -- and a hard link to it under
    /// every other.
    fn linked_once(&mut self) {
        let mut kept: BTreeMap<(u64, u64), &RelativePath> = BTreeMap::new();
        for (path, (identity, time)) in &self.linked {
            match kept.entry(*identity) {
                Slot::Vacant(first) => {
                    first.insert(path);
                }
                Slot::Occupied(first) => {
                    let file = (*first.get()).clone();
                    self.entries.insert(
                        path.clone(),
                        Entry {
                            kind: Kind::Hardlink { file },
                            time: *time,
                        },
                    );
                }
            }
        }
    }

    /// Everything in the directory `opened` -- the tree's path `path`,
    /// none for its root -- in the order of its names' bytes.
    fn directory(
        &mut self,
        opened: BorrowedFd<'_>,
        path: Option<&RelativePath>,
    ) -> Result<(), Refused> {
        let at = path.map_or_else(|| self.root.to_path_buf(), |path| path.below(self.root));
        let mut names = Dir::read_from(opened)
            .map_err(Unreadable::Kernel)
            .and_then(|entries| {
                entries
                    .map(|entry| entry.map(|entry| entry.file_name().to_bytes().to_vec()))
                    .collect::<Result<Vec<_>, _>>()
            })
            .map_err(said(&at))?;
        names.retain(|name| name != b"." && name != b"..");
        names.sort();
        for name in names {
            // A name a directory lists is a path inside it by what the
            // system allows a name to be -- never empty, `.` or `..`,
            // without a slash or a NUL -- and a path the system reached is
            // no longer than it takes one.
            let child = RelativePath(match path {
                Some(path) => [path.as_bytes(), b"/", &name].concat(),
                None => name.clone(),
            });
            self.entry(opened, &name, &child)?;
        }
        Ok(())
    }

    /// The entry `name` of the directory `opened`, at `path` in the tree,
    /// and everything below it where it is a directory.
    fn entry(
        &mut self,
        opened: BorrowedFd<'_>,
        name: &[u8],
        path: &RelativePath,
    ) -> Result<(), Refused> {
        let at = path.below(self.root);
        let looked = fs::statat(opened, name, AtFlags::SYMLINK_NOFOLLOW).map_err(said(&at))?;
        match FileType::from_raw_mode(looked.st_mode) {
            FileType::Symlink => {
                let target = fs::readlinkat(opened, name).map_err(said(&at))?;
                let time = self.time(&looked);
                self.entries.insert(
                    path.clone(),
                    Entry {
                        kind: Kind::SymbolicLink {
                            target: target.into_os_string().into_vec(),
                        },
                        time,
                    },
                );
            }
            FileType::Directory => {
                let directory = fs::openat(
                    opened,
                    name,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW,
                    Mode::empty(),
                )
                .map_err(said(&at))?;
                let status = fs::fstat(&directory).map_err(said(&at))?;
                let time = self.time(&status);
                self.entries.insert(
                    path.clone(),
                    Entry {
                        kind: Kind::Directory {
                            mode: status.st_mode & MODE_BITS,
                        },
                        time,
                    },
                );
                self.directory(directory.as_fd(), Some(path))?;
            }
            FileType::RegularFile => {
                let file = std::fs::File::from(
                    fs::openat(
                        opened,
                        name,
                        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK,
                        Mode::empty(),
                    )
                    .map_err(said(&at))?,
                );
                let status = fs::fstat(&file).map_err(said(&at))?;
                let kind = self.file(&file, &status, path, &at)?;
                let time = self.time(&status);
                self.entries.insert(path.clone(), Entry { kind, time });
            }
            _ => {
                return Err(Refused::Unkeepable {
                    path: at,
                    why: "is a device, a FIFO or a socket, which no tree keeps".to_owned(),
                });
            }
        }
        Ok(())
    }

    /// The time an entry of `status` has in the tree: the tree's one
    /// moment, or its own.
    fn time(&self, status: &Stat) -> Moment {
        match self.reading.times {
            Times::Epoch(moment) => moment,
            Times::Own => Moment {
                seconds: status.st_mtime,
                nanoseconds: u32::try_from(status.st_mtime_nsec).unwrap_or(0),
            },
        }
    }

    /// The file `file`, open at `path` -- `at` -- as `status` says it is:
    /// read once for all its names, which name keeps it the tree's order's
    /// ([`Walk::linked_once`]).
    fn file(
        &mut self,
        file: &std::fs::File,
        status: &Stat,
        path: &RelativePath,
        at: &Path,
    ) -> Result<Kind, Refused> {
        let identity = (status.st_dev, status.st_ino);
        if status.st_nlink > 1 {
            let time = self.time(status);
            self.linked.insert(path.clone(), (identity, time));
        }
        let (content, length) = if let Some(read) = self.read.get(&identity) {
            *read
        } else {
            let length = status.st_size.unsigned_abs();
            let content = content(file, status, length, at)?;
            self.files
                .entry(content)
                .or_insert_with(|| at.to_path_buf());
            *self.read.entry(identity).or_insert((content, length))
        };
        Ok(Kind::File {
            mode: status.st_mode & MODE_BITS,
            content,
            length,
            capability: self.reading.capabilities.get(path).cloned(),
        })
    }
}

/// The SHA-256 of `file`, open at `at` as `status` says it is, of `length`
/// bytes: read to exactly its length, and taken only where it is a regular
/// file and that long -- else it changed while it was read.
fn content(file: &std::fs::File, status: &Stat, length: u64, at: &Path) -> Result<Digest, Refused> {
    let mut hash = Hashing::content();
    let mut buffer = vec![0u8; 1 << 20];
    let mut reading = file.take(length.saturating_add(1));
    let mut read = 0_u64;
    loop {
        let got = reading.read(&mut buffer).map_err(io(at))?;
        if got == 0 {
            break;
        }
        hash.update(&buffer[..got]);
        read += got as u64;
    }
    // Another kind of file than the one looked at, or one longer or
    // shorter than it was: changed while it was read.
    if FileType::from_raw_mode(status.st_mode) != FileType::RegularFile || read != length {
        return Err(Refused::Unkeepable {
            path: at.to_path_buf(),
            why: "changed while it was read".to_owned(),
        });
    }
    Ok(Digest(hash.finish()))
}

#[cfg(test)]
mod tests {
    use super::{BLOCK, Malformed, Refused, RelativePath, data_runs, unserved};

    /// Verifies: REQ-BUILD-7. Technique: partition. Oracle: specification.
    #[test]
    fn a_path_inside_a_tree_is_relative_and_names_nothing_outside_it() {
        // Every valid and invalid class of a path's bytes: relative, no
        // empty name, no . or .., no NUL, no longer than PATH_MAX.
        for good in [&b"a"[..], b"usr/lib/libz.so.1", b"\xff\xfe", b"a/.hidden"] {
            assert!(RelativePath::new(good.to_vec()).is_ok(), "{good:?}");
        }
        assert!(RelativePath::new(vec![b'a'; 4095]).is_ok());
        for bad in [
            &b""[..],
            b"/etc",
            b"etc/",
            b"a//b",
            b".",
            b"a/./b",
            b"..",
            b"a/../../etc",
            b"a\0b",
        ] {
            assert!(
                matches!(RelativePath::new(bad.to_vec()), Err(Malformed(_))),
                "{bad:?}"
            );
        }
        assert!(RelativePath::new(vec![b'a'; 4096]).is_err());
        let path = RelativePath::new(b"usr/lib/x".to_vec()).expect("a path");
        assert_eq!(
            path.parent().map(|parent| parent.to_string()),
            Some("usr/lib".to_owned())
        );
        assert_eq!(
            RelativePath::new(b"usr".to_vec()).expect("a path").parent(),
            None
        );
    }

    /// Verifies: REQ-BUILD-6. Technique: syntax. Oracle: specification.
    #[test]
    fn what_the_store_could_not_serve_is_said_with_the_store_s_own_error() {
        // A store that cannot be read or marked -- a cache of another
        // account's -- is said as the store says it, naming the file to be
        // laid, and never as a content not kept whole.
        let refused =
            unserved(std::path::Path::new("/laid/usr/bin/tool"))(crate::Error::Unusable {
                path: "/cache/blobs".to_owned(),
                source: std::io::Error::from(std::io::ErrorKind::PermissionDenied),
            });
        assert!(matches!(&refused, Refused::Unserved { .. }), "{refused:?}");
        assert_eq!(
            refused.to_string(),
            "/laid/usr/bin/tool: the store could not serve its content"
        );
        assert!(std::error::Error::source(&refused).is_some());
    }

    /// Verifies: REQ-BUILD-7. Technique: boundary. Oracle: specification.
    #[test]
    fn a_file_is_laid_as_runs_of_blocks_that_hold_something_and_holes_between() {
        // The boundaries of a block: a byte just before one ends, just
        // after it begins, a last block cut short, nothing at all.
        let nothing: Vec<(usize, &[u8])> = Vec::new();
        assert_eq!(data_runs(&[]), nothing);
        assert_eq!(data_runs(&[0; BLOCK * 3]), nothing);
        let mut bytes = vec![0; BLOCK * 4 + 10];
        bytes[BLOCK - 1] = 1;
        bytes[BLOCK] = 2;
        bytes[BLOCK * 4 + 9] = 3;
        let runs: Vec<(usize, usize)> = data_runs(&bytes)
            .into_iter()
            .map(|(start, run)| (start, run.len()))
            .collect();
        assert_eq!(runs, vec![(0, BLOCK * 2), (BLOCK * 4, 10)]);
    }
}
