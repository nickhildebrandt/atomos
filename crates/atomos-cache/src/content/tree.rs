// SPDX-License-Identifier: Apache-2.0

//! A tree of files in its **normal form**: what is kept of a directory an
//! artefact was built into, or a source was unpacked into, so that two
//! keepings of the same tree -- on two machines, by two accounts, at two
//! times, on two filesystems -- are one manifest.
//!
//! A tree is the workspace's one description of a tree of files,
//! [`atomos_tree_digest::Tree`] (ruling 10 of 2026-12-27): the store keeps
//! no second one. What the normal form keeps, and what it leaves out, is
//! said in that description's own fields, and held by [`normal`]:
//!
//! - **The top** is a directory of mode `0755`, root's, with no extended
//!   attribute: where a tree is laid is its user's to say, never the
//!   tree's.
//! - **The time** of every entry is the reading's [`Times`]: one moment
//!   for all, the recipe's `SOURCE_DATE_EPOCH`, for what was built, the
//!   top's too; each entry's own for a source, whose times automake's
//!   rules read (a `configure` older than its `configure.ac` runs autoconf
//!   again), the top's the epoch.
//! - **The mode** is kept, the permission bits with setuid, setgid and the
//!   sticky bit; **the owner** is nobody's to say: every entry is root's,
//!   `0:0`, whoever owned what was read, and a recipe that installs a file
//!   of another account says so in its declaration (atomos-recipe's
//!   outputs), never in the store.
//! - **Extended attributes** are not read at all. The one an artefact may
//!   carry, `security.capability` ([`CAPABILITY`]), is the recipe's to
//!   declare: [`read`] is handed the declared ones and sets each on its
//!   file's entry, and a declaration for a path that is no file is
//!   refused. No entry holds another.
//! - **Hard links** are kept as links: a file reached under several names
//!   carries one `node` under each, numbered from 0 in the order of the
//!   first names' paths, so that the numbers a filesystem gave never reach
//!   the tree; the first name holds the file.
//! - **Holes** are no part of a tree: where a filesystem keeps a hole is
//!   its own choice -- its block size, its compression, its preallocation
//!   -- and a manifest that said so would name one tree two ways. A file
//!   is its bytes, and laying it again leaves every block of zeros a hole
//!   ([`Contents::lay`](super::Contents::lay)): a sparse file is sparse
//!   again, on any filesystem.
//! - **Nothing else is a tree's**: a device, a FIFO or a socket in a
//!   directory to be kept is refused, naming it, and a file summarised by
//!   less than its bytes is no kept file.
//!
//! A file's content is named by its SHA-256 -- the name a download of it
//! would have -- and kept apart from the tree, once for every tree that
//! holds it ([`super::Contents`]), with its length, which the tree says.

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
use atomos_tree_digest::{Body, Entry, LINK_MODE, Time, Tree};

use super::Digest;
use crate::Streamed;

/// The permission bits a mode keeps: read, write and execute for the
/// owner, the group and others, with setuid, setgid and the sticky bit.
pub const MODE_BITS: u32 = 0o7777;

/// The mode of every kept tree's top.
pub const TOP_MODE: u32 = 0o755;

/// The one extended attribute a kept file may carry, as its recipe
/// declares it.
pub const CAPABILITY: &[u8] = b"security.capability";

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

/// The path of a tree's entry, as the system lays it below `root`: the
/// bytes [`normal`] holds to a [`RelativePath`].
fn below(root: &Path, path: &[u8]) -> PathBuf {
    root.join(std::ffi::OsStr::from_bytes(path))
}

atomos_error::error! {
    /// Something that is not what a tree or a manifest may hold, said.
    #[error("{0}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Malformed(pub &'static str);
}

/// Whether `time` is a moment: its nanoseconds below a second's worth --
/// `utimensat(2)` reads the two values just past them as "leave it" and
/// "now".
#[must_use]
pub const fn is_moment(time: Time) -> bool {
    time.nanoseconds < 1_000_000_000
}

/// `time` as `utimensat(2)` takes it.
fn timespec(time: Time) -> Timespec {
    Timespec {
        tv_sec: time.seconds,
        tv_nsec: i64::from(time.nanoseconds),
    }
}

/// Whose time the entries of a tree have.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Times {
    /// One moment for every entry and the top: what a recipe built, at its
    /// `SOURCE_DATE_EPOCH`.
    Epoch(Time),
    /// Each entry its own, as the directory had them, and the top the
    /// epoch: a source, whose archive's times its build reads.
    Own,
}

/// The top of every tree read with `times`: a directory of [`TOP_MODE`],
/// root's, at the tree's one moment, or at the epoch where each entry has
/// its own.
#[must_use]
pub fn top(times: Times) -> Entry {
    let time = match times {
        Times::Epoch(moment) => moment,
        Times::Own => Time::EPOCH,
    };
    Entry::new(Body::Directory, TOP_MODE).at(time)
}

/// A tree as [`read`] took stock of it: the tree, and where on the disk
/// each content it names was found -- for its keeper to read where the
/// store does not hold it yet.
#[derive(Debug, Clone)]
pub struct Inventory {
    /// The tree.
    pub tree: Tree,
    /// One file for each content the tree names, by its digest.
    pub files: BTreeMap<Digest, PathBuf>,
}

atomos_error::error! {
    /// Why a directory could not be kept, or a tree laid.
    #[derive(Debug)]
    pub enum Refused {
        /// The system refused to read or write something.
        #[error("{path}", path = path.display())]
        Io {
            /// Where.
            path: PathBuf,
            /// What the system said.
            #[source]
            source: std::io::Error,
        },
        /// An entry that is no part of a tree, a declaration that names none,
        /// or a file that changed while it was read.
        #[error("{path}: {why}", path = path.display())]
        Unkeepable {
            /// Where.
            path: PathBuf,
            /// What it is, and why it cannot be.
            why: String,
        },
        /// A directory read as a tree its reading makes malformed: a time or a
        /// capability out of its bounds.
        #[error("{path} is read as no tree", path = path.display())]
        Malformed {
            /// The tree's directory.
            path: PathBuf,
            /// What does not hold.
            #[source]
            source: Malformed,
        },
        /// A file whose content the store could not serve: a cache that cannot
        /// be read or marked, said as the store says it.
        #[error("{path}: the store could not serve its content", path = path.display())]
        Unserved {
            /// Where it was to be laid.
            path: PathBuf,
            /// What the store said.
            #[source]
            source: crate::Error,
        },
        /// A file whose content is not had whole: never laid.
        #[error("{path}: its content {content} is not kept whole", path = path.display())]
        Unlaid {
            /// Where it was to be laid.
            path: PathBuf,
            /// The content it names.
            content: Digest,
        },
    }
}

/// What [`read`] is to make of a directory.
#[derive(Debug, Clone)]
pub struct Reading<'a> {
    /// Whose time the entries have.
    pub times: Times,
    /// The `security.capability` of each file its recipe declares one for.
    pub capabilities: &'a BTreeMap<RelativePath, Vec<u8>>,
}

/// Whether `tree` is in the normal form, read from a manifest or made by a
/// caller: its top a directory of [`TOP_MODE`], root's, with no attribute,
/// at a moment; every entry below it at a path that is one
/// ([`RelativePath`]) whose directory is an entry before it, root's, at a
/// moment, its time the top's where the top's is not the epoch; a
/// directory or a file with no bit beyond [`MODE_BITS`], a link of
/// [`LINK_MODE`] to a target that is no longer than [`LONGEST_PATH`],
/// with no NUL; no attribute but a file's [`CAPABILITY`], no longer than
/// [`LONGEST_CAPABILITY`]; no other kind of entry; and every file of
/// several names numbered in the order of its first name's path from 0,
/// each name alike, and none of one name numbered.
///
/// # Errors
///
/// [`Malformed`], saying the first thing that does not hold.
pub fn normal(tree: &Tree) -> Result<(), Malformed> {
    let top = tree.top();
    if top.body != Body::Directory
        || top.mode != TOP_MODE
        || (top.uid, top.gid) != (0, 0)
        || !top.attributes.is_empty()
    {
        return Err(Malformed(
            "a top that is no directory of mode 0755, root's, without attributes",
        ));
    }
    if !is_moment(top.time) {
        return Err(Malformed(
            "a time with a second's worth of nanoseconds or more",
        ));
    }
    let below = tree.below();
    // Each file of several names: its first name, and how many it has.
    let mut nodes: BTreeMap<u64, (&Vec<u8>, usize)> = BTreeMap::new();
    for (path, entry) in below {
        let relative = RelativePath::new(path.clone())?;
        if let Some(parent) = relative.parent()
            && !matches!(
                below.get(parent.as_bytes()).map(|entry| &entry.body),
                Some(Body::Directory)
            )
        {
            return Err(Malformed(
                "an entry whose directory is no entry of the tree",
            ));
        }
        if (entry.uid, entry.gid) != (0, 0) {
            return Err(Malformed("an entry that is not root's"));
        }
        if !is_moment(entry.time) {
            return Err(Malformed(
                "a time with a second's worth of nanoseconds or more",
            ));
        }
        if top.time != Time::EPOCH && entry.time != top.time {
            return Err(Malformed(
                "an entry whose time is not the one the tree has for all",
            ));
        }
        kept(entry)?;
        if let Body::File {
            node: Some(node), ..
        } = entry.body
        {
            let numbered = nodes.len() as u64;
            match nodes.entry(node) {
                Slot::Vacant(free) => {
                    if node != numbered {
                        return Err(Malformed(
                            "a file of several names numbered out of the order of their paths",
                        ));
                    }
                    free.insert((path, 1));
                }
                Slot::Occupied(mut held) => {
                    let (first, names) = held.get_mut();
                    if below.get(*first) != Some(entry) {
                        return Err(Malformed(
                            "a further name of a file that is not alike under it",
                        ));
                    }
                    *names += 1;
                }
            }
        }
    }
    if nodes.values().any(|(_, names)| *names < 2) {
        return Err(Malformed("a file of one name numbered as of several"));
    }
    Ok(())
}

/// Whether `entry` is of a kind a kept tree holds, as [`normal`] says.
fn kept(entry: &Entry) -> Result<(), Malformed> {
    let capability = |entry: &Entry| {
        entry
            .attributes
            .iter()
            .all(|(name, value)| name == CAPABILITY && value.len() <= LONGEST_CAPABILITY)
    };
    match &entry.body {
        Body::Directory | Body::File { .. } if entry.mode & !MODE_BITS != 0 => {
            Err(Malformed("a mode with bits beyond the permission bits"))
        }
        Body::Directory if !entry.attributes.is_empty() => Err(Malformed(
            "an attribute on a directory, which no kept tree holds",
        )),
        Body::File { .. } if !capability(entry) => Err(Malformed(
            "an attribute but a capability, or a capability longer than an attribute can be",
        )),
        Body::Link { target }
            if entry.mode != LINK_MODE
                || !entry.attributes.is_empty()
                || target.is_empty()
                || target.len() > LONGEST_PATH
                || target.contains(&0) =>
        {
            Err(Malformed(
                "a link to nothing, longer than PATH_MAX, with a NUL in its target, or with a \
                 mode or an attribute of its own",
            ))
        }
        Body::Directory | Body::File { .. } | Body::Link { .. } => Ok(()),
        Body::Summarised { .. }
        | Body::Fifo
        | Body::Socket
        | Body::CharacterDevice { .. }
        | Body::BlockDevice { .. } => Err(Malformed(
            "a summarised file, a device, a FIFO or a socket, which no kept tree holds",
        )),
    }
}

/// Every content `tree`'s files hold, once each, with its length.
#[must_use]
pub fn contents(tree: &Tree) -> BTreeMap<Digest, u64> {
    std::iter::once(tree.top())
        .chain(tree.below().values())
        .filter_map(|entry| match entry.body {
            Body::File {
                content, length, ..
            } => Some((Digest(content), length)),
            _ => None,
        })
        .collect()
}

/// The directory at `root`, in its normal form as `reading` says, and
/// where each content it names lies: everything below it, never following
/// a link -- `root` itself included, which must be a directory, and whose
/// own entry is the normal form's top ([`top`]). Every entry is looked at
/// and opened by its one name in its directory, held open, without
/// following a link (`fstatat(2)` and `openat(2)` with `O_NOFOLLOW`), so
/// that nothing outside the tree is read into it, whatever is moved in it
/// meanwhile; a directory's and a file's mode and time are those of what
/// was opened, and a file is taken only where it is a regular file as long
/// as it was when opened. Each entry is made root's with no attribute but
/// a declared capability, so that what was read is in the normal form by
/// construction, and the tree is held to [`normal`] besides, so that what
/// is kept of it reads back.
///
/// # Errors
///
/// [`Refused`]: what the system said where something cannot be read; an
/// entry no tree holds -- a device, a FIFO, a socket -- a file that changed
/// while it was read, a declared capability for a path that is no file of
/// it, or a tree its reading makes malformed: a time or a capability out of
/// its bounds.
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
    walk.numbered();
    // The first name of each file of several, in the order of the paths.
    let mut firsts: BTreeMap<u64, RelativePath> = BTreeMap::new();
    for (path, entry) in &walk.entries {
        if let Body::File {
            node: Some(node), ..
        } = entry.body
        {
            firsts.entry(node).or_insert_with(|| path.clone());
        }
    }
    for path in reading.capabilities.keys() {
        let first = match walk.entries.get(path).map(|entry| &entry.body) {
            Some(Body::File { node: None, .. }) => true,
            Some(Body::File {
                node: Some(node), ..
            }) => firsts.get(node) == Some(path),
            _ => false,
        };
        if !first {
            return Err(Refused::Unkeepable {
                path: path.below(root),
                why: "has a capability declared, and is no file of the tree, or a further name \
                      of one"
                    .to_owned(),
            });
        }
    }
    // A file's capability is the file's, under every name of it.
    for entry in walk.entries.values_mut() {
        if let Body::File {
            node: Some(node), ..
        } = entry.body
            && let Some(capability) = reading.capabilities.get(&firsts[&node])
        {
            entry
                .attributes
                .insert(CAPABILITY.to_vec(), capability.clone());
        }
    }
    let mut tree = Tree::new(top(reading.times));
    for (path, entry) in walk.entries {
        tree.insert(path.0, entry);
    }
    normal(&tree).map_err(|source| Refused::Malformed {
        path: root.to_path_buf(),
        source,
    })?;
    Ok(Inventory {
        tree,
        files: walk.files,
    })
}

/// `tree` laid into `root`, which must not be there yet, each file's
/// content asked of `content` by its digest and length as a reader of it
/// ([`crate::Store::streamed`]) -- written as it comes, so that a file of
/// gigabytes is never held whole, and held to both: what is not is a
/// broken entry, taken away. Every entry is made where nothing is, never
/// through a link; a further name of a file is a hard link to its first;
/// every block of zeros of a file is left a hole; modes and times are set
/// once everything is in place, a directory's after what it holds, so that
/// a directory without write permission is filled first, and the top's
/// time last -- its mode is its user's, as made. A laying that fails takes
/// away what it laid.
///
/// Laid as the account that lays it, and without powers: a tree laid is a
/// build's input -- a source, the headers it builds against -- and a
/// capability, a setuid or a setgid bit in a build's input would be a power
/// in its sandbox. Neither is laid; the image's files take theirs from the
/// manifest, as data.
///
/// # Errors
///
/// [`Refused`]: what the system said, what the store could not serve, or a
/// content `content` does not have whole.
pub(crate) fn lay<'s>(
    tree: &Tree,
    root: &Path,
    content: impl Fn(&Digest, u64) -> Result<Option<Streamed<'s>>, crate::Error>,
) -> Result<(), Refused> {
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(root)
        .map_err(io(root))?;
    let laid = laid(tree, root, content);
    if laid.is_err() {
        opened_to_be_removed(tree, root);
        let _ = std::fs::remove_dir_all(root);
    }
    laid
}

/// Every directory of `tree` laid into `root` opened to its owner again,
/// where the second pass of a laying that failed closed it, so that all of
/// it can be taken away.
#[expect(
    clippy::disallowed_methods,
    reason = "made here: a directory this laying made, opened to its owner again to be removed"
)]
fn opened_to_be_removed(tree: &Tree, root: &Path) {
    for (path, entry) in tree.below() {
        if entry.body == Body::Directory {
            let _ =
                std::fs::set_permissions(below(root, path), std::fs::Permissions::from_mode(0o700));
        }
    }
}

/// The entry at `at` given `mode`, without the bits of [`POWERS`]: the
/// mode a laid tree's directory or file takes from its manifest.
#[expect(
    clippy::disallowed_methods,
    reason = "made here: an entry this laying just made gets the mode its manifest gives it"
)]
fn given_mode(at: &Path, mode: u32) -> Result<(), Refused> {
    std::fs::set_permissions(at, std::fs::Permissions::from_mode(mode & !POWERS)).map_err(io(at))
}

/// [`lay`]'s work, into `root`, made already.
#[expect(
    clippy::disallowed_methods,
    reason = "a laid tree's files of several names linked as data, as its manifest records them (§5d rule 52)"
)]
fn laid<'s>(
    tree: &Tree,
    root: &Path,
    content: impl Fn(&Digest, u64) -> Result<Option<Streamed<'s>>, crate::Error>,
) -> Result<(), Refused> {
    // The first name of each file of several, where it was laid.
    let mut holders: BTreeMap<u64, PathBuf> = BTreeMap::new();
    for (path, entry) in tree.below() {
        let at = below(root, path);
        match &entry.body {
            Body::Directory => std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&at)
                .map_err(io(&at))?,
            Body::File {
                node: Some(node), ..
            } if holders.contains_key(node) => {
                std::fs::hard_link(&holders[node], &at).map_err(io(&at))?;
            }
            Body::File {
                content: digest,
                length,
                node,
            } => {
                let digest = Digest(*digest);
                let unlaid = || Refused::Unlaid {
                    path: at.clone(),
                    content: digest,
                };
                let mut streamed = content(&digest, *length)
                    .map_err(unserved(&at))?
                    .ok_or_else(unlaid)?;
                if written(&at, &mut streamed, *length)? != Some(digest) {
                    streamed.broken();
                    return Err(unlaid());
                }
                streamed.intact().map_err(unserved(&at))?;
                if let Some(node) = node {
                    holders.insert(*node, at.clone());
                }
            }
            Body::Link { target } => {
                std::os::unix::fs::symlink(std::ffi::OsStr::from_bytes(target), &at)
                    .map_err(io(&at))?;
            }
            // No kept tree holds any other kind ([`normal`]).
            _ => {
                return Err(Refused::Malformed {
                    path: at,
                    source: Malformed(
                        "a summarised file, a device, a FIFO or a socket, which no kept tree holds",
                    ),
                });
            }
        }
    }
    // Modes and times last, the deepest first: a directory's time is its
    // own once nothing more is made in it.
    for (path, entry) in tree.below().iter().rev() {
        let at = below(root, path);
        if matches!(entry.body, Body::Directory | Body::File { .. }) {
            given_mode(&at, entry.mode)?;
        }
        timed(&at, entry.time).map_err(io(&at))?;
    }
    timed(root, tree.top().time).map_err(io(root))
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

/// The entry at `at` given `time` as its time, never following a link.
fn timed(at: &Path, time: Time) -> Result<(), std::io::Error> {
    let time = timespec(time);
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
    /// Every name of a file with more than one: its device and inode.
    linked: BTreeMap<RelativePath, (u64, u64)>,
}

impl Walk<'_> {
    /// Each file with several names in the tree numbered alike under each,
    /// from 0 in the order of its first name's path -- the paths' byte
    /// order, not the walk's, which goes into `a` before it reaches `a-b`
    /// -- and a file whose other names are outside the tree left with
    /// none.
    fn numbered(&mut self) {
        let mut names: BTreeMap<(u64, u64), Vec<&RelativePath>> = BTreeMap::new();
        for (path, identity) in &self.linked {
            names.entry(*identity).or_default().push(path);
        }
        let mut firsts: Vec<Vec<&RelativePath>> = names
            .into_values()
            .filter(|paths| paths.len() > 1)
            .collect();
        firsts.sort();
        let numbers: BTreeMap<RelativePath, u64> = (0_u64..)
            .zip(firsts)
            .flat_map(|(number, paths)| paths.into_iter().map(move |path| (path.clone(), number)))
            .collect();
        for (path, entry) in &mut self.entries {
            if let (Some(number), Body::File { node, .. }) = (numbers.get(path), &mut entry.body) {
                *node = Some(*number);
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
    /// and everything below it where it is a directory: root's, whoever
    /// owns it, and with no attribute but a declared capability, whatever
    /// it carries.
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
                    Entry::link(target.into_os_string().into_vec()).at(time),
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
                    Entry::new(Body::Directory, status.st_mode & MODE_BITS).at(time),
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
                let entry = self.file(&file, &status, path, &at)?;
                self.entries.insert(path.clone(), entry);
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
    fn time(&self, status: &Stat) -> Time {
        match self.reading.times {
            Times::Epoch(moment) => moment,
            Times::Own => Time {
                seconds: status.st_mtime,
                nanoseconds: u32::try_from(status.st_mtime_nsec).unwrap_or(0),
            },
        }
    }

    /// The file `file`, open at `path` -- `at` -- as `status` says it is:
    /// read once for all its names, which are numbered alike once the walk
    /// is done ([`Walk::numbered`]).
    fn file(
        &mut self,
        file: &std::fs::File,
        status: &Stat,
        path: &RelativePath,
        at: &Path,
    ) -> Result<Entry, Refused> {
        let identity = (status.st_dev, status.st_ino);
        if status.st_nlink > 1 {
            self.linked.insert(path.clone(), identity);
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
        let entry = Entry::new(
            Body::File {
                content: content.0,
                length,
                node: None,
            },
            status.st_mode & MODE_BITS,
        )
        .at(self.time(status));
        Ok(match self.reading.capabilities.get(path) {
            Some(capability) => entry.attribute(CAPABILITY, capability.clone()),
            None => entry,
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
