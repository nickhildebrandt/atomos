// SPDX-License-Identifier: Apache-2.0

//! The content digest of a tree of files (roadmap M15.77): one name for
//! one tree, wherever and however it was read.
//!
//! A [`Tree`] is what a reader found under a top: the top itself -- a
//! directory, or a single file or link -- and every entry below it by its
//! path relative to the top. Each [`Entry`] is what can change what a
//! program reading the tree sees: its kind and what it holds ([`Body`]),
//! its permission bits, its owner, its modification time and its extended
//! attributes. [`Tree::digest`] names all of it at once.
//!
//! **One canonical form.** The digest is the one framed SHA-256
//! (`atomos_cryptography::digest::Framed`, decision 0007, C-DIGEST-1) of
//! the top and then every entry in the byte order of its path, each part a
//! field: two trees that differ in any part never feed the same fields,
//! and the order a directory happened to be listed in never reaches the
//! name -- a reader on another filesystem, another machine, another day,
//! reads the same name for the same tree.
//!
//! **A file is named by its content's digest**, never by its bytes: the
//! digest of a tree of a million files is the digest of a list, and a file
//! read for its digest once is not read again for the tree's.
//! [`Body::bytes`] names bytes by their SHA-256, as a download of them
//! would be named, and by their length: the one description of a tree holds
//! all its users need of a file without its bytes -- a cache lays a file it
//! keeps apart by asking its store for so many bytes of that digest -- and
//! what the description holds, its digest names. A caller that compares a
//! file by something less than its bytes -- a shared library by its
//! interface to a linker -- names it a [`Body::Summarised`] file, whose
//! word for the summary is a field of its own, so that no file of any bytes
//! is named as it is.
//!
//! **A hard link is a fact of the tree.** A file reached under several
//! names carries the same `node` under each ([`Body::File`]); the digest says
//! the first name in path order holds the file and every other is a link
//! to it, with the content each name reads, so that the numbers a
//! filesystem gave its nodes never reach the name, while a program that
//! counts a file's links still sees the tree it was keyed by -- and a
//! node number two files were wrongly given costs a miss, never a wrong
//! hit.
//!
//! **What a normal form leaves out is the reader's to fix**, and so is
//! the one spelling of a path -- names apart by single slashes, none of
//! them empty, `.` or `..`, as a directory's listing gives them. The
//! digest refuses nothing: a tree spelled otherwise is another name, a
//! miss and never a wrong hit, since every part is framed. A project's
//! files, which Git keeps without owner or time, are read as root's at
//! time zero, with the mode Git's one bit gives (CONTRIBUTING §13, "The
//! builder's umask reaches nothing"); an image's tree with every owner
//! and time it has. The digest names the tree its reader read, whole.
//!
//! ```
//! use atomos_tree_digest::{Body, Entry, Time, Tree};
//!
//! // A directory of two files, read by two readers in two orders.
//! let read = |names: &[&str]| {
//!     let mut tree = Tree::new(Entry::new(Body::Directory, 0o755));
//!     for name in names {
//!         tree.insert(*name, Entry::new(Body::bytes(name.as_bytes()), 0o644));
//!     }
//!     tree.digest()
//! };
//! assert_eq!(read(&["motd", "issue"]), read(&["issue", "motd"]));
//!
//! // The same files, one of them at another time: another tree.
//! let mut later = Tree::new(Entry::new(Body::Directory, 0o755));
//! later.insert("issue", Entry::new(Body::bytes(b"issue"), 0o644).at(Time::at(1)));
//! later.insert("motd", Entry::new(Body::bytes(b"motd"), 0o644));
//! assert_ne!(later.digest(), read(&["motd", "issue"]));
//! ```

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::collections::btree_map::Entry as Slot;

use atomos_cryptography::digest::{Framed, SHA256, content};

/// A moment, as a file's modification time is kept: seconds since the
/// Unix epoch and the nanoseconds within the second.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Time {
    /// Whole seconds since 1970-01-01T00:00:00Z.
    pub seconds: i64,
    /// Nanoseconds past them, below one second.
    pub nanoseconds: u32,
}

impl Time {
    /// The Unix epoch: the time of every entry of a normal form that keeps
    /// none, as Git keeps none of a project's files.
    pub const EPOCH: Self = Self {
        seconds: 0,
        nanoseconds: 0,
    };

    /// The moment `seconds` after the epoch, on the second.
    #[must_use]
    pub const fn at(seconds: i64) -> Self {
        Self {
            seconds,
            nanoseconds: 0,
        }
    }
}

/// What an entry is, and what it holds.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Body {
    /// A regular file.
    File {
        /// The SHA-256 of its bytes ([`Body::bytes`]).
        content: [u8; SHA256],
        /// How many bytes it holds.
        length: u64,
        /// Where the file has further names in the tree, a number the
        /// reader gives the file, the same under each of its names and
        /// under no other file's -- its inode, where the tree is on one
        /// filesystem, and the reader's own number for the pair of device
        /// and inode where it spans several; none where it has one name.
        node: Option<u64>,
    },
    /// A regular file named by a digest of less than its bytes: what a
    /// caller compares it by -- a shared library by its interface to a
    /// linker -- under the caller's word for that summary.
    Summarised {
        /// The caller's word for what the digest is of:
        /// `library interface`.
        of: &'static str,
        /// The digest.
        digest: [u8; SHA256],
    },
    /// A directory.
    Directory,
    /// A symbolic link.
    Link {
        /// Its target, as written into the link.
        target: Vec<u8>,
    },
    /// A named pipe.
    Fifo,
    /// A socket's name.
    Socket,
    /// A character device, by its device number.
    CharacterDevice {
        /// Its device number, as `st_rdev` gives it.
        device: u64,
    },
    /// A block device, by its device number.
    BlockDevice {
        /// Its device number, as `st_rdev` gives it.
        device: u64,
    },
}

impl Body {
    /// A file of one name holding `bytes`, named by their SHA-256 and
    /// their length.
    #[must_use]
    pub fn bytes(bytes: &[u8]) -> Self {
        Self::File {
            content: content(bytes),
            length: bytes.len() as u64,
            node: None,
        }
    }
}

/// One entry of a tree: what it is, and every part of it a program
/// reading the tree can see.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Entry {
    /// What it is, and what it holds.
    pub body: Body,
    /// Its mode's permission bits -- read, write and execute for its
    /// owner, its group and others, with setuid, setgid and the sticky bit
    /// -- and none of its kind's, which is its body's.
    pub mode: u32,
    /// Its owner's user identifier.
    pub uid: u32,
    /// Its group's identifier.
    pub gid: u32,
    /// When it was last modified.
    pub time: Time,
    /// Its extended attributes, by name.
    pub attributes: BTreeMap<Vec<u8>, Vec<u8>>,
}

impl Entry {
    /// `body` with the permission bits `mode`, root's, at [`Time::EPOCH`],
    /// with no extended attribute: what a normal form that keeps no owner
    /// and no time reads every entry as.
    #[must_use]
    pub fn new(body: Body, mode: u32) -> Self {
        Self {
            body,
            mode,
            uid: 0,
            gid: 0,
            time: Time::EPOCH,
            attributes: BTreeMap::new(),
        }
    }

    /// A symbolic link to `target`, with the permission bits Linux gives
    /// every link and nothing chooses, [`LINK_MODE`].
    #[must_use]
    pub fn link(target: impl Into<Vec<u8>>) -> Self {
        Self::new(
            Body::Link {
                target: target.into(),
            },
            LINK_MODE,
        )
    }

    /// The same entry, owned by `uid` and `gid`.
    #[must_use]
    pub fn owned(self, uid: u32, gid: u32) -> Self {
        Self { uid, gid, ..self }
    }

    /// The same entry, modified at `time`.
    #[must_use]
    pub fn at(self, time: Time) -> Self {
        Self { time, ..self }
    }

    /// The same entry, with the extended attribute `name` holding `value`.
    #[must_use]
    pub fn attribute(mut self, name: impl Into<Vec<u8>>, value: impl Into<Vec<u8>>) -> Self {
        self.attributes.insert(name.into(), value.into());
        self
    }
}

/// A symbolic link's permission bits on Linux, which nothing chooses:
/// `0777`.
pub const LINK_MODE: u32 = 0o777;

/// A tree as its reader read it: its top, and every entry below it by its
/// path.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Tree {
    /// What is at the top.
    top: Entry,
    /// Every entry below the top, by its path.
    below: BTreeMap<Vec<u8>, Entry>,
}

impl Tree {
    /// A tree of `top` alone: a directory with nothing in it yet, or a
    /// file or a link that is the whole tree.
    #[must_use]
    pub fn new(top: Entry) -> Self {
        Self {
            top,
            below: BTreeMap::new(),
        }
    }

    /// What is at the top.
    #[must_use]
    pub fn top(&self) -> &Entry {
        &self.top
    }

    /// Every entry below the top, by its path, in its path's byte order:
    /// a directory before everything in it.
    #[must_use]
    pub fn below(&self) -> &BTreeMap<Vec<u8>, Entry> {
        &self.below
    }

    /// `entry` at `path` below the top, in place of what was there: a
    /// path in the one spelling a reader gives it, its names apart by
    /// single slashes, none of them empty, `.` or `..`.
    pub fn insert(&mut self, path: impl Into<Vec<u8>>, entry: Entry) {
        self.below.insert(path.into(), entry);
    }

    /// The digest that names the tree: the framed SHA-256, of the domain
    /// `atomos tree`, of the top and then of every entry in its path's
    /// byte order: its path, its kind's word and what it holds -- a file
    /// its content's digest and its length -- its
    /// permission bits, its owner and group, its time, and its extended
    /// attributes, counted, each by name and value.
    #[must_use]
    pub fn digest(&self) -> [u8; SHA256] {
        let mut digest = Framed::new("atomos tree");
        // The first name each node is reached under, in the order the
        // entries are folded in: the name that holds the file.
        let mut holders: BTreeMap<u64, &[u8]> = BTreeMap::new();
        let entries = std::iter::once((&[][..], &self.top)).chain(
            self.below
                .iter()
                .map(|(path, entry)| (path.as_slice(), entry)),
        );
        for (path, entry) in entries {
            let holder = match entry.body {
                Body::File {
                    node: Some(node), ..
                } => match holders.entry(node) {
                    Slot::Occupied(first) => Some(*first.get()),
                    Slot::Vacant(free) => {
                        free.insert(path);
                        None
                    }
                },
                _ => None,
            };
            fold(&mut digest, path, entry, holder);
        }
        digest.finish()
    }
}

/// `entry` at `path` -- the empty path for the top, which no path below
/// it can be -- folded into `digest`: the path, the kind's word and what
/// it holds, the permission bits, the owner, the time, and the count of
/// extended attributes and each by name and value. A file whose node was
/// reached first under `holder` is a hard link to that name, folded as one
/// with the content it reads.
fn fold(digest: &mut Framed, path: &[u8], entry: &Entry, holder: Option<&[u8]>) {
    digest.field(path);
    match (&entry.body, holder) {
        (
            Body::File {
                content, length, ..
            },
            Some(first),
        ) => {
            digest
                .field(b"hardlink")
                .field(first)
                .field(content)
                .field(&length.to_le_bytes());
        }
        (
            Body::File {
                content, length, ..
            },
            None,
        ) => {
            digest
                .field(b"file")
                .field(content)
                .field(&length.to_le_bytes());
        }
        (
            Body::Summarised {
                of,
                digest: summary,
            },
            _,
        ) => {
            digest
                .field(b"summarised file")
                .field(of.as_bytes())
                .field(summary);
        }
        (Body::Directory, _) => {
            digest.field(b"directory");
        }
        (Body::Link { target }, _) => {
            digest.field(b"link").field(target);
        }
        (Body::Fifo, _) => {
            digest.field(b"fifo");
        }
        (Body::Socket, _) => {
            digest.field(b"socket");
        }
        (Body::CharacterDevice { device }, _) => {
            digest
                .field(b"character device")
                .field(&device.to_le_bytes());
        }
        (Body::BlockDevice { device }, _) => {
            digest.field(b"block device").field(&device.to_le_bytes());
        }
    }
    digest
        .field(&entry.mode.to_le_bytes())
        .field(&entry.uid.to_le_bytes())
        .field(&entry.gid.to_le_bytes())
        .field(&entry.time.seconds.to_le_bytes())
        .field(&entry.time.nanoseconds.to_le_bytes())
        .field(&(entry.attributes.len() as u64).to_le_bytes());
    for (name, value) in &entry.attributes {
        digest.field(name).field(value);
    }
}
