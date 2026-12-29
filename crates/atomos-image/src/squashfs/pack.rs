// SPDX-License-Identifier: Apache-2.0

//! A pack: one component of a release as the system's image holds it
//! ([decision 0306]).
//!
//! The release publishes each component it builds -- atomos's own
//! programs, a kernel, a library -- as a pack, and a person's build composes
//! an image from packs by laying their runs side by side and writing the
//! tables (roadmap M15.103): it compresses nothing of atomos's. So a pack
//! holds a file's contents as the blocks an image composed of packs lays
//! down as they are: each 64 KiB block ([`BLOCK_SIZE`]) compressed alone,
//! at the release's [`LEVEL`], by the one `squeeze` the
//! image's writer compresses its own blocks by, kept as it was where
//! compressing does not shrink it, the file's tail a short block of its
//! own -- **no fragment shared between files**, so that a file's blocks
//! belong to it alone and a changed file is a changed run and nothing
//! beside it. (The image [`super::write()`] writes today still shares
//! tails in fragments; composing from packs is M15.103's.) A compressed
//! block is one zstd frame that names its length and holds no window
//! larger than itself, as libzstd writes a block it is given whole -- the
//! form the kernel's squashfs reads, whose window is the block's.
//!
//! ## The form
//!
//! A pack is its **table of contents** followed by its **runs**, one run
//! per distinct content, in the order their first file takes in the table.
//! Every number is little-endian; every length a count of bytes.
//!
//! ```text
//! magic             8   "atompack"
//! block size        4   65536, the image's
//! compressor        2   squashfs's number of it: 6, zstd
//! description       2+n the compressor as it says itself:
//!                       "zstd <libzstd's version> at level <level>"
//! runs              4   how many
//!   content        32   SHA-256 of the run's uncompressed bytes: its name
//!   stored         32   SHA-256 of the run's bytes as they lie: what
//!                       verifies them, and the key the cache keeps them by
//!   length          8   its uncompressed length
//!   blocks       4 each one squashfs size word per block, ceil(length /
//!                       65536) of them: the block's length as it lies,
//!                       with bit 24 set where it is kept uncompressed
//! entries           4   how many, in the order of their paths
//!   path          2+n   as the image stores it: relative, normal, beneath
//!                       no file or link of the pack
//!   mode            2   the permission bits, at most 0o7777
//!   uid, gid      4+4
//!   mtime           4
//!   attributes      2   how many, in the order of their names
//!     name        2+n
//!     value       4+n
//!   kind            1   1 a directory, 2 a file, 3 a link, 4 a hard link
//!   a file:         4   the index of its run
//!   a link:       2+n   its target, at most 4095 bytes
//!   a hard link:  2+n   the path of the file it is another name for,
//!                       whose mode, owners, time and attributes its own
//!                       are: an image keeps them once, in the file's inode
//! ```
//!
//! The runs follow the table, each where the sum of the stored lengths
//! before it puts it ([`Run::range`]). Everything has one form: a reader
//! refuses a table that is not written as [`write()`] writes it -- a run
//! named twice or never used, out of the order of first use, a block word
//! that the writer would not have written, a run kept whole as it was
//! whose two digests differ, a hard link whose fields are not its file's
//! -- so that one component has one table and one digest.
//!
//! ## Two digests a run, one key
//!
//! A run is **named** by the SHA-256 of what it holds uncompressed, so that a
//! later pack -- of another component, or the same at its next version --
//! is known to hold a content a machine or a cache already has, whatever
//! compressed it; and **verified and kept** by the SHA-256 of its stored
//! bytes, the one key of it in the cache (coretech-r4 B-34): the table maps
//! the one to the other, and no second key of a run exists. A run is
//! **fetched as a range of its pack** ([`Run::range`]). A pack's own digest
//! is the SHA-256 of its table of contents ([`Pack::digest`]), not of the
//! file's bytes: the table names every run's stored digest, so it verifies
//! the whole file, and it is the name of the pack in the release index and
//! under `packs/` on a server (the coordinator's ruling of 2026-12-29,
//! decision 0306's amendment). A relay or a cache holds a pack by
//! [`unpack`]: the table held to the digest it is named by, every run to
//! its stored digest, before it keeps the file.
//!
//! [decision 0306]: ../../../../docs/decisions/0306-image-native-packs.md

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Range;

use atomos_cryptography::digest;

use super::tables::{Attribute, UNCOMPRESSED, Xattrs};
use super::write::{self, BLOCK_SIZE, Content, Node, Tree, block_word, normalise, squeeze};
use super::{Compressor as _, Zstd};

/// The release's level of zstd for a pack's runs: they are compressed once,
/// by the release, and read for the life of every machine, and zstd
/// decompresses a block about as fast whatever level made it. On the
/// desktop's tree (the laptop's of 2026-12-13, 2.3 GB in 32,295
/// contents) as runs of 64 KiB blocks without fragments, 19 makes 825.2 MB
/// against 15's 835.4 MB, 1.2 % less and as small as the image with shared
/// fragments at 15 (825.6 MB), for 70 s of the release's 64 cores against
/// 24 (measurement 0219).
pub const LEVEL: i32 = 19;

/// What a pack begins with.
pub const MAGIC: [u8; 8] = *b"atompack";

/// squashfs's number of zstd, the one compressor a pack's runs are in.
const ZSTD: u16 = 6;

/// The permission bits: what a mode is, and nothing more.
const PERMISSIONS: u16 = 0o7777;

/// The fewest bytes a run's entry in the table takes: its two digests and
/// its length.
const RUN_BYTES: usize = 32 + 32 + 8;

/// The fewest bytes an entry takes: a path of a byte, the mode, the
/// owners, the time, no attribute and its kind.
const ENTRY_BYTES: usize = 2 + 1 + 2 + 4 + 4 + 4 + 2 + 1;

/// The fewest bytes an attribute takes: a name of a byte and an empty value.
const ATTRIBUTE_BYTES: usize = 2 + 1 + 4;

/// The kinds of entry, as the table writes them.
const DIRECTORY: u8 = 1;
/// A regular file.
const FILE: u8 = 2;
/// A symbolic link.
const LINKED: u8 = 3;
/// Another name of a file.
const HARD_LINK: u8 = 4;

/// Why a tree is not written as a pack.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// What the image's writer refuses of it too: a path beneath a file or
    /// a link, a hard link to no file, an attribute the format has no
    /// number for, a block the compressor refused.
    #[error(transparent)]
    Squashfs(#[from] write::Error),
    /// A mode with bits beyond the permissions, which an inode's type takes.
    #[error("squashfs pack: {path:?} has the mode {mode:#o}, beyond the permissions' 0o7777")]
    Mode {
        /// The node's path.
        path: String,
        /// Its mode.
        mode: u16,
    },
    /// A field longer than the table's length before it holds.
    #[error("squashfs pack: {path:?}: {what} of {length} bytes, past the table's field")]
    Long {
        /// The node's path.
        path: String,
        /// Which field.
        what: &'static str,
        /// Its length.
        length: usize,
    },
    /// More of something than the table's count before it holds.
    #[error("squashfs pack: {path:?}: {count} {what}, more than the table's count holds")]
    Many {
        /// The node's path, or empty for the whole pack.
        path: String,
        /// Of what.
        what: &'static str,
        /// How many.
        count: usize,
    },
}

/// A pack written: its table of contents, then its runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pack {
    bytes: Vec<u8>,
    contents: usize,
}

impl Pack {
    /// The whole pack, as `packs/<digest>` holds it.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Its table of contents: the bytes its digest is of.
    #[must_use]
    pub fn contents(&self) -> &[u8] {
        &self.bytes[..self.contents]
    }

    /// The SHA-256 of its table of contents: its name in the release index
    /// and under `packs/`.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        digest::content(self.contents())
    }
}

/// A run being made: its content's digest and the file that is its first.
struct Planned<'a> {
    content: [u8; 32],
    data: &'a [u8],
}

/// A run made: its blocks as they lie, their words, and its digests.
struct Made {
    content: [u8; 32],
    length: u64,
    words: Vec<u32>,
    body: Vec<u8>,
}

/// `tree` as a pack whose runs `compressor` compresses -- the release's
/// [`Zstd`] at [`LEVEL`].
///
/// The same tree gives the same bytes whatever order it was built in and
/// on whichever machine, given the same libzstd and level, which the
/// header names: the table follows the paths' order, the runs their first
/// file's, and the blocks are compressed on every core but laid in order.
/// A hard link is written with its file's mode, owners, time and
/// attributes, which an image keeps once, whatever its own node said.
///
/// # Errors
///
/// [`Error`], naming the path: a path beneath a file or a link, a hard link
/// to no file of the tree, an attribute an image cannot carry, a mode
/// beyond the permissions, a field past the table's, or what the
/// compressor refused.
pub fn write(tree: &Tree<'_>, compressor: &Zstd) -> Result<Pack, Error> {
    written(tree, compressor, write::cores())
}

/// [`write()`] with its blocks compressed on `threads` threads.
fn written(tree: &Tree<'_>, compressor: &Zstd, threads: usize) -> Result<Pack, Error> {
    let nodes: BTreeMap<&str, &Node<'_>> = tree.nodes().collect();
    let mut planned: Vec<Planned<'_>> = Vec::new();
    let mut runs: HashMap<[u8; 32], u32> = HashMap::new();
    let mut entries = Vec::new();
    for (path, node) in &nodes {
        write::beneath(path, |above| {
            nodes
                .get(above)
                .is_some_and(|node| !matches!(node.content, Content::Directory))
        })?;
        let mut entry = Vec::new();
        short(&mut entry, path, "the path", path.as_bytes())?;
        // A hard link is another name of its file's inode: its fields are
        // the file's.
        let (fields, link) = match &node.content {
            Content::HardLink(target) => {
                let (target, file) = linked(&nodes, path, target)?;
                let mut link = vec![HARD_LINK];
                short(&mut link, path, "the hard link's path", target.as_bytes())?;
                (file, link)
            }
            _ => (*node, Vec::new()),
        };
        if fields.mode & !PERMISSIONS != 0 {
            return Err(Error::Mode {
                path: (*path).to_owned(),
                mode: fields.mode,
            });
        }
        entry.extend_from_slice(&fields.mode.to_le_bytes());
        entry.extend_from_slice(&fields.uid.to_le_bytes());
        entry.extend_from_slice(&fields.gid.to_le_bytes());
        entry.extend_from_slice(&fields.mtime.to_le_bytes());
        attributes(&mut entry, path, &fields.xattrs)?;
        match &node.content {
            Content::Directory => entry.push(DIRECTORY),
            Content::File(data) => {
                let content = digest::content(data);
                let next = counted::<u32>(planned.len(), path, "runs")?;
                let run = *runs.entry(content).or_insert_with(|| {
                    planned.push(Planned { content, data });
                    next
                });
                entry.push(FILE);
                entry.extend_from_slice(&run.to_le_bytes());
            }
            Content::Symlink(target) => {
                entry.push(LINKED);
                short(&mut entry, path, "the link's target", target)?;
            }
            Content::HardLink(_) => entry.extend_from_slice(&link),
        }
        entries.push(entry);
    }

    let made = made(&planned, compressor, threads)?;
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&MAGIC);
    bytes.extend_from_slice(&BLOCK_SIZE.to_le_bytes());
    bytes.extend_from_slice(&compressor.id().to_le_bytes());
    let description = compressor.to_string();
    short(
        &mut bytes,
        "",
        "the compressor's description",
        description.as_bytes(),
    )?;
    bytes.extend_from_slice(&counted::<u32>(made.len(), "", "runs")?.to_le_bytes());
    for run in &made {
        bytes.extend_from_slice(&run.content);
        bytes.extend_from_slice(&digest::content(&run.body));
        bytes.extend_from_slice(&run.length.to_le_bytes());
        for word in &run.words {
            bytes.extend_from_slice(&word.to_le_bytes());
        }
    }
    bytes.extend_from_slice(&counted::<u32>(entries.len(), "", "entries")?.to_le_bytes());
    for entry in entries {
        bytes.extend_from_slice(&entry);
    }
    let contents = bytes.len();
    for run in made {
        bytes.extend_from_slice(&run.body);
    }
    Ok(Pack { bytes, contents })
}

/// `length` as the table's field `T`: refused, naming the path and the
/// field, where `T` cannot hold it -- never written clamped.
fn held<T: TryFrom<usize>>(length: usize, path: &str, what: &'static str) -> Result<T, Error> {
    T::try_from(length).map_err(|_| Error::Long {
        path: path.to_owned(),
        what,
        length,
    })
}

/// `count` as the table's count `T`: refused, naming the path and what is
/// counted, where `T` cannot hold it -- never written clamped.
fn counted<T: TryFrom<usize>>(count: usize, path: &str, what: &'static str) -> Result<T, Error> {
    T::try_from(count).map_err(|_| Error::Many {
        path: path.to_owned(),
        what,
        count,
    })
}

/// `bytes` after their length in two bytes, onto `out`.
fn short(out: &mut Vec<u8>, path: &str, what: &'static str, bytes: &[u8]) -> Result<(), Error> {
    out.extend_from_slice(&held::<u16>(bytes.len(), path, what)?.to_le_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// `bytes` after their length in four bytes, onto `out`.
fn long(out: &mut Vec<u8>, path: &str, what: &'static str, bytes: &[u8]) -> Result<(), Error> {
    out.extend_from_slice(&held::<u32>(bytes.len(), path, what)?.to_le_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// A node's attributes in their one form -- sorted, each once, as an image
/// keeps them -- onto `out`; refused where an image could not carry them.
fn attributes(out: &mut Vec<u8>, path: &str, given: &[Attribute]) -> Result<(), Error> {
    Xattrs::default()
        .index_of(given)
        .map_err(|why| write::Error::Attributes {
            path: path.to_owned(),
            why,
        })?;
    let set: BTreeSet<&Attribute> = given.iter().collect();
    out.extend_from_slice(&counted::<u16>(set.len(), path, "attributes")?.to_le_bytes());
    for attribute in set {
        short(out, path, "an attribute's name", &attribute.name)?;
        long(out, path, "an attribute's value", &attribute.value)?;
    }
    Ok(())
}

/// The path a hard link at `path` names, and its node, where it is a file
/// of the tree.
fn linked<'t, 'n, 'd>(
    nodes: &BTreeMap<&'t str, &'n Node<'d>>,
    path: &str,
    target: &str,
) -> Result<(&'t str, &'n Node<'d>), Error> {
    let refuse = |why| {
        Error::Squashfs(write::Error::Link {
            link: path.to_owned(),
            target: target.to_owned(),
            why,
        })
    };
    let normal = normalise(target).map_err(|_| refuse("is not a usable path"))?;
    match nodes.get_key_value(normal.as_str()) {
        Some((found, node)) if matches!(node.content, Content::File(_)) => Ok((*found, *node)),
        Some(_) => Err(refuse("is not a regular file")),
        None => Err(refuse("is not in the pack")),
    }
}

/// Every run made, its file's blocks compressed alone, the tail a block of
/// its own: every block of every run shared out on `threads` threads, each
/// by [`squeeze`], and laid back in order -- so that one large file is
/// compressed on every core, and the bytes are the same whatever the
/// threads did and however many there were.
fn made(planned: &[Planned<'_>], compressor: &Zstd, threads: usize) -> Result<Vec<Made>, Error> {
    let blocks: Vec<&[u8]> = planned
        .iter()
        .flat_map(|run| run.data.chunks(block()))
        .collect();
    let squeezed = write::on_every_core(&blocks, threads, |block| squeeze(compressor, block))?;
    let mut squeezed = squeezed.into_iter();
    let mut out = Vec::with_capacity(planned.len());
    for run in planned {
        let count = run.data.len().div_ceil(block());
        let mut words = Vec::with_capacity(count);
        let mut body = Vec::new();
        for (stored, flag) in squeezed.by_ref().take(count) {
            words.push(block_word(&stored, flag)?);
            body.extend_from_slice(&stored);
        }
        out.push(Made {
            content: run.content,
            length: run.data.len() as u64,
            words,
            body,
        });
    }
    Ok(out)
}

/// [`BLOCK_SIZE`] as a length.
fn block() -> usize {
    BLOCK_SIZE as usize
}

/// A pack's table of contents, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contents {
    compressor: String,
    runs: Vec<Run>,
    entries: Vec<Entry>,
    /// The first entry that takes each run: the path a refusal names.
    firsts: Vec<usize>,
    length: usize,
}

/// A run as the table holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    /// The SHA-256 of its uncompressed bytes: its name.
    pub content: [u8; 32],
    /// The SHA-256 of its bytes as they lie: what verifies them, and its
    /// key in the cache.
    pub stored: [u8; 32],
    /// Its uncompressed length.
    pub length: u64,
    /// One squashfs size word per block: the length it lies in, with bit 24
    /// set where it is kept uncompressed. An image's inode records these.
    pub blocks: Vec<u32>,
    /// Where it begins, counted from the end of the table.
    pub at: u64,
}

impl Run {
    /// How many bytes it lies in.
    #[must_use]
    pub fn stored_length(&self) -> u64 {
        self.blocks
            .iter()
            .map(|word| u64::from(word & !UNCOMPRESSED))
            .sum()
    }

    /// Where it lies in a pack whose table is `contents` bytes long: the
    /// range a fetch asks for.
    #[must_use]
    pub fn range(&self, contents: usize) -> Range<u64> {
        let start = contents as u64 + self.at;
        start..start + self.stored_length()
    }
}

/// One path of a pack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Its path, as the image stores it.
    pub path: String,
    /// Its permission bits.
    pub mode: u16,
    /// Its owning user.
    pub uid: u32,
    /// Its owning group.
    pub gid: u32,
    /// Its time, in seconds since 1970.
    pub mtime: u32,
    /// Its extended attributes, sorted by name, each once.
    pub xattrs: Vec<Attribute>,
    /// What it is.
    pub kind: Kind,
}

/// What a path of a pack is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// A directory.
    Directory,
    /// A regular file, of the run at this index.
    File(usize),
    /// A symbolic link to this target.
    Symlink(Vec<u8>),
    /// Another name of the file at this path.
    HardLink(String),
}

impl Contents {
    /// The compressor its runs were compressed by, as it said itself.
    #[must_use]
    pub fn compressor(&self) -> &str {
        &self.compressor
    }

    /// Its runs, in the order they lie.
    #[must_use]
    pub fn runs(&self) -> &[Run] {
        &self.runs
    }

    /// Its paths, in their order.
    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// The length of the table: where the runs begin.
    #[must_use]
    pub fn length(&self) -> usize {
        self.length
    }

    /// How many bytes its runs lie in: what follows the table.
    #[must_use]
    pub fn stored_length(&self) -> u64 {
        self.runs.iter().map(Run::stored_length).sum()
    }

    /// The run at `index`'s uncompressed bytes, from `stored`, the bytes it
    /// lies in -- read from a pack's range, a cache or a mirror: taken only
    /// where they are the bytes its stored digest names, and where they
    /// decompress, block by block, to the bytes its content's digest names.
    ///
    /// # Errors
    ///
    /// [`Refused`], naming the pack by `pack`, its digest, and the path of
    /// the run's first file.
    pub fn run(&self, pack: &[u8; 32], index: usize, stored: &[u8]) -> Result<Vec<u8>, Refused> {
        let Some(run) = self.runs.get(index) else {
            return Err(Refused::Unlisted {
                pack: atomos_hexadecimal::encode(pack),
                index,
            });
        };
        let refused = |why| Refused::Run {
            pack: atomos_hexadecimal::encode(pack),
            path: self.entries[self.firsts[index]].path.clone(),
            why,
        };
        if digest::content(stored) != run.stored {
            return Err(refused(Why::Stored));
        }
        let mut out = Vec::with_capacity(stored.len());
        let mut rest = stored;
        let mut left = run.length;
        for word in &run.blocks {
            // Both at most a block, which the table's reader held them to.
            let lies = usize::try_from(word & !UNCOMPRESSED).map_err(|_| refused(Why::Length))?;
            let place = left.min(u64::from(BLOCK_SIZE));
            let (body, after) = rest
                .split_at_checked(lies)
                .ok_or_else(|| refused(Why::Length))?;
            rest = after;
            if word & UNCOMPRESSED == 0 {
                // One frame naming its place's length, as the one bounded
                // decoder holds a block to; the content's digest holds the
                // whole.
                let block = atomos_archive_decoder::zstd_block(body, place).map_err(|why| {
                    refused(match why {
                        atomos_archive_decoder::Error::Unframed => Why::Frame,
                        why => Why::Block(why),
                    })
                })?;
                out.extend_from_slice(&block);
            } else {
                out.extend_from_slice(body);
            }
            left -= place;
        }
        if !rest.is_empty() {
            return Err(refused(Why::Length));
        }
        if digest::content(&out) != run.content {
            return Err(refused(Why::Content));
        }
        Ok(out)
    }
}

/// Why a run's bytes are not taken.
#[derive(Debug, thiserror::Error)]
pub enum Why {
    /// They are not the bytes its stored digest names.
    #[error("its bytes are not the ones its stored digest names")]
    Stored,
    /// They are not as long as its blocks' words say.
    #[error("its bytes are not as long as its blocks say")]
    Length,
    /// A block is not one zstd frame as libzstd writes a block given whole:
    /// naming its place's length, its window no larger, no dictionary,
    /// nothing after it -- what a kernel's squashfs, whose window is the
    /// block's, reads.
    #[error("a block is not one frame naming its place's length")]
    Frame,
    /// A block does not decompress.
    #[error("a block does not decompress")]
    Block(#[source] atomos_archive_decoder::Error),
    /// They decompress to other bytes than its content's digest names: the
    /// table's two digests disagree.
    #[error("they decompress to other bytes than its content's digest names")]
    Content,
}

/// Why a pack, or a run of it, is not taken.
#[derive(Debug, thiserror::Error)]
pub enum Refused {
    /// Its table of contents does not read.
    #[error("squashfs pack: its table of contents does not read")]
    Contents(#[source] Unread),
    /// Its table of contents is not the one named: nothing of it is read
    /// further.
    #[error("squashfs pack: its table of contents is {found}, not the {named} named")]
    Unnamed {
        /// The digest it was named by.
        named: String,
        /// Its table's digest.
        found: String,
    },
    /// What follows the table is not the runs' bytes, one after another.
    #[error(
        "squashfs pack {pack}: {found} bytes follow its table of contents, and its runs lie in \
         {runs}"
    )]
    Length {
        /// The pack's digest.
        pack: String,
        /// The bytes that follow.
        found: u64,
        /// The bytes its runs lie in.
        runs: u64,
    },
    /// A run of it is not taken.
    #[error("squashfs pack {pack}: the run of {path:?} is refused")]
    Run {
        /// The pack's digest.
        pack: String,
        /// The path of the run's first file.
        path: String,
        /// Why.
        #[source]
        why: Why,
    },
    /// No run of it has the index asked for.
    #[error("squashfs pack {pack} has no run {index}")]
    Unlisted {
        /// The pack's digest.
        pack: String,
        /// The index asked for.
        index: usize,
    },
}

/// Why bytes are not a pack's table of contents.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("squashfs pack: its table of contents at byte {at}: {what}")]
pub struct Unread {
    /// Where in the table.
    pub at: usize,
    /// What is not as the form has it.
    pub what: &'static str,
}

/// A pack's table of contents, from the front of `bytes` -- the whole pack,
/// or its table alone -- in the one form [`write()`] writes.
///
/// # Errors
///
/// [`Unread`], naming where and what.
pub fn read(bytes: &[u8]) -> Result<Contents, Unread> {
    let mut cursor = Cursor { bytes, at: 0 };
    if cursor.take(MAGIC.len(), "the magic")? != MAGIC {
        return Err(cursor.unread(MAGIC.len(), "no pack's magic"));
    }
    if cursor.u32("the block size")? != BLOCK_SIZE {
        return Err(cursor.unread(4, "a block size other than the image's"));
    }
    if cursor.u16("the compressor")? != ZSTD {
        return Err(cursor.unread(2, "a compressor other than zstd"));
    }
    let described = cursor.short("the compressor's description")?;
    let compressor = std::str::from_utf8(described)
        .ok()
        .filter(|text| {
            !text.is_empty()
                && text
                    .bytes()
                    .all(|byte| byte == b' ' || byte.is_ascii_graphic())
        })
        .ok_or_else(|| cursor.unread(described.len(), "a description not of printable ASCII"))?
        .to_owned();
    let runs = runs(&mut cursor)?;
    let (entries, firsts) = entries(&mut cursor, &runs)?;
    Ok(Contents {
        compressor,
        runs,
        entries,
        firsts,
        length: cursor.at,
    })
}

/// The runs' table.
fn runs(cursor: &mut Cursor<'_>) -> Result<Vec<Run>, Unread> {
    let count = cursor.count(RUN_BYTES, "the runs")?;
    let mut runs: Vec<Run> = Vec::with_capacity(count);
    let mut contents = BTreeSet::new();
    let mut at = 0u64;
    for _ in 0..count {
        let content: [u8; 32] = cursor.array("a run's content")?;
        if !contents.insert(content) {
            return Err(cursor.unread(32, "a content a run before holds"));
        }
        let stored: [u8; 32] = cursor.array("a run's stored digest")?;
        let length = cursor.u64("a run's length")?;
        let blocks = length.div_ceil(u64::from(BLOCK_SIZE));
        let blocks = usize::try_from(blocks)
            .ok()
            .filter(|blocks| *blocks <= cursor.left() / 4)
            .ok_or_else(|| cursor.unread(8, "more blocks than the table holds"))?;
        let mut words = Vec::with_capacity(blocks);
        let mut left = length;
        for _ in 0..blocks {
            let word = cursor.u32("a block's word")?;
            let expected = left.min(u64::from(BLOCK_SIZE));
            let lies = u64::from(word & !UNCOMPRESSED);
            // As [`squeeze`] keeps a block: compressed where that is
            // shorter, as it was otherwise.
            let written = if word & UNCOMPRESSED == 0 {
                (1..expected).contains(&lies)
            } else {
                lies == expected
            };
            if !written {
                return Err(cursor.unread(4, "a block's word the writer does not write"));
            }
            words.push(word);
            left -= expected;
        }
        // A run kept whole as it was lies as it is: its two digests are one.
        if words.iter().all(|word| word & UNCOMPRESSED != 0) && stored != content {
            return Err(cursor.unread(0, "a run kept as it was whose two digests differ"));
        }
        if length == 0 && content != digest::content(&[]) {
            return Err(cursor.unread(0, "an empty run not named as nothing is"));
        }
        let run = Run {
            content,
            stored,
            length,
            blocks: words,
            at,
        };
        // No sum of runs a slice of memory holds passes a u64: each block
        // lies in at most 64 KiB and takes four bytes of the table.
        at += run.stored_length();
        runs.push(run);
    }
    Ok(runs)
}

/// The entries, each held to the runs before them, and the first entry
/// that takes each run.
fn entries(cursor: &mut Cursor<'_>, runs: &[Run]) -> Result<(Vec<Entry>, Vec<usize>), Unread> {
    let count = cursor.count(ENTRY_BYTES, "the entries")?;
    let mut entries: Vec<Entry> = Vec::with_capacity(count);
    // The first entry of each run taken so far: a run is first taken in
    // its order.
    let mut firsts = Vec::with_capacity(runs.len());
    for _ in 0..count {
        let path = cursor.text("a path")?;
        if normalise(&path).ok().as_deref() != Some(path.as_str()) {
            return Err(cursor.unread(path.len(), "a path the image does not store so"));
        }
        if entries.last().is_some_and(|last| last.path >= path) {
            return Err(cursor.unread(path.len(), "a path out of the order of paths, or twice"));
        }
        // The paths above it come before it: what is beneath a file or a
        // link is in no directory of the image.
        write::beneath(&path, |above| {
            entries
                .binary_search_by(|other| other.path.as_str().cmp(above))
                .is_ok_and(|found| !matches!(entries[found].kind, Kind::Directory))
        })
        .map_err(|_| cursor.unread(path.len(), "a path beneath a file or a link"))?;
        let mode = cursor.u16("a mode")?;
        if mode & !PERMISSIONS != 0 {
            return Err(cursor.unread(2, "a mode beyond the permissions"));
        }
        let uid = cursor.u32("an owner")?;
        let gid = cursor.u32("a group")?;
        let mtime = cursor.u32("a time")?;
        let xattrs = attributes_read(cursor)?;
        let kind = match cursor.u8("a kind")? {
            DIRECTORY => Kind::Directory,
            FILE => {
                let run = cursor.u32("a file's run")?;
                let run = usize::try_from(run)
                    .ok()
                    .filter(|run| *run <= firsts.len() && *run < runs.len())
                    .ok_or_else(|| cursor.unread(4, "a run out of the order of first use"))?;
                if run == firsts.len() {
                    firsts.push(entries.len());
                }
                Kind::File(run)
            }
            LINKED => {
                let target = cursor.short("a link's target")?;
                if target.len() > write::LINK_TARGET {
                    return Err(cursor.unread(target.len(), "a link's target past 4095 bytes"));
                }
                Kind::Symlink(target.to_vec())
            }
            HARD_LINK => Kind::HardLink(cursor.text("a hard link's path")?),
            _ => return Err(cursor.unread(1, "no kind of entry")),
        };
        entries.push(Entry {
            path,
            mode,
            uid,
            gid,
            mtime,
            xattrs,
            kind,
        });
    }
    if firsts.len() != runs.len() {
        return Err(cursor.unread(0, "a run no file takes"));
    }
    for entry in &entries {
        if let Kind::HardLink(target) = &entry.kind {
            let Some(file) = entries
                .binary_search_by(|other| other.path.as_str().cmp(target))
                .ok()
                .map(|found| &entries[found])
                .filter(|file| matches!(file.kind, Kind::File(_)))
            else {
                return Err(cursor.unread(0, "a hard link to no file of the pack"));
            };
            let fields = |entry: &Entry| (entry.mode, entry.uid, entry.gid, entry.mtime);
            if fields(entry) != fields(file) || entry.xattrs != file.xattrs {
                return Err(cursor.unread(0, "a hard link whose fields are not its file's"));
            }
        }
    }
    Ok((entries, firsts))
}

/// An entry's attributes, in their one form: sorted, each once, each one an
/// image can carry.
fn attributes_read(cursor: &mut Cursor<'_>) -> Result<Vec<Attribute>, Unread> {
    let count = usize::from(cursor.u16("the attributes")?);
    if count > cursor.left() / ATTRIBUTE_BYTES {
        return Err(cursor.unread(2, "more attributes than the table holds"));
    }
    let mut xattrs: Vec<Attribute> = Vec::with_capacity(count);
    for _ in 0..count {
        let name = cursor.short("an attribute's name")?.to_vec();
        let value = cursor.long("an attribute's value")?.to_vec();
        let attribute = Attribute { name, value };
        if xattrs.last().is_some_and(|last| *last >= attribute) {
            return Err(cursor.unread(0, "an attribute out of order, or twice"));
        }
        xattrs.push(attribute);
    }
    if Xattrs::default().index_of(&xattrs).is_err() {
        return Err(cursor.unread(0, "an attribute an image cannot carry"));
    }
    Ok(xattrs)
}

/// A reader of the table's bytes.
struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    /// What is left to read.
    fn left(&self) -> usize {
        self.bytes.len() - self.at
    }

    /// A refusal of the `length` bytes just read.
    fn unread(&self, length: usize, what: &'static str) -> Unread {
        Unread {
            at: self.at.saturating_sub(length),
            what,
        }
    }

    /// The next `length` bytes.
    fn take(&mut self, length: usize, what: &'static str) -> Result<&'a [u8], Unread> {
        let end = self
            .at
            .checked_add(length)
            .filter(|end| *end <= self.bytes.len())
            .ok_or(Unread { at: self.at, what })?;
        let taken = &self.bytes[self.at..end];
        self.at = end;
        Ok(taken)
    }

    /// The next `N` bytes.
    fn array<const N: usize>(&mut self, what: &'static str) -> Result<[u8; N], Unread> {
        let mut out = [0; N];
        out.copy_from_slice(self.take(N, what)?);
        Ok(out)
    }

    /// The next byte.
    fn u8(&mut self, what: &'static str) -> Result<u8, Unread> {
        Ok(self.array::<1>(what)?[0])
    }

    /// The next two bytes' number.
    fn u16(&mut self, what: &'static str) -> Result<u16, Unread> {
        Ok(u16::from_le_bytes(self.array(what)?))
    }

    /// The next four bytes' number.
    fn u32(&mut self, what: &'static str) -> Result<u32, Unread> {
        Ok(u32::from_le_bytes(self.array(what)?))
    }

    /// The next eight bytes' number.
    fn u64(&mut self, what: &'static str) -> Result<u64, Unread> {
        Ok(u64::from_le_bytes(self.array(what)?))
    }

    /// Bytes after a length of two bytes.
    fn short(&mut self, what: &'static str) -> Result<&'a [u8], Unread> {
        let length = usize::from(self.u16(what)?);
        self.take(length, what)
    }

    /// Bytes after a length of four bytes.
    fn long(&mut self, what: &'static str) -> Result<&'a [u8], Unread> {
        let length = self.u32(what)?;
        let length = usize::try_from(length).map_err(|_| self.unread(4, what))?;
        self.take(length, what)
    }

    /// A path after a length of two bytes: UTF-8, as a tree's paths are.
    fn text(&mut self, what: &'static str) -> Result<String, Unread> {
        let bytes = self.short(what)?;
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| self.unread(bytes.len(), what))
    }

    /// A count of four bytes, of things each at least `each` bytes long,
    /// refused where the table could not hold so many.
    fn count(&mut self, each: usize, what: &'static str) -> Result<usize, Unread> {
        let count = self.u32(what)?;
        usize::try_from(count)
            .ok()
            .filter(|count| *count <= self.left() / each)
            .ok_or_else(|| self.unread(4, what))
    }
}

/// A pack read whole: its table, and every run's bytes, verified.
#[derive(Debug)]
pub struct Unpacked {
    contents: Contents,
    digest: [u8; 32],
    runs: Vec<Vec<u8>>,
}

/// `pack` read whole: its table read and its digest the `named` one --
/// the signed index's -- before any of its runs is decompressed, what
/// follows it exactly its runs' bytes, and every run verified by both its
/// digests.
///
/// # Errors
///
/// [`Refused`], naming the pack and the path.
pub fn unpack(pack: &[u8], named: &[u8; 32]) -> Result<Unpacked, Refused> {
    let contents = read(pack).map_err(Refused::Contents)?;
    let digest = digest::content(&pack[..contents.length]);
    if digest != *named {
        return Err(Refused::Unnamed {
            named: atomos_hexadecimal::encode(named),
            found: atomos_hexadecimal::encode(digest),
        });
    }
    let data = &pack[contents.length..];
    let runs = contents.stored_length();
    let length = || Refused::Length {
        pack: atomos_hexadecimal::encode(digest),
        found: data.len() as u64,
        runs,
    };
    if data.len() as u64 != runs {
        return Err(length());
    }
    let mut unpacked = Vec::with_capacity(contents.runs.len());
    let mut rest = data;
    for (index, run) in contents.runs.iter().enumerate() {
        // Each within what follows the table, which is their sum.
        let (stored, after) = usize::try_from(run.stored_length())
            .ok()
            .and_then(|stored| rest.split_at_checked(stored))
            .ok_or_else(length)?;
        rest = after;
        unpacked.push(contents.run(&digest, index, stored)?);
    }
    Ok(Unpacked {
        contents,
        digest,
        runs: unpacked,
    })
}

impl Unpacked {
    /// Its table of contents.
    #[must_use]
    pub fn contents(&self) -> &Contents {
        &self.contents
    }

    /// The SHA-256 of its table: its name.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }

    /// The tree it holds, every node as it was written into it.
    ///
    /// # Errors
    ///
    /// What [`Tree::add`] refuses -- nothing of a pack [`read`] took.
    pub fn tree(&self) -> Result<Tree<'_>, write::Error> {
        let mut tree = Tree::new();
        for entry in &self.contents.entries {
            let content = match &entry.kind {
                Kind::Directory => Content::Directory,
                Kind::File(run) => Content::File(&self.runs[*run]),
                Kind::Symlink(target) => Content::Symlink(target.clone()),
                Kind::HardLink(target) => Content::HardLink(target.clone()),
            };
            tree.add(
                &entry.path,
                Node {
                    mode: entry.mode,
                    uid: entry.uid,
                    gid: entry.gid,
                    mtime: entry.mtime,
                    xattrs: entry.xattrs.clone(),
                    content,
                },
            )?;
        }
        Ok(tree)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_cryptography::digest;
    use proptest::prelude::*;

    use super::{
        Contents, Entry, Error, Kind, LEVEL, MAGIC, Pack, Refused, Unread, Why, counted, held,
        read, unpack, write, written,
    };
    use crate::squashfs::tables::{Attribute, UNCOMPRESSED};
    use crate::squashfs::write::{Content, Node, Tree};
    use crate::squashfs::{Compressor as _, Decompressor as _, Zstd};

    /// The release's compressor.
    fn zstd() -> Zstd {
        Zstd::at(LEVEL)
    }

    fn node(mode: u16, content: Content<'_>) -> Node<'_> {
        Node {
            mode,
            uid: 0,
            gid: 0,
            mtime: 0,
            xattrs: Vec::new(),
            content,
        }
    }

    fn attribute(name: &str, value: &[u8]) -> Attribute {
        Attribute {
            name: name.as_bytes().to_vec(),
            value: value.to_vec(),
        }
    }

    /// Bytes that compress: text that repeats.
    fn compressible(length: usize) -> Vec<u8> {
        b"atomos packs its components as the image holds them\n"
            .iter()
            .copied()
            .cycle()
            .take(length)
            .collect()
    }

    /// Bytes that do not: a byte of each draw of the workspace's one seeded
    /// stream.
    fn incompressible(length: usize, seed: u64) -> Vec<u8> {
        let mut stream = atomos_syscall_process::random::Seeded::new(seed);
        (0..length)
            .map(|_| stream.draw().to_le_bytes()[0])
            .collect()
    }

    /// The example of the module's documentation's every kind.
    struct Example {
        hello: Vec<u8>,
        big: Vec<u8>,
        random: Vec<u8>,
    }

    impl Example {
        fn new() -> Self {
            Self {
                hello: b"hello\n".to_vec(),
                big: compressible(150_000),
                random: incompressible(70_000, 7),
            }
        }

        fn tree(&self) -> Tree<'_> {
            let mut tree = Tree::new();
            let mut add = |path: &str, node| tree.add(path, node).expect("added");
            add("etc", node(0o755, Content::Directory));
            add("etc/a", node(0o644, Content::File(&self.hello)));
            add("etc/b", node(0o600, Content::File(&self.hello)));
            add("etc/c", node(0o644, Content::HardLink("/etc/a".to_owned())));
            add("etc/d", node(0o777, Content::Symlink(b"a".to_vec())));
            add(
                "usr/big",
                Node {
                    mode: 0o4755,
                    uid: 1000,
                    gid: 100,
                    mtime: 1_796_135_136,
                    xattrs: vec![
                        attribute("user.b", b"2"),
                        attribute("security.capability", &[1, 0, 0, 2]),
                        attribute("user.a", b""),
                        attribute("user.b", b"2"),
                    ],
                    content: Content::File(&self.big),
                },
            );
            add("usr/empty", node(0o644, Content::File(&[])));
            add("usr/random", node(0o644, Content::File(&self.random)));
            tree
        }
    }

    /// A run as the documentation's grammar writes it.
    #[derive(Clone)]
    struct RawRun {
        content: [u8; 32],
        stored: [u8; 32],
        length: u64,
        words: Vec<u32>,
    }

    /// An entry's kind as the grammar writes it.
    #[derive(Clone)]
    enum RawKind {
        Directory,
        File(u32),
        Link(Vec<u8>),
        HardLink(&'static str),
        Other(u8),
    }

    /// An entry as the grammar writes it.
    #[derive(Clone)]
    struct RawEntry {
        path: Vec<u8>,
        mode: u16,
        owners: (u32, u32),
        mtime: u32,
        xattrs: Vec<(Vec<u8>, Vec<u8>)>,
        kind: RawKind,
    }

    fn raw(path: &str, mode: u16, kind: RawKind) -> RawEntry {
        RawEntry {
            path: path.as_bytes().to_vec(),
            mode,
            owners: (0, 0),
            mtime: 0,
            xattrs: Vec::new(),
            kind,
        }
    }

    fn short(out: &mut Vec<u8>, bytes: &[u8]) {
        out.extend_from_slice(&u16::try_from(bytes.len()).expect("short").to_le_bytes());
        out.extend_from_slice(bytes);
    }

    /// A table of contents written from the module's documentation alone:
    /// the oracle the writer is held to, and what a fault is put into.
    fn table(description: &str, runs: &[RawRun], entries: &[RawEntry]) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(&65_536_u32.to_le_bytes());
        out.extend_from_slice(&6_u16.to_le_bytes());
        short(&mut out, description.as_bytes());
        out.extend_from_slice(&u32::try_from(runs.len()).expect("runs").to_le_bytes());
        for run in runs {
            out.extend_from_slice(&run.content);
            out.extend_from_slice(&run.stored);
            out.extend_from_slice(&run.length.to_le_bytes());
            for word in &run.words {
                out.extend_from_slice(&word.to_le_bytes());
            }
        }
        out.extend_from_slice(&u32::try_from(entries.len()).expect("entries").to_le_bytes());
        for entry in entries {
            short(&mut out, &entry.path);
            out.extend_from_slice(&entry.mode.to_le_bytes());
            out.extend_from_slice(&entry.owners.0.to_le_bytes());
            out.extend_from_slice(&entry.owners.1.to_le_bytes());
            out.extend_from_slice(&entry.mtime.to_le_bytes());
            out.extend_from_slice(
                &u16::try_from(entry.xattrs.len())
                    .expect("xattrs")
                    .to_le_bytes(),
            );
            for (name, value) in &entry.xattrs {
                short(&mut out, name);
                out.extend_from_slice(&u32::try_from(value.len()).expect("value").to_le_bytes());
                out.extend_from_slice(value);
            }
            match &entry.kind {
                RawKind::Directory => out.push(1),
                RawKind::File(run) => {
                    out.push(2);
                    out.extend_from_slice(&run.to_le_bytes());
                }
                RawKind::Link(target) => {
                    out.push(3);
                    short(&mut out, target);
                }
                RawKind::HardLink(target) => {
                    out.push(4);
                    short(&mut out, target.as_bytes());
                }
                RawKind::Other(kind) => out.push(*kind),
            }
        }
        out
    }

    /// The example's table as the grammar writes it, its runs' words and
    /// stored digests taken from `pack` (what they are is held apart).
    fn expected(example: &Example, pack: &Pack) -> (Vec<RawRun>, Vec<RawEntry>) {
        let contents = read(pack.bytes()).expect("read");
        let datas: [&[u8]; 4] = [&example.hello, &example.big, &[], &example.random];
        let runs = datas
            .iter()
            .zip(contents.runs())
            .map(|(data, run)| RawRun {
                content: digest::content(data),
                stored: digest::content(
                    &pack.bytes()[usize::try_from(run.range(contents.length()).start)
                        .expect("start")
                        ..usize::try_from(run.range(contents.length()).end).expect("end")],
                ),
                length: data.len() as u64,
                words: run.blocks.clone(),
            })
            .collect();
        let mut big = raw("usr/big", 0o4755, RawKind::File(1));
        big.owners = (1000, 100);
        big.mtime = 1_796_135_136;
        big.xattrs = vec![
            (b"security.capability".to_vec(), vec![1, 0, 0, 2]),
            (b"user.a".to_vec(), Vec::new()),
            (b"user.b".to_vec(), b"2".to_vec()),
        ];
        let entries = vec![
            raw("etc", 0o755, RawKind::Directory),
            raw("etc/a", 0o644, RawKind::File(0)),
            raw("etc/b", 0o600, RawKind::File(0)),
            raw("etc/c", 0o644, RawKind::HardLink("etc/a")),
            raw("etc/d", 0o777, RawKind::Link(b"a".to_vec())),
            big,
            raw("usr/empty", 0o644, RawKind::File(2)),
            raw("usr/random", 0o644, RawKind::File(3)),
        ];
        (runs, entries)
    }

    /// Requirement: a pack is its table of contents in the documented form,
    /// then one run per distinct content in the order of its first file,
    /// each file's blocks compressed alone with no fragment, its tail a
    /// block of its own, a block kept as it was where compressing does not
    /// shrink it; its digest is its table's. Technique: example from the
    /// format, every kind of entry. Oracle: the module's grammar written
    /// apart ([`table`]), zstd's decoder, and SHA-256.
    #[test]
    fn a_pack_is_its_table_in_the_documented_form_then_its_runs_block_by_block() {
        let example = Example::new();
        let pack = write(&example.tree(), &zstd()).expect("written");
        let (runs, entries) = expected(&example, &pack);
        let description = zstd().to_string();
        assert!(description.ends_with(" at level 19"), "{description}");
        assert_eq!(pack.contents(), table(&description, &runs, &entries));
        assert_eq!(pack.digest(), digest::content(pack.contents()));
        let contents = read(pack.bytes()).expect("read");
        assert_eq!(contents.compressor(), description);
        assert_eq!(contents.length(), pack.contents().len());
        assert_eq!(
            pack.bytes().len() as u64,
            contents.length() as u64 + contents.stored_length()
        );
        // The words: 64 KiB blocks and a tail, the tail a block of its own;
        // hello's six bytes and the random blocks kept as they were.
        let sizes = |run: &super::Run| {
            run.blocks
                .iter()
                .map(|word| (word & UNCOMPRESSED != 0, word & !UNCOMPRESSED))
                .collect::<Vec<_>>()
        };
        assert_eq!(sizes(&contents.runs()[0]), [(true, 6)]);
        assert_eq!(contents.runs()[1].blocks.len(), 3);
        assert!(sizes(&contents.runs()[1]).iter().all(|(kept, _)| !kept));
        assert_eq!(contents.runs()[2].blocks, Vec::<u32>::new());
        assert_eq!(sizes(&contents.runs()[3]), [(true, 65_536), (true, 4_464)]);
        // Each block, decompressed alone, is its place of the file.
        let data: [&[u8]; 4] = [&example.hello, &example.big, &[], &example.random];
        for (run, data) in contents.runs().iter().zip(data) {
            let range = run.range(contents.length());
            let mut stored = &pack.bytes()[usize::try_from(range.start).expect("start")
                ..usize::try_from(range.end).expect("end")];
            for (word, place) in run.blocks.iter().zip(data.chunks(65_536)) {
                let lies = usize::try_from(word & !UNCOMPRESSED).expect("lies");
                let (body, rest) = stored.split_at(lies);
                stored = rest;
                let block = if word & UNCOMPRESSED == 0 {
                    Zstd::default()
                        .decompress(body, place.len())
                        .expect("block")
                } else {
                    body.to_vec()
                };
                assert_eq!(block, place);
            }
            assert_eq!(stored, <&[u8]>::default());
        }
    }

    /// Requirement: a run is fetched as a range of its pack and kept under
    /// the SHA-256 of its stored bytes, which are that range; its content's
    /// digest is the name a later pack knows it by. Technique: example.
    /// Oracle: SHA-256 of the range.
    #[test]
    fn a_run_is_fetched_by_its_range_under_its_stored_digest() {
        let example = Example::new();
        let pack = write(&example.tree(), &zstd()).expect("written");
        let contents = read(pack.contents()).expect("the table alone reads");
        for (index, run) in contents.runs().iter().enumerate() {
            let range = run.range(contents.length());
            let stored = &pack.bytes()[usize::try_from(range.start).expect("start")
                ..usize::try_from(range.end).expect("end")];
            assert_eq!(digest::content(stored), run.stored, "{index}");
            let bytes = contents.run(&pack.digest(), index, stored).expect("taken");
            assert_eq!(digest::content(&bytes), run.content, "{index}");
            assert_eq!(bytes.len() as u64, run.length);
        }
    }

    /// The nodes of a tree, compared as an image keeps them: the attributes
    /// as a set, a file by its bytes' digest, a hard link by the path the
    /// tree knows its file by and nothing of its own, since it shares its
    /// file's inode.
    fn said(tree: &Tree<'_>) -> Vec<String> {
        tree.nodes()
            .map(|(path, node)| {
                let set: std::collections::BTreeSet<&Attribute> = node.xattrs.iter().collect();
                let content = match &node.content {
                    Content::Directory => "a directory".to_owned(),
                    Content::File(data) => format!(
                        "a file {}",
                        atomos_hexadecimal::encode(digest::content(data))
                    ),
                    Content::Symlink(target) => format!("a link to {target:?}"),
                    Content::HardLink(target) => {
                        return format!("{path} a hard link to {}", target.trim_start_matches('/'));
                    }
                };
                format!(
                    "{path} {:o} {} {} {} {set:?} {content}",
                    node.mode, node.uid, node.gid, node.mtime
                )
            })
            .collect()
    }

    /// Requirement: the example read back whole is its tree. Technique:
    /// round trip. Oracle: the tree written.
    #[test]
    fn the_example_unpacked_is_the_tree_it_was_written_from() {
        let example = Example::new();
        let tree = example.tree();
        let pack = write(&tree, &zstd()).expect("written");
        let unpacked = unpack(pack.bytes(), &pack.digest()).expect("unpacked");
        assert_eq!(unpacked.digest(), pack.digest());
        assert_eq!(unpacked.contents().entries().len(), 8);
        assert_eq!(said(&unpacked.tree().expect("a tree")), said(&tree));
    }

    /// A tree of `files` -- each a path's index, its content's index, its
    /// mode, owners, time and attributes' indexes -- links and hard links.
    type Drawn = (
        Vec<(u8, u8, u16, u32, u32, u32, Vec<u8>)>,
        Vec<(u8, u8)>,
        Vec<(u8, u8)>,
    );

    fn drawn() -> impl Strategy<Value = Drawn> {
        (
            prop::collection::vec(
                (
                    any::<u8>(),
                    0..6_u8,
                    0..=0o7777_u16,
                    any::<u32>(),
                    any::<u32>(),
                    any::<u32>(),
                    prop::collection::vec(0..4_u8, 0..3),
                ),
                1..12,
            ),
            prop::collection::vec((any::<u8>(), any::<u8>()), 0..3),
            prop::collection::vec((any::<u8>(), any::<u8>()), 0..3),
        )
    }

    /// The contents a drawn file may have: empty, a byte, a tail, a block
    /// exactly, a block and a tail, and bytes that do not compress.
    fn datas() -> Vec<Vec<u8>> {
        vec![
            Vec::new(),
            b"x".to_vec(),
            compressible(3_000),
            compressible(65_536),
            compressible(65_537),
            incompressible(80_000, 3),
        ]
    }

    fn path_of(index: u8) -> String {
        format!("d{}/f{}", index % 3, index / 3)
    }

    /// The tree `drawn` names; `relisted`, each node's attributes listed
    /// otherwise -- reversed, the first of them twice -- as another reading
    /// of the same files might give them.
    fn tree_of<'a>(drawn: &Drawn, datas: &'a [Vec<u8>], relisted: bool) -> Tree<'a> {
        let names = ["user.a", "user.b", "trusted.c", "security.d"];
        let (files, links, hard) = drawn;
        let mut nodes: BTreeMap<String, Node<'a>> = BTreeMap::new();
        for (path, data, mode, uid, gid, mtime, xattrs) in files {
            let mut xattrs: Vec<Attribute> = xattrs
                .iter()
                .map(|name| attribute(names[usize::from(*name)], &[*name]))
                .collect();
            if relisted {
                xattrs.reverse();
                if let Some(first) = xattrs.first().cloned() {
                    xattrs.push(first);
                }
            }
            nodes.insert(
                path_of(*path),
                Node {
                    mode: *mode,
                    uid: *uid,
                    gid: *gid,
                    mtime: *mtime,
                    xattrs,
                    content: Content::File(&datas[usize::from(*data)]),
                },
            );
        }
        let files: Vec<String> = nodes.keys().cloned().collect();
        for (path, target) in links {
            nodes
                .entry(format!("l/{path}"))
                .or_insert_with(|| node(0o777, Content::Symlink(vec![*target; 3])));
        }
        for (path, target) in hard {
            let target = &files[usize::from(*target) % files.len()];
            nodes
                .entry(format!("h/{path}"))
                .or_insert_with(|| node(0o644, Content::HardLink(target.clone())));
        }
        nodes.insert("d0".to_owned(), node(0o750, Content::Directory));
        let mut tree = Tree::new();
        for (path, node) in nodes {
            tree.add(&path, node).expect("added");
        }
        tree
    }

    proptest! {
        // Fewer than the tier's count: each case compresses up to fifteen
        // files of up to 80 KiB at zstd-19, the release's level, twice in
        // the metamorphic one; 24 reach every kind, content and thread
        // count drawn within a test's time.
        #![proptest_config(atomos_testkit::properties::with_cases(24))]

        /// Requirement: reading a written pack gives the tree back, byte
        /// and attribute, and every run verifies. Technique: property,
        /// round trip. Oracle: the tree.
        #[test]
        fn a_written_pack_reads_back_as_its_tree(drawn in drawn()) {
            let datas = datas();
            let tree = tree_of(&drawn, &datas, false);
            let pack = write(&tree, &zstd()).expect("written");
            let unpacked = unpack(pack.bytes(), &pack.digest()).expect("unpacked");
            prop_assert_eq!(said(&unpacked.tree().expect("a tree")), said(&tree));
            // One run per distinct content.
            let distinct: std::collections::BTreeSet<[u8; 32]> = tree
                .nodes()
                .filter_map(|(_, node)| match node.content {
                    Content::File(data) => Some(digest::content(data)),
                    _ => None,
                })
                .collect();
            prop_assert_eq!(unpacked.contents().runs().len(), distinct.len());
        }

        /// Requirement: the same tree gives the same pack, whatever order
        /// its attributes are listed in and however often, and on however
        /// many cores. Technique: metamorphic, each node's attributes
        /// reversed with one of them twice, a second compressor of the same
        /// description and another count of threads. Oracle: the first
        /// pack's bytes and digest.
        #[test]
        fn the_same_tree_with_its_attributes_listed_otherwise_gives_the_same_pack(
            drawn in drawn(),
            threads in 1..9_usize,
        ) {
            let datas = datas();
            let first = write(&tree_of(&drawn, &datas, false), &zstd()).expect("written");
            let second = written(&tree_of(&drawn, &datas, true), &Zstd::at(LEVEL), threads)
                .expect("again");
            prop_assert_eq!(first.digest(), second.digest());
            prop_assert_eq!(first.bytes(), second.bytes());
        }
    }

    /// Requirement: the pack is the same on every machine: nothing of the
    /// machine it was written on is in it -- its compressor's description
    /// is the release's pin, libzstd's version and the level, and no word
    /// beside them. Technique: example. Oracle: the description's grammar,
    /// a version of three numbers.
    #[test]
    fn a_pack_names_its_compressor_and_nothing_of_its_machine() {
        let example = Example::new();
        let pack = write(&example.tree(), &zstd()).expect("written");
        let contents = read(pack.bytes()).expect("read");
        let words: Vec<&str> = contents.compressor().split(' ').collect();
        let [name, version, "at", "level", "19"] = words.as_slice() else {
            panic!("{words:?}");
        };
        assert_eq!(*name, "zstd");
        let numbers: Vec<&str> = version.split('.').collect();
        assert_eq!(numbers.len(), 3, "{version}");
        assert!(
            numbers
                .iter()
                .all(|number| !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit())),
            "{version}"
        );
        assert_eq!(zstd().id(), 6);
    }

    /// Requirement: a hard link is written with its file's fields, which
    /// an image keeps once, whatever its own node said; a path beneath a
    /// file or a link is refused, as the image's writer refuses it.
    /// Technique: equivalence partitioning, a hard link whose fields differ
    /// from its file's, and a path beneath a file and beneath a link.
    /// Oracle: the file's fields; the image writer's refusal.
    #[test]
    fn a_hard_link_takes_its_file_s_fields_and_nothing_is_beneath_a_file() {
        let mut tree = Tree::new();
        let mut file = node(0o640, Content::File(b"f"));
        file.uid = 7;
        file.mtime = 9;
        file.xattrs = vec![attribute("user.a", b"1")];
        tree.add("f", file).expect("added");
        let mut link = node(0o600, Content::HardLink("f".to_owned()));
        link.gid = 3;
        tree.add("g", link).expect("added");
        let pack = write(&tree, &zstd()).expect("written");
        let entries = read(pack.bytes()).expect("read").entries().to_vec();
        let fields = |entry: &Entry| {
            (
                entry.mode,
                entry.uid,
                entry.gid,
                entry.mtime,
                entry.xattrs.clone(),
            )
        };
        assert_eq!(fields(&entries[1]), fields(&entries[0]));
        assert_eq!(
            fields(&entries[1]),
            (0o640, 7, 0, 9, vec![attribute("user.a", b"1")])
        );
        for above in ["f", "l"] {
            let mut tree = Tree::new();
            tree.add("f", node(0o644, Content::File(b"f")))
                .expect("added");
            tree.add("l", node(0o777, Content::Symlink(b"f".to_vec())))
                .expect("added");
            tree.add(&format!("{above}/x"), node(0o644, Content::File(b"x")))
                .expect("added");
            let said = write(&tree, &zstd()).expect_err("refused").to_string();
            assert_eq!(
                said,
                format!(
                    "squashfs: \"{above}/x\" is not a usable path: something above it is a file \
                     or a link, not a directory"
                )
            );
        }
    }

    /// Requirement: what a pack cannot say faithfully is refused, naming
    /// the path. Technique: error guessing, one fault each. Oracle: the
    /// refusal's kind and its words.
    #[test]
    fn a_tree_a_pack_cannot_hold_is_refused_naming_its_path() {
        let refused = |path: &str, node: Node<'_>| {
            let mut tree = Tree::new();
            tree.add("f", self::node(0o644, Content::File(b"f")))
                .expect("added");
            tree.add("dir", self::node(0o755, Content::Directory))
                .expect("added");
            tree.add(path, node).expect("added");
            write(&tree, &zstd()).expect_err("refused").to_string()
        };
        assert_eq!(
            refused("x", node(0o10_644, Content::File(b"x"))),
            "squashfs pack: \"x\" has the mode 0o10644, beyond the permissions' 0o7777"
        );
        for (target, why) in [
            ("missing", "is not in the pack"),
            ("dir", "is not a regular file"),
            ("../f", "is not a usable path"),
        ] {
            let said = refused("x", node(0o644, Content::HardLink(target.to_owned())));
            assert!(said.contains(why) && said.contains("\"x\""), "{said}");
        }
        let mut unprefixed = node(0o644, Content::File(b"x"));
        unprefixed.xattrs = vec![attribute("system.posix_acl_access", b"")];
        let said = refused("x", unprefixed);
        assert!(said.starts_with("squashfs: x: "), "{said}");
        // A path past the table's two bytes of length.
        let deep = vec!["a".repeat(200); 330].join("/");
        let said = refused(&deep, node(0o644, Content::File(b"x")));
        assert!(
            said.ends_with("the path of 66329 bytes, past the table's field"),
            "{said}"
        );
    }

    /// Requirement: a length is the table's field or refused, never
    /// clamped. Technique: boundary value analysis, the largest that fits
    /// and the first that does not, for each width. Oracle: the field's
    /// width.
    #[test]
    fn a_length_is_held_to_its_field_at_its_boundary() {
        assert_eq!(held::<u16>(65_535, "p", "w").expect("fits"), u16::MAX);
        assert!(matches!(
            held::<u16>(65_536, "p", "w"),
            Err(Error::Long {
                what: "w",
                length: 65_536,
                ..
            })
        ));
        let largest = usize::try_from(u32::MAX).expect("a usize");
        assert_eq!(held::<u32>(largest, "p", "w").expect("fits"), u32::MAX);
        assert!(matches!(
            held::<u32>(largest + 1, "p", "w"),
            Err(Error::Long { length, .. }) if length == largest + 1
        ));
        // A count, likewise, and said as one.
        assert_eq!(counted::<u16>(65_535, "p", "w").expect("fits"), u16::MAX);
        let many = counted::<u16>(65_536, "p", "attributes").expect_err("refused");
        assert_eq!(
            many.to_string(),
            "squashfs pack: \"p\": 65536 attributes, more than the table's count holds"
        );
        assert_eq!(counted::<u32>(largest, "", "w").expect("fits"), u32::MAX);
        assert!(matches!(
            counted::<u32>(largest + 1, "", "runs"),
            Err(Error::Many { what: "runs", count, .. }) if count == largest + 1
        ));
    }

    /// A fault put into the example's grammar.
    type Fault<'f> = &'f dyn Fn(&mut String, &mut Vec<RawRun>, &mut Vec<RawEntry>);

    /// The example's table with a fault put into its grammar by `fault`,
    /// read: what the reader says.
    fn faulted(fault: impl Fn(&mut String, &mut Vec<RawRun>, &mut Vec<RawEntry>)) -> Unread {
        let example = Example::new();
        let pack = write(&example.tree(), &zstd()).expect("written");
        let (mut runs, mut entries) = expected(&example, &pack);
        let mut description = zstd().to_string();
        fault(&mut description, &mut runs, &mut entries);
        read(&table(&description, &runs, &entries)).expect_err("refused")
    }

    /// Requirement: a table is read in its one form alone. Technique: error
    /// guessing over the grammar, one fault each. Oracle: what the refusal
    /// says is not as the form has it.
    #[test]
    fn a_table_in_any_other_form_is_refused_naming_what() {
        let what = |fault: Fault<'_>| faulted(fault).what;
        assert_eq!(
            what(&|d, _, _| d.push('\n')),
            "a description not of printable ASCII"
        );
        assert_eq!(
            what(&|d, _, _| d.clear()),
            "a description not of printable ASCII"
        );
        assert_eq!(
            what(&|d, _, _| *d = "\u{e9}".to_owned()),
            "a description not of printable ASCII"
        );
        assert_eq!(
            what(&|_, runs, _| runs[1].content = runs[0].content),
            "a content a run before holds"
        );
        assert_eq!(
            what(&|_, runs, _| runs[0].length = u64::MAX),
            "more blocks than the table holds"
        );
        // hello's block kept as it was says its six bytes and no other.
        assert_eq!(
            what(&|_, runs, _| runs[0].words = vec![UNCOMPRESSED | 5]),
            "a block's word the writer does not write"
        );
        // A compressed block no shorter than its place.
        assert_eq!(
            what(&|_, runs, _| runs[0].words = vec![6]),
            "a block's word the writer does not write"
        );
        assert_eq!(
            what(&|_, runs, _| runs[0].words = vec![0]),
            "a block's word the writer does not write"
        );
        assert_eq!(
            what(&|_, runs, _| runs[0].words = vec![UNCOMPRESSED | (1 << 25) | 6]),
            "a block's word the writer does not write"
        );
        for path in ["/etc", "etc/", "a//b", "", "a/./b"] {
            assert_eq!(
                what(&|_, _, entries| entries[0].path = path.as_bytes().to_vec()),
                "a path the image does not store so",
                "{path:?}"
            );
        }
        assert_eq!(
            what(&|_, _, entries| entries[0].path = vec![0xff]),
            "a path"
        );
        assert_eq!(
            what(&|_, _, entries| entries.swap(0, 1)),
            "a path out of the order of paths, or twice"
        );
        assert_eq!(
            what(&|_, _, entries| entries[1] = entries[0].clone()),
            "a path out of the order of paths, or twice"
        );
        assert_eq!(
            what(&|_, _, entries| entries[0].mode = 0o10_755),
            "a mode beyond the permissions"
        );
        assert_eq!(
            what(&|_, _, entries| entries[1].kind = RawKind::File(1)),
            "a run out of the order of first use"
        );
        assert_eq!(
            what(&|_, _, entries| entries[7].kind = RawKind::File(4)),
            "a run out of the order of first use"
        );
        assert_eq!(
            what(&|_, _, entries| entries[7].kind = RawKind::File(2)),
            "a run no file takes"
        );
        assert_eq!(
            what(&|_, _, entries| entries[4].kind = RawKind::Link(vec![b'a'; 4096])),
            "a link's target past 4095 bytes"
        );
        assert_eq!(
            what(&|_, _, entries| entries[0].kind = RawKind::Other(9)),
            "no kind of entry"
        );
        for target in ["etc", "etc/d", "missing"] {
            assert_eq!(
                what(&|_, _, entries| entries[3].kind = RawKind::HardLink(target)),
                "a hard link to no file of the pack",
                "{target}"
            );
        }
        assert_eq!(
            what(&|_, _, entries| entries[5].xattrs.swap(0, 1)),
            "an attribute out of order, or twice"
        );
        assert_eq!(
            what(&|_, _, entries| entries[5].xattrs[2] = entries[5].xattrs[1].clone()),
            "an attribute out of order, or twice"
        );
        assert_eq!(
            what(&|_, _, entries| entries[0].xattrs = vec![(b"system.x".to_vec(), Vec::new())]),
            "an attribute an image cannot carry"
        );
    }

    /// Requirement: a table is of a tree an image holds, one way: nothing
    /// beneath a file or a link, a hard link with its file's fields, a run
    /// kept as it was under one digest, an empty run named as nothing is.
    /// Technique: error guessing over the grammar, one fault each. Oracle:
    /// what the refusal says is not as the form has it.
    #[test]
    fn a_table_of_what_an_image_holds_otherwise_is_refused_naming_what() {
        let what = |fault: Fault<'_>| faulted(fault).what;
        // Beneath a file, and beneath a link.
        assert_eq!(
            what(&|_, _, entries| entries.insert(2, raw("etc/a/x", 0o755, RawKind::Directory))),
            "a path beneath a file or a link"
        );
        assert_eq!(
            what(&|_, _, entries| entries.insert(5, raw("etc/d/x", 0o755, RawKind::Directory))),
            "a path beneath a file or a link"
        );
        // A hard link whose fields are not its file's.
        let faults: [&dyn Fn(&mut RawEntry); 5] = [
            &|entry| entry.mode = 0o600,
            &|entry| entry.owners = (1, 0),
            &|entry| entry.owners = (0, 1),
            &|entry| entry.mtime = 1,
            &|entry| entry.xattrs = vec![(b"user.a".to_vec(), Vec::new())],
        ];
        for fault in faults {
            assert_eq!(
                what(&|_, _, entries| fault(&mut entries[3])),
                "a hard link whose fields are not its file's"
            );
        }
        // hello's run, kept as it was, under another run's stored digest.
        assert_eq!(
            what(&|_, runs, _| runs[0].stored = runs[1].stored),
            "a run kept as it was whose two digests differ"
        );
        assert_eq!(
            what(&|_, runs, _| {
                runs[2].content = digest::content(b"x");
                runs[2].stored = runs[2].content;
            }),
            "an empty run not named as nothing is"
        );
    }

    /// Requirement: the compressor's description is read at every length
    /// its field holds, as the writer writes it. Technique: boundary value
    /// analysis, a byte and the field's largest. Oracle: the description.
    #[test]
    fn a_description_is_read_at_every_length_its_field_holds() {
        let example = Example::new();
        let pack = write(&example.tree(), &zstd()).expect("written");
        let (runs, entries) = expected(&example, &pack);
        for description in ["z".to_owned(), "z".repeat(65_535)] {
            let contents = read(&table(&description, &runs, &entries)).expect("read");
            assert_eq!(contents.compressor(), description);
        }
    }

    /// Requirement: a table names no more of anything than its bytes could
    /// hold, and every cut of it is refused, never read short. Technique:
    /// boundary value analysis at every length of the example's table, and
    /// counts past what is left. Oracle: the grammar's fewest bytes per
    /// thing.
    #[test]
    fn a_table_cut_anywhere_or_counting_past_its_bytes_is_refused() {
        let example = Example::new();
        let pack = write(&example.tree(), &zstd()).expect("written");
        let whole = pack.contents();
        for cut in 0..whole.len() {
            assert!(read(&whole[..cut]).is_err(), "{cut}");
        }
        assert_eq!(read(&whole[..4]).expect_err("cut").what, "the magic");
        let mut magic = whole.to_vec();
        magic[0] = b'b';
        assert_eq!(
            read(&magic).expect_err("magic"),
            Unread {
                at: 0,
                what: "no pack's magic"
            }
        );
        let mut block = whole.to_vec();
        block[8..12].copy_from_slice(&131_072_u32.to_le_bytes());
        assert_eq!(
            read(&block).expect_err("block"),
            Unread {
                at: 8,
                what: "a block size other than the image's"
            }
        );
        let mut compressor = whole.to_vec();
        compressor[12..14].copy_from_slice(&4_u16.to_le_bytes());
        assert_eq!(
            read(&compressor).expect_err("compressor").what,
            "a compressor other than zstd"
        );
        let runs_at = 16 + zstd().to_string().len();
        let mut runs = whole.to_vec();
        runs[runs_at..runs_at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(read(&runs).expect_err("runs").what, "the runs");
        let entries_at = whole.len() - entries_bytes(&example, &pack);
        let mut entries = whole.to_vec();
        entries[entries_at..entries_at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(read(&entries).expect_err("entries").what, "the entries");
        let mut counted = table(
            &zstd().to_string(),
            &[],
            &[raw("a", 0o755, RawKind::Directory)],
        );
        // The entry's attribute count, past what follows it.
        let count_at = counted.len() - 3;
        counted[count_at..count_at + 2].copy_from_slice(&u16::MAX.to_le_bytes());
        assert_eq!(
            read(&counted).expect_err("attributes").what,
            "more attributes than the table holds"
        );
    }

    /// The bytes of the example's entries, with their count.
    fn entries_bytes(example: &Example, pack: &Pack) -> usize {
        let (_, entries) = expected(example, pack);
        table("", &[], &entries).len() - table("", &[], &[]).len() + 4
    }

    /// Requirement: a run's bytes are taken only where they are the bytes
    /// its stored digest names and decompress to the bytes its content's
    /// digest names; a refusal names the pack and the path. Technique:
    /// error guessing, a breaker per check. Oracle: the refusal's kind,
    /// pack and path.
    #[test]
    fn a_run_whose_bytes_differ_from_its_digests_is_refused_naming_the_pack_and_the_path() {
        let example = Example::new();
        let pack = write(&example.tree(), &zstd()).expect("written");
        let contents = read(pack.bytes()).expect("read");
        let name = pack.digest();
        let range = contents.runs()[1].range(contents.length());
        let stored = pack.bytes()[usize::try_from(range.start).expect("start")
            ..usize::try_from(range.end).expect("end")]
            .to_vec();
        let mut flipped = stored.clone();
        flipped[10] ^= 1;
        let refused = contents.run(&name, 1, &flipped).expect_err("refused");
        assert!(
            matches!(&refused, Refused::Run { pack, path, why: Why::Stored }
                if *pack == atomos_hexadecimal::encode(name) && path == "usr/big"),
            "{refused:?}"
        );
        assert_eq!(
            atomos_error::said(&refused),
            format!(
                "squashfs pack {}: the run of \"usr/big\" is refused: its bytes are not the ones \
                 its stored digest names",
                atomos_hexadecimal::encode(name)
            )
        );
        assert!(matches!(
            contents.run(&name, 4, &stored),
            Err(Refused::Unlisted { index: 4, .. })
        ));

        // Tables whose words or digests do not fit the bytes they name.
        let data = compressible(1000);
        let block = Zstd::default().compress(&data).expect("compressed");
        let word = u32::try_from(block.len()).expect("a word");
        // Its two digests disagree: the bytes are the stored digest's, and
        // decompress to other bytes than the content's.
        let other = digest::content(b"other");
        assert!(matches!(
            refused_run(other, 1000, &block, word),
            Why::Content
        ));
        // Shorter than its words say, or longer.
        let content = digest::content(&data);
        let short = &block[..block.len() - 1];
        assert!(matches!(
            refused_run(content, 1000, short, word),
            Why::Length
        ));
        let mut longer = block.clone();
        longer.push(0);
        assert!(matches!(
            refused_run(content, 1000, &longer, word),
            Why::Length
        ));
    }

    /// Why the run of one file `f`, its table naming `content`, `length`
    /// and the one block `word`, and the stored digest of `stored`, is
    /// refused from `stored`.
    fn refused_run(content: [u8; 32], length: u64, stored: &[u8], word: u32) -> Why {
        let run = RawRun {
            content,
            stored: digest::content(stored),
            length,
            words: vec![word],
        };
        let table = table(
            &zstd().to_string(),
            &[run],
            &[raw("f", 0o644, RawKind::File(0))],
        );
        let contents = read(&table).expect("read");
        match contents.run(&[0; 32], 0, stored).expect_err("refused") {
            Refused::Run { why, path, .. } => {
                assert_eq!(path, "f");
                why
            }
            other => panic!("{other:?}"),
        }
    }

    /// Requirement: a compressed block is taken only as one zstd frame as
    /// libzstd writes a block given whole -- naming its place's length, its
    /// window no larger, nothing after it -- and only where it decompresses;
    /// a refusal names the path. Technique: error guessing, a breaker per
    /// check, each under its true stored digest. Oracle: the refusal's
    /// kind.
    #[test]
    fn a_block_not_one_frame_naming_its_length_is_refused_naming_the_path() {
        let data = compressible(1000);
        let content = digest::content(&data);
        let block = Zstd::default().compress(&data).expect("compressed");
        let word = |bytes: &[u8]| u32::try_from(bytes.len()).expect("a word");
        // No zstd frame at all.
        let garbage = vec![0x55; 40];
        assert!(matches!(
            refused_run(content, 1000, &garbage, 40),
            Why::Frame
        ));
        // A frame that names less than its place.
        let more = digest::content(&compressible(2000));
        assert!(matches!(
            refused_run(more, 2000, &block, word(&block)),
            Why::Frame
        ));
        // A frame libzstd reads, whose window is not its content: a kernel
        // holds a block's window to the block.
        let windowed = frame(0x00, &[0x58], &[(1, 1, b"a")]);
        let a = digest::content(&[b'a'; 1000]);
        assert!(matches!(
            refused_run(a, 1000, &windowed, word(&windowed)),
            Why::Frame
        ));
        // One frame as the writer writes it, and a second, empty one after.
        let mut twice = block.clone();
        twice.extend_from_slice(&frame(0x20, &[0], &[(1, 0, b"")]));
        assert!(matches!(
            refused_run(content, 1000, &twice, word(&twice)),
            Why::Frame
        ));
        // A frame of the right form whose block does not decompress.
        let broken = frame(0x60, &744_u16.to_le_bytes(), &[(1, 2, &[0xff; 20])]);
        assert!(matches!(
            refused_run(content, 1000, &broken, word(&broken)),
            Why::Block(_)
        ));
    }

    /// A zstd frame of `descriptor`, its window or size `named` and its
    /// `blocks` -- each last or not, its type and its bytes, a run-length
    /// block standing for 1000 (RFC 8878, 3.1.1).
    fn frame(descriptor: u8, named: &[u8], blocks: &[(u32, u32, &[u8])]) -> Vec<u8> {
        let mut out = 0xFD2F_B528_u32.to_le_bytes().to_vec();
        out.push(descriptor);
        out.extend_from_slice(named);
        for (last, kind, bytes) in blocks {
            let size = if *kind == 1 {
                1000
            } else {
                u32::try_from(bytes.len()).expect("a size")
            };
            let header = last | (kind << 1) | (size << 3);
            out.extend_from_slice(&header.to_le_bytes()[..3]);
            out.extend_from_slice(bytes);
        }
        out
    }

    /// Requirement: a pack read whole is exactly its table and its runs.
    /// Technique: error guessing. Oracle: the refusal's kind and figures.
    #[test]
    fn a_pack_with_more_or_less_than_its_runs_after_its_table_is_refused() {
        let example = Example::new();
        let pack = write(&example.tree(), &zstd()).expect("written");
        let mut longer = pack.bytes().to_vec();
        longer.push(0);
        let refused = unpack(&longer, &pack.digest()).expect_err("refused");
        let runs = read(pack.bytes()).expect("read").stored_length();
        assert!(
            matches!(&refused, Refused::Length { found, runs: lying, pack: name }
                if *found == runs + 1 && *lying == runs && *name == atomos_hexadecimal::encode(pack.digest())),
            "{refused:?}"
        );
        assert!(matches!(
            unpack(&pack.bytes()[..pack.bytes().len() - 1], &pack.digest()),
            Err(Refused::Length { .. })
        ));
        assert!(matches!(
            unpack(b"atompac", &pack.digest()),
            Err(Refused::Contents(_))
        ));
        // Another table than the one named: refused before a run is read.
        let other = unpack(pack.bytes(), &[0; 32]).expect_err("refused");
        assert_eq!(
            other.to_string(),
            format!(
                "squashfs pack: its table of contents is {}, not the {} named",
                atomos_hexadecimal::encode(pack.digest()),
                atomos_hexadecimal::encode([0; 32])
            )
        );
        let mut flipped = pack.bytes().to_vec();
        let last = flipped.len() - 1;
        flipped[last] ^= 1;
        assert!(matches!(
            unpack(&flipped, &pack.digest()),
            Err(Refused::Run {
                why: Why::Stored,
                ..
            })
        ));
    }

    /// Requirement: the release's compressor is pinned -- the runs of a
    /// fixed corpus are the same bytes as the day the golden file was
    /// blessed, so that a libzstd that compresses them otherwise is found
    /// here, before a release ships runs every machine would fetch again
    /// (decision 0306: the compressor changed only on purpose, its new
    /// bytes announced as one full fetch). Technique: golden file of every
    /// run's content digest, stored digest and lengths. Oracle: the bytes
    /// libzstd wrote at the level, the day the file was blessed.
    #[test]
    fn the_pinned_compressor_writes_the_corpus_s_runs_as_blessed() {
        let text = compressible(200_000);
        let counted: Vec<u8> = (0..25_000_u32).flat_map(u32::to_le_bytes).collect();
        let zeros = vec![0; 65_536];
        let random = incompressible(70_000, 11);
        let tail = compressible(3_000);
        let mut tree = Tree::new();
        for (path, data) in [
            ("counted", &counted),
            ("random", &random),
            ("tail", &tail),
            ("text", &text),
            ("zeros", &zeros),
        ] {
            tree.add(path, node(0o644, Content::File(data)))
                .expect("added");
        }
        let pack = write(&tree, &zstd()).expect("written");
        let contents = read(pack.bytes()).expect("read");
        let lines: Vec<String> = contents
            .runs()
            .iter()
            .map(|run| {
                format!(
                    "{} {} {} {}\n",
                    atomos_hexadecimal::encode(run.content),
                    atomos_hexadecimal::encode(run.stored),
                    run.length,
                    run.stored_length()
                )
            })
            .collect();
        let lines = lines.concat();
        atomos_testkit::golden::held(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/golden/pack/compressor.txt"),
            format!("zstd at level {LEVEL}\n{lines}"),
        );
    }

    /// Requirement: the entries read are the tree's paths with their kinds.
    /// Technique: example. Oracle: the example tree.
    #[test]
    fn a_table_names_each_path_with_its_kind() {
        let example = Example::new();
        let pack = write(&example.tree(), &zstd()).expect("written");
        let contents: Contents = read(pack.bytes()).expect("read");
        let kinds: Vec<(&str, &Kind)> = contents
            .entries()
            .iter()
            .map(|Entry { path, kind, .. }| (path.as_str(), kind))
            .collect();
        assert_eq!(
            kinds,
            [
                ("etc", &Kind::Directory),
                ("etc/a", &Kind::File(0)),
                ("etc/b", &Kind::File(0)),
                ("etc/c", &Kind::HardLink("etc/a".to_owned())),
                ("etc/d", &Kind::Symlink(b"a".to_vec())),
                ("usr/big", &Kind::File(1)),
                ("usr/empty", &Kind::File(2)),
                ("usr/random", &Kind::File(3)),
            ]
        );
    }

    /// Requirement: a link's target is held to the one bound a tree holds
    /// it to: the longest target a tree takes is packed and read back, and
    /// one byte more is refused. Technique: boundary value analysis at the
    /// bound, written and read. Oracle: the tree's bound, `LINK_TARGET`.
    #[test]
    fn a_link_target_as_long_as_a_tree_holds_is_packed_and_read_back() {
        let longest = vec![b'a'; crate::squashfs::write::LINK_TARGET];
        let mut tree = Tree::new();
        tree.add("l", node(0o777, Content::Symlink(longest.clone())))
            .expect("the longest a tree takes");
        let pack = write(&tree, &zstd()).expect("written");
        let contents = read(pack.bytes()).expect("read back");
        assert_eq!(contents.entries()[0].kind, Kind::Symlink(longest.clone()));
        let mut longer = longest;
        longer.push(b'a');
        assert!(matches!(
            Tree::new().add("l", node(0o777, Content::Symlink(longer))),
            Err(crate::squashfs::write::Error::LongLink { length: 4096, .. })
        ));
    }
}
