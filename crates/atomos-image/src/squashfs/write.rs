// SPDX-License-Identifier: Apache-2.0

//! Putting an image together: the tree in, the bytes out.
//!
//! ## The order everything has to happen in
//!
//! Each layer needs the one below it to be finished first, and the chain runs
//! the opposite way from how a person reads a filesystem:
//!
//! 1. **File data**, because a file's inode records where its blocks are.
//! 2. **Inodes, depth first, children before parents**, because a directory's
//!    listing names where each child's inode sits, and a directory's own inode
//!    names where its listing sits. The root is therefore the last inode
//!    written, and its reference is what the superblock carries.
//! 3. **The tables**, which collect what steps 1 and 2 accumulated.
//! 4. **The superblock**, which is at the front of the file and known only at
//!    the end — so it is written by seeking back, which is why this takes a
//!    [`Write`] that can also [`Seek`].
//!
//! ## What the output is, and is not
//!
//! The image is written out as it is produced, not assembled whole and then
//! written: [`write()`] to anything that can seek -- the build's buffer,
//! which becomes the system's slot and is hashed for its verity partition
//! where it lies (decision 0061). File contents arrive as slices, which is
//! what a memory map gives you, so the caller decides whether a file is read
//! or mapped.
//!
//! ## Files with the same contents
//!
//! Stored once, as `mksquashfs` stores them: the second file's inode names
//! the first's blocks and tail, and is a file of its own all the same -- its
//! own inode, owner, mode and attributes; two files with one content are not
//! one file, which is what a hard link says. The format needs nothing else,
//! and the image holds the bytes once, and so does its slot and the page
//! cache that reads it: a Debian image has a few megabytes of such twins, and a
//! container's image written once per range of ids has its whole self
//! ([measurement 0057]).
//!
//! [measurement 0057]: ../../../../docs/measurements/0057-files-stored-once.md
//!
//! ## Deliberately absent
//!
//! **The export table.** It exists so an image can be NFS-exported by inode
//! number. Nothing here is exported over NFS, and writing a table for that is
//! writing a table nobody reads.

use std::collections::{BTreeMap, HashMap};
use std::hash::{DefaultHasher, Hash as _, Hasher as _};
use std::io::{Seek, SeekFrom, Write};

use super::directory::{self, Unnameable};
use super::inode::{self, EntryType, Header, ListingSize, NO_FRAGMENT};
use super::metadata::{self, Reference, Unwritten};
use super::tables::{self, Attribute, Fragment, Ids, UNCOMPRESSED, Xattrs, held};
use super::{Compressor, Uncompressed, Undescribable};

/// The size of a data block. Fixed, not chosen: one block size is the whole
/// reason this writer is small enough to own ([decision 0005]).
///
/// 64 KiB ([Q-024], [measurement 0196]): the principle is that an image is
/// compressed once and read countless times, so reading wins. A machine
/// reads its system from its slot through dm-verity ([decision 0061]), and
/// there a random 4 KiB read that misses the page cache takes 28 to 36 %
/// less time than at 128 KiB, reads 41 to 46 % fewer bytes from the disk
/// and grows the page cache by a third less, for an image 1.9 to 3.6 %
/// larger -- a slot's room and a download, no longer memory, which is what
/// [measurement 0005] weighed when the image was held in RAM.
///
/// [Q-024]: ../../../../docs/QUESTIONS.md
/// [measurement 0196]: ../../../../docs/measurements/0196-the-system-read-from-its-slot.md
/// [measurement 0005]: ../../../../docs/measurements/0005-block-size.md
/// [decision 0061]: ../../../../docs/decisions/0061-the-system-on-partitions-of-its-own.md
/// [decision 0005]: ../../../../docs/decisions/0005-own-squashfs-writer.md
pub const BLOCK_SIZE: u32 = 64 * 1024;

/// The longest link target Linux holds, and so a tree and a pack: the
/// kernel refuses a squashfs link past a page as damaged.
pub(super) const LINK_TARGET: usize = 4095;

/// The magic at the front of every squashfs image: `hsqs`.
const MAGIC: u32 = 0x7371_7368;

/// The block size's power of two, which the superblock records beside it
/// and a reader checks against it: computed from [`BLOCK_SIZE`] when the
/// writer is compiled, so that the two cannot disagree.
const BLOCK_LOG: u16 = {
    assert!(
        BLOCK_SIZE.is_power_of_two(),
        "a squashfs block size is a power of two"
    );
    // At most 31, which its low byte holds whole: the narrowing a constant
    // can make, where `TryFrom` cannot be called.
    let [log, ..] = BLOCK_SIZE.trailing_zeros().to_le_bytes();
    u16::from_le_bytes([log, 0])
};

/// The superblock is fixed at 96 bytes, and the data area begins after it.
const SUPERBLOCK_SIZE: usize = 96;

/// squashfs pads the image out to this, so that it can be mounted from a
/// device whose block size is larger than the filesystem's. A power of two
/// in sixteen bits, so that it divides 65536: a position's remainder by it
/// is then its low sixteen bits' ([`padding_after`]).
const IMAGE_PADDING: u16 = 4096;

const _: () = assert!(
    IMAGE_PADDING.is_power_of_two(),
    "the image padding divides 65536"
);

/// What a path holds.
#[derive(Debug)]
pub enum Content<'a> {
    /// A directory. Parents are created automatically.
    Directory,
    /// A regular file, whose contents the caller owns — a slice, so that a
    /// memory-mapped file needs no copy.
    File(&'a [u8]),
    /// A symbolic link, stored verbatim and never resolved.
    Symlink(Vec<u8>),
    /// Another name for a file added earlier, given by its path.
    ///
    /// This is how hard links are expressed, and it is expressed rather than
    /// detected: two files with identical contents are not the same file, and
    /// a writer that decided otherwise would silently change what the image
    /// means.
    HardLink(String),
}

/// One thing in the tree.
#[derive(Debug)]
pub struct Node<'a> {
    /// Permission bits only.
    pub mode: u16,
    /// Owning user.
    pub uid: u32,
    /// Owning group.
    pub gid: u32,
    /// Seconds since the epoch, given rather than read from a clock.
    pub mtime: u32,
    /// Extended attributes, if any.
    pub xattrs: Vec<Attribute>,
    /// What lives here.
    pub content: Content<'a>,
}

impl Node<'_> {
    /// A directory with the given mode, owned by root.
    #[must_use]
    pub fn directory(mode: u16) -> Self {
        Self {
            mode,
            uid: 0,
            gid: 0,
            mtime: 0,
            xattrs: Vec::new(),
            content: Content::Directory,
        }
    }
}

/// What can go wrong.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A path an image cannot carry.
    #[error("squashfs: {path:?} is not a usable path: {why}")]
    Path {
        /// The path as given.
        path: String,
        /// What is wrong with it.
        why: &'static str,
    },

    /// Two nodes at one path.
    #[error("squashfs: {0:?} was added twice; the second would silently win")]
    Duplicate(String),

    /// A hard link to something that is not there, or is not a file.
    #[error("squashfs: {link:?} is a hard link to {target:?}, which {why}")]
    Link {
        /// The link.
        link: String,
        /// What it names.
        target: String,
        /// Why that does not work.
        why: &'static str,
    },

    /// A symlink whose target is longer than Linux holds.
    #[error(
        "squashfs: {path:?} is a link to a target of {length} bytes, and Linux holds one to {most}",
        most = LINK_TARGET
    )]
    LongLink {
        /// The link.
        path: String,
        /// How long its target is.
        length: usize,
    },

    /// More owners than the id table can index.
    #[error("squashfs: {0}")]
    Owners(Undescribable),

    /// Extended attributes the attribute table cannot describe.
    #[error("squashfs: {path}: {why}")]
    Attributes {
        /// The node that carries them.
        path: String,
        /// What the table cannot describe.
        why: Undescribable,
    },

    /// A name a directory listing cannot hold.
    #[error("squashfs: {0}")]
    Unnameable(Unnameable),

    /// A number wider than the field the format keeps it in: refused,
    /// never written clamped or zeroed for a reader to trust.
    #[error("squashfs: {0}")]
    Unheld(Undescribable),

    /// The compressor refused.
    #[error("squashfs: {0}")]
    Uncompressed(Uncompressed),

    /// A thread compressing blocks ended without a result.
    #[error("squashfs: a compression thread stopped without saying why")]
    Stopped,

    /// Writing out failed.
    #[error("squashfs: writing the image")]
    Io(#[from] std::io::Error),
}

impl From<Unwritten> for Error {
    /// A metadata stream's refusal, as the write's: the compressor's, or a
    /// number its field does not hold.
    fn from(error: Unwritten) -> Self {
        match error {
            Unwritten::Uncompressed(error) => Self::Uncompressed(error),
            Unwritten::Unheld(error) => Self::Unheld(error),
        }
    }
}

/// A tree waiting to be written.
#[derive(Debug, Default)]
pub struct Tree<'a> {
    nodes: BTreeMap<String, Node<'a>>,
}

impl<'a> Tree<'a> {
    /// An empty tree. It still has a root.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Add one node.
    ///
    /// Paths are relative to the image root, with or without a leading slash.
    ///
    /// # Errors
    ///
    /// [`Error::Path`] or [`Error::Duplicate`].
    pub fn add(&mut self, path: &str, node: Node<'a>) -> Result<(), Error> {
        let path = normalise(path)?;
        if let Content::Symlink(target) = &node.content
            && target.len() > LINK_TARGET
        {
            return Err(Error::LongLink {
                path,
                length: target.len(),
            });
        }
        if self.nodes.contains_key(&path) {
            return Err(Error::Duplicate(path));
        }
        self.nodes.insert(path, node);
        Ok(())
    }

    /// Every node added, by its path as the image stores it, in the order of
    /// paths: what a pack's table of contents lists ([`super::pack`]).
    pub fn nodes(&self) -> impl Iterator<Item = (&str, &Node<'a>)> {
        self.nodes.iter().map(|(path, node)| (path.as_str(), node))
    }
}

/// Write `tree` as a squashfs image.
///
/// # Errors
///
/// [`Error`], which names the path involved wherever there is one.
pub fn write<W: Write + Seek>(
    tree: &Tree<'_>,
    out: &mut W,
    compressor: &dyn Compressor,
) -> Result<(), Error> {
    Writer::new(tree, compressor).run(out)
}

/// The tree, arranged the way the format needs it.
struct Layout<'a> {
    /// Every path, with its node, in sorted order. Directories that were
    /// implied rather than declared are in here too.
    nodes: BTreeMap<String, Resolved<'a>>,
}

/// One node after implied directories have been filled in and hard links have
/// been pointed at their target.
struct Resolved<'a> {
    node: Option<&'a Node<'a>>,
    /// For a hard link, the path it is another name for.
    links_to: Option<String>,
    /// How many names refer to this, counting itself.
    links: u32,
}

impl Resolved<'_> {
    /// A path with no node of its own is a directory that was implied by
    /// something underneath it.
    fn is_directory(&self) -> bool {
        self.node
            .is_none_or(|node| matches!(node.content, Content::Directory))
    }
}

/// The mode an implied directory gets. Same as the initramfs, and for the same
/// reason: a directory nobody described should be the least surprising thing
/// it can be.
const IMPLIED_DIRECTORY_MODE: u16 = 0o755;

struct Writer<'a> {
    compressor: &'a dyn Compressor,
    layout: Layout<'a>,
    ids: Ids,
    xattrs: Xattrs,
    fragments: Vec<Fragment>,
    /// Where each file's data ended up, by path.
    placed: BTreeMap<String, Placed>,
    /// Inode numbers, assigned before anything is written because a directory
    /// records its parent's number and the parent is written after it.
    numbers: BTreeMap<String, u32>,
    /// Where each inode was written, by the path that owns it.
    written: BTreeMap<String, Reference>,
    /// How many inodes there are: the last number given, each made by
    /// [`inode_number`], so the superblock's 32 bits hold it.
    inode_count: u32,
}

/// What a leaf turned out to be, decided once where the content is in hand.
enum Leaf {
    /// A regular file, whose data is already in the image.
    File,
    /// A symbolic link, carrying its target.
    Symlink(Vec<u8>),
}

/// A block that has been through the compressor: its bytes, and the flag that
/// says whether compressing it was worth doing.
pub(super) type Squeezed = (Vec<u8>, u32);

/// One block of the data area, before it is compressed.
enum Unit<'a> {
    /// A whole block of one file.
    Whole(&'a [u8]),
    /// The tails of several files, in one block. Held as the pieces rather
    /// than the joined bytes, so that every tail exists once in memory and the
    /// thread that compresses the fragment is the one that joins it.
    Fragment(Vec<&'a [u8]>),
}

/// Where one file's parts are in the plan, before their sizes are known.
struct FilePlan {
    path: String,
    /// Index of the file's first unit. Its whole blocks follow from there.
    first_unit: usize,
    blocks: usize,
    fragment: u32,
    fragment_offset: u32,
    size: u64,
}

/// Where a file's contents went.
#[derive(Debug, Clone)]
struct Placed {
    blocks_start: u64,
    block_sizes: Vec<u32>,
    fragment: u32,
    fragment_offset: u32,
    size: u64,
}

impl<'a> Writer<'a> {
    fn new(tree: &'a Tree<'a>, compressor: &'a dyn Compressor) -> Self {
        Self {
            compressor,
            layout: Layout::from(tree),
            ids: Ids::default(),
            xattrs: Xattrs::default(),
            fragments: Vec::new(),
            placed: BTreeMap::new(),
            numbers: BTreeMap::new(),
            written: BTreeMap::new(),
            inode_count: 0,
        }
    }

    /// Write the image.
    fn run<W: Write + Seek>(mut self, out: &mut W) -> Result<(), Error> {
        self.check_beneath()?;
        self.check_links()?;
        self.assign_numbers()?;

        let mut position = SUPERBLOCK_SIZE as u64;
        out.seek(SeekFrom::Start(position))?;
        self.write_data(out, &mut position)?;

        let mut inodes = metadata::Writer::new();
        let mut listings = metadata::Writer::new();
        let root = self.write_inodes(&mut inodes, &mut listings)?;

        let inode_table = position;
        let inode_stream = inodes.finish(self.compressor)?;
        out.write_all(&inode_stream)?;
        position += inode_stream.len() as u64;

        let directory_table = position;
        let listing_stream = listings.finish(self.compressor)?;
        out.write_all(&listing_stream)?;
        position += listing_stream.len() as u64;

        let fragment_table = self.write_fragment_table(out, &mut position)?;
        let id_table = self.write_id_table(out, &mut position)?;
        let xattr_table = self.write_xattr_table(out, &mut position)?;

        let used = position;
        pad(out, &mut position)?;

        out.seek(SeekFrom::Start(0))?;
        out.write_all(&self.superblock(
            root,
            used,
            inode_table,
            directory_table,
            fragment_table,
            id_table,
            xattr_table,
        )?)?;
        out.seek(SeekFrom::Start(position))?;
        Ok(())
    }

    /// Give every inode-bearing path a number.
    ///
    /// Before anything is written, because a directory's inode records its
    /// parent's number and the parent is written after it. Leaves first and
    /// then directories deepest first, so that every directory's number is
    /// higher than those of everything inside it, as `mksquashfs` numbers
    /// them. Not quite the order directories are written in, which is a walk
    /// of the tree: the numbers only have to be known, and every directory's
    /// before its parent's.
    fn assign_numbers(&mut self) -> Result<(), Error> {
        let order: Vec<String> = self
            .leaves()
            .into_iter()
            .map(|(path, _)| path)
            .chain(self.directories_inside_out())
            .collect();
        for (index, path) in order.into_iter().enumerate() {
            let number = inode_number(index).map_err(Error::Unheld)?;
            self.numbers.insert(path, number);
            self.inode_count = number;
        }
        Ok(())
    }

    /// Every directory, deepest first, so a parent always follows its
    /// children. Ties are broken by path, so the order does not depend on how
    /// a map happened to iterate (§13).
    fn directories_inside_out(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .layout
            .nodes
            .iter()
            .filter(|(_, resolved)| resolved.is_directory())
            .map(|(path, _)| path.clone())
            .collect();
        out.sort_by(|a, b| depth(b).cmp(&depth(a)).then_with(|| a.cmp(b)));
        out
    }

    /// Nothing is beneath a file or a link: the directory listing it would be
    /// in is one no inode has, and what is written for it is unreachable.
    fn check_beneath(&self) -> Result<(), Error> {
        for path in self.layout.nodes.keys() {
            beneath(path, |above| {
                self.layout
                    .nodes
                    .get(above)
                    .and_then(|resolved| resolved.node)
                    .is_some_and(|node| !matches!(node.content, Content::Directory))
            })?;
        }
        Ok(())
    }

    /// A hard link must name a file that is already there.
    fn check_links(&mut self) -> Result<(), Error> {
        let links: Vec<(String, String)> = self
            .layout
            .nodes
            .iter()
            .filter_map(|(path, resolved)| {
                resolved
                    .links_to
                    .as_ref()
                    .map(|target| (path.clone(), target.clone()))
            })
            .collect();

        for (link, written) in links {
            let refuse = |why| {
                Err(Error::Link {
                    link: link.clone(),
                    target: written.clone(),
                    why,
                })
            };
            let Ok(target) = normalise(&written) else {
                return refuse("is not a usable path");
            };
            let Some(resolved) = self.layout.nodes.get_mut(&target) else {
                return refuse("is not in the image");
            };
            match resolved.node.map(|node| &node.content) {
                // There only because something is beneath it.
                None => return refuse("is a directory"),
                Some(Content::File(_)) => resolved.links += 1,
                Some(Content::HardLink(_)) => return refuse("is itself a hard link"),
                Some(_) => return refuse("is not a regular file"),
            }
            // From here on by the path the tree knows it by. The link is one
            // of the nodes it was read from above.
            self.layout
                .nodes
                .entry(link)
                .and_modify(|resolved| resolved.links_to = Some(target));
        }
        Ok(())
    }

    /// Every file's contents, in path order.
    ///
    /// Three passes over one plan: what the data area will contain is worked
    /// out first, then compressed on every core, then written. The plan is
    /// what makes the middle one safe — every block's place is decided before
    /// any of them is compressed, so the threads decide nothing. The last two
    /// go a window at a time, so that what is held compressed is one window
    /// rather than the whole image.
    fn write_data<W: Write + Seek>(
        &mut self,
        out: &mut W,
        position: &mut u64,
    ) -> Result<(), Error> {
        let files: Vec<(String, &[u8])> = self
            .layout
            .nodes
            .iter()
            .filter_map(|(path, resolved)| match resolved.node?.content {
                Content::File(data) => Some((path.clone(), data)),
                _ => None,
            })
            .collect();

        let (units, plans) = Self::plan_data(&files).map_err(Error::Unheld)?;

        // Where each unit starts, and what size it records. One entry more
        // than there are units, holding the position after the last one, so
        // that a file with no whole blocks of its own still has somewhere to
        // point without asking whether it has any.
        let mut starts = Vec::with_capacity(units.len() + 1);
        let mut sizes = Vec::with_capacity(units.len());
        // A window is enough units for every core to have dozens: few enough
        // that what is held compressed is small, many enough that the cores do
        // not wait on each other at its end.
        let window = cores() * 64;
        for units in units.chunks(window) {
            let squeezed = self.squeeze_all(units)?;
            for (unit, (body, flag)) in units.iter().zip(&squeezed) {
                let start = *position;
                let size = block_word(body, *flag)?;
                out.write_all(body)?;
                *position += body.len() as u64;
                starts.push(start);
                sizes.push(size);
                if matches!(unit, Unit::Fragment(_)) {
                    self.fragments.push(Fragment { start, size });
                }
            }
        }
        starts.push(*position);

        for plan in plans {
            let blocks = plan.first_unit..plan.first_unit + plan.blocks;
            self.placed.insert(
                plan.path,
                Placed {
                    blocks_start: starts[plan.first_unit],
                    block_sizes: sizes[blocks].to_vec(),
                    fragment: plan.fragment,
                    fragment_offset: plan.fragment_offset,
                    size: plan.size,
                },
            );
        }
        Ok(())
    }

    /// What the data area will contain, and where each file's parts sit in it.
    ///
    /// Pure, and the only place that decides layout: a file's whole blocks go
    /// into the data area one after another, and the tail that is left over
    /// joins other files' tails in a fragment. A fragment is closed when the
    /// next tail would not fit, which is why this has to run over the files in
    /// order and cannot be split up.
    ///
    /// A file with the contents of one before it is given that one's blocks
    /// and tail (see the top of this file): the first of each contents keeps
    /// them, so the layout is the files' order's alone. Files are compared
    /// whole, and only those whose length and ends another file has.
    ///
    /// Refused where a fragment's index or a tail's place in it is wider
    /// than its field.
    fn plan_data<'f>(
        files: &'f [(String, &'f [u8])],
    ) -> Result<(Vec<Unit<'f>>, Vec<FilePlan>), Undescribable> {
        let block = BLOCK_SIZE as usize;
        let mut units = Vec::new();
        let mut plans: Vec<FilePlan> = Vec::with_capacity(files.len());
        let mut filling: Vec<&[u8]> = Vec::new();
        let mut filled = 0usize;
        let mut closed = 0usize;
        // How many files have each length: one whose length no other file
        // has has no twin, and its ends are not read.
        let mut lengths: HashMap<usize, u32> = HashMap::new();
        for (_, data) in files {
            *lengths.entry(data.len()).or_default() += 1;
        }
        // Each length and ends seen, with the files that had them, by their
        // place in `files` -- which is their plan's place in `plans`.
        let mut seen: HashMap<(usize, u64), Vec<usize>> = HashMap::new();

        for (index, (path, data)) in files.iter().enumerate() {
            if !data.is_empty() && lengths.get(&data.len()).is_some_and(|count| *count > 1) {
                let alike = seen.entry((data.len(), ends(data))).or_default();
                if let Some(&earlier) = alike.iter().find(|&&earlier| files[earlier].1 == *data) {
                    let twin = &plans[earlier];
                    let plan = FilePlan {
                        path: path.clone(),
                        first_unit: twin.first_unit,
                        blocks: twin.blocks,
                        fragment: twin.fragment,
                        fragment_offset: twin.fragment_offset,
                        size: twin.size,
                    };
                    plans.push(plan);
                    continue;
                }
                alike.push(index);
            }
            let first_unit = units.len();
            let whole = data.len() / block * block;
            units.extend(whole_blocks(data).map(Unit::Whole));

            let tail = &data[whole..];
            let (fragment, fragment_offset) = if tail.is_empty() {
                (NO_FRAGMENT, 0)
            } else {
                if filled + tail.len() > block {
                    units.push(Unit::Fragment(std::mem::take(&mut filling)));
                    filled = 0;
                    closed += 1;
                }
                let place = (fragment_index(closed)?, fragment_offset(filled)?);
                filled += tail.len();
                filling.push(tail);
                place
            };

            plans.push(FilePlan {
                path: path.clone(),
                first_unit,
                blocks: whole / block,
                fragment,
                fragment_offset,
                size: data.len() as u64,
            });
        }
        if !filling.is_empty() {
            units.push(Unit::Fragment(filling));
        }
        Ok((units, plans))
    }

    /// Compress every unit, on as many cores as the machine has.
    ///
    /// The results come back in the order they went in, so the image is the
    /// same whatever the threads did — which is what keeps §13 true on a
    /// machine with a different number of cores.
    ///
    /// §14 asks for parallelism only where a measurement shows it pays, and
    /// then as its own step. This is that step and the whole of it: it is
    /// worth half the writer's wall clock
    /// ([measurement 0004](../../../../docs/measurements/0004-squashfs-writer-against-mksquashfs.md)),
    /// and everything else the writer does stays linear.
    fn squeeze_all(&self, units: &[Unit<'_>]) -> Result<Vec<Squeezed>, Error> {
        on_every_core(units, cores(), |unit| self.squeeze_unit(unit))
    }

    /// Compress one unit, joining a fragment's pieces as it goes.
    fn squeeze_unit(&self, unit: &Unit<'_>) -> Result<Squeezed, Error> {
        match unit {
            Unit::Whole(block) => squeeze(self.compressor, block),
            Unit::Fragment(tails) => squeeze(self.compressor, &tails.concat()),
        }
    }

    /// Leaf inodes first, then directories from the inside out.
    ///
    /// Two reasons, and both are about what has to be known before what:
    ///
    /// A **hard link** is not a copy — it is a second directory entry pointing
    /// at the same inode. So the entry must carry the target's reference, and
    /// the target's inode must already exist when the entry is built. Writing
    /// every leaf before any directory makes that true regardless of where in
    /// the tree the two names sit.
    ///
    /// A **directory** records where its listing is, and its listing records
    /// where each child's inode is. Children first, therefore, and the root
    /// last — which is why the root's reference is the one the superblock
    /// carries.
    fn write_inodes(
        &mut self,
        inodes: &mut metadata::Writer,
        listings: &mut metadata::Writer,
    ) -> Result<Reference, Error> {
        for (path, leaf) in self.leaves() {
            let reference = self.write_leaf(inodes, &path, &leaf)?;
            self.written.insert(path, reference);
        }
        self.write_directory(inodes, listings, "")
    }

    /// One directory, after everything under it.
    fn write_directory(
        &mut self,
        inodes: &mut metadata::Writer,
        listings: &mut metadata::Writer,
        path: &str,
    ) -> Result<Reference, Error> {
        let mut entries = Vec::new();
        let mut subdirectories = 0u32;

        for child in self.children_of(path) {
            let reference = if self.layout.nodes[&child].is_directory() {
                subdirectories += 1;
                self.write_directory(inodes, listings, &child)?
            } else {
                // A leaf, or a hard link to one: either way the inode already
                // exists and this entry points at it.
                self.written[&self.canonical(&child)]
            };
            entries.push(directory::Entry {
                name: file_name(&child).as_bytes().to_vec(),
                inode_block: reference.block,
                inode_offset: reference.offset,
                inode_number: self.numbers[&self.canonical(&child)],
                kind: self.entry_type(&child),
            });
        }

        let listing = directory::encode(&mut entries).map_err(Error::Unnameable)?;
        let at = listings.push(&listing, self.compressor)?;

        let (header, xattr) = self.header_for(path)?;
        let encoded = inode::encode(
            header,
            &inode::Kind::Directory(inode::Directory {
                listing: at,
                size: ListingSize::of(listing.len()).map_err(Error::Unheld)?,
                // Its own name in its parent, its own `.`, and one `..` for
                // each subdirectory.
                links: subdirectories + 2,
                parent: self.numbers[parent_of(path)],
                xattr,
            }),
        )
        .map_err(Error::Unheld)?;
        let reference = inodes.push(&encoded, self.compressor)?;
        self.written.insert(path.to_owned(), reference);
        Ok(reference)
    }

    /// Everything that gets an inode of its own and is not a directory: files
    /// and symlinks, but not the second name of a hard link.
    ///
    /// The kind is decided here, where the content is in hand, so that writing
    /// one has no case left that cannot happen.
    fn leaves(&self) -> Vec<(String, Leaf)> {
        self.layout
            .nodes
            .iter()
            .filter(|(_, resolved)| resolved.links_to.is_none())
            .filter_map(|(path, resolved)| match &resolved.node?.content {
                Content::Symlink(target) => Some((path.clone(), Leaf::Symlink(target.clone()))),
                Content::File(_) => Some((path.clone(), Leaf::File)),
                Content::Directory | Content::HardLink(_) => None,
            })
            .collect()
    }

    /// A file or a symlink.
    fn write_leaf(
        &mut self,
        inodes: &mut metadata::Writer,
        path: &str,
        leaf: &Leaf,
    ) -> Result<Reference, Error> {
        let links = self.layout.nodes[path].links;
        let (header, xattr) = self.header_for(path)?;
        let kind = match leaf {
            Leaf::Symlink(target) => inode::Kind::Symlink(inode::Symlink {
                target: target.clone(),
                links,
                xattr,
            }),
            Leaf::File => {
                let placed = self.placed[path].clone();
                Self::file_kind(&placed, links, xattr)
            }
        };

        let encoded = inode::encode(header, &kind).map_err(Error::Unheld)?;
        Ok(inodes.push(&encoded, self.compressor)?)
    }

    fn file_kind(placed: &Placed, links: u32, xattr: u32) -> inode::Kind {
        inode::Kind::File(inode::File {
            blocks_start: placed.blocks_start,
            block_sizes: placed.block_sizes.clone(),
            fragment: placed.fragment,
            fragment_offset: placed.fragment_offset,
            size: placed.size,
            links,
            xattr,
        })
    }

    /// The path whose inode a name refers to: itself, or the target it is a
    /// second name for.
    fn canonical(&self, path: &str) -> String {
        self.layout.nodes[path]
            .links_to
            .clone()
            .unwrap_or_else(|| path.to_owned())
    }

    fn entry_type(&self, path: &str) -> EntryType {
        match self.layout.nodes[path].node.map(|node| &node.content) {
            Some(Content::Symlink(_)) => EntryType::Symlink,
            Some(Content::File(_) | Content::HardLink(_)) => EntryType::File,
            Some(Content::Directory) | None => EntryType::Directory,
        }
    }

    /// The common header, and the attribute index that goes with it.
    fn header_for(&mut self, path: &str) -> Result<(Header, u32), Error> {
        let (mode, uid, gid, mtime, xattrs) = match self.layout.nodes[path].node {
            Some(node) => (
                node.mode,
                node.uid,
                node.gid,
                node.mtime,
                node.xattrs.clone(),
            ),
            None => (IMPLIED_DIRECTORY_MODE, 0, 0, 0, Vec::new()),
        };
        let uid = self.ids.index_of(uid).map_err(Error::Owners)?;
        let gid = self.ids.index_of(gid).map_err(Error::Owners)?;
        // With the path in front of it: which attribute the format has no
        // number for is half the answer, and *which file carries it* is the
        // half somebody needs to do anything about it (§6).
        let xattr = self
            .xattrs
            .index_of(&xattrs)
            .map_err(|why| Error::Attributes {
                path: path.to_owned(),
                why,
            })?;
        Ok((
            Header {
                mode,
                uid,
                gid,
                mtime,
                number: self.numbers[path],
            },
            xattr,
        ))
    }

    /// A directory's entries, in order.
    ///
    /// Everything under a directory sorts together, so it is one range of the
    /// map rather than a pass over every node: once per directory, a pass over
    /// all of them was the writer's one quadratic loop.
    fn children_of(&self, path: &str) -> Vec<String> {
        let prefix = if path.is_empty() {
            String::new()
        } else {
            format!("{path}/")
        };
        self.layout
            .nodes
            .range::<str, _>((
                std::ops::Bound::Included(prefix.as_str()),
                std::ops::Bound::Unbounded,
            ))
            .map(|(candidate, _)| candidate)
            .take_while(|candidate| candidate.starts_with(&prefix))
            .filter(|candidate| {
                candidate.len() > prefix.len() && !candidate[prefix.len()..].contains('/')
            })
            .cloned()
            .collect()
    }

    fn write_fragment_table<W: Write + Seek>(
        &self,
        out: &mut W,
        position: &mut u64,
    ) -> Result<u64, Error> {
        if self.fragments.is_empty() {
            return Ok(u64::MAX);
        }
        let encoded = tables::encode_fragments(&self.fragments, self.compressor)?;
        write_table(out, position, &encoded.stream, &encoded.block_starts)
    }

    fn write_id_table<W: Write + Seek>(
        &self,
        out: &mut W,
        position: &mut u64,
    ) -> Result<u64, Error> {
        let encoded = self.ids.encode(self.compressor)?;
        write_table(out, position, &encoded.stream, &encoded.block_starts)
    }

    /// The attribute table, which is two streams and a header of its own.
    fn write_xattr_table<W: Write + Seek>(
        &self,
        out: &mut W,
        position: &mut u64,
    ) -> Result<u64, Error> {
        if self.xattrs.is_empty() {
            return Ok(u64::MAX);
        }
        let (pairs, ids) = self.xattrs.encode(self.compressor)?;

        let pairs_start = *position;
        out.write_all(&pairs)?;
        *position += pairs.len() as u64;

        let ids_start = *position;
        out.write_all(&ids.stream)?;
        *position += ids.stream.len() as u64;

        // The header the superblock points at: where the pairs are, how many
        // sets there are, and then the block offsets of the id stream.
        let table = *position;
        out.write_all(&pairs_start.to_le_bytes())?;
        out.write_all(&self.xattrs.count().to_le_bytes())?;
        out.write_all(&0u32.to_le_bytes())?;
        *position += 16;
        for start in &ids.block_starts {
            out.write_all(&(ids_start + u64::from(*start)).to_le_bytes())?;
            *position += 8;
        }
        Ok(table)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Seven addresses, and the superblock wants all of them."
    )]
    fn superblock(
        &self,
        root: Reference,
        used: u64,
        inode_table: u64,
        directory_table: u64,
        fragment_table: u64,
        id_table: u64,
        xattr_table: u64,
    ) -> Result<Vec<u8>, Error> {
        let fragments = fragment_count(self.fragments.len()).map_err(Error::Unheld)?;
        let mut out = Vec::with_capacity(SUPERBLOCK_SIZE);
        out.extend_from_slice(&MAGIC.to_le_bytes());
        out.extend_from_slice(&self.inode_count.to_le_bytes());
        // The image's time, given rather than read: every field that would
        // record when the build happened is zero (§13).
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&BLOCK_SIZE.to_le_bytes());
        out.extend_from_slice(&fragments.to_le_bytes());
        out.extend_from_slice(&self.compressor.id().to_le_bytes());
        out.extend_from_slice(&BLOCK_LOG.to_le_bytes());
        out.extend_from_slice(&self.flags().to_le_bytes());
        out.extend_from_slice(&self.ids.count().to_le_bytes());
        out.extend_from_slice(&4u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&root.packed().to_le_bytes());
        out.extend_from_slice(&used.to_le_bytes());
        out.extend_from_slice(&id_table.to_le_bytes());
        out.extend_from_slice(&xattr_table.to_le_bytes());
        out.extend_from_slice(&inode_table.to_le_bytes());
        out.extend_from_slice(&directory_table.to_le_bytes());
        out.extend_from_slice(&fragment_table.to_le_bytes());
        // No export table: it exists so an image can be served over NFS by
        // inode number, and nothing here is.
        out.extend_from_slice(&u64::MAX.to_le_bytes());
        Ok(out)
    }

    /// The flags the superblock records.
    ///
    /// Every one of them is a statement about what this writer did, not a
    /// setting: a flag that disagreed with the bytes would make a reader do
    /// the wrong thing with them.
    fn flags(&self) -> u16 {
        /// Nothing carries extended attributes.
        const NO_XATTRS: u16 = 0x0200;

        /// Files with the same contents are stored once (see the top of
        /// this file) -- whether or not the tree had any.
        const DUPLICATES: u16 = 0x0040;

        if self.xattrs.is_empty() {
            DUPLICATES | NO_XATTRS
        } else {
            DUPLICATES
        }
    }
}

/// A data block compressed, or kept as it is where compressing does not
/// help: the one way every data block is made, the image's and a pack's
/// runs' alike ([`super::pack`]). A pack's block is the one this writer
/// would write for that place of the file at the pack's level with no
/// fragment -- the form an image composed of packs takes (roadmap
/// M15.103), not the one [`write`] gives today, which shares tails in
/// fragments.
///
/// The same rule as metadata blocks, in a different field: the size a
/// block records carries a bit that says it was stored.
pub(super) fn squeeze(compressor: &dyn Compressor, block: &[u8]) -> Result<Squeezed, Error> {
    let compressed = compressor.compress(block).map_err(Error::Uncompressed)?;
    if compressed.len() < block.len() {
        Ok((compressed, 0))
    } else {
        Ok((block.to_vec(), UNCOMPRESSED))
    }
}

/// The size word a block's file records for it: its length on disk, with
/// [`UNCOMPRESSED`] set where it is kept as it was. A block is at most
/// [`BLOCK_SIZE`], below the flag's bit; a longer one is refused, never
/// written as a length a reader would trust.
///
/// # Errors
///
/// [`Error::Unheld`] for a body longer than a block.
pub(super) fn block_word(body: &[u8], flag: u32) -> Result<u32, Error> {
    match u32::try_from(body.len()) {
        Ok(length) if length <= BLOCK_SIZE => Ok(length | flag),
        _ => Err(Error::Unheld(Undescribable::Unheld {
            what: "the bytes of a data block",
            count: body.len(),
        })),
    }
}

/// The number of the inode at `index` in the order inodes are numbered,
/// counting from one: refused where the inode's 32 bits, and the
/// superblock's count of inodes, do not hold it.
fn inode_number(index: usize) -> Result<u32, Undescribable> {
    held(index + 1, "the inodes of one image")
}

/// How many fragments the superblock records: refused where its 32 bits do
/// not hold them.
fn fragment_count(fragments: usize) -> Result<u32, Undescribable> {
    held(fragments, "the fragments of one image")
}

/// The index of the fragment after `closed` closed ones: one less than the
/// fragments there are with it, so held by [`fragment_count`] -- which also
/// keeps every index below [`NO_FRAGMENT`], the value a file's inode reads
/// as no fragment at all.
fn fragment_index(closed: usize) -> Result<u32, Undescribable> {
    Ok(fragment_count(closed + 1)? - 1)
}

/// Where a tail starts in its fragment, after `filled` bytes of other tails,
/// as a file's inode records it in 32 bits.
fn fragment_offset(filled: usize) -> Result<u32, Undescribable> {
    held(filled, "the bytes before a tail in its fragment")
}

/// Write a table's stream followed by the array of offsets into it, and return
/// where that array begins — which is what the superblock points at.
fn write_table<W: Write + Seek>(
    out: &mut W,
    position: &mut u64,
    stream: &[u8],
    block_starts: &[u32],
) -> Result<u64, Error> {
    let stream_start = *position;
    out.write_all(stream)?;
    *position += stream.len() as u64;

    let index = *position;
    for start in block_starts {
        out.write_all(&(stream_start + u64::from(*start)).to_le_bytes())?;
        *position += 8;
    }
    Ok(index)
}

/// Pad the image out so it can be mounted from a device with a larger block
/// size than the filesystem's.
fn pad<W: Write + Seek>(out: &mut W, position: &mut u64) -> Result<(), Error> {
    // Written without a branch: an image that happens to land on a boundary
    // needs no padding, and "write nothing" is what writing an empty slice
    // already means.
    let padding = vec![0u8; padding_after(*position)];
    out.write_all(&padding)?;
    *position += padding.len() as u64;
    Ok(())
}

/// How many bytes bring `position` up to the next multiple of
/// [`IMAGE_PADDING`]: fewer than it, so a count no wider number is narrowed
/// into. The remainder by a divisor of 65536 is the low sixteen bits'
/// remainder.
fn padding_after(position: u64) -> usize {
    let [low, high, ..] = position.to_le_bytes();
    let within = u16::from_le_bytes([low, high]) % IMAGE_PADDING;
    usize::from((IMAGE_PADDING - within) % IMAGE_PADDING)
}

impl<'a> From<&'a Tree<'a>> for Layout<'a> {
    fn from(tree: &'a Tree<'a>) -> Self {
        let mut nodes: BTreeMap<String, Resolved<'a>> = BTreeMap::new();
        // The root always exists, declared or not.
        nodes.insert(
            String::new(),
            Resolved {
                node: None,
                links_to: None,
                links: 1,
            },
        );

        for (path, node) in &tree.nodes {
            // Looked up before anything is made: a directory above is nearly
            // always one an earlier path already brought.
            for parent in ancestors(path) {
                if !nodes.contains_key(parent) {
                    nodes.insert(
                        parent.to_owned(),
                        Resolved {
                            node: None,
                            links_to: None,
                            links: 1,
                        },
                    );
                }
            }
            // As written: whether it is a usable path at all is asked with
            // the rest of the tree's shape, and the refusal names it as given.
            let links_to = match &node.content {
                Content::HardLink(target) => Some(target.clone()),
                _ => None,
            };
            nodes.insert(
                path.clone(),
                Resolved {
                    node: Some(node),
                    links_to,
                    links: 1,
                },
            );
        }
        Self { nodes }
    }
}

/// What a file's length and ends are told apart by before it is compared
/// whole: its first and last four kibibytes, hashed. Not its digest -- the
/// bytes decide, and this only spares comparing files that could not be the
/// same.
fn ends(data: &[u8]) -> u64 {
    const END: usize = 4096;
    let mut hasher = DefaultHasher::new();
    data[..data.len().min(END)].hash(&mut hasher);
    data[data.len().saturating_sub(END)..].hash(&mut hasher);
    hasher.finish()
}

/// The whole blocks of a file, without its tail.
///
/// The tail goes into a fragment with other files' tails, which is a different
/// kind of work and happens while the image is being written.
fn whole_blocks(data: &[u8]) -> impl Iterator<Item = &[u8]> {
    let block = BLOCK_SIZE as usize;
    data[..data.len() / block * block].chunks(block)
}

/// Every directory above a path, outermost first, as parts of it.
fn ancestors(path: &str) -> impl Iterator<Item = &str> {
    path.match_indices('/').map(|(slash, _)| &path[..slash])
}

/// `path` refused where a path above it is one `not_a_directory` says is a
/// file or a link: the directory listing it would be in is one no inode
/// has. The image's check and a pack's, writing and reading, alike.
///
/// # Errors
///
/// [`Error::Path`], naming `path`.
pub(super) fn beneath(path: &str, not_a_directory: impl Fn(&str) -> bool) -> Result<(), Error> {
    if ancestors(path).any(not_a_directory) {
        return Err(Error::Path {
            path: path.to_owned(),
            why: "something above it is a file or a link, not a directory",
        });
    }
    Ok(())
}

/// How many cores the machine has: the threads a block's compression is
/// shared out on.
pub(super) fn cores() -> usize {
    std::thread::available_parallelism().map_or(1, std::num::NonZero::get)
}

/// `each` of `items` on `threads` threads, given back in the order they
/// went in, so that what is made is the same whatever the threads did and
/// however many there were. The image's blocks and a pack's alike.
///
/// One contiguous share per thread rather than a queue: equal shares are
/// within one item of each other, and a queue would want a lock in the one
/// place that exists to go faster.
///
/// # Errors
///
/// The first item's error, in their order; [`Error::Stopped`] where a
/// thread ended without an answer.
pub(super) fn on_every_core<T: Sync, R: Send>(
    items: &[T],
    threads: usize,
    each: impl Fn(&T) -> Result<R, Error> + Sync,
) -> Result<Vec<R>, Error> {
    let share = items.len().div_ceil(threads.max(1)).max(1);
    let each = &each;
    let mut parts: Vec<Result<Vec<R>, Error>> = Vec::new();
    std::thread::scope(|scope| {
        let handles: Vec<_> = items
            .chunks(share)
            .map(|chunk| scope.spawn(move || chunk.iter().map(each).collect()))
            .collect();
        for handle in handles {
            parts.push(handle.join().unwrap_or(Err(Error::Stopped)));
        }
    });
    let mut out = Vec::with_capacity(items.len());
    for part in parts {
        out.extend(part?);
    }
    Ok(out)
}

/// How deep a path sits. The root is zero.
fn depth(path: &str) -> usize {
    if path.is_empty() {
        0
    } else {
        path.matches('/').count() + 1
    }
}

/// The directory a path sits in. The root's is the root.
fn parent_of(path: &str) -> &str {
    match path.rfind('/') {
        Some(slash) => &path[..slash],
        None => "",
    }
}

/// The last component of a path.
fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// A path as the image stores it: relative, no `.` or `..`, no empty part.
pub(super) fn normalise(path: &str) -> Result<String, Error> {
    let trimmed = path.trim_start_matches('/');
    let refuse = |why| {
        Err(Error::Path {
            path: path.to_owned(),
            why,
        })
    };
    if trimmed.is_empty() {
        return refuse("it names nothing, and the root is not something to add");
    }
    if trimmed.ends_with('/') {
        return refuse("a trailing slash: a path here is a name, not a listing");
    }
    for part in trimmed.split('/') {
        match part {
            "" => return refuse("an empty component, from a doubled slash"),
            "." | ".." => return refuse("a relative component; an image has no working directory"),
            _ if part.contains('\0') => return refuse("a NUL byte"),
            // SQUASHFS_NAME_LEN. The field would hold more, and the kernel
            // reads a directory with a longer name as damaged from there on.
            _ if part.len() > 256 => {
                return refuse(
                    "a name of more than 256 bytes, which is the most the kernel reads from a \
                     squashfs directory; past it the rest of the directory reads as damaged",
                );
            }
            _ => {}
        }
    }
    Ok(trimmed.to_owned())
}

#[cfg(test)]
mod tests {
    //! The numbers the writer puts into the superblock and the inodes, at
    //! the edges of their fields, and the superblock read against the
    //! format's layout.

    use std::io::Cursor;

    use super::{
        BLOCK_LOG, BLOCK_SIZE, Error, NO_FRAGMENT, Node, SUPERBLOCK_SIZE, Tree, UNCOMPRESSED,
        Writer, block_word, fragment_count, fragment_index, fragment_offset, inode_number,
        padding_after, write,
    };
    use crate::squashfs::metadata::{Reference, Unwritten};
    use crate::squashfs::{Content, Uncompressed, Undescribable, Zstd};

    /// The bytes of `tree` written as an image.
    fn image(tree: &Tree<'_>) -> Vec<u8> {
        let mut out = Cursor::new(Vec::new());
        write(tree, &mut out, &Zstd::default()).unwrap();
        out.into_inner()
    }

    /// Requirement: an inode's number, and so the superblock's count, is held
    /// to 32 bits, counting from one. Technique: boundary. Oracle:
    /// specification (`inode_number` and `inodes` are 32 bits).
    #[test]
    fn an_inodes_number_is_held_to_thirty_two_bits() {
        let widest = u32::MAX as usize;
        assert_eq!(inode_number(0), Ok(1));
        assert_eq!(inode_number(widest - 1), Ok(u32::MAX));
        assert_eq!(
            inode_number(widest),
            Err(Undescribable::Unheld {
                what: "the inodes of one image",
                count: widest + 1,
            })
        );
    }

    /// Requirement: the fragment count, a fragment's index and a tail's place
    /// in its fragment are held to their 32 bits, and no index is ever
    /// `NO_FRAGMENT`. Technique: boundary. Oracle: specification (the
    /// superblock's `fragments`, the inode's `fragment` and `offset` are 32
    /// bits; `0xFFFFFFFF` is `SQUASHFS_INVALID_FRAG`).
    #[test]
    fn the_fragments_are_held_to_thirty_two_bits_and_below_no_fragment() {
        let widest = u32::MAX as usize;
        let refused = |what, count| Err(Undescribable::Unheld { what, count });

        assert_eq!(fragment_count(widest), Ok(u32::MAX));
        assert_eq!(
            fragment_count(widest + 1),
            refused("the fragments of one image", widest + 1)
        );

        assert_eq!(fragment_index(0), Ok(0));
        assert_eq!(fragment_index(widest - 1), Ok(NO_FRAGMENT - 1));
        assert_eq!(
            fragment_index(widest),
            refused("the fragments of one image", widest + 1)
        );

        assert_eq!(fragment_offset(widest), Ok(u32::MAX));
        assert_eq!(
            fragment_offset(widest + 1),
            refused("the bytes before a tail in its fragment", widest + 1)
        );
    }

    /// Requirement: the image is padded to the next multiple of 4 KiB and no
    /// further, wherever it ends -- past 64 KiB and past 4 GiB too.
    /// Technique: boundary. Oracle: specification (the padding `mksquashfs`
    /// writes, so a device of 4 KiB blocks mounts the image).
    #[test]
    fn the_padding_reaches_the_next_four_kibibytes_and_no_further() {
        for (position, expected) in [
            (0, 0),
            (1, 4095),
            (4095, 1),
            (4096, 0),
            (4097, 4095),
            (65_535, 1),
            (65_536 + 4096 + 1, 4095),
            ((1 << 32) + 1, 4095),
            (u64::MAX, 1),
        ] {
            assert_eq!(padding_after(position), expected, "after {position}");
        }
    }

    /// Requirement: a data block's size word holds its length up to a whole
    /// block, with the flag that says it is kept as it was, and a longer
    /// body is refused rather than written into the flag's bit. Technique:
    /// boundary, the largest body that fits and the first that does not.
    /// Oracle: specification (a block's size word: its length in the low 24
    /// bits, bit 24 `SQUASHFS_COMPRESSED_BIT_BLOCK`).
    #[test]
    fn a_blocks_word_holds_its_length_to_a_whole_block_and_no_more() {
        let whole = vec![0; 65_536];
        assert!(matches!(
            block_word(&whole, UNCOMPRESSED),
            Ok(word) if word == 65_536 | UNCOMPRESSED
        ));
        assert!(matches!(block_word(&whole[..1], 0), Ok(1)));
        let longer = vec![0; 65_537];
        assert!(matches!(
            block_word(&longer, 0),
            Err(Error::Unheld(Undescribable::Unheld {
                what: "the bytes of a data block",
                count: 65_537
            }))
        ));
    }

    /// Requirement: the superblock is 96 bytes in the format's layout, its
    /// block size and its power of two agree, and it counts the inodes and
    /// the fragments written. Technique: partition (an empty tree, a tree
    /// with a fragment). Oracle: specification (`struct squashfs_super_block`).
    #[test]
    fn the_superblock_is_ninety_six_bytes_in_the_formats_layout() {
        assert_eq!(1u32 << BLOCK_LOG, BLOCK_SIZE, "the power of two agrees");

        let empty = Tree::new();
        let zstd = Zstd::default();
        let alone = Writer::new(&empty, &zstd)
            .superblock(
                Reference {
                    block: 0,
                    offset: 0,
                },
                0,
                0,
                0,
                0,
                0,
                0,
            )
            .unwrap();
        assert_eq!(alone.len(), SUPERBLOCK_SIZE);

        let bytes = image(&empty);
        let u16_at = |at: usize| u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap());
        let u32_at = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        let u64_at = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
        assert_eq!(&bytes[..4], b"hsqs");
        assert_eq!(u32_at(4), 1, "the root alone");
        assert_eq!(u32_at(12), 65_536, "the block size");
        assert_eq!(u32_at(16), 0, "no fragments");
        assert_eq!(u16_at(22), 16, "its power of two");
        assert_eq!(u64_at(64), 96, "the inode table right after it");

        let mut tree = Tree::new();
        tree.add(
            "a",
            Node {
                content: Content::File(b"a tail"),
                ..Node::directory(0o644)
            },
        )
        .unwrap();
        let bytes = image(&tree);
        let u32_at = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        assert_eq!(u32_at(4), 2, "the file and the root");
        assert_eq!(u32_at(16), 1, "the file's tail in one fragment");
    }

    /// Requirement: a metadata stream's refusal reaches the write's caller
    /// as the same refusal, the compressor's or a field's. Technique:
    /// partition. Oracle: specification (the error's variants).
    #[test]
    fn a_metadata_streams_refusal_is_the_writes_refusal() {
        let unheld = Undescribable::Unheld {
            what: "the bytes of a metadata block",
            count: 8193,
        };
        let Error::Unheld(said) = Error::from(Unwritten::Unheld(unheld.clone())) else {
            panic!("a field's refusal is not the write's");
        };
        assert_eq!(said, unheld);

        let refused = Unwritten::Uncompressed(Uncompressed {
            why: std::io::Error::other("refused"),
        });
        let error = Error::from(refused);
        assert!(
            matches!(error, Error::Uncompressed(_)),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(atomos_error::said(&error), "squashfs: refused");
    }
}
