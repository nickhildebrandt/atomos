// SPDX-License-Identifier: Apache-2.0

//! An empty btrfs filesystem, written byte for byte the same every time
//! (Q-118).
//!
//! What `atomos test` stands in for a file system a machine mounts by its
//! label or its UUID (M3.24) -- a virtual machine's pools are ZFS's, created
//! by the machine at its first start (decision 0054, Q-370), and this writer
//! goes with the last Btrfs a machine mounts (M19.12). `mkfs.btrfs` would make
//! it, and makes a different one
//! every time: it draws the chunk tree's UUID and every subvolume's at random
//! and stamps the clock into the trees, and two runs differ in two thousand
//! bytes, which §13 does not allow. So the filesystem is written here, as
//! squashfs, FAT and GPT already are -- and only the empty filesystem a stand-in
//! starts as: the superblock and its copies, and one leaf for each tree. No
//! driver and no rewriting: once the machine runs, the kernel's own btrfs has
//! the filesystem and does with it what it does with any other.
//!
//! ## What it writes is what `mkfs.btrfs` leaves
//!
//! Not a filesystem of our own design that btrfs happens to accept, but the
//! state `mkfs.btrfs --rootdir` from btrfs-progs 6.14 ends in, for a directory
//! holding one subdirectory per subvolume: the same chunks at the same places,
//! the same trees in the same blocks with the same generations, the same items
//! with the same values -- the traces of its own transactions included, the
//! backup roots and the free-space entries of the two chunks it makes first and
//! drops again. Only what the configuration decides differs: every UUID, the
//! one time it is stamped with, the label, the subvolumes' names. That makes
//! the strongest check there is possible: the test hands this writer the UUIDs
//! a real `mkfs.btrfs` drew, and its trees, read by `btrfs inspect-internal`,
//! and its blocks, byte for byte, are that filesystem's -- but for the clock.
//! When a later btrfs-progs makes a filesystem differently, that test is what
//! says so.
//!
//! What nothing reads is not reproduced: the bytes of a leaf between its item
//! headers and its items, and of the superblock past the system chunks it
//! lists, are zeroes here and, in what `mkfs.btrfs` writes, whatever its
//! deleted items left there.
//!
//! The layout depends on two things. The size, only through the metadata
//! chunk's length ([`metadata_length`]); and the number of subvolumes, which
//! adds a block each and moves the UUID tree, which `mkfs.btrfs` writes last,
//! behind them. Everything else is where it is on every filesystem this
//! writes.
//!
//! ## What it refuses
//!
//! A partition smaller than [`SMALLEST`], and more subvolumes, or longer
//! names, than one leaf of each tree holds: the layout above is the one
//! `mkfs.btrfs` makes while every tree is a single leaf, and past that it
//! splits them, which this does not reproduce. The configuration holds a
//! pool's subvolumes below that, so a build never meets the refusal.

/// One tree block: what every tree here is, a single leaf.
const NODE: usize = 16_384;

/// A tree block, as the offsets the layout counts in.
const BLOCK: u64 = NODE as u64;

/// The filesystem's sector: the size its data is allocated in.
const SECTOR: u32 = 4096;

/// How a chunk is striped, and what it is aligned to.
const STRIPE: u64 = 65_536;
const STRIPE_U32: u32 = 65_536;

const MIB: u64 = 1 << 20;

/// The smallest partition the filesystem is written on, which `mkfs.btrfs`
/// accepts.
pub const SMALLEST: u64 = 128 * MIB;

/// The data chunk: eight mebibytes at thirteen, logical and physical alike.
const DATA: u64 = 13 * MIB;
const DATA_LENGTH: u64 = 8 * MIB;

/// The system chunk, which holds the chunk tree: eight mebibytes at
/// twenty-one, logical and first copy, the second copy at twenty-nine.
const SYSTEM: u64 = 21 * MIB;
const SYSTEM_LENGTH: u64 = 8 * MIB;
const SYSTEM_COPY: u64 = 29 * MIB;

/// The metadata chunk: logically at twenty-nine mebibytes, its two copies at
/// thirty-seven and right behind the first.
const METADATA: u64 = 29 * MIB;
const METADATA_COPY: u64 = 37 * MIB;

/// The two chunks `mkfs.btrfs` makes first and removes, whose free-space
/// entries it leaves behind: where they were, and how long.
const LEFT_BEHIND: [(u64, u64); 2] = [(MIB, 4 * MIB), (5 * MIB, 8 * MIB)];

/// Where the superblock and its copies go, when the device reaches that far.
const SUPERBLOCKS: [u64; 3] = [64 * 1024, 64 * MIB, 256 << 30];

/// A superblock's size.
const SUPERBLOCK: usize = 4096;

// Tree and item identifiers, as the on-disk format numbers them.
const ROOT_TREE: u64 = 1;
const EXTENT_TREE: u64 = 2;
const CHUNK_TREE: u64 = 3;
const DEV_TREE: u64 = 4;
const FS_TREE: u64 = 5;
const ROOT_TREE_DIR: u64 = 6;
const CSUM_TREE: u64 = 7;
const UUID_TREE: u64 = 9;
const FREE_SPACE_TREE: u64 = 10;
const DATA_RELOC_TREE: u64 = u64::MAX - 8;
const FIRST_FREE: u64 = 256;
const DEV_ITEMS: u64 = 1;
const DEV_STATS: u64 = 0;

const INODE_ITEM: u8 = 1;
const INODE_REF: u8 = 12;
const DIR_ITEM: u8 = 84;
const DIR_INDEX: u8 = 96;
const ROOT_ITEM: u8 = 132;
const ROOT_BACKREF: u8 = 144;
const ROOT_REF: u8 = 156;
const METADATA_ITEM: u8 = 169;
const TREE_BLOCK_REF: u8 = 176;
const BLOCK_GROUP_ITEM: u8 = 192;
const FREE_SPACE_INFO: u8 = 198;
const FREE_SPACE_EXTENT: u8 = 199;
const DEV_EXTENT: u8 = 204;
const DEV_ITEM: u8 = 216;
const CHUNK_ITEM: u8 = 228;
const PERSISTENT_ITEM: u8 = 249;
const UUID_KEY_SUBVOL: u8 = 251;

const GROUP_DATA: u64 = 1;
const GROUP_SYSTEM: u64 = 2;
const GROUP_METADATA: u64 = 4;
const GROUP_DUP: u64 = 32;

/// A directory, as its inode's mode says its kind.
const DIRECTORY: u32 = 0o040_000;

/// The generation `mkfs.btrfs` ends in, and the ones each tree was last
/// written in on the way there.
const LAST: u64 = 9;

/// What the configuration decides about a filesystem.
#[derive(Debug, Clone)]
pub struct Filesystem<'a> {
    /// The partition's size, in bytes.
    pub bytes: u64,
    /// Its label: the pool's name.
    pub label: &'a str,
    /// The filesystem's UUID.
    pub fsid: [u8; 16],
    /// The one device's UUID.
    pub device: [u8; 16],
    /// The chunk tree's UUID.
    pub chunk_tree: [u8; 16],
    /// The top-level subvolume's UUID.
    pub top: [u8; 16],
    /// Whose the top level's directory is.
    pub owner: Owner,
    /// The subvolumes, in the order their ids are given: 256 and on.
    pub subvolumes: Vec<Subvolume<'a>>,
    /// The one time everything that carries a time is stamped with, in
    /// seconds since the epoch.
    pub time: u64,
}

/// One subvolume of the top level.
#[derive(Debug, Clone)]
pub struct Subvolume<'a> {
    /// Its name, which is the directory it is at.
    pub name: &'a str,
    /// Its UUID.
    pub uuid: [u8; 16],
    /// Whose its directory is.
    pub owner: Owner,
}

/// Whose a directory is, as its inode says: its user's and its group's ids
/// and its permission bits. The maker of a filesystem gives a person's home
/// on it its person and the home's mode so, once, while it is empty
/// (D-20261226-1659); every other directory is root's, as `mkfs.btrfs`
/// makes one of a tree of root's ([`Owner::ROOT`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Owner {
    /// The user's id.
    pub uid: u32,
    /// The group's id.
    pub gid: u32,
    /// The permission bits, `0o7777` at most: what lies above them is the
    /// kind's, which the writer sets.
    pub mode: u32,
}

impl Owner {
    /// Root's and open to read, `0755`: every directory `mkfs.btrfs` makes
    /// of a tree of root's.
    pub const ROOT: Self = Self {
        uid: 0,
        gid: 0,
        mode: 0o755,
    };

    /// Its inode's mode: a directory's kind and its permission bits.
    const fn inode_mode(self) -> u32 {
        DIRECTORY | self.mode
    }
}

/// What is on the partition: the few pieces of it that hold anything, by
/// their offset in it. The rest is zeroes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Written {
    /// The pieces, in order and not overlapping.
    pub pieces: Vec<(u64, Vec<u8>)>,
}

/// Why a filesystem was not written.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A partition too small for the chunks.
    #[error("a partition of {bytes} bytes is smaller than a pool can be made on, {SMALLEST} bytes")]
    TooSmall {
        /// The partition's size.
        bytes: u64,
    },
    /// A label the superblock has no room for.
    #[error("the label {label:?} is longer than the 255 bytes a btrfs label holds")]
    Label {
        /// The label.
        label: String,
    },
    /// A name no directory entry can hold.
    #[error("{name:?} is not a name a subvolume can have: one to 255 bytes, no slash, no NUL")]
    Name {
        /// The name.
        name: String,
    },
    /// One name twice: two entries of one directory under one name.
    #[error("the subvolume {name:?} is named twice, and a directory holds a name once")]
    Twice {
        /// The name.
        name: String,
    },
    /// A directory's mode that is more than permission bits.
    #[error("{mode:#o} is no directory's permission bits, which end at 0o7777")]
    Mode {
        /// The bits asked for.
        mode: u32,
    },
    /// More than a leaf of a tree holds.
    #[error(
        "{subvolumes} subvolume(s) with these names do not fit the one leaf the {tree} starts \
         as; a pool is made with fewer, or shorter names"
    )]
    Full {
        /// How many subvolumes were asked for.
        subvolumes: usize,
        /// Which tree overflowed.
        tree: &'static str,
    },
}

/// The metadata chunk's length for a device of this many bytes: a quarter of
/// a gibibyte, a whole one past fifty; and where that is more than a tenth of
/// the device, half of that tenth, to a stripe, and never below 32 MiB.
#[must_use]
pub fn metadata_length(bytes: u64) -> u64 {
    let cap = if bytes > 50 << 30 { 1 << 30 } else { 256 * MIB };
    let tenth = bytes / 10;
    if cap <= tenth {
        return cap;
    }
    ((tenth / 2) / STRIPE * STRIPE).max(32 * MIB)
}

/// Write the empty filesystem.
///
/// # Errors
///
/// [`Error`] for a partition too small, a label too long, a name no
/// directory entry holds, a directory's mode that is more than permission
/// bits, or more than one leaf of a tree holds.
pub fn write(filesystem: &Filesystem<'_>) -> Result<Written, Error> {
    if filesystem.bytes < SMALLEST {
        return Err(Error::TooSmall {
            bytes: filesystem.bytes,
        });
    }
    if filesystem.label.len() > 255 || filesystem.label.contains('\0') {
        return Err(Error::Label {
            label: filesystem.label.to_owned(),
        });
    }
    if let Some(bad) = filesystem.subvolumes.iter().find(|subvolume| {
        subvolume.name.is_empty()
            || subvolume.name.len() > 255
            || subvolume.name.contains(['/', '\0'])
            || subvolume.name == "."
            || subvolume.name == ".."
    }) {
        return Err(Error::Name {
            name: bad.name.to_owned(),
        });
    }

    if let Some(mode) = std::iter::once(filesystem.owner.mode)
        .chain(
            filesystem
                .subvolumes
                .iter()
                .map(|subvolume| subvolume.owner.mode),
        )
        .find(|mode| *mode > 0o7777)
    {
        return Err(Error::Mode { mode });
    }

    let mut seen = std::collections::BTreeSet::new();
    if let Some(twice) = filesystem
        .subvolumes
        .iter()
        .find(|subvolume| !seen.insert(subvolume.name))
    {
        return Err(Error::Twice {
            name: twice.name.to_owned(),
        });
    }

    let layout = Layout::of(filesystem);
    let leaves = trees(filesystem, &layout)?;
    let mut pieces = Vec::new();
    for leaf in &leaves {
        let bytes = leaf.written(filesystem);
        for physical in layout.physical(leaf.at) {
            pieces.push((physical, bytes.clone()));
        }
    }
    for at in SUPERBLOCKS {
        if at + SUPERBLOCK as u64 <= filesystem.bytes {
            pieces.push((at, superblock(filesystem, &layout, at)));
        }
    }
    pieces.sort_by_key(|(at, _)| *at);
    Ok(Written { pieces })
}

/// Where everything is.
#[derive(Debug)]
struct Layout {
    /// The metadata chunk's length.
    metadata: u64,
    /// How many subvolumes there are.
    subvolumes: u64,
}

impl Layout {
    fn of(filesystem: &Filesystem<'_>) -> Self {
        Self {
            metadata: metadata_length(filesystem.bytes),
            subvolumes: filesystem.subvolumes.len() as u64,
        }
    }

    /// The `k`th block of the metadata chunk.
    fn meta(k: u64) -> u64 {
        METADATA + k * BLOCK
    }

    /// The `k`th block of the system chunk.
    fn system(k: u64) -> u64 {
        SYSTEM + k * BLOCK
    }

    /// The `i`th subvolume's tree: the first after the data relocation tree,
    /// the rest past a block `mkfs.btrfs` freed again.
    fn subvolume(i: u64) -> u64 {
        if i == 0 {
            Self::meta(8)
        } else {
            Self::meta(9 + i)
        }
    }

    /// The UUID tree, which `mkfs.btrfs` writes after everything else.
    fn uuid(&self) -> u64 {
        if self.subvolumes == 0 {
            Self::meta(8)
        } else {
            Self::meta(9 + self.subvolumes)
        }
    }

    /// Where the device has a block: both copies, for the system and the
    /// metadata chunk alike.
    fn physical(&self, logical: u64) -> [u64; 2] {
        if logical >= METADATA {
            let into = logical - METADATA;
            [METADATA_COPY + into, METADATA_COPY + self.metadata + into]
        } else {
            let into = logical - SYSTEM;
            [SYSTEM + into, SYSTEM_COPY + into]
        }
    }

    /// The metadata blocks in use: eight trees and a tree per subvolume.
    fn metadata_blocks(&self) -> u64 {
        8 + self.subvolumes
    }

    /// Bytes the device holds chunks in.
    fn device_used(&self) -> u64 {
        DATA_LENGTH + 2 * SYSTEM_LENGTH + 2 * self.metadata
    }

    /// Bytes the trees take, the chunk tree's block included.
    fn bytes_used(&self) -> u64 {
        (self.metadata_blocks() + 1) * BLOCK
    }
}

/// A key, as the trees sort by it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    objectid: u64,
    kind: u8,
    offset: u64,
}

const fn key(objectid: u64, kind: u8, offset: u64) -> Key {
    Key {
        objectid,
        kind,
        offset,
    }
}

impl Key {
    fn put(self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.objectid.to_le_bytes());
        out.push(self.kind);
        out.extend_from_slice(&self.offset.to_le_bytes());
    }
}

/// One leaf: where it is, whose it is, in which generation, and its items.
struct Leaf {
    at: u64,
    owner: u64,
    generation: u64,
    items: Vec<(Key, Vec<u8>)>,
    /// Its name, for a refusal.
    name: &'static str,
}

impl Leaf {
    /// The bytes that fill a leaf: its items' headers from the front, their
    /// data from the back.
    const ROOM: usize = NODE - HEADER;

    fn used(&self) -> usize {
        self.items.iter().map(|(_, data)| ITEM + data.len()).sum()
    }

    fn written(&self, filesystem: &Filesystem<'_>) -> Vec<u8> {
        let mut items = self.items.clone();
        items.sort_by_key(|(key, _)| *key);
        let mut block = vec![0u8; NODE];
        block[32..48].copy_from_slice(&filesystem.fsid);
        block[48..56].copy_from_slice(&self.at.to_le_bytes());
        // Written, and of the backreference revision every filesystem since
        // 2008 has.
        block[56..64].copy_from_slice(&(1u64 | (1 << 56)).to_le_bytes());
        block[64..80].copy_from_slice(&filesystem.chunk_tree);
        block[80..88].copy_from_slice(&self.generation.to_le_bytes());
        block[88..96].copy_from_slice(&self.owner.to_le_bytes());
        block[96..100].copy_from_slice(&u32_of(items.len()).to_le_bytes());
        block[100] = 0;
        let mut end = Self::ROOM;
        for (index, (key, data)) in items.iter().enumerate() {
            end -= data.len();
            let mut header = Vec::with_capacity(ITEM);
            key.put(&mut header);
            header.extend_from_slice(&u32_of(end).to_le_bytes());
            header.extend_from_slice(&u32_of(data.len()).to_le_bytes());
            let at = HEADER + index * ITEM;
            block[at..at + ITEM].copy_from_slice(&header);
            block[HEADER + end..HEADER + end + data.len()].copy_from_slice(data);
        }
        let sum = crc32c(&block[32..]);
        block[0..4].copy_from_slice(&sum.to_le_bytes());
        block
    }
}

/// A leaf's header, and an item's.
const HEADER: usize = 101;
const ITEM: usize = 25;

/// A count or an offset within a block, which is far below four billion.
fn u32_of(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

/// Every tree, as the leaf it is.
fn trees(filesystem: &Filesystem<'_>, layout: &Layout) -> Result<Vec<Leaf>, Error> {
    let leaves = vec![
        root_tree(filesystem, layout),
        chunk_tree(filesystem, layout),
        extent_tree(filesystem, layout),
        dev_tree(filesystem, layout),
        fs_tree(filesystem),
        Leaf {
            at: Layout::meta(5),
            owner: CSUM_TREE,
            generation: 5,
            items: Vec::new(),
            name: "checksum tree",
        },
        uuid_tree(filesystem, layout),
        free_space_tree(layout),
        data_reloc_tree(filesystem),
    ];
    let mut all = leaves;
    for (i, subvolume) in filesystem.subvolumes.iter().enumerate() {
        all.push(Leaf {
            at: Layout::subvolume(i as u64),
            owner: FIRST_FREE + i as u64,
            generation: 6,
            items: vec![
                (
                    key(FIRST_FREE, INODE_ITEM, 0),
                    inode(&Inode {
                        generation: 0,
                        size: 0,
                        nbytes: 0,
                        owner: subvolume.owner,
                        times: [filesystem.time, filesystem.time, filesystem.time, 0],
                    }),
                ),
                (key(FIRST_FREE, INODE_REF, FIRST_FREE), inode_ref(0, "..")),
            ],
            name: "subvolume's tree",
        });
    }
    if let Some(full) = all.iter().find(|leaf| leaf.used() > Leaf::ROOM) {
        return Err(Error::Full {
            subvolumes: filesystem.subvolumes.len(),
            tree: full.name,
        });
    }
    Ok(all)
}

/// An inode's fields this writer sets; everything else is what a directory
/// `mkfs.btrfs` makes has.
struct Inode {
    generation: u64,
    size: u64,
    nbytes: u64,
    owner: Owner,
    /// Access, change, modification and creation, in seconds; nought where
    /// `mkfs.btrfs` leaves nought.
    times: [u64; 4],
}

/// A directory's inode item.
fn inode(inode: &Inode) -> Vec<u8> {
    let mut out = Vec::with_capacity(160);
    out.extend_from_slice(&inode.generation.to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes()); // transid
    out.extend_from_slice(&inode.size.to_le_bytes());
    out.extend_from_slice(&inode.nbytes.to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes()); // block group
    out.extend_from_slice(&1u32.to_le_bytes()); // links
    out.extend_from_slice(&inode.owner.uid.to_le_bytes());
    out.extend_from_slice(&inode.owner.gid.to_le_bytes());
    out.extend_from_slice(&inode.owner.inode_mode().to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes()); // rdev
    out.extend_from_slice(&0u64.to_le_bytes()); // flags
    out.extend_from_slice(&0u64.to_le_bytes()); // sequence
    out.extend_from_slice(&[0u8; 32]); // reserved
    for time in inode.times {
        out.extend_from_slice(&time.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
    }
    out
}

/// The inode of a tree's own directory, root's as every one `mkfs.btrfs`
/// makes: the root tree's and the data relocation tree's, empty, a block
/// counted, stamped `time` throughout, written in `generation`.
fn tree_directory(generation: u64, time: u64) -> Vec<u8> {
    inode(&Inode {
        generation,
        size: 0,
        nbytes: BLOCK,
        owner: Owner::ROOT,
        times: [time; 4],
    })
}

/// A reference to an inode from the directory it is in.
fn inode_ref(index: u64, name: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(10 + name.len());
    out.extend_from_slice(&index.to_le_bytes());
    out.extend_from_slice(&u16_of(name.len()).to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    out
}

/// A name's length, which is below 256.
fn u16_of(value: usize) -> u16 {
    u16::try_from(value).unwrap_or(u16::MAX)
}

/// A directory entry for a tree: where it points, the transaction it was
/// made in, and its name.
fn dir_item(location: Key, transid: u64, name: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(30 + name.len());
    location.put(&mut out);
    out.extend_from_slice(&transid.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // data_len
    out.extend_from_slice(&u16_of(name.len()).to_le_bytes());
    out.push(2); // a directory
    out.extend_from_slice(name.as_bytes());
    out
}

/// A reference between a subvolume and the directory it is in.
fn root_ref(index: u64, name: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(18 + name.len());
    out.extend_from_slice(&FIRST_FREE.to_le_bytes()); // the top level's directory
    out.extend_from_slice(&index.to_le_bytes());
    out.extend_from_slice(&u16_of(name.len()).to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    out
}

/// The inode a root item embeds, with its flags.
enum Embedded {
    /// A directory, as every tree `mkfs.btrfs` makes the usual way has.
    Directory(u64),
    /// Nothing but the flags, as the trees made by the kernel's own code
    /// have: the UUID tree, the data relocation tree, every subvolume.
    Nothing(u64),
}

/// That a root item was set up whole: the flag every root item made since
/// the kernel learned to say so carries.
const INITIALISED: u64 = 1 << 31;

/// What a tree's root item says about it.
struct Root {
    /// The inode it embeds.
    inode: Embedded,
    generation: u64,
    dirid: u64,
    bytenr: u64,
    uuid: [u8; 16],
    /// Creation and change, for a subvolume made with a time.
    time: u64,
}

/// A tree's root item.
fn root_item(root: &Root) -> Vec<u8> {
    let mut out = match root.inode {
        Embedded::Directory(flags) => {
            let mut embedded = inode(&Inode {
                generation: 1,
                size: 3,
                nbytes: BLOCK,
                owner: Owner::ROOT,
                times: [0; 4],
            });
            embedded[64..72].copy_from_slice(&flags.to_le_bytes());
            embedded
        }
        Embedded::Nothing(flags) => {
            let mut embedded = vec![0u8; 160];
            embedded[64..72].copy_from_slice(&flags.to_le_bytes());
            embedded
        }
    };
    out.extend_from_slice(&root.generation.to_le_bytes());
    out.extend_from_slice(&root.dirid.to_le_bytes());
    out.extend_from_slice(&root.bytenr.to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes()); // byte_limit
    out.extend_from_slice(&BLOCK.to_le_bytes()); // bytes_used
    out.extend_from_slice(&0u64.to_le_bytes()); // last_snapshot
    out.extend_from_slice(&0u64.to_le_bytes()); // flags
    out.extend_from_slice(&1u32.to_le_bytes()); // refs
    out.extend_from_slice(&[0u8; 17]); // drop_progress
    out.push(0); // drop_level
    out.push(0); // level
    out.extend_from_slice(&root.generation.to_le_bytes()); // generation_v2
    out.extend_from_slice(&root.uuid);
    out.extend_from_slice(&[0u8; 32]); // parent and received
    out.extend_from_slice(&[0u8; 32]); // ctransid, otransid, stransid, rtransid
    for time in [root.time, root.time, 0, 0] {
        out.extend_from_slice(&time.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
    }
    out.extend_from_slice(&[0u8; 64]); // reserved
    out
}

/// A plain tree's root item: generation 1's directory inode, no UUID, no
/// time.
fn tree_root(generation: u64, dirid: u64, bytenr: u64) -> Vec<u8> {
    root_item(&Root {
        inode: Embedded::Directory(0),
        generation,
        dirid,
        bytenr,
        uuid: [0; 16],
        time: 0,
    })
}

/// The root tree: every other tree's root item, the default subvolume's
/// directory, and the subvolumes' references.
fn root_tree(filesystem: &Filesystem<'_>, layout: &Layout) -> Leaf {
    let time = filesystem.time;
    let mut items = vec![
        (
            key(EXTENT_TREE, ROOT_ITEM, 0),
            tree_root(LAST, 0, Layout::meta(1)),
        ),
        (
            key(DEV_TREE, ROOT_ITEM, 0),
            tree_root(LAST, 0, Layout::meta(2)),
        ),
        (
            key(FS_TREE, INODE_REF, ROOT_TREE_DIR),
            inode_ref(0, "default"),
        ),
        (
            key(FS_TREE, ROOT_ITEM, 0),
            root_item(&Root {
                inode: Embedded::Directory(INITIALISED),
                generation: 6,
                dirid: FIRST_FREE,
                bytenr: Layout::meta(0),
                uuid: filesystem.top,
                time,
            }),
        ),
        (key(ROOT_TREE_DIR, INODE_ITEM, 0), tree_directory(3, time)),
        (
            key(ROOT_TREE_DIR, INODE_REF, ROOT_TREE_DIR),
            inode_ref(0, ".."),
        ),
        (
            key(ROOT_TREE_DIR, DIR_ITEM, u64::from(name_hash("default"))),
            dir_item(key(FS_TREE, ROOT_ITEM, u64::MAX), 3, "default"),
        ),
        (
            key(CSUM_TREE, ROOT_ITEM, 0),
            tree_root(5, 0, Layout::meta(5)),
        ),
        (
            key(UUID_TREE, ROOT_ITEM, 0),
            root_item(&Root {
                inode: Embedded::Nothing(0),
                generation: 8,
                dirid: 0,
                bytenr: layout.uuid(),
                uuid: [0; 16],
                time: 0,
            }),
        ),
        (
            key(FREE_SPACE_TREE, ROOT_ITEM, 0),
            tree_root(LAST, 0, Layout::meta(4)),
        ),
        (
            key(DATA_RELOC_TREE, ROOT_ITEM, 0),
            root_item(&Root {
                inode: Embedded::Nothing(INITIALISED),
                generation: 5,
                dirid: FIRST_FREE,
                bytenr: Layout::meta(7),
                uuid: [0; 16],
                time: 0,
            }),
        ),
    ];
    for (i, subvolume) in filesystem.subvolumes.iter().enumerate() {
        let id = FIRST_FREE + i as u64;
        let index = 2 + i as u64;
        items.push((key(FS_TREE, ROOT_REF, id), root_ref(index, subvolume.name)));
        items.push((
            key(id, ROOT_ITEM, 0),
            root_item(&Root {
                inode: Embedded::Nothing(INITIALISED),
                generation: 6,
                dirid: FIRST_FREE,
                bytenr: Layout::subvolume(i as u64),
                uuid: subvolume.uuid,
                time: 0,
            }),
        ));
        items.push((
            key(id, ROOT_BACKREF, FS_TREE),
            root_ref(index, subvolume.name),
        ));
    }
    Leaf {
        at: Layout::meta(6),
        owner: ROOT_TREE,
        generation: LAST,
        items,
        name: "root tree",
    }
}

/// A chunk, as the chunk tree and the superblock say it.
fn chunk_item(filesystem: &Filesystem<'_>, length: u64, kind: u64, stripes: &[u64]) -> Vec<u8> {
    let mut out = Vec::with_capacity(48 + 32 * stripes.len());
    out.extend_from_slice(&length.to_le_bytes());
    out.extend_from_slice(&EXTENT_TREE.to_le_bytes()); // owner
    out.extend_from_slice(&STRIPE.to_le_bytes());
    out.extend_from_slice(&kind.to_le_bytes());
    out.extend_from_slice(&STRIPE_U32.to_le_bytes()); // io_align
    out.extend_from_slice(&STRIPE_U32.to_le_bytes()); // io_width
    out.extend_from_slice(&SECTOR.to_le_bytes());
    out.extend_from_slice(&u16_of(stripes.len()).to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // sub_stripes
    for offset in stripes {
        out.extend_from_slice(&1u64.to_le_bytes()); // the one device
        out.extend_from_slice(&offset.to_le_bytes());
        out.extend_from_slice(&filesystem.device);
    }
    out
}

/// The system chunk, which the superblock carries as well.
fn system_chunk(filesystem: &Filesystem<'_>) -> Vec<u8> {
    chunk_item(
        filesystem,
        SYSTEM_LENGTH,
        GROUP_SYSTEM | GROUP_DUP,
        &[SYSTEM, SYSTEM_COPY],
    )
}

/// The device, as the chunk tree and the superblock say it.
fn dev_item(filesystem: &Filesystem<'_>, layout: &Layout) -> Vec<u8> {
    let mut out = Vec::with_capacity(98);
    out.extend_from_slice(&1u64.to_le_bytes()); // devid
    out.extend_from_slice(&filesystem.bytes.to_le_bytes());
    out.extend_from_slice(&layout.device_used().to_le_bytes());
    out.extend_from_slice(&SECTOR.to_le_bytes()); // io_align
    out.extend_from_slice(&SECTOR.to_le_bytes()); // io_width
    out.extend_from_slice(&SECTOR.to_le_bytes()); // sector_size
    out.extend_from_slice(&0u64.to_le_bytes()); // type
    out.extend_from_slice(&0u64.to_le_bytes()); // generation
    out.extend_from_slice(&0u64.to_le_bytes()); // start_offset
    out.extend_from_slice(&0u32.to_le_bytes()); // dev_group
    out.push(0); // seek_speed
    out.push(0); // bandwidth
    out.extend_from_slice(&filesystem.device);
    out.extend_from_slice(&filesystem.fsid);
    out
}

/// The chunk tree: the device and the three chunks.
fn chunk_tree(filesystem: &Filesystem<'_>, layout: &Layout) -> Leaf {
    Leaf {
        at: Layout::system(1),
        owner: CHUNK_TREE,
        generation: LAST,
        items: vec![
            (key(DEV_ITEMS, DEV_ITEM, 1), dev_item(filesystem, layout)),
            (
                key(FIRST_FREE, CHUNK_ITEM, DATA),
                chunk_item(filesystem, DATA_LENGTH, GROUP_DATA, &[DATA]),
            ),
            (
                key(FIRST_FREE, CHUNK_ITEM, SYSTEM),
                system_chunk(filesystem),
            ),
            (
                key(FIRST_FREE, CHUNK_ITEM, METADATA),
                chunk_item(
                    filesystem,
                    layout.metadata,
                    GROUP_METADATA | GROUP_DUP,
                    &[METADATA_COPY, METADATA_COPY + layout.metadata],
                ),
            ),
        ],
        name: "chunk tree",
    }
}

/// A block group's item: how much of it is used.
fn block_group(used: u64, kind: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(24);
    out.extend_from_slice(&used.to_le_bytes());
    out.extend_from_slice(&FIRST_FREE.to_le_bytes()); // chunk objectid
    out.extend_from_slice(&kind.to_le_bytes());
    out
}

/// A tree block's extent item, in the skinny form: one reference, from its
/// tree.
fn metadata_item(generation: u64, owner: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(33);
    out.extend_from_slice(&1u64.to_le_bytes()); // refs
    out.extend_from_slice(&generation.to_le_bytes());
    out.extend_from_slice(&2u64.to_le_bytes()); // a tree block
    out.push(TREE_BLOCK_REF);
    out.extend_from_slice(&owner.to_le_bytes());
    out
}

/// Every tree block, where it is, in which generation, and whose.
fn blocks(filesystem: &Filesystem<'_>, layout: &Layout) -> Vec<(u64, u64, u64)> {
    let mut blocks = vec![
        (Layout::system(1), LAST, CHUNK_TREE),
        (Layout::meta(0), 6, FS_TREE),
        (Layout::meta(1), LAST, EXTENT_TREE),
        (Layout::meta(2), LAST, DEV_TREE),
        (Layout::meta(4), LAST, FREE_SPACE_TREE),
        (Layout::meta(5), 5, CSUM_TREE),
        (Layout::meta(6), LAST, ROOT_TREE),
        (Layout::meta(7), 5, DATA_RELOC_TREE),
        (layout.uuid(), 8, UUID_TREE),
    ];
    for i in 0..filesystem.subvolumes.len() as u64 {
        blocks.push((Layout::subvolume(i), 6, FIRST_FREE + i));
    }
    blocks
}

/// The extent tree: the three block groups, and every tree block.
fn extent_tree(filesystem: &Filesystem<'_>, layout: &Layout) -> Leaf {
    let mut items = vec![
        (
            key(DATA, BLOCK_GROUP_ITEM, DATA_LENGTH),
            block_group(0, GROUP_DATA),
        ),
        (
            key(SYSTEM, BLOCK_GROUP_ITEM, SYSTEM_LENGTH),
            block_group(BLOCK, GROUP_SYSTEM | GROUP_DUP),
        ),
        (
            key(METADATA, BLOCK_GROUP_ITEM, layout.metadata),
            block_group(layout.metadata_blocks() * BLOCK, GROUP_METADATA | GROUP_DUP),
        ),
    ];
    for (at, generation, owner) in blocks(filesystem, layout) {
        items.push((key(at, METADATA_ITEM, 0), metadata_item(generation, owner)));
    }
    Leaf {
        at: Layout::meta(1),
        owner: EXTENT_TREE,
        generation: LAST,
        items,
        name: "extent tree",
    }
}

/// A device extent: which chunk a stretch of the device holds.
fn dev_extent(filesystem: &Filesystem<'_>, chunk: u64, length: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(48);
    out.extend_from_slice(&CHUNK_TREE.to_le_bytes());
    out.extend_from_slice(&FIRST_FREE.to_le_bytes());
    out.extend_from_slice(&chunk.to_le_bytes());
    out.extend_from_slice(&length.to_le_bytes());
    out.extend_from_slice(&filesystem.chunk_tree);
    out
}

/// The device tree: the device's statistics, and every stretch of it a chunk
/// holds.
fn dev_tree(filesystem: &Filesystem<'_>, layout: &Layout) -> Leaf {
    Leaf {
        at: Layout::meta(2),
        owner: DEV_TREE,
        generation: LAST,
        items: vec![
            (key(DEV_STATS, PERSISTENT_ITEM, 1), vec![0u8; 40]),
            (
                key(1, DEV_EXTENT, DATA),
                dev_extent(filesystem, DATA, DATA_LENGTH),
            ),
            (
                key(1, DEV_EXTENT, SYSTEM),
                dev_extent(filesystem, SYSTEM, SYSTEM_LENGTH),
            ),
            (
                key(1, DEV_EXTENT, SYSTEM_COPY),
                dev_extent(filesystem, SYSTEM, SYSTEM_LENGTH),
            ),
            (
                key(1, DEV_EXTENT, METADATA_COPY),
                dev_extent(filesystem, METADATA, layout.metadata),
            ),
            (
                key(1, DEV_EXTENT, METADATA_COPY + layout.metadata),
                dev_extent(filesystem, METADATA, layout.metadata),
            ),
        ],
        name: "device tree",
    }
}

/// The top level: its directory, and an entry for each subvolume in it.
fn fs_tree(filesystem: &Filesystem<'_>) -> Leaf {
    let time = filesystem.time;
    // A directory's size counts its entries' names twice: the entry and its
    // index.
    let size: u64 = filesystem
        .subvolumes
        .iter()
        .map(|subvolume| 2 * subvolume.name.len() as u64)
        .sum();
    let mut items = vec![
        (
            key(FIRST_FREE, INODE_ITEM, 0),
            inode(&Inode {
                generation: 0,
                size,
                nbytes: 0,
                owner: filesystem.owner,
                times: [time, time, time, 0],
            }),
        ),
        (key(FIRST_FREE, INODE_REF, FIRST_FREE), inode_ref(0, "..")),
    ];
    // Names whose hashes are one hash are one item, its entries in the order
    // they were made: what btrfs requires of a directory, a key being one
    // item's, and how mkfs.btrfs appends a second name to the first.
    let mut by_hash: std::collections::BTreeMap<u32, Vec<u8>> = std::collections::BTreeMap::new();
    for (i, subvolume) in filesystem.subvolumes.iter().enumerate() {
        let location = key(FIRST_FREE + i as u64, ROOT_ITEM, 0);
        by_hash
            .entry(name_hash(subvolume.name))
            .or_default()
            .extend(dir_item(location, 6, subvolume.name));
        items.push((
            key(FIRST_FREE, DIR_INDEX, 2 + i as u64),
            dir_item(location, 6, subvolume.name),
        ));
    }
    items.extend(
        by_hash
            .into_iter()
            .map(|(hash, entries)| (key(FIRST_FREE, DIR_ITEM, u64::from(hash)), entries)),
    );
    Leaf {
        at: Layout::meta(0),
        owner: FS_TREE,
        generation: 6,
        items,
        name: "top level's tree",
    }
}

/// The UUID tree: each subvolume's UUID, the top level's among them.
fn uuid_tree(filesystem: &Filesystem<'_>, layout: &Layout) -> Leaf {
    let entry = |uuid: &[u8; 16], id: u64| {
        let mut first = [0u8; 8];
        let mut second = [0u8; 8];
        first.copy_from_slice(&uuid[..8]);
        second.copy_from_slice(&uuid[8..]);
        (
            key(
                u64::from_le_bytes(first),
                UUID_KEY_SUBVOL,
                u64::from_le_bytes(second),
            ),
            id.to_le_bytes().to_vec(),
        )
    };
    let mut items = vec![entry(&filesystem.top, FS_TREE)];
    for (i, subvolume) in filesystem.subvolumes.iter().enumerate() {
        items.push(entry(&subvolume.uuid, FIRST_FREE + i as u64));
    }
    Leaf {
        at: layout.uuid(),
        owner: UUID_TREE,
        generation: 8,
        items,
        name: "UUID tree",
    }
}

/// A block group as the free-space tree sees it: where it is, how long, and
/// its free stretches, each where and how long.
type Group = (u64, u64, Vec<(u64, u64)>);

/// The free-space tree: each block group's free stretches, and the two
/// `mkfs.btrfs` leaves behind.
fn free_space_tree(layout: &Layout) -> Leaf {
    let metadata_end = METADATA + layout.metadata;
    // The metadata chunk's free blocks: the two `mkfs.btrfs` freed on the way,
    // and everything past the last tree.
    let mut metadata_free = vec![(Layout::meta(3), BLOCK)];
    let tail = if layout.subvolumes == 0 {
        Layout::meta(9)
    } else {
        metadata_free.push((Layout::meta(9), BLOCK));
        Layout::meta(10 + layout.subvolumes)
    };
    metadata_free.push((tail, metadata_end - tail));
    let groups: Vec<Group> = LEFT_BEHIND
        .iter()
        .map(|&(at, length)| (at, length, vec![(at, length)]))
        .chain([
            (DATA, DATA_LENGTH, vec![(DATA, DATA_LENGTH)]),
            (
                SYSTEM,
                SYSTEM_LENGTH,
                vec![
                    (Layout::system(0), BLOCK),
                    (Layout::system(2), SYSTEM_LENGTH - 2 * BLOCK),
                ],
            ),
            (METADATA, layout.metadata, metadata_free),
        ])
        .collect();
    let mut items = Vec::new();
    for (at, length, free) in groups {
        let mut info = Vec::with_capacity(8);
        info.extend_from_slice(&u32_of(free.len()).to_le_bytes());
        info.extend_from_slice(&0u32.to_le_bytes()); // flags: extents, not a bitmap
        items.push((key(at, FREE_SPACE_INFO, length), info));
        for (start, free_length) in free {
            items.push((key(start, FREE_SPACE_EXTENT, free_length), Vec::new()));
        }
    }
    Leaf {
        at: Layout::meta(4),
        owner: FREE_SPACE_TREE,
        generation: LAST,
        items,
        name: "free-space tree",
    }
}

/// The tree a relocation moves data through: its directory and nothing else.
fn data_reloc_tree(filesystem: &Filesystem<'_>) -> Leaf {
    Leaf {
        at: Layout::meta(7),
        owner: DATA_RELOC_TREE,
        generation: 5,
        items: vec![
            (
                key(FIRST_FREE, INODE_ITEM, 0),
                tree_directory(5, filesystem.time),
            ),
            (key(FIRST_FREE, INODE_REF, FIRST_FREE), inode_ref(0, "..")),
        ],
        name: "data relocation tree",
    }
}

/// One backup root: the trees' roots as of one transaction.
struct Backup {
    root: (u64, u64),
    chunk: (u64, u64),
    extent: (u64, u64),
    dev: (u64, u64),
    used: u64,
}

/// The four transactions `mkfs.btrfs` ends with, in the slot each is kept in:
/// the last, and the three before it.
fn backups(layout: &Layout) -> [Backup; 4] {
    let n = layout.subvolumes;
    let used = layout.bytes_used();
    let early = (Layout::system(0), 5);
    let old_dev = (Layout::meta(3), 5);
    // Without a subvolume, the blocks of the middle transactions sit two
    // further on, where the subvolumes' would have been.
    let (sixth, eighth) = if n == 0 {
        (
            ((Layout::meta(10), 6), (Layout::meta(8), 6)),
            ((Layout::meta(11), 8), (Layout::meta(9), 8)),
        )
    } else {
        (
            ((Layout::meta(9), 6), (Layout::meta(9 + n), 6)),
            ((Layout::meta(9), 8), (Layout::meta(10 + n), 8)),
        )
    };
    [
        Backup {
            root: (Layout::meta(6), LAST),
            chunk: (Layout::system(1), LAST),
            extent: (Layout::meta(1), LAST),
            dev: (Layout::meta(2), LAST),
            used,
        },
        Backup {
            root: sixth.0,
            chunk: early,
            extent: sixth.1,
            dev: old_dev,
            used: used - BLOCK,
        },
        Backup {
            root: (Layout::meta(2), 7),
            chunk: early,
            extent: (Layout::meta(4), 7),
            dev: old_dev,
            used,
        },
        Backup {
            root: eighth.0,
            chunk: early,
            extent: eighth.1,
            dev: old_dev,
            used,
        },
    ]
}

/// The superblock, as it is at `at`: every copy the same but for where it
/// says it is, and so its checksum.
fn superblock(filesystem: &Filesystem<'_>, layout: &Layout, at: u64) -> Vec<u8> {
    let mut out = vec![0u8; SUPERBLOCK];
    let mut put = |offset: usize, bytes: &[u8]| {
        out[offset..offset + bytes.len()].copy_from_slice(bytes);
    };
    put(32, &filesystem.fsid);
    put(48, &at.to_le_bytes());
    put(56, &1u64.to_le_bytes()); // written
    put(64, b"_BHRfS_M");
    put(72, &LAST.to_le_bytes());
    put(80, &Layout::meta(6).to_le_bytes()); // root tree
    put(88, &Layout::system(1).to_le_bytes()); // chunk tree
    put(112, &filesystem.bytes.to_le_bytes());
    put(120, &layout.bytes_used().to_le_bytes());
    put(128, &ROOT_TREE_DIR.to_le_bytes());
    put(136, &1u64.to_le_bytes()); // devices
    put(144, &SECTOR.to_le_bytes());
    put(148, &u32_of(NODE).to_le_bytes());
    put(152, &u32_of(NODE).to_le_bytes()); // the leaf size it once had
    put(156, &SECTOR.to_le_bytes()); // stripe size
    let system = system_chunk(filesystem);
    put(160, &u32_of(17 + system.len()).to_le_bytes());
    put(164, &LAST.to_le_bytes()); // the chunk root's generation
    // Free-space tree, and valid.
    put(180, &3u64.to_le_bytes());
    // Mixed backreferences, big metadata, extended inode references, skinny
    // metadata, no holes.
    put(188, &0x361u64.to_le_bytes());
    put(196, &0u16.to_le_bytes()); // crc32c
    put(201, &dev_item(filesystem, layout));
    put(299, filesystem.label.as_bytes());
    let mut array = Vec::with_capacity(17 + system.len());
    key(FIRST_FREE, CHUNK_ITEM, SYSTEM).put(&mut array);
    array.extend_from_slice(&system);
    put(811, &array);
    for (slot, backup) in backups(layout).iter().enumerate() {
        let mut root = Vec::with_capacity(168);
        for (bytenr, generation) in [
            backup.root,
            backup.chunk,
            backup.extent,
            (Layout::meta(0), 6),
            backup.dev,
            (Layout::meta(5), 5),
        ] {
            root.extend_from_slice(&bytenr.to_le_bytes());
            root.extend_from_slice(&generation.to_le_bytes());
        }
        root.extend_from_slice(&filesystem.bytes.to_le_bytes());
        root.extend_from_slice(&backup.used.to_le_bytes());
        root.extend_from_slice(&1u64.to_le_bytes()); // devices
        root.resize(168, 0);
        put(2859 + slot * 168, &root);
    }
    let sum = crc32c(&out[32..]);
    out[0..4].copy_from_slice(&sum.to_le_bytes());
    out
}

/// CRC-32C, the Castagnoli polynomial btrfs checksums with: the register
/// started at all ones and inverted at the end.
fn crc32c(bytes: &[u8]) -> u32 {
    atomos_checksum::CASTAGNOLI.checksum(bytes)
}

/// The hash a directory entry is keyed by: CRC-32C of the name from `!1`,
/// as btrfs computes it.
fn name_hash(name: &str) -> u32 {
    atomos_checksum::CASTAGNOLI.update(!1, name.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::{crc32c, metadata_length, name_hash};

    #[test]
    fn what_cannot_be_a_pool_is_refused() {
        use super::{Error, Filesystem, Owner, SMALLEST, Subvolume, write};
        let filesystem = |bytes: u64, label: &'static str, names: &[&'static str]| Filesystem {
            bytes,
            label,
            fsid: [1; 16],
            device: [2; 16],
            chunk_tree: [3; 16],
            top: [4; 16],
            owner: Owner::ROOT,
            subvolumes: names
                .iter()
                .map(|name| Subvolume {
                    name,
                    uuid: [5; 16],
                    owner: Owner::ROOT,
                })
                .collect(),
            time: 0,
        };
        assert_eq!(
            write(&filesystem(SMALLEST - 1, "data", &[])),
            Err(Error::TooSmall {
                bytes: SMALLEST - 1
            })
        );
        let long: &'static str = Box::leak("l".repeat(256).into_boxed_str());
        assert!(matches!(
            write(&filesystem(SMALLEST, long, &[])),
            Err(Error::Label { .. })
        ));
        for name in ["", "a/b", "..", "."] {
            assert!(
                matches!(
                    write(&filesystem(SMALLEST, "data", &[name])),
                    Err(Error::Name { .. })
                ),
                "{name:?}"
            );
        }
        assert!(matches!(
            write(&filesystem(SMALLEST, "data", &["srv", "srv"])),
            Err(Error::Twice { .. })
        ));
        // A mode past the permission bits, of the top level or a subvolume;
        // the most permission bits there are, written.
        for (top, subvolume) in [(0o10_000, 0o755), (0o755, 0o40_700)] {
            let mut asked = filesystem(SMALLEST, "data", &["home"]);
            asked.owner.mode = top;
            asked.subvolumes[0].owner.mode = subvolume;
            assert_eq!(
                write(&asked),
                Err(Error::Mode {
                    mode: top.max(subvolume)
                })
            );
        }
        let mut widest = filesystem(SMALLEST, "data", &["home"]);
        widest.subvolumes[0].owner.mode = 0o7777;
        assert!(write(&widest).is_ok());
        // Past what one leaf of the root tree holds.
        let names: Vec<&'static str> = (0..40)
            .map(|i| &*Box::leak(format!("{i:0>64}").into_boxed_str()))
            .collect();
        assert!(matches!(
            write(&filesystem(SMALLEST, "data", &names)),
            Err(Error::Full { .. })
        ));
    }

    /// Verifies: REQ-PERM-277. Technique: boundary. Oracle: reference.
    #[test]
    fn a_directory_s_inode_holds_its_owner_its_group_and_its_mode() {
        // Root's and open, a person's and closed, against btrfs's
        // `btrfs_inode_item`: the user's id 44 bytes in, the group's at 48
        // and the mode at 52, little-endian (the kernel's on-disk format,
        // as `dump-tree` prints it).
        use super::{Inode, Owner, inode};
        let fields = |owner| {
            let written = inode(&Inode {
                generation: 0,
                size: 0,
                nbytes: 0,
                owner,
                times: [0; 4],
            });
            let at = |offset: usize| {
                u32::from_le_bytes(written[offset..offset + 4].try_into().expect("four bytes"))
            };
            (at(44), at(48), at(52))
        };
        assert_eq!(fields(Owner::ROOT), (0, 0, 0o040_755));
        assert_eq!(
            fields(Owner {
                uid: 36_398,
                gid: 36_399,
                mode: 0o700,
            }),
            (36_398, 36_399, 0o040_700)
        );
    }

    #[test]
    fn the_checksum_is_the_published_crc32c() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        assert_eq!(crc32c(b""), 0);
    }

    #[test]
    fn a_name_hashes_as_btrfs_hashes_it() {
        // Read off a filesystem `mkfs.btrfs` made: the default subvolume's
        // entry, and two subvolumes'.
        assert_eq!(name_hash("default"), 2_378_154_706);
        assert_eq!(name_hash("builds"), 400_878_332);
        assert_eq!(name_hash("srv"), 1_230_135_107);
        // Two names of one hash, which the top level keeps as one item.
        assert_eq!(name_hash("jofsdkozio"), name_hash("yipaolackd"));
    }

    #[test]
    fn the_metadata_chunk_grows_with_the_device_as_mkfs_grows_it() {
        // Every size measured against `mkfs.btrfs` 6.14.
        for (bytes, length) in [
            (128u64 << 20, 32u64 << 20),
            (640 << 20, 32 << 20),
            (700 << 20, 36_700_160),
            (1 << 30, 53_673_984),
            (2 << 30, 107_347_968),
            (2560 << 20, 256 << 20),
            (50 << 30, 256 << 20),
            (51 << 30, 1 << 30),
            (4 << 40, 1 << 30),
        ] {
            assert_eq!(metadata_length(bytes), length, "{bytes}");
        }
    }
}
