// SPDX-License-Identifier: Apache-2.0

//! A squashfs reader, written from the format description.
//!
//! [Decision 0005] makes the round trip the correctness property: unpacking an
//! image must reproduce the tree that went in, attribute for attribute. That
//! needs a reader, and it needs one that was not written from the writer —
//! otherwise the two agree with each other about a format neither of them is
//! reading correctly.
//!
//! So this parses the superblock field by field, follows the table offsets,
//! decompresses metadata blocks and walks the directory table, using only what
//! the format says.
//!
//! [Decision 0005]: ../../../../docs/decisions/0005-own-squashfs-writer.md

use std::collections::BTreeMap;

use atomos_image::squashfs::metadata::{BLOCK_SIZE, read_block};
use atomos_image::squashfs::{Decompressor, Zstd};

/// The bit a block's recorded size carries when it was stored uncompressed.
const STORED: u32 = 0x0100_0000;

/// The format's "no such thing" for a fragment or an attribute index.
const ABSENT: u32 = 0xFFFF_FFFF;

/// The superblock, as the format lays it out.
#[derive(Debug)]
pub(crate) struct Superblock {
    pub(crate) magic: u32,
    pub(crate) inode_count: u32,
    pub(crate) modification_time: u32,
    pub(crate) block_size: u32,
    pub(crate) fragment_count: u32,
    pub(crate) compression_id: u16,
    pub(crate) block_log: u16,
    pub(crate) flags: u16,
    pub(crate) id_count: u16,
    pub(crate) version_major: u16,
    pub(crate) version_minor: u16,
    pub(crate) root_inode: u64,
    pub(crate) bytes_used: u64,
    pub(crate) id_table: u64,
    pub(crate) xattr_table: u64,
    pub(crate) inode_table: u64,
    pub(crate) directory_table: u64,
    pub(crate) fragment_table: u64,
    pub(crate) export_table: u64,
}

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap())
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

fn usize_of(value: u64) -> usize {
    usize::try_from(value).expect("an offset inside an image built by a test")
}

impl Superblock {
    pub(crate) fn parse(image: &[u8]) -> Self {
        Self {
            magic: u32_at(image, 0),
            inode_count: u32_at(image, 4),
            modification_time: u32_at(image, 8),
            block_size: u32_at(image, 12),
            fragment_count: u32_at(image, 16),
            compression_id: u16_at(image, 20),
            block_log: u16_at(image, 22),
            flags: u16_at(image, 24),
            id_count: u16_at(image, 26),
            version_major: u16_at(image, 28),
            version_minor: u16_at(image, 30),
            root_inode: u64_at(image, 32),
            bytes_used: u64_at(image, 40),
            id_table: u64_at(image, 48),
            xattr_table: u64_at(image, 56),
            inode_table: u64_at(image, 64),
            directory_table: u64_at(image, 72),
            fragment_table: u64_at(image, 80),
            export_table: u64_at(image, 88),
        }
    }
}

/// One thing the reader found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Found {
    pub(crate) mode: u16,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) mtime: u32,
    pub(crate) inode_number: u32,
    pub(crate) links: u32,
    pub(crate) kind: Kind,
    pub(crate) xattrs: BTreeMap<String, Vec<u8>>,
}

/// What a found thing is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Kind {
    Directory,
    File(Vec<u8>),
    Symlink(Vec<u8>),
}

/// An image, parsed far enough to answer what the tests ask.
pub(crate) struct Image<'a> {
    bytes: &'a [u8],
    pub(crate) superblock: Superblock,
    ids: Vec<u32>,
    fragments: Vec<(u64, u32)>,
    xattr_sets: Vec<BTreeMap<String, Vec<u8>>>,
}

impl<'a> Image<'a> {
    pub(crate) fn parse(bytes: &'a [u8]) -> Self {
        let superblock = Superblock::parse(bytes);
        // The format keeps the block size twice, as a number and as its
        // logarithm, and a reader may take either.
        assert_eq!(
            1u32 << superblock.block_log,
            superblock.block_size,
            "the block size and its logarithm"
        );
        let ids = read_id_table(bytes, &superblock);
        let fragments = read_fragment_table(bytes, &superblock);
        let xattr_sets = read_xattr_table(bytes, &superblock);
        Self {
            bytes,
            superblock,
            ids,
            fragments,
            xattr_sets,
        }
    }

    /// Every path in the image, with what the format says about it.
    pub(crate) fn walk(&self) -> BTreeMap<String, Found> {
        let mut out = BTreeMap::new();
        self.walk_into(self.superblock.root_inode, "", &mut out);
        out
    }

    /// What the root directory itself says about itself.
    pub(crate) fn root(&self) -> Found {
        self.describe(self.superblock.root_inode)
    }

    fn walk_into(&self, reference: u64, prefix: &str, out: &mut BTreeMap<String, Found>) {
        let inode = self.read_inode(reference);
        let Some((block, offset, size)) = inode.listing else {
            return;
        };
        for (name, child, (kind, number)) in self.read_listing(block, offset, size) {
            let path = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            let found = self.describe(child);
            // What the entry says of its inode is what the inode says: the
            // kernel answers `readdir` from the entry alone.
            let basic = match found.kind {
                Kind::Directory => 1,
                Kind::File(_) => 2,
                Kind::Symlink(_) => 3,
            };
            assert_eq!(kind, basic, "{path}: the entry's type");
            assert_eq!(
                number, found.inode_number,
                "{path}: the entry's inode number"
            );
            // Numbered as mksquashfs numbers them: everything inside a
            // directory before the directory -- and a directory's inode says
            // which directory it is in.
            assert!(
                found.inode_number < inode.number,
                "{path} is numbered after the directory it is in"
            );
            if found.kind == Kind::Directory {
                assert_eq!(
                    self.read_inode(child).parent,
                    inode.number,
                    "{path}: its parent"
                );
            }
            let recurse = found.kind == Kind::Directory;
            out.insert(path.clone(), found);
            if recurse {
                self.walk_into(child, &path, out);
            }
        }
    }

    fn describe(&self, reference: u64) -> Found {
        let inode = self.read_inode(reference);
        Found {
            mode: inode.mode,
            uid: self.ids[usize::from(inode.uid)],
            gid: self.ids[usize::from(inode.gid)],
            mtime: inode.mtime,
            inode_number: inode.number,
            links: inode.links,
            kind: inode.kind,
            xattrs: match inode.xattr {
                ABSENT => BTreeMap::new(),
                index => self.xattr_sets[usize::try_from(index).unwrap()].clone(),
            },
        }
    }

    /// Read from a metadata stream: `block` is the byte offset of a block
    /// header relative to `table`, and the result starts at that block.
    fn read_metadata(&self, table: u64, block: u32, need: usize) -> Vec<u8> {
        read_stream(
            self.bytes,
            usize_of(table) + usize::try_from(block).unwrap(),
            need,
        )
    }

    fn read_inode(&self, reference: u64) -> Inode {
        let block = u32::try_from(reference >> 16).unwrap();
        let offset = usize_of(reference & 0xFFFF);
        // A block's worth past the offset covers any inode we write, including
        // one that straddles a boundary.
        let stream = self.read_metadata(self.superblock.inode_table, block, offset + BLOCK_SIZE);
        self.decode_inode(&stream[offset..])
    }

    fn decode_inode(&self, bytes: &[u8]) -> Inode {
        let number = u16_at(bytes, 0);
        let mut inode = Inode {
            mode: u16_at(bytes, 2),
            uid: u16_at(bytes, 4),
            gid: u16_at(bytes, 6),
            mtime: u32_at(bytes, 8),
            number: u32_at(bytes, 12),
            links: 1,
            xattr: ABSENT,
            kind: Kind::Directory,
            listing: None,
            parent: 0,
        };
        match number {
            1 => {
                inode.links = u32_at(bytes, 20);
                inode.parent = u32_at(bytes, 28);
                inode.listing = Some((
                    u32_at(bytes, 16),
                    u16_at(bytes, 26),
                    u32::from(u16_at(bytes, 24)).saturating_sub(3),
                ));
            }
            8 => {
                inode.links = u32_at(bytes, 16);
                inode.parent = u32_at(bytes, 28);
                inode.listing = Some((
                    u32_at(bytes, 24),
                    u16_at(bytes, 34),
                    u32_at(bytes, 20).saturating_sub(3),
                ));
                inode.xattr = u32_at(bytes, 36);
            }
            2 => {
                inode.kind = Kind::File(self.read_file(
                    u64::from(u32_at(bytes, 16)),
                    u32_at(bytes, 20),
                    u32_at(bytes, 24),
                    u64::from(u32_at(bytes, 28)),
                    &bytes[32..],
                ));
            }
            9 => {
                inode.links = u32_at(bytes, 40);
                inode.xattr = u32_at(bytes, 52);
                inode.kind = Kind::File(self.read_file(
                    u64_at(bytes, 16),
                    u32_at(bytes, 44),
                    u32_at(bytes, 48),
                    u64_at(bytes, 24),
                    &bytes[56..],
                ));
            }
            3 | 10 => {
                inode.links = u32_at(bytes, 16);
                let length = usize::try_from(u32_at(bytes, 20)).unwrap();
                inode.kind = Kind::Symlink(bytes[24..24 + length].to_vec());
                if number == 10 {
                    inode.xattr = u32_at(bytes, 24 + length);
                }
            }
            other => panic!("inode type {other} is not one this writer produces"),
        }
        inode
    }

    fn read_file(
        &self,
        start: u64,
        fragment: u32,
        fragment_offset: u32,
        size: u64,
        block_sizes: &[u8],
    ) -> Vec<u8> {
        let block = usize::try_from(self.superblock.block_size).unwrap();
        let whole = usize_of(size) / block;
        let mut out = Vec::with_capacity(usize_of(size));
        let mut at = usize_of(start);

        for index in 0..whole {
            let recorded = u32_at(block_sizes, index * 4);
            let length = usize::try_from(recorded & !STORED).unwrap();
            out.extend_from_slice(&unpack(&self.bytes[at..at + length], recorded, block));
            at += length;
        }

        if fragment != ABSENT {
            let (start, recorded) = self.fragments[usize::try_from(fragment).unwrap()];
            let length = usize::try_from(recorded & !STORED).unwrap();
            let at = usize_of(start);
            let unpacked = unpack(&self.bytes[at..at + length], recorded, block);
            let from = usize::try_from(fragment_offset).unwrap();
            let tail = usize_of(size) - out.len();
            out.extend_from_slice(&unpacked[from..from + tail]);
        }
        out
    }

    /// The names in one directory, each with the packed reference of its
    /// inode, and the type and inode number the entry says it has.
    fn read_listing(&self, block: u32, offset: u16, size: u32) -> Vec<(String, u64, (u16, u32))> {
        let offset = usize::from(offset);
        let size = usize::try_from(size).unwrap();
        let stream = self.read_metadata(self.superblock.directory_table, block, offset + size);
        let listing = &stream[offset..offset + size];

        let mut out = Vec::new();
        let mut at = 0;
        while at + 12 <= listing.len() {
            let count = u32_at(listing, at) + 1;
            let inode_block = u32_at(listing, at + 4);
            let base = i64::from(u32_at(listing, at + 8));
            at += 12;
            for _ in 0..count {
                let inode_offset = u16_at(listing, at);
                let difference = i64::from(u16_at(listing, at + 2).cast_signed());
                let kind = u16_at(listing, at + 4);
                let name_len = usize::from(u16_at(listing, at + 6)) + 1;
                let name =
                    String::from_utf8_lossy(&listing[at + 8..at + 8 + name_len]).into_owned();
                out.push((
                    name,
                    (u64::from(inode_block) << 16) | u64::from(inode_offset),
                    (kind, u32::try_from(base + difference).unwrap()),
                ));
                at += 8 + name_len;
            }
        }
        out
    }
}

struct Inode {
    mode: u16,
    uid: u16,
    gid: u16,
    mtime: u32,
    number: u32,
    links: u32,
    xattr: u32,
    kind: Kind,
    /// For a directory: which block its listing starts in, how far into it,
    /// and how long it is.
    listing: Option<(u32, u16, u32)>,
    /// For a directory: the inode number of the one it is in.
    parent: u32,
}

/// One data or fragment block, whichever way it was stored.
fn unpack(body: &[u8], recorded: u32, limit: usize) -> Vec<u8> {
    if recorded & STORED == 0 {
        Zstd::default()
            .decompress(body, limit)
            .expect("a readable block")
    } else {
        body.to_vec()
    }
}

/// Read metadata blocks from `at` until at least `need` bytes have come out.
fn read_stream(image: &[u8], at: usize, need: usize) -> Vec<u8> {
    let zstd = Zstd::default();
    let mut out = Vec::new();
    let mut cursor = at;
    while out.len() < need && cursor < image.len() {
        let Ok((chunk, next)) = read_block(image, cursor, &zstd) else {
            break;
        };
        out.extend_from_slice(&chunk);
        cursor = next;
    }
    out
}

/// The id table: an array of offsets, each to a metadata block of 32-bit ids.
fn read_id_table(image: &[u8], superblock: &Superblock) -> Vec<u32> {
    let mut out = Vec::new();
    let index = usize_of(superblock.id_table);
    for block in 0..usize::from(superblock.id_count).div_ceil(BLOCK_SIZE / 4) {
        let at = usize_of(u64_at(image, index + block * 8));
        for chunk in read_stream(image, at, BLOCK_SIZE).as_chunks::<4>().0 {
            out.push(u32::from_le_bytes(*chunk));
        }
    }
    out.truncate(usize::from(superblock.id_count));
    out
}

/// The fragment table: the same shape, with sixteen-byte entries.
fn read_fragment_table(image: &[u8], superblock: &Superblock) -> Vec<(u64, u32)> {
    let count = usize::try_from(superblock.fragment_count).unwrap();
    if count == 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    let index = usize_of(superblock.fragment_table);
    for block in 0..count.div_ceil(BLOCK_SIZE / 16) {
        let at = usize_of(u64_at(image, index + block * 8));
        for chunk in read_stream(image, at, BLOCK_SIZE).as_chunks::<16>().0 {
            out.push((u64_at(chunk, 0), u32_at(chunk, 8)));
        }
    }
    out.truncate(count);
    out
}

/// The attribute table: a header naming the pair stream, then an array of
/// offsets to the id entries pointing into it.
fn read_xattr_table(image: &[u8], superblock: &Superblock) -> Vec<BTreeMap<String, Vec<u8>>> {
    if superblock.xattr_table == u64::MAX {
        return Vec::new();
    }
    let header = usize_of(superblock.xattr_table);
    let pairs_start = u64_at(image, header);
    let count = usize::try_from(u32_at(image, header + 8)).unwrap();

    let mut entries = Vec::new();
    for block in 0..count.div_ceil(BLOCK_SIZE / 16) {
        let at = usize_of(u64_at(image, header + 16 + block * 8));
        for chunk in read_stream(image, at, BLOCK_SIZE).as_chunks::<16>().0 {
            entries.push((u64_at(chunk, 0), u32_at(chunk, 8), u32_at(chunk, 12)));
        }
    }
    entries.truncate(count);

    entries
        .into_iter()
        .map(|(reference, pair_count, size)| {
            // The same addressing as everywhere else: the upper bits are the
            // byte offset of a block header relative to the stream's start.
            let block = usize_of(reference >> 16);
            let offset = usize_of(reference & 0xFFFF);
            let pairs = read_stream(image, usize_of(pairs_start) + block, offset + BLOCK_SIZE);

            let mut set = BTreeMap::new();
            let mut at = offset;
            for _ in 0..pair_count {
                let prefix = match u16_at(&pairs, at) {
                    0 => "user.",
                    1 => "trusted.",
                    2 => "security.",
                    other => panic!("attribute prefix {other} is not one the format defines"),
                };
                let name_len = usize::from(u16_at(&pairs, at + 2));
                let name = format!(
                    "{prefix}{}",
                    String::from_utf8_lossy(&pairs[at + 4..at + 4 + name_len])
                );
                let value_at = at + 4 + name_len;
                let value_len = usize::try_from(u32_at(&pairs, value_at)).unwrap();
                set.insert(name, pairs[value_at + 4..value_at + 4 + value_len].to_vec());
                at = value_at + 4 + value_len;
            }
            // What the kernel sizes a listing's buffer by.
            assert_eq!(size as usize, at - offset, "a set's size is its pairs'");
            set
        })
        .collect()
}
