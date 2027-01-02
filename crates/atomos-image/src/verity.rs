// SPDX-License-Identifier: Apache-2.0

//! dm-verity: the hash tree that holds a system image to what the build made,
//! and the Reed-Solomon codes that repair it where a disk flipped a bit
//! ([decision 0061], Q-403).
//!
//! The system image lies on a partition of its own and is read through the
//! kernel's dm-verity target: every 4 KiB block is hashed as it is read and
//! held to the tree, and the tree to one digest, the root hash, which the
//! signed UKI's command line carries. Secure Boot covers the UKI; the root
//! hash in it covers every byte of the system. A block that does not match is
//! an I/O error, never data.
//!
//! What is written here is the **verity partition**: the format `veritysetup
//! format` writes, byte for byte, and the kernel reads (`hash_type` 1).
//!
//! | Where | What |
//! | --- | --- |
//! | Block 0 | The superblock: the parameters, for `veritysetup` and a person looking at the disk. The kernel does not read it: the command line names every parameter |
//! | From block 1 | The hash tree, its top level first, each digest SHA-256 of the salt and a block, 128 to a block |
//! | After the tree | The forward error correction: `ROOTS` parity bytes for every 253 bytes of the image and the tree, interleaved so that one damaged block is one damaged byte in each of 4,096 codes |
//!
//! The hashes are OpenSSL's (§4): only the structure around them is ours, and
//! `veritysetup`, the reference that reads and writes this format, is the
//! oracle every layout is held to.
//!
//! [decision 0061]: ../../../docs/decisions/0061-the-system-on-partitions-of-its-own.md

use std::num::NonZeroUsize;

/// The size of a data block and of a hash block: the page size, which is what
/// dm-verity reads in and what `veritysetup` chooses.
pub const BLOCK: usize = 4096;

/// How long a digest is: SHA-256's.
const DIGEST: usize = 32;

/// How many digests one hash block holds.
const PER_BLOCK: usize = BLOCK / DIGEST;

/// How long the salt is, as `veritysetup` makes one.
pub const SALT: usize = 32;

/// The parity bytes of each Reed-Solomon code: two, `veritysetup`'s default and
/// Android's -- one damaged block in every 253 of the image repaired, for
/// 0.8 % of its size (decision 0061).
pub const ROOTS: usize = 2;

/// The length of a code: every symbol a byte, so 255.
const CODE: usize = 255;

/// How many of a code's bytes are the data it protects.
const DATA_IN_A_CODE: usize = CODE - ROOTS;

/// [`BLOCK`] and [`SALT`] as the superblock's fields want them: written out
/// rather than cast, because a cast that cannot lose anything still has to be
/// read as one that might.
const BLOCK_FIELD: u32 = 4096;
const SALT_FIELD: u16 = 32;

/// The superblock's signature.
const SIGNATURE: &[u8; 8] = b"verity\0\0";

atomos_error::error! {
    /// What could not be made into a verity partition.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// An image that is not a whole number of blocks.
        #[error(
            "the image is {bytes} bytes, which is no whole number of {BLOCK}-byte blocks: dm-verity \
             reads it a block at a time"
        )]
        Unaligned {
            /// How long it is.
            bytes: u64,
        },
        /// An image of nothing.
        #[error("the image is empty, and there is nothing to hold to a hash")]
        Empty,
    }
}

atomos_error::error! {
    /// Where a check found the image is not what its tree says.
    #[error("block {block} of the image is not the block its hash tree holds it to")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Mismatch {
        /// The first block of the image that differs.
        pub block: u64,
    }
}

/// What a verity partition holds the image to: what the kernel is told, on the
/// command line, to read it with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verity {
    /// The digest of the tree's top block: what the whole image hashes to.
    pub root: [u8; DIGEST],
    /// The salt each digest is taken with.
    pub salt: [u8; SALT],
    /// How many blocks of the image the tree covers.
    pub data_blocks: u64,
    /// How many blocks the tree takes, after the superblock.
    pub hash_blocks: u64,
    /// How many blocks of parity follow the tree.
    pub parity_blocks: u64,
}

impl Verity {
    /// Where the tree starts in the verity partition, in bytes: after the
    /// superblock.
    #[must_use]
    pub fn hash_offset(&self) -> u64 {
        BLOCK as u64
    }

    /// Where the parity starts in the verity partition, in bytes: after the
    /// tree.
    #[must_use]
    pub fn parity_offset(&self) -> u64 {
        (1 + self.hash_blocks) * BLOCK as u64
    }

    /// How large the verity partition's contents are, in bytes.
    #[must_use]
    pub fn bytes(&self) -> u64 {
        self.parity_offset() + self.parity_blocks * BLOCK as u64
    }

    /// The root hash, as the command line writes it.
    #[must_use]
    pub fn root_hash(&self) -> String {
        atomos_hexadecimal::encode(self.root)
    }

    /// The words of the kernel command line that say how the system is read:
    /// the root hash, with every parameter in `veritytab(5)`'s words -- so
    /// that the signed command line is the whole truth about the system it
    /// starts, and the superblock on the disk is believed for nothing.
    ///
    /// No partition: a version lies in whichever slot an update wrote it
    /// into, and the slots' identifiers are the disk's, set once when it is
    /// installed. `atomos-init` finds the slot whose verity partition's top
    /// block hashes to the root hash ([`Verity::tops`]): the one the root
    /// hash is the digest of.
    #[must_use]
    pub fn cmdline(&self) -> String {
        format!(
            "roothash={} systemd.verity_root_options=superblock=false,format=1,hash={},\
             data-block-size={BLOCK},hash-block-size={BLOCK},data-blocks={},hash-offset={},\
             salt={},fec-offset={},fec-roots={ROOTS}",
            self.root_hash(),
            atomos_init::verity::HASH,
            self.data_blocks,
            self.hash_offset(),
            atomos_hexadecimal::encode(self.salt),
            self.parity_offset(),
        )
    }
}

impl Verity {
    /// Whether `top`, the block at [`Verity::hash_offset`] of a verity
    /// partition, is this tree's top block: whether the salt and it hash to
    /// the root hash -- which is how a slot holding this system is told from
    /// the other, whatever their partitions are named.
    #[must_use]
    pub fn tops(&self, top: &[u8]) -> bool {
        top.len() == BLOCK && digest(&self.salt, top) == self.root
    }
}

/// What the command line a build wrote ([`Verity::cmdline`]) says the
/// system image is held to, its verity partition `partition` beside it --
/// what a test reads an image's slot back with, to write it into a disk of
/// its own (decision 0061). Nothing for a line that names no root, or one
/// that does not say it as a build of atomos does.
#[must_use]
pub fn named(cmdline: &str, partition: &[u8]) -> Option<Verity> {
    let root = atomos_init::verity::read(cmdline).ok()??;
    let (hash, salt) = digests(&root)?;
    let (parity_at, _) = root.parity();
    let hash_blocks = (parity_at / BLOCK as u64).checked_sub(1)?;
    let parity_blocks = (partition.len() / BLOCK) as u64;
    Some(Verity {
        root: hash,
        salt,
        data_blocks: root.data_blocks(),
        hash_blocks,
        parity_blocks: parity_blocks.checked_sub(1 + hash_blocks)?,
    })
}

/// What the command line a build wrote ([`Verity::cmdline`]) alone says
/// the system image and its verity partition are, without the partition:
/// the parity as long as [`write()`] makes it for the image and the tree
/// the line counts. What a medium's system and verity partition are read
/// as, to their ends, where each lies on a partition as large as it to the
/// mebibyte (`atomos_image::installer`). Nothing for a line that names no
/// root, or one that does not say it as a build of atomos does: read as PID
/// 1 reads it ([`atomos_init::verity::read`]).
#[must_use]
pub fn of_command_line(cmdline: &str) -> Option<Verity> {
    let read = atomos_init::verity::read(cmdline).ok()??;
    let (root, salt) = digests(&read)?;
    let data_blocks = read.data_blocks();
    let (parity_at, _) = read.parity();
    let block = BLOCK as u64;
    if !parity_at.is_multiple_of(block) {
        return None;
    }
    let hash_blocks = (parity_at / block).checked_sub(1)?;
    let covered = usize::try_from(data_blocks.checked_add(hash_blocks)?).ok()?;
    let parity_blocks = u64::try_from(rounds(covered).checked_mul(ROOTS)?).ok()?;
    // Its end within what a partition's size can say, and the image's.
    parity_at.checked_add(parity_blocks.checked_mul(block)?)?;
    data_blocks.checked_mul(block)?;
    Some(Verity {
        root,
        salt,
        data_blocks,
        hash_blocks,
        parity_blocks,
    })
}

/// The root hash and the salt the command line a build wrote
/// ([`Verity::cmdline`]) names, without the verity partition: what a system
/// read through the kernel's verity is held to, and what its verity
/// partition is made again with ([`write()`]) -- as atomos Setup makes it for
/// the disks it installs, from the system it started (roadmap M8.29).
/// Nothing for a line that names no root, or one that does not say it as a
/// build of atomos does. Both read as PID 1 reads the line it verifies the
/// root by ([`atomos_init::verity::read`]).
#[must_use]
pub fn rooted(cmdline: &str) -> Option<([u8; DIGEST], [u8; SALT])> {
    digests(&atomos_init::verity::read(cmdline).ok()??)
}

/// The root hash and the salt of `root`, as bytes.
fn digests(root: &atomos_init::verity::Root) -> Option<([u8; DIGEST], [u8; SALT])> {
    let hash = atomos_hexadecimal::decode(root.root_hash()).ok()?;
    let salt = atomos_hexadecimal::decode(root.salt()).ok()?;
    Some((hash, salt))
}

/// A verity partition, made: what it holds the image to, and its contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Written {
    /// What it holds the image to.
    pub verity: Verity,
    /// The superblock, the tree and the parity, in that order.
    pub partition: Vec<u8>,
}

/// The verity partition of `image`, its digests taken with `salt`. The
/// superblock's UUID, which nothing but a person reads, is the root hash's
/// first sixteen bytes: what the image and the salt make, so that whoever
/// makes the partition again of the same system -- the build, atomos Setup
/// from the system the kernel verified -- makes the same bytes.
///
/// # Errors
///
/// [`Error`] for an image that is empty or not a whole number of blocks.
pub fn write(image: &[u8], salt: [u8; SALT]) -> Result<Written, Error> {
    if image.is_empty() {
        return Err(Error::Empty);
    }
    if !image.len().is_multiple_of(BLOCK) {
        return Err(Error::Unaligned {
            bytes: image.len() as u64,
        });
    }
    let data_blocks = (image.len() / BLOCK) as u64;
    let (levels, root) = tree(image, &salt, cores());
    let hash_blocks = levels
        .iter()
        .map(|level| level.len() / BLOCK)
        .sum::<usize>() as u64;

    let mut uuid = [0; 16];
    uuid.copy_from_slice(&root[..16]);
    let mut partition = superblock(&salt, uuid, data_blocks);
    // The top level first, the level over the image last, as the kernel looks
    // for them.
    for level in levels.iter().rev() {
        partition.extend_from_slice(level);
    }
    let parity = parity(image, &partition[BLOCK..]);
    let parity_blocks = (parity.len() / BLOCK) as u64;
    partition.extend_from_slice(&parity);
    Ok(Written {
        verity: Verity {
            root,
            salt,
            data_blocks,
            hash_blocks,
            parity_blocks,
        },
        partition,
    })
}

/// Hold `image` to the verity partition `partition` made of it: every block
/// hashed again and compared, level by level, up to the root `verity` names
/// -- what the kernel does as it reads.
///
/// # Errors
///
/// [`Mismatch`], naming the first block of the image that is not the block
/// the tree holds it to -- or the image's first block, where the tree itself
/// was changed.
pub fn verify(image: &[u8], partition: &[u8], verity: &Verity) -> Result<(), Mismatch> {
    let (levels, root) = tree(image, &verity.salt, cores());
    let mut at = BLOCK;
    let mut written = Vec::with_capacity(levels.len());
    for level in levels.iter().rev() {
        written.push(partition.get(at..at + level.len()).unwrap_or_default());
        at += level.len();
    }
    written.reverse();
    // The level over the image says which block differs; a level above it,
    // that the tree was changed and not the image.
    if let (Some(level), Some(stored)) = (levels.first(), written.first())
        && let Some(index) = level
            .chunks(DIGEST)
            .zip(stored.chunks(DIGEST))
            .position(|(computed, stored)| computed != stored)
    {
        return Err(Mismatch {
            block: index as u64,
        });
    }
    let whole = levels
        .iter()
        .zip(&written)
        .all(|(level, stored)| level.as_slice() == *stored);
    if whole && root == verity.root && image.len() as u64 == verity.data_blocks * BLOCK as u64 {
        Ok(())
    } else {
        Err(Mismatch { block: 0 })
    }
}

/// SHA-256 of the salt and then `block`: hash format 1, the salt first.
fn digest(salt: &[u8], block: &[u8]) -> [u8; DIGEST] {
    digest_with(
        &mut atomos_cryptography::digest::Hashing::standard(
            atomos_cryptography::digest::Standard::DmVerity,
        ),
        salt,
        block,
    )
}

/// [`digest`] on the state `hasher` holds, left started again for the next
/// block: a level's thousands of blocks share one state, none made or
/// freed per block. Measured 2026-12-28, ten rounds against the SHA-256 of
/// the binding before OpenSSL's EVP interface: a 4 KiB block's digest 3 %
/// slower with a state made for each, and as fast (within 1 %) with one
/// state started again.
fn digest_with(
    hasher: &mut atomos_cryptography::digest::Hashing,
    salt: &[u8],
    block: &[u8],
) -> [u8; DIGEST] {
    hasher.update(salt);
    hasher.update(block);
    hasher.finish_reset()
}

/// How many threads the tree and the parity are made on: every core this
/// process may run on, one where that cannot be said.
fn cores() -> NonZeroUsize {
    std::thread::available_parallelism().unwrap_or(NonZeroUsize::MIN)
}

/// Every level of the tree over `image`, the one over the image first, each
/// padded to whole blocks; and the root digest -- hashed on `threads`
/// threads, and the same bytes on any number of them.
///
/// One level of digests a block per 128 blocks below it, until one block
/// holds them all -- the number of levels the kernel works out
/// (`verity_ctr`): none for an image of one block, whose root is that
/// block's own digest.
fn tree(image: &[u8], salt: &[u8], threads: NonZeroUsize) -> (Vec<Vec<u8>>, [u8; DIGEST]) {
    let mut levels: Vec<Vec<u8>> = Vec::new();
    loop {
        let below = levels.last().map_or(image, Vec::as_slice);
        if below.len() <= BLOCK {
            let root = digest(salt, below);
            return (levels, root);
        }
        let next = level(below, salt, threads);
        levels.push(next);
    }
}

/// One level of the tree: the digest of each block of `below`, a block of
/// them per 128, the last block padded with zeros. Hashed by range: each of
/// `threads` threads takes a run of whole hash blocks and the blocks of
/// `below` they hold the digests of, so that no two threads write one hash
/// block and every digest lands where the serial order puts it.
fn level(below: &[u8], salt: &[u8], threads: NonZeroUsize) -> Vec<u8> {
    let blocks = below.len() / BLOCK;
    let mut level = vec![0u8; blocks.div_ceil(PER_BLOCK) * BLOCK];
    let share = blocks.div_ceil(PER_BLOCK).div_ceil(threads.get()).max(1) * PER_BLOCK;
    std::thread::scope(|scope| {
        for (digests, blocks) in level
            .chunks_mut(share * DIGEST)
            .zip(below.chunks(share * BLOCK))
        {
            scope.spawn(move || {
                let mut hasher = atomos_cryptography::digest::Hashing::standard(
                    atomos_cryptography::digest::Standard::DmVerity,
                );
                for (into, block) in digests.chunks_mut(DIGEST).zip(blocks.chunks(BLOCK)) {
                    into.copy_from_slice(&digest_with(&mut hasher, salt, block));
                }
            });
        }
    });
    level
}

/// The superblock, a whole block: `struct verity_sb` of cryptsetup, little
/// endian, then zeros.
fn superblock(salt: &[u8; SALT], uuid: [u8; 16], data_blocks: u64) -> Vec<u8> {
    let mut block = Vec::with_capacity(BLOCK);
    block.extend_from_slice(SIGNATURE);
    // The superblock's version, and the hash format's.
    block.extend_from_slice(&1u32.to_le_bytes());
    block.extend_from_slice(&1u32.to_le_bytes());
    block.extend_from_slice(&uuid);
    let mut algorithm = [0u8; 32];
    let hash = atomos_init::verity::HASH.as_bytes();
    algorithm[..hash.len()].copy_from_slice(hash);
    block.extend_from_slice(&algorithm);
    let size = BLOCK_FIELD.to_le_bytes();
    block.extend_from_slice(&size);
    block.extend_from_slice(&size);
    block.extend_from_slice(&data_blocks.to_le_bytes());
    block.extend_from_slice(&SALT_FIELD.to_le_bytes());
    block.extend_from_slice(&[0; 6]);
    let mut salted = [0u8; 256];
    salted[..SALT].copy_from_slice(salt);
    block.extend_from_slice(&salted);
    block.resize(BLOCK, 0);
    block
}

/// The parity of the image and the tree after it (`tree`, without its
/// superblock), as cryptsetup's `FEC_process_inputs` and the kernel's
/// `verity_fec` interleave them.
///
/// The covered blocks, image and tree as one, are taken in `rounds` columns:
/// code `b` of round `n` is byte `b` of blocks `n`, `n + rounds`, `n + 2 ×
/// rounds` and so on, 253 of them, blocks past the end counting as zeros. Its
/// two parity bytes are written in the order of the rounds and the bytes. So
/// the 253 blocks of one round are as far apart as the image is long, and a
/// run of damaged blocks is one damaged byte in many codes.
fn parity(image: &[u8], tree: &[u8]) -> Vec<u8> {
    let rounds = rounds(image.len() / BLOCK + tree.len() / BLOCK);
    let field = Field::new();
    let block = |index: usize| -> Option<&[u8]> {
        let at = index * BLOCK;
        if at < image.len() {
            image.get(at..at + BLOCK)
        } else {
            tree.get(at - image.len()..at - image.len() + BLOCK)
        }
    };
    let mut parity = vec![0u8; rounds * ROOTS * BLOCK];
    let share = rounds.div_ceil(cores().get()).max(1);
    std::thread::scope(|scope| {
        for (first, out) in parity.chunks_mut(share * ROOTS * BLOCK).enumerate() {
            let (field, block) = (&field, &block);
            scope.spawn(move || {
                for (offset, round) in out.chunks_mut(ROOTS * BLOCK).enumerate() {
                    let n = first * share + offset;
                    field.encode(round, (0..DATA_IN_A_CODE).map(|i| block(n + i * rounds)));
                }
            });
        }
    });
    parity
}

/// How many rounds of codes the parity of `covered` blocks -- the image's
/// and the tree's -- takes: each round [`ROOTS`] blocks of parity.
const fn rounds(covered: usize) -> usize {
    covered.div_ceil(DATA_IN_A_CODE)
}

/// GF(2^8) with the polynomial 0x11d, and the generator of a Reed-Solomon code
/// with `ROOTS` roots from alpha^0: Phil Karn's `init_rs_char(8, 0x11d, 0, 1,
/// ROOTS, 0)`, which cryptsetup and the kernel both use.
struct Field {
    /// alpha^i for each i; `alpha[255]` is zero, the power of none.
    alpha: [u8; 256],
    /// The power of alpha each nonzero byte is; zero's is 255.
    index: [u8; 256],
    /// The generator polynomial's coefficients, as powers of alpha.
    generator: [u8; ROOTS + 1],
}

impl Field {
    fn new() -> Self {
        let mut alpha = [0u8; 256];
        let mut index = [0u8; 256];
        index[0] = 255;
        let mut register: u16 = 1;
        for power in 0..255u8 {
            let byte = u8::try_from(register).unwrap_or(0);
            alpha[usize::from(power)] = byte;
            index[usize::from(byte)] = power;
            register <<= 1;
            if register & 0x100 != 0 {
                register ^= 0x11d;
            }
        }
        let mut field = Self {
            alpha,
            index,
            generator: [0; ROOTS + 1],
        };
        // The product of (x - alpha^i) for i from 0, one root at a time.
        let mut generator = [0u8; ROOTS + 1];
        generator[0] = 1;
        for root in 0..ROOTS {
            generator[root + 1] = 1;
            for j in (1..=root).rev() {
                generator[j] = generator[j - 1] ^ field.times(generator[j], root);
            }
            generator[0] = field.times(generator[0], root);
        }
        field.generator = generator.map(|coefficient| field.index[usize::from(coefficient)]);
        field
    }

    /// `byte` times alpha to the `power`; nought times anything is nought.
    fn times(&self, byte: u8, power: usize) -> u8 {
        if byte == 0 {
            return 0;
        }
        self.alpha[modulo(usize::from(self.index[usize::from(byte)]) + power)]
    }

    /// The parity of one round, `ROOTS` bytes for each of a block's bytes,
    /// into `out`: the codes of `blocks`, byte by byte, a block of zeros
    /// where there is none. Karn's `encode_rs_char`, run over the bytes of a
    /// block at once.
    fn encode<'a>(&self, out: &mut [u8], blocks: impl Iterator<Item = Option<&'a [u8]>>) {
        let mut registers = vec![[0u8; ROOTS]; BLOCK];
        for block in blocks {
            for (at, register) in registers.iter_mut().enumerate() {
                let byte = block.map_or(0, |block| block[at]);
                let feedback = byte ^ register[0];
                for j in 1..ROOTS {
                    register[j] ^= self.times(feedback, usize::from(self.generator[ROOTS - j]));
                }
                register.copy_within(1.., 0);
                register[ROOTS - 1] = self.times(feedback, usize::from(self.generator[0]));
            }
        }
        for (out, register) in out.chunks_mut(ROOTS).zip(&registers) {
            out.copy_from_slice(register);
        }
    }
}

/// A power of alpha brought into 0..255.
fn modulo(power: usize) -> usize {
    power % 255
}

#[cfg(test)]
mod tests {
    use super::{BLOCK, Error, Field, Mismatch, ROOTS, of_command_line, verify, write};

    fn image(blocks: usize) -> Vec<u8> {
        (0..blocks * BLOCK)
            .map(|at| u8::try_from((at.wrapping_mul(2_654_435_761) >> 13) & 0xff).unwrap_or(0))
            .collect()
    }

    #[test]
    fn a_flipped_bit_in_the_image_is_found_at_its_block() {
        let mut data = image(300);
        let written = write(&data, [7; 32]).expect("an image of whole blocks");
        assert_eq!(verify(&data, &written.partition, &written.verity), Ok(()));
        data[123 * BLOCK + 17] ^= 0x10;
        assert_eq!(
            verify(&data, &written.partition, &written.verity),
            Err(Mismatch { block: 123 })
        );
    }

    #[test]
    fn a_flipped_bit_in_the_tree_is_found_too() {
        let data = image(300);
        let mut written = write(&data, [7; 32]).expect("an image of whole blocks");
        let parity = usize::try_from(written.verity.parity_blocks).expect("in memory");
        let last = written.partition.len() - parity * BLOCK - 1;
        written.partition[BLOCK] ^= 1;
        assert!(verify(&data, &written.partition, &written.verity).is_err());
        written.partition[BLOCK] ^= 1;
        written.partition[last - BLOCK] ^= 1;
        assert!(verify(&data, &written.partition, &written.verity).is_err());
    }

    #[test]
    fn another_root_is_another_image() {
        let data = image(3);
        let written = write(&data, [7; 32]).expect("an image of whole blocks");
        let mut other = written.verity;
        other.root[0] ^= 1;
        assert_eq!(
            verify(&data, &written.partition, &other),
            Err(Mismatch { block: 0 })
        );
    }

    #[test]
    fn what_the_command_line_names_is_what_the_partition_was_made_with() {
        let image = vec![3; 300 * BLOCK];
        let written = super::write(&image, [4; 32]).expect("whole blocks");
        let line = format!("quiet {} console=ttyS0", written.verity.cmdline());
        assert_eq!(
            super::named(&line, &written.partition),
            Some(written.verity)
        );
        assert_eq!(super::named("quiet", &written.partition), None);
        assert_eq!(
            super::named(&line.replace("salt=04", "salt=4"), &written.partition),
            None,
            "a salt cut short"
        );
        assert_eq!(super::named(&line, &[]), None, "no room for the tree");
        // The root and the salt alone, as atomos Setup takes them to make
        // the partition again from the system it reads (roadmap M8.29).
        assert_eq!(
            super::rooted(&line),
            Some((written.verity.root, written.verity.salt))
        );
        assert_eq!(super::rooted("quiet"), None);
        // A root hash said twice is the one PID 1 verifies by, the last.
        let zeros = "0".repeat(64);
        assert_eq!(
            super::rooted(&format!("roothash={zeros} {line}")),
            Some((written.verity.root, written.verity.salt))
        );
        assert_eq!(
            super::rooted(&format!("{line} roothash={zeros}")),
            Some(([0; 32], written.verity.salt))
        );
        assert_eq!(
            super::rooted(&line.replace("salt=04", "salt=4")),
            None,
            "a salt cut short"
        );
        assert_eq!(
            super::rooted(&line.replace("salt=04", "salt=")),
            None,
            "a salt a byte short"
        );
        let made_again = super::write(&image, written.verity.salt).expect("whole blocks");
        assert_eq!(
            made_again.verity, written.verity,
            "made again, the same tree"
        );
    }

    #[test]
    fn the_superblock_s_fields_are_the_sizes_the_tree_is_made_with() {
        assert_eq!(super::BLOCK_FIELD as usize, BLOCK);
        assert_eq!(usize::from(super::SALT_FIELD), super::SALT);
    }

    #[test]
    fn a_level_holds_each_block_s_own_digest_though_its_blocks_share_a_state() {
        let data = image(300);
        let salt = [3; 32];
        let level = super::level(&data, &salt, std::num::NonZeroUsize::MIN);
        for (index, block) in data.chunks(BLOCK).enumerate() {
            let at = index * super::DIGEST;
            assert_eq!(
                level.get(at..at + super::DIGEST),
                Some(&super::digest(&salt, block)[..]),
                "block {index}"
            );
        }
    }

    #[test]
    fn an_image_of_one_block_is_its_own_root() {
        let data = image(1);
        let written = write(&data, [1; 32]).expect("one block");
        assert_eq!(written.verity.hash_blocks, 0);
        assert_eq!(written.verity.root, super::digest(&[1; 32], &data));
    }

    #[test]
    fn an_image_that_is_no_whole_number_of_blocks_is_refused() {
        assert_eq!(
            write(&[0; 4097], [0; 32]),
            Err(Error::Unaligned { bytes: 4097 })
        );
        assert_eq!(write(&[], [0; 32]), Err(Error::Empty));
    }

    #[test]
    fn the_levels_and_the_parity_are_as_large_as_the_kernel_counts_them() {
        // 129 blocks: two hash blocks over them, one over those.
        let written = write(&image(129), [0; 32]).expect("whole blocks");
        assert_eq!(written.verity.hash_blocks, 3);
        // 132 blocks covered: one round of 253, two parity blocks.
        assert_eq!(written.verity.parity_blocks, ROOTS as u64);
        assert_eq!(written.partition.len() as u64, written.verity.bytes());
        assert_eq!(written.verity.parity_offset(), 4 * BLOCK as u64);
    }

    #[test]
    fn the_command_line_names_the_root_and_no_partition_and_the_top_block_is_known_by_it() {
        let written = write(&image(2), [0xab; 32]).expect("whole blocks");
        let line = written.verity.cmdline();
        let root = written.verity.root_hash();
        assert!(line.starts_with(&format!("roothash={root} ")), "{line}");
        assert!(!line.contains("PARTUUID"), "{line}");
        assert!(
            line.contains(&format!("salt={}", "ab".repeat(32))),
            "{line}"
        );
        assert!(line.contains("fec-roots=2"), "{line}");
        assert!(!line.contains('\n'), "{line}");
        // The top block, read where the tree begins, is this tree's; the
        // superblock, or another tree's top block, is not.
        let at = usize::try_from(written.verity.hash_offset()).expect("small");
        let top = &written.partition[at..at + BLOCK];
        assert!(written.verity.tops(top));
        assert!(!written.verity.tops(&written.partition[..BLOCK]));
        assert!(!written.verity.tops(&top[..BLOCK - 1]));
        let other = write(&image(3), [0xab; 32]).expect("whole blocks");
        assert!(!other.verity.tops(top));
    }

    /// The tree hashed by block range on many threads is the tree dm-verity's
    /// format defines, hashed one block after another (roadmap M15.109).
    mod parallel {
        use std::num::NonZeroUsize;

        use proptest::prelude::*;

        use super::super::{BLOCK, DIGEST, PER_BLOCK, cores, digest, tree};

        /// The oracle: the tree as the kernel's documentation of dm-verity
        /// defines it (`verity.rst`, "Hash Tree"), one block at a time and
        /// on one thread -- each level the salted digest of every block
        /// below it in order, its last block padded with zeros, until one
        /// block is left, whose salted digest is the root.
        fn by_the_format(image: &[u8], salt: &[u8]) -> (Vec<Vec<u8>>, [u8; DIGEST]) {
            let mut levels: Vec<Vec<u8>> = Vec::new();
            let mut below = image.to_vec();
            while below.len() > BLOCK {
                let mut level = Vec::new();
                for block in below.chunks(BLOCK) {
                    level.extend_from_slice(&digest(salt, block));
                }
                level.resize(level.len().next_multiple_of(BLOCK), 0);
                levels.push(level.clone());
                below = level;
            }
            (levels, digest(salt, &below))
        }

        /// `blocks` blocks of bytes drawn from `seed` by the one seeded
        /// stream: every block another, so that a digest written to another
        /// block's place changes the tree.
        fn drawn(blocks: usize, seed: u64) -> Vec<u8> {
            let mut stream = atomos_syscall_process::random::Seeded::new(seed);
            let mut image = Vec::with_capacity(blocks * BLOCK);
            while image.len() < blocks * BLOCK {
                image.extend_from_slice(&stream.draw().to_le_bytes());
            }
            image
        }

        fn threads(count: usize) -> NonZeroUsize {
            NonZeroUsize::new(count).expect("a count of at least one")
        }

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]
            /// Property, partitioned at the hash block's 128 digests: any
            /// image, salt and number of threads -- fewer threads than hash
            /// blocks, as many, and more -- gives every level and the root
            /// the format gives.
            #[test]
            fn any_image_on_any_number_of_threads_is_the_format_s_tree(
                blocks in 1usize..=(3 * PER_BLOCK + 2),
                seed in any::<u64>(),
                salt in any::<[u8; 32]>(),
                count in 1usize..=70,
            ) {
                let image = drawn(blocks, seed);
                prop_assert_eq!(
                    tree(&image, &salt, threads(count)),
                    by_the_format(&image, &salt)
                );
            }
        }

        /// Boundary, at the hash block's 128 digests: one block (no level),
        /// 128 (one level of one hash block), 129 (two hash blocks and a
        /// level above them), 128 x 128 (two levels) and one block past it,
        /// the least image with three levels -- each on one thread, on a
        /// count that shares no hash block evenly, and on every core.
        #[test]
        fn images_at_the_hash_block_s_bounds_are_the_format_s_tree_on_any_number_of_threads() {
            let salt = [0x3c; 32];
            for (blocks, levels) in [
                (1, 0),
                (PER_BLOCK, 1),
                (PER_BLOCK + 1, 2),
                (PER_BLOCK * PER_BLOCK, 2),
                (PER_BLOCK * PER_BLOCK + 1, 3),
            ] {
                let image = drawn(blocks, 0x5eed);
                let expected = by_the_format(&image, &salt);
                assert_eq!(expected.0.len(), levels, "{blocks} blocks");
                for count in [threads(1), threads(13), cores()] {
                    assert_eq!(
                        tree(&image, &salt, count),
                        expected,
                        "{blocks} blocks on {count} threads"
                    );
                }
            }
        }
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-UPDATE-160. Technique: property. Oracle: relation.
        /// Whatever the image's length and salt, and whatever words stand
        /// around it, the line a build writes says the verity partition the
        /// build wrote, to its last byte.
        #[test]
        fn a_command_line_says_the_verity_partition_written_whatever_words_stand_around_it(
            blocks in 1_usize..=260,
            salt: [u8; 32],
            before in "[a-z0-9=]{1,12}( [a-z0-9=]{1,12}){0,3}",
            after in "[a-z0-9=]{1,12}( [a-z0-9=]{1,12}){0,3}",
        ) {
            let written = write(&image(blocks), salt).expect("whole blocks");
            let line = format!("{before} {} {after}", written.verity.cmdline());
            let read = of_command_line(&line);
            proptest::prop_assert_eq!(read, Some(written.verity));
            proptest::prop_assert_eq!(
                read.map(|verity| verity.bytes()),
                Some(written.partition.len() as u64)
            );
        }
    }

    /// Verifies: REQ-UPDATE-160. Technique: boundary. Oracle: specification.
    #[test]
    fn the_command_line_alone_says_the_verity_partition_as_long_as_it_is_written() {
        // One block, a level's worth, one over it, and past one round of
        // codes: the parity counted as write() makes it.
        for (blocks, salt) in [(1, 1), (128, 2), (129, 3), (300, 4), (600, 5)] {
            let written = write(&image(blocks), [salt; 32]).expect("whole blocks");
            let line = format!("quiet {} console=ttyS0", written.verity.cmdline());
            let read = of_command_line(&line).expect("said");
            assert_eq!(read, written.verity, "{blocks}");
            assert_eq!(read.bytes(), written.partition.len() as u64, "{blocks}");
            assert_eq!(read.data_blocks * BLOCK as u64, (blocks * BLOCK) as u64);
        }
        // A line that names no root, says no options, or an offset of the
        // parity off a block or before the tree, says nothing.
        let line = write(&image(2), [1; 32])
            .expect("whole blocks")
            .verity
            .cmdline();
        let without = |word: &str| {
            line.split_ascii_whitespace()
                .filter(|said| !said.starts_with(word))
                .collect::<Vec<_>>()
                .join(" ")
        };
        assert_eq!(of_command_line(&without("roothash=")), None);
        assert_eq!(
            of_command_line(&without("systemd.verity_root_options=")),
            None
        );
        for (from, to) in [
            ("fec-offset=", "fec-offset=4097,"),
            ("fec-offset=", "fec-offset=0,"),
            ("data-blocks=", "data-blocks=x,"),
            ("fec-offset=", "fec-offset=x,"),
        ] {
            let at = line.find(from).expect("written");
            let end = line[at..].find(',').map_or(line.len(), |end| at + end + 1);
            let changed = format!("{}{to}{}", &line[..at], &line[end..]);
            assert_eq!(of_command_line(&changed), None, "{changed}");
        }
        // Counts no partition's size can say.
        let huge = line.replace("data-blocks=2,", &format!("data-blocks={},", u64::MAX / 2));
        assert_eq!(of_command_line(&huge), None);
        let past = line.replace("data-blocks=2,", &format!("data-blocks={},", u64::MAX));
        assert_eq!(of_command_line(&past), None);
    }

    #[test]
    fn the_field_s_generator_has_its_roots_at_the_first_powers_of_alpha() {
        let field = Field::new();
        // g(alpha^i) = 0 for i in 0..ROOTS, the coefficients in index form.
        for root in 0..ROOTS {
            let mut sum = 0u8;
            for (degree, coefficient) in field.generator.iter().enumerate() {
                if *coefficient != 255 {
                    sum ^= field.alpha[(usize::from(*coefficient) + degree * root) % 255];
                }
            }
            assert_eq!(sum, 0, "alpha^{root} is a root");
        }
    }
}
