// SPDX-License-Identifier: Apache-2.0

//! The image's pack: the finished tree compressed into the system image,
//! the image padded to whole verity blocks and held to its verity
//! partition -- the hash tree and its parity -- and what a build keeps of
//! it (roadmap M15.79).
//!
//! **What is kept.** A pack is kept as three blobs of the cache's one
//! store, each by the SHA-256 of its bytes: the system image, its verity
//! partition, and the record that names both with what the partition holds
//! the image to ([`Packed::record`]). The record's SHA-256 is the pack's
//! output digest, which the output index writes under the pack's key
//! (`atomos_cache::content::outputs`). A build that finds the key reads
//! the record held to that digest, and the image and the partition each
//! held to the digest the record names ([`Packed::read`]): a blob damaged
//! since is none, and the pack is made again.
//!
//! The code here is the pack's epoch (`crate::epoch::PACK`, the engine's
//! build script): a change to how the tree is packed, held to its verity
//! partition or written down is never served what the old code made.

use atomos_image::squashfs::{self, Compressor};
use atomos_image::verity::{self, Verity, Written};
use atomos_modulekit::rootfs::Rootfs;

use crate::store::Cache;

/// What the record of a pack starts with: its form's name, and no number
/// of a form (Q-535).
const MAGIC: &[u8; 13] = b"atomos-pack\n\n";

/// Why a tree could not be packed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The tree could not be turned into what the packer writes.
    #[error(transparent)]
    Tree(#[from] crate::bootstrap::Error),
    /// The tree could not be packed.
    #[error("packing the image")]
    Pack(#[from] squashfs::Error),
    /// The packed tree could not be held by a hash tree.
    #[error("holding the system image to a hash tree")]
    Verity(#[from] verity::Error),
}

/// A packed tree: the root filesystem's size before it was padded, the
/// system image, a whole number of verity blocks, and its verity partition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packed {
    /// How large the packed root filesystem is, unpadded.
    pub root: u64,
    /// The system image, padded to whole verity blocks.
    pub image: Vec<u8>,
    /// Its verity partition, and what it holds the image to.
    pub verity: Written,
}

/// The tree `tree` packed as a build packs it: dated `dated` (Q-277), each
/// block compressed by `compressor`, which `described` names, or found in
/// `cache` where it was compressed before (Q-028), the image padded to
/// whole verity blocks and held to its verity partition, its digests taken
/// with `salt`. With what the compressor's cache could not keep, for the
/// build to say: never a failure, the image is made either way.
///
/// # Errors
///
/// [`Error`]: a tree that cannot be packed, or an image no hash tree holds.
pub fn packed(
    tree: &Rootfs,
    dated: i64,
    (cache, compressor, described): (&Cache, &dyn Compressor, &str),
    salt: [u8; verity::SALT],
) -> Result<(Packed, Option<crate::store::Error>), Error> {
    let packing = crate::bootstrap::tree(tree, dated)?;
    let remembering = cache.remembering(compressor, described.to_owned());
    let mut written = std::io::Cursor::new(Vec::new());
    squashfs::write(&packing, &mut written, &remembering)?;
    drop(packing);
    let unkept = remembering.finish().err();
    let mut image = written.into_inner();
    let root = image.len() as u64;
    image.resize(image.len().next_multiple_of(verity::BLOCK), 0);
    let verity = verity::write(&image, salt)?;
    Ok((
        Packed {
            root,
            image,
            verity,
        },
        unkept,
    ))
}

/// What a kept pack's record names: the root filesystem's size, the
/// SHA-256 of the system image and of its verity partition, and what the
/// partition holds the image to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Named {
    /// How large the packed root filesystem is, unpadded.
    pub root: u64,
    /// The SHA-256 of the system image.
    pub image: [u8; 32],
    /// The SHA-256 of its verity partition.
    pub partition: [u8; 32],
    /// What the partition holds the image to.
    pub verity: Verity,
}

impl Packed {
    /// The record a kept pack is found by, and the SHA-256 of the image and
    /// of the partition it names: each number little-endian, in a fixed
    /// order after its magic line.
    #[must_use]
    pub fn record(&self) -> (Vec<u8>, Named) {
        let named = Named {
            root: self.root,
            image: atomos_cryptography::digest::content(&self.image),
            partition: atomos_cryptography::digest::content(&self.verity.partition),
            verity: self.verity.verity,
        };
        (encoded(&named), named)
    }

    /// The pack a kept `record` names, its image and partition as `blob`
    /// hands each by its SHA-256 and length -- held to it there: none where
    /// the record is of no pack, or a blob it names is not had whole, or
    /// the partition does not hold the image it names.
    #[must_use]
    pub fn read(record: &[u8], blob: impl Fn(&[u8; 32], u64) -> Option<Vec<u8>>) -> Option<Self> {
        let named = decoded(record)?;
        let verity = named.verity;
        let image = blob(
            &named.image,
            verity.data_blocks.checked_mul(verity::BLOCK as u64)?,
        )?;
        let partition = blob(&named.partition, verity.bytes())?;
        Some(Self {
            root: named.root,
            image,
            verity: Written { verity, partition },
        })
    }
}

/// `named` written as a pack's record.
fn encoded(named: &Named) -> Vec<u8> {
    let verity = &named.verity;
    let mut out = MAGIC.to_vec();
    out.extend(named.root.to_le_bytes());
    out.extend(named.image);
    out.extend(named.partition);
    out.extend(verity.root);
    out.extend(verity.salt);
    for count in [verity.data_blocks, verity.hash_blocks, verity.parity_blocks] {
        out.extend(count.to_le_bytes());
    }
    out
}

/// The record written as `bytes`, where they are one of this form and
/// nothing else.
fn decoded(bytes: &[u8]) -> Option<Named> {
    let rest = bytes.strip_prefix(MAGIC)?;
    let (root, rest) = rest.split_first_chunk::<8>()?;
    let (image, rest) = rest.split_first_chunk::<32>()?;
    let (partition, rest) = rest.split_first_chunk::<32>()?;
    let (hash, rest) = rest.split_first_chunk::<32>()?;
    let (salt, rest) = rest.split_first_chunk::<32>()?;
    let (data_blocks, rest) = rest.split_first_chunk::<8>()?;
    let (hash_blocks, rest) = rest.split_first_chunk::<8>()?;
    let (parity_blocks, rest) = rest.split_first_chunk::<8>()?;
    rest.is_empty().then(|| Named {
        root: u64::from_le_bytes(*root),
        image: *image,
        partition: *partition,
        verity: Verity {
            root: *hash,
            salt: *salt,
            data_blocks: u64::from_le_bytes(*data_blocks),
            hash_blocks: u64::from_le_bytes(*hash_blocks),
            parity_blocks: u64::from_le_bytes(*parity_blocks),
        },
    })
}

#[cfg(test)]
mod tests;
