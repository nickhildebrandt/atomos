// SPDX-License-Identifier: Apache-2.0

//! The pack, made and read back from what a build keeps of it.

use std::collections::BTreeMap;

use atomos_image::squashfs::Zstd;
use atomos_modulekit::rootfs::Rootfs;

use super::{Packed, packed};
use crate::manifest::Blocks;
use crate::store::Cache;

/// A small finished tree: a directory, a file large enough to fill more
/// than one block, a link.
fn tree() -> Rootfs {
    let mut tree = Rootfs::new();
    let large: Vec<u8> = (0..300_000_u32).flat_map(u32::to_le_bytes).collect();
    tree.write("/usr/lib/large", &large, 0o644)
        .expect("written");
    tree.write("/etc/motd", b"hello\n", 0o644).expect("written");
    tree.link("/usr/lib/named", "large").expect("linked");
    tree
}

/// A cache of the test's own, in a directory it removes.
fn cache() -> (tempfile::TempDir, Cache) {
    let directory = tempfile::Builder::new()
        .prefix("atomos-packing-")
        .tempdir()
        .expect("a directory of the test's own");
    let cache = Cache::at(directory.path()).expect("a cache");
    (directory, cache)
}

/// `tree` packed by the build's own compressor into `cache`.
fn pack(tree: &Rootfs, cache: &Cache) -> Packed {
    let zstd = Zstd::default();
    let (packed, unkept) = packed(
        tree,
        1_766_000_000,
        (cache, &zstd, &zstd.to_string()),
        [7; 32],
    )
    .expect("packed");
    assert!(unkept.is_empty(), "{unkept:?}");
    packed
}

/// Verifies: REQ-BUILD-810. Technique: round trip -- a pack written down
/// as a build keeps it and read back through its record. Oracle: the pack
/// as it was made, byte for byte, its image held to its verity partition.
#[test]
fn a_pack_read_back_through_its_record_is_the_pack_made() {
    let (_directory, cache) = cache();
    let made = pack(&tree(), &cache);
    assert_eq!(made.image.len() % atomos_image::verity::BLOCK, 0);
    assert!(made.root <= made.image.len() as u64);
    atomos_image::verity::verify(&made.image, &made.verity.partition, &made.verity.verity)
        .expect("the partition holds the image");
    let (record, named) = made.record();
    let blobs: BTreeMap<[u8; 32], Vec<u8>> = [
        (named.image, made.image.clone()),
        (named.partition, made.verity.partition.clone()),
    ]
    .into();
    let lengths = std::cell::RefCell::new(Vec::new());
    let read = Packed::read(&record, |digest, length| {
        lengths.borrow_mut().push(length);
        blobs.get(digest).cloned()
    })
    .expect("read back");
    assert!(read == made, "the pack read back is another");
    assert_eq!(
        lengths.into_inner(),
        [made.image.len() as u64, made.verity.partition.len() as u64],
        "each blob is asked for as long as the record says"
    );
}

/// Verifies: REQ-BUILD-810. Technique: partition -- a record cut short,
/// one byte longer, of another form, and one whose blob is not had.
/// Oracle: specification (what is no pack's record, or names a blob not
/// had whole, is no pack, and the pack is made).
#[test]
fn what_is_no_record_of_a_pack_or_names_a_blob_not_had_reads_as_none() {
    let (_directory, cache) = cache();
    let made = pack(&tree(), &cache);
    let (record, _) = made.record();
    let all = |_: &[u8; 32], _: u64| Some(made.image.clone());
    assert!(Packed::read(&record[..record.len() - 1], all).is_none());
    assert!(Packed::read(&[record.as_slice(), &[0]].concat(), all).is_none());
    assert!(Packed::read(&[b"X".as_slice(), &record[1..]].concat(), all).is_none());
    assert!(Packed::read(&record, |_, _| None).is_none());
}

/// Verifies: REQ-BUILD-810. Technique: scenario -- one tree packed twice
/// into one cache. Oracle: Q-028 and buildspeed-r40-1 (the first packing
/// compresses every block, the second is served every one, and the two
/// images are one; each count is kept with the bytes its blocks hold).
#[test]
fn a_tree_packed_again_is_served_every_block_and_is_the_same_image() {
    let (_directory, cache) = cache();
    let tree = tree();
    let first = pack(&tree, &cache);
    let compressed = cache.counted().blocks();
    assert!(compressed.compressed > 0 && compressed.compressed_bytes > 0);
    assert_eq!((compressed.served, compressed.served_bytes), (0, 0));
    let second = pack(&tree, &cache);
    assert!(first == second, "the pack of one tree is two images");
    assert_eq!(
        cache.counted().blocks(),
        Blocks {
            served: compressed.compressed,
            served_bytes: compressed.compressed_bytes,
            ..compressed
        }
    );
}
