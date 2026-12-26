// SPDX-License-Identifier: Apache-2.0

//! The verified root, as the build writes it onto the signed command line
//! and as PID 1 reads it back (decision 0061): one set of words, so that a
//! machine never starts from a root the line names otherwise than it meant.

use atomos_image::verity;

/// Verifies: REQ-BOOT-50, REQ-BOOT-54. Technique: partition. Oracle: relation (a round trip
/// with the build's writer).
#[test]
fn what_the_build_writes_on_the_command_line_is_the_root_atomos_init_reads() {
    let image: Vec<u8> = (0..200 * verity::BLOCK)
        .map(|n| u8::try_from(n % 251).expect("a byte"))
        .collect();
    let written = verity::write(&image, [5; 32], [6; 16]).expect("whole blocks");
    let held = written.verity;
    let line = format!("quiet {} console=ttyS0", held.cmdline());
    let root = atomos_init::verity::read(&line)
        .expect("read")
        .expect("a verified root");
    assert_eq!(root.root_hash(), held.root_hash());
    assert_eq!(root.salt(), "05".repeat(32));
    assert_eq!(root.data_blocks(), 200);
    assert_eq!(root.hash_offset(), held.hash_offset());
    assert_eq!(root.parity(), (held.parity_offset(), 2));
    // The slot holding it is told by its verity partition's top block,
    // hashed with the salt as the build hashed it.
    let at = usize::try_from(root.hash_offset()).expect("small");
    let top = &written.partition[at..at + verity::BLOCK];
    assert!(held.tops(top));
    assert_eq!(root.top(top), [&[5u8; 32][..], top].concat());
    let mut digest = [0u8; 32];
    hex::decode_to_slice(held.root_hash(), &mut digest).expect("hexadecimal");
    assert!(root.tops(&digest));
    // The parity covers the image and the tree, as the build made it.
    assert!(
        root.table("d", "h").ends_with(&format!(
            "fec_blocks {} fec_start {}",
            200 + held.hash_blocks,
            held.parity_offset() / 4096
        )),
        "{}",
        root.table("d", "h")
    );
}

/// Verifies: REQ-BOOT-5, REQ-BOOT-49. Technique: partition. Oracle: specification.
///
/// Where the system comes from is the signed command line's to say: a line
/// naming a verified root is read through dm-verity or not at all, and one
/// naming none starts nothing -- there is no other place a system is
/// started from (decision 0063).
#[test]
fn the_signed_command_line_alone_says_where_the_system_comes_from() {
    use atomos_init::verity::{Error, system};
    let image: Vec<u8> = (0..64 * verity::BLOCK)
        .map(|n| u8::try_from(n % 251).expect("a byte"))
        .collect();
    let written = verity::write(&image, [7; 32], [8; 16]).expect("whole blocks");
    let named = format!("quiet {}", written.verity.cmdline());

    assert_eq!(
        system(&named).expect("the slot").root_hash(),
        written.verity.root_hash(),
        "a line naming a root: the slot, held to that root hash"
    );
    assert_eq!(
        system("quiet console=ttyS0"),
        Err(Error::Unnamed),
        "a line naming none: no system to start"
    );
    assert!(
        matches!(system("roothash=00"), Err(Error::Missing(_))),
        "a line naming a root wrong is refused, never half believed"
    );
    assert_eq!(
        Error::Unnamed.to_string(),
        "the command line names no verified root, and every machine reads its system from its slot"
    );
}

/// Verifies: REQ-BOOT-49, REQ-BOOT-54. Technique: boundary. Oracle: specification (a tree
/// of no block, the parity where the tree would begin).
///
/// The image's smallest size (decision 0061): an image of one
/// block has a tree of none -- its root hash is that block's digest, and
/// the parity begins where the tree would -- and the line the build writes
/// for it is read as its root, as dm-verity takes it.
#[test]
fn the_line_the_build_writes_for_an_image_of_one_block_is_read() {
    let image = vec![9u8; verity::BLOCK];
    let written = verity::write(&image, [3; 32], [4; 16]).expect("one block");
    let held = written.verity;
    assert_eq!(held.hash_blocks, 0, "no tree below the root");
    assert_eq!(held.parity_offset(), held.hash_offset());
    let root = atomos_init::verity::read(&held.cmdline())
        .expect("read")
        .expect("a verified root");
    assert_eq!(root.root_hash(), held.root_hash());
    assert_eq!(root.data_blocks(), 1);
    assert_eq!(root.parity(), (held.hash_offset(), 2));
    assert!(
        root.table("d", "h").ends_with("fec_blocks 1 fec_start 1"),
        "{}",
        root.table("d", "h")
    );
}
