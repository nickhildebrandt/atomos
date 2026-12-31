// SPDX-License-Identifier: Apache-2.0

//! The verified root's words of the kernel command line, `roothash=` and
//! `systemd.verity_root_options=` in `veritytab(5)`'s spelling, as PID 1
//! reads them at every boot to load dm-verity (§7: every parser boundary;
//! decision 0061). The line is the image's own (decision 0102), but with
//! Secure Boot off a replaced initramfs says anything, and PID 1 answers
//! with a root or a message -- never a panic, which stops the machine
//! before it can say why.
//!
//! What a root read holds is checked against the bounds its type promises:
//! a digest and a salt of 64 lower-case hexadecimal digits, the tree at a
//! whole block after the superblock, the parity at a whole block at or
//! after the tree's beginning with 2 to 24 roots, and every option atomos
//! always writes said; its sectors and its table counted
//! without an overflow, the table's parity covering the image and the
//! tree; and its words, written again as atomos writes them, read as the
//! same root, which atomos Setup's reader of the words reads as its root
//! hash and salt too; a line naming no root is no system to start. Its seeds are
//! the line a build writes, the same quoted and with its digits in upper
//! case, and the line cut, out of order, at the bounds of a `u64` of
//! sectors, with a parity at the tree's beginning (a tree of no block)
//! and before it, and naming no root.
//!
//! The same words as an installer stick's partitions are read to their
//! ends by (`atomos_image::verity::of_command_line`, `atomos_update::medium`): what
//! they say of the image and its verity partition counted without an
//! overflow, and said again as a build writes it, read as the same.
//!
//! Checksums: none.

use atomos_boot_disk::verity::{BLOCK, Error, Root, read, system};

/// The root's words as a build of atomos writes them
/// (`atomos_image::verity::Verity::cmdline`), from what was read.
fn words_of(root: &Root) -> String {
    let (offset, roots) = root.parity();
    format!(
        "roothash={} systemd.verity_root_options=superblock=false,format=1,hash=sha256,\
         data-block-size={BLOCK},hash-block-size={BLOCK},data-blocks={},hash-offset={},salt={},\
         fec-offset={offset},fec-roots={roots}",
        root.root_hash(),
        root.data_blocks(),
        root.hash_offset(),
        root.salt(),
    )
}

fn exercise(data: &[u8]) {
    let Ok(line) = std::str::from_utf8(data) else {
        return;
    };
    if let Some(said) = atomos_image::verity::of_command_line(line) {
        assert_eq!(
            said.parity_offset().checked_add(said.parity_blocks * BLOCK),
            Some(said.bytes()),
            "a verity partition's end miscounted"
        );
        assert_eq!(
            atomos_image::verity::of_command_line(&said.cmdline()),
            Some(said),
            "a stick's partitions whose words read as others"
        );
    }
    let answer = read(line);
    // A line naming no root is no system to start (decision 0063).
    if answer == Ok(None) {
        assert_eq!(
            system(line),
            Err(Error::Unnamed),
            "a line naming no root started"
        );
    }
    let Ok(Some(root)) = answer else {
        return;
    };
    let hexadecimal = |text: &str| {
        text.len() == 64
            && text
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    };
    assert!(hexadecimal(root.root_hash()), "a root hash out of form");
    assert!(hexadecimal(root.salt()), "a salt out of form");
    let (offset, roots) = root.parity();
    assert!(
        root.hash_offset() > 0 && root.hash_offset().is_multiple_of(BLOCK),
        "a tree not at a whole block after the superblock"
    );
    assert!(
        offset >= root.hash_offset() && offset.is_multiple_of(BLOCK),
        "a parity not at a whole block at or after the tree's beginning"
    );
    assert!((2..=24).contains(&roots), "a parity of {roots} roots");
    assert_eq!(
        Some(root.sectors()),
        root.data_blocks().checked_mul(BLOCK / 512),
        "the sectors miscounted"
    );
    let covered = root.data_blocks() + (offset - root.hash_offset()) / BLOCK;
    assert!(
        root.table("d", "h").ends_with(&format!(
            "fec_blocks {covered} fec_start {}",
            offset / BLOCK
        )),
        "a parity that covers other than the image and the tree"
    );
    // The same words, as atomos Setup reads them to make the system's
    // verity partition again (`atomos_image::verity::rooted`, roadmap
    // M8.29): the root hash and the salt this reader read.
    let words = words_of(&root);
    assert_eq!(
        atomos_image::verity::rooted(&words).map(|(hash, salt)| (
            atomos_hexadecimal::encode(hash),
            atomos_hexadecimal::encode(salt)
        )),
        Some((root.root_hash().to_owned(), root.salt().to_owned())),
        "a root Setup reads as another"
    );
    assert_eq!(
        read(&words),
        Ok(Some(root)),
        "a root whose words read as another"
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
