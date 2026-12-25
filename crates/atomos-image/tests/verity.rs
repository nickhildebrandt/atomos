// SPDX-License-Identifier: Apache-2.0

//! The verity partition as the reference reads and writes it: `veritysetup
//! format` makes the same superblock, tree and parity of the same image,
//! byte for byte, and `veritysetup verify` holds the image to our tree and
//! refuses it with a bit flipped -- and the parity repairs a damaged block.

mod common;

use std::path::Path;

use atomos_image::verity::{BLOCK, ROOTS, Verity, verify, write};

/// The program, at the path Debian installs it at.
const VERITYSETUP: &str = "/usr/sbin/veritysetup";

/// A salt a caller would have derived.
const SALT: [u8; 32] = [0x5a; 32];

/// The UUID the writer gives the superblock of the tree whose root hash is
/// `root`, as `veritysetup` takes one: the root hash's first sixteen bytes.
fn superblock_uuid(root: &str) -> String {
    format!(
        "{}-{}-{}-{}-{}",
        &root[..8],
        &root[8..12],
        &root[12..16],
        &root[16..20],
        &root[20..32]
    )
}

/// `veritysetup <arguments>`: whether it succeeded, and what it said.
fn veritysetup(arguments: &[&str]) -> (bool, String) {
    // cryptsetup's, as libcryptsetup opens an image's slots: Debian's,
    // pinned (decision 0077).
    let found = atomos_testkit::run::pinned(VERITYSETUP)
        .args(arguments)
        // What it says, in the words the assertions look for.
        .env("LC_ALL", "C")
        .env_remove("LANGUAGE")
        .output()
        .expect("unshare runs");
    (
        found.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&found.stdout),
            String::from_utf8_lossy(&found.stderr)
        ),
    )
}

fn path(at: &Path) -> &str {
    at.to_str().expect("a path of text")
}

/// The reference's partition of `image`: its hash file and its parity file,
/// and the root hash it said.
fn formatted(directory: &Path, image: &Path, uuid: &str) -> (Vec<u8>, Vec<u8>, String) {
    let (hash, parity) = (directory.join("hash"), directory.join("parity"));
    let (formatted, said) = veritysetup(&[
        "format",
        "--hash=sha256",
        "--data-block-size=4096",
        "--hash-block-size=4096",
        &format!("--salt={}", atomos_hexadecimal::encode(SALT)),
        &format!("--uuid={uuid}"),
        &format!("--fec-device={}", path(&parity)),
        &format!("--fec-roots={ROOTS}"),
        path(image),
        path(&hash),
    ]);
    assert!(formatted, "{said}");
    let root = said
        .lines()
        .find_map(|line| line.strip_prefix("Root hash:"))
        .expect("the root hash is said")
        .trim()
        .to_owned();
    (
        std::fs::read(hash).expect("the hash file"),
        std::fs::read(parity).expect("the parity file"),
        root,
    )
}

fn ours(image: &[u8]) -> (Verity, Vec<u8>) {
    let written = write(image, SALT).expect("an image of whole blocks");
    (written.verity, written.partition)
}

/// Verifies: REQ-BOOT-47. Technique: differential, boundary. Oracle: reference (`veritysetup
/// format`).
#[test]
#[ignore = "an oracle: needs the pinned veritysetup, and the mechanism stage runs it"]
fn veritysetup_writes_the_same_partition_for_every_number_of_levels() {
    let directory = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    // One block, no level; one level; two; three; and parity of one round
    // and of many.
    for blocks in [1, 2, 128, 129, 300, 16_385, 20_000] {
        let image = common::noise(blocks * BLOCK);
        let file = directory.path().join("image");
        std::fs::write(&file, &image).expect("the image");
        let (verity, partition) = ours(&image);
        let (hash, parity, root) = formatted(
            directory.path(),
            &file,
            &superblock_uuid(&verity.root_hash()),
        );
        let tree = usize::try_from(verity.parity_offset()).expect("in memory");
        assert_eq!(verity.root_hash(), root, "the root of {blocks} block(s)");
        assert!(
            partition[..tree] == hash[..],
            "the superblock and the tree of {blocks} block(s)"
        );
        assert!(
            partition[tree..] == parity[..],
            "the parity of {blocks} block(s): ours {} bytes, the reference's {}",
            partition.len() - tree,
            parity.len()
        );
    }
}

/// Verifies: REQ-BOOT-47. Technique: differential, fault-injection. Oracle: reference
/// (`veritysetup verify`).
#[test]
#[ignore = "an oracle: needs the pinned veritysetup, and the mechanism stage runs it"]
fn veritysetup_holds_the_image_to_our_tree_and_refuses_a_flipped_bit() {
    let directory = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let mut image = common::noise(1000 * BLOCK);
    let (verity, partition) = ours(&image);
    let (file, hash) = (
        directory.path().join("image"),
        directory.path().join("hash"),
    );
    std::fs::write(&file, &image).expect("the image");
    std::fs::write(&hash, &partition).expect("the verity partition");
    let root = verity.root_hash();
    let (held, said) = veritysetup(&["verify", path(&file), path(&hash), &root]);
    assert!(held, "{said}");

    image[777 * BLOCK + 5] ^= 0x01;
    assert!(verify(&image, &partition, &verity).is_err());
    std::fs::write(&file, &image).expect("the image, a bit flipped");
    let (held, said) = veritysetup(&["verify", path(&file), path(&hash), &root]);
    assert!(!held, "a flipped bit is refused: {said}");
}

/// Verifies: REQ-BOOT-47. Technique: differential, fault-injection. Oracle: reference
/// (`veritysetup verify` with the parity).
#[test]
#[ignore = "an oracle: needs the pinned veritysetup, and the mechanism stage runs it"]
fn veritysetup_finds_a_damaged_block_repairable_from_our_parity() {
    let directory = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let image = common::noise(1000 * BLOCK);
    let (verity, partition) = ours(&image);
    let tree = usize::try_from(verity.parity_offset()).expect("in memory");
    let (file, hash, parity) = (
        directory.path().join("image"),
        directory.path().join("hash"),
        directory.path().join("parity"),
    );
    let mut damaged = image;
    // A whole block of zeros, where a disk lost one: an error in each code
    // whose byte was not a zero already.
    let lost = damaged[400 * BLOCK..401 * BLOCK]
        .iter()
        .filter(|byte| **byte != 0)
        .count();
    damaged[400 * BLOCK..401 * BLOCK].fill(0);
    std::fs::write(&file, &damaged).expect("the damaged image");
    std::fs::write(&hash, &partition[..tree]).expect("the tree");
    std::fs::write(&parity, &partition[tree..]).expect("the parity");
    let (_, said) = veritysetup(&[
        "verify",
        &format!("--fec-device={}", path(&parity)),
        &format!("--fec-roots={ROOTS}"),
        path(&file),
        path(&hash),
        &verity.root_hash(),
    ]);
    assert!(
        said.contains(&format!("Found {lost} repairable errors with FEC device")),
        "{said}"
    );
}
