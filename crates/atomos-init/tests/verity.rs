// SPDX-License-Identifier: Apache-2.0

//! The verified root, as the build writes it onto the signed command line
//! and as PID 1 reads it back (decision 0061): one set of words, so that a
//! machine never starts from a root the line names otherwise than it meant.

use atomos_image::verity;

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
    assert_eq!(root.root_hash, held.root_hash());
    assert_eq!(root.salt, "05".repeat(32));
    assert_eq!(root.data_blocks, 200);
    assert_eq!(root.hash_offset, held.hash_offset());
    assert_eq!(root.parity, Some((held.parity_offset(), 2)));
    let (data, hash) = held.partition_uuids();
    assert_eq!(
        root.data,
        atomos_image::gpt::Guid::from_uuid(data).bytes(),
        "the partition the root hash names, as its table stores it"
    );
    assert_eq!(root.hash, atomos_image::gpt::Guid::from_uuid(hash).bytes());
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

/// Where the system comes from is the signed command line's to say, never
/// the initramfs's: a line naming a verified root is read through dm-verity
/// or not at all, and a copy in the initramfs beside it is refused.
#[test]
fn the_signed_command_line_alone_says_where_the_system_comes_from() {
    use atomos_init::verity::{Error, System, system};
    let image: Vec<u8> = (0..64 * verity::BLOCK)
        .map(|n| u8::try_from(n % 251).expect("a byte"))
        .collect();
    let written = verity::write(&image, [7; 32], [8; 16]).expect("whole blocks");
    let named = format!("quiet {}", written.verity.cmdline());

    assert!(
        matches!(system(&named, false), Ok(System::Verified(_))),
        "a line naming a root, and nothing carried: the slot"
    );
    assert_eq!(
        system(&named, true),
        Err(Error::Both),
        "a line naming a root and a carried copy beside it: refused, not chosen between"
    );
    assert_eq!(
        system("quiet console=ttyS0", true),
        Ok(System::Carried),
        "a line naming none, over the network: the copy the signed UKI carries"
    );
    assert_eq!(
        system("quiet console=ttyS0", false),
        Err(Error::Neither),
        "neither: no system to start"
    );
    assert!(
        matches!(system("roothash=00", true), Err(Error::Missing(_))),
        "a line naming a root wrong is refused before anything carried is looked at"
    );
    assert_eq!(
        Error::Both.to_string(),
        "the command line names a verified root, and the initramfs carries a system too"
    );
    assert_eq!(
        Error::Neither.to_string(),
        "the initramfs carries no system, and the command line names no verified root"
    );
}
