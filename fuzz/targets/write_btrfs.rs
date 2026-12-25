// SPDX-License-Identifier: Apache-2.0

//! The btrfs writer (Q-118), on whatever a configuration could hand it: any
//! size, label and names, any UUIDs and time. It refuses or writes; what it
//! writes is pieces in order, none over another, all inside the partition, and
//! every tree block and superblock carries the checksum of what is in it.
//!
//! Checksums: none: the input is what is written, whose CRC32C the target
//! takes itself.

/// The input, read front to back: eight bytes of size, sixty-four of UUIDs,
/// eight of time, then the label and each subvolume's name, separated by a
/// zero byte.
fn exercise(data: &[u8]) {
    if data.len() < 80 {
        return;
    }
    let number = |at: usize| u64::from_le_bytes(data[at..at + 8].try_into().unwrap_or([0; 8]));
    let uuid = |at: usize| -> [u8; 16] { data[at..at + 16].try_into().unwrap_or([0; 16]) };
    let text = String::from_utf8_lossy(&data[80..]).into_owned();
    let mut parts = text.split('\0');
    let label = parts.next().unwrap_or_default();
    let names: Vec<&str> = parts.collect();
    let filesystem = atomos_image::btrfs::Filesystem {
        bytes: number(0),
        label,
        fsid: uuid(8),
        device: uuid(24),
        chunk_tree: uuid(40),
        top: uuid(56),
        subvolumes: names
            .iter()
            .enumerate()
            .map(|(i, name)| {
                let mut id = [0u8; 16];
                id[..8].copy_from_slice(&(i as u64).to_le_bytes());
                atomos_image::btrfs::Subvolume { name, uuid: id }
            })
            .collect(),
        time: number(72),
    };
    let Ok(written) = atomos_image::btrfs::write(&filesystem) else {
        return;
    };
    let mut end = 0u64;
    for (at, bytes) in &written.pieces {
        assert!(*at >= end, "pieces in order and apart");
        end = at + bytes.len() as u64;
        assert!(end <= filesystem.bytes, "inside the partition");
        // CRC-32C of everything after the checksum, as btrfs keeps it.
        let mut crc = 0xFFFF_FFFFu32;
        for byte in &bytes[32..] {
            crc ^= u32::from(*byte);
            for _ in 0..8 {
                crc = if crc & 1 == 1 {
                    (crc >> 1) ^ 0x82F6_3B78
                } else {
                    crc >> 1
                };
            }
        }
        assert_eq!(
            bytes[..4],
            (!crc).to_le_bytes(),
            "the checksum of what is there"
        );
    }
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("write_btrfs: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
