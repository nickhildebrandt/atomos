// SPDX-License-Identifier: Apache-2.0

//! What the image crate's tests share: the squashfs reader written from the
//! format description, identifiers and bytes a test lays out, and the
//! reference tools that read a disk image.

#![expect(
    dead_code,
    reason = "every test binary compiles all of this and none uses all of it"
)]

pub(crate) mod squashfs_reader;

use atomos_boot_disk::gpt::Guid;
use atomos_image::squashfs::{Content, Node};

/// An identifier a caller would have derived, ending in `last`. Written out
/// so that the bytes of a table are a function of the test and nothing else.
pub(crate) fn guid(last: u8) -> Guid {
    let mut bytes = [0x11; 16];
    bytes[15] = last;
    Guid::from_bytes(bytes)
}

/// A directory of the test `name`'s own, gone when the test is: under the
/// build's target, where the file system the build runs on keeps its
/// files -- one that stores holes, as a disk's raw file needs.
pub(crate) fn place(name: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(&format!("atomos-image-{name}-"))
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own")
}

/// `front`, the front of a disk of `sector`-byte sectors, changed by
/// `change` and sealed again: the entry array's CRC32 and then the header's
/// taken anew, as a tool that writes such a table would. What reaches the
/// checks behind the checksums.
pub(crate) fn resealed(
    front: &[u8],
    sector: atomos_boot_disk::sector::Size,
    change: impl FnOnce(&mut [u8]),
) -> Vec<u8> {
    let one = usize::try_from(sector.bytes()).expect("a sector");
    let mut changed = front.to_vec();
    change(&mut changed);
    let entries = atomos_checksum::IEEE
        .checksum(&changed[2 * one..atomos_boot_disk::gpt::front_bytes(sector)]);
    changed[one + 88..one + 92].copy_from_slice(&entries.to_le_bytes());
    changed[one + 16..one + 20].fill(0);
    let header = atomos_checksum::IEEE.checksum(&changed[one..one + 92]);
    changed[one + 16..one + 20].copy_from_slice(&header.to_le_bytes());
    changed
}

/// The little-endian `u32` at `at`.
pub(crate) fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().expect("four bytes"))
}

/// `value` written little-endian at `at`.
pub(crate) fn put16(bytes: &mut [u8], at: usize, value: u16) {
    bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

/// `value` written little-endian at `at`.
pub(crate) fn put32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

/// The little-endian `u64` at `at`.
pub(crate) fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().expect("eight bytes"))
}

/// A file of `mode`, owned by root, holding `data`.
pub(crate) fn file(mode: u16, data: &[u8]) -> Node<'_> {
    Node {
        mode,
        uid: 0,
        gid: 0,
        mtime: 0,
        xattrs: Vec::new(),
        content: Content::File(data),
    }
}

/// Bytes that vary, rather than one byte repeated, so that block handling is
/// exercised on its own terms. Their pattern repeats, and zstd squeezes them
/// all the same: where a block's size has to be known, a test takes bytes
/// that do not compress.
pub(crate) fn noise(len: usize) -> Vec<u8> {
    (0..len)
        .map(|index| {
            let scrambled = (index as u64).wrapping_mul(2_654_435_761) >> 11;
            u8::try_from(scrambled & 0xFF).expect("one byte")
        })
        .collect()
}

/// `qemu-img <arguments>`: whether it succeeded, and what it said on standard
/// output and error.
pub(crate) fn qemu_img(arguments: &[&str]) -> (bool, String) {
    let found = atomos_testkit::run::command("qemu-img")
        .args(arguments)
        .output()
        .expect("qemu-img runs");
    (
        found.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&found.stdout),
            String::from_utf8_lossy(&found.stderr)
        ),
    )
}

/// What `command` wrote to its standard output, run with `arguments` --
/// mtools told not to second-guess the geometry of a volume it is pointed
/// into; the test fails, saying what it said, where it refused. The machine's
/// program (`atomos_testkit::run::command`) or the pinned one
/// (`atomos_testkit::run::pinned`, decision 0077), as the caller asks.
pub(crate) fn ran(mut command: std::process::Command, arguments: &[&str]) -> Vec<u8> {
    let produced = command
        .args(arguments)
        .env("MTOOLS_SKIP_CHECK", "1")
        .output()
        .unwrap_or_else(|error| {
            panic!(
                "{command:?} could not be run: {}",
                atomos_error::said(&error)
            )
        });
    assert!(
        produced.status.success(),
        "{command:?}: {}{}",
        String::from_utf8_lossy(&produced.stdout),
        String::from_utf8_lossy(&produced.stderr)
    );
    produced.stdout
}
