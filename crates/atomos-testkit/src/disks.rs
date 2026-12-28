// SPDX-License-Identifier: Apache-2.0

//! A whole disk of the machine a test runs on, as its kernel names it under
//! `/dev`: what a test that is not root is refused writing onto, held to
//! the installer's admission and to the command line's writers alike, made
//! one way for both (§5d rule 30); and the queue the kernel shows beneath
//! each disk, which a machine a test lays out for the hardware's reader
//! needs.

use std::path::{Path, PathBuf};

/// Any serial a disk may answer with, as bytes: those udev's rules treat
/// apart drawn most -- C's white space, a path's slash and dot, an
/// escape's backslash and `x`, the allow-list, `$%?,`, ASCII's controls
/// and `0x7f`, UTF-8's leads, continuations and non-characters, the NUL
/// that ends a C string -- and any byte, up to 23 of them: the one draw
/// of a serial the hardware reader's and the installer's properties share
/// (roadmap M19.67).
pub fn a_serial() -> impl proptest::strategy::Strategy<Value = Vec<u8>> {
    let byte = proptest::prop_oneof![
        proptest::sample::select(
            b" \t\n\x0b\x0c\r/.\\x#+-:=@_$%?,\x07\x7fA9\xc3\xbc\xef\xb7\x90\xbf\xbe\xff\x80\0"
                .to_vec()
        ),
        proptest::num::u8::ANY,
        proptest::strategy::Just(b'S'),
    ];
    proptest::collection::vec(byte, 0..24)
}

/// The first whole disk the kernel of this machine lists (`/sys/block`)
/// and names under `/dev`, where there is one.
#[must_use]
pub fn a_disk_of_this_machine() -> Option<PathBuf> {
    disks_of_this_machine().next()
}

/// Every whole disk the kernel of this machine lists (`/sys/block`) and
/// names under `/dev`.
pub fn disks_of_this_machine() -> impl Iterator<Item = PathBuf> {
    std::fs::read_dir("/sys/block")
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| Path::new("/dev").join(entry.file_name()))
        .filter(|path| path.exists())
}

/// The block layer's queue of the disk whose directory is `device` under
/// `root`, as the kernel writes it for every disk it lists (block/blk-sysfs.c
/// of 6.12 and 7.3): whether it rotates, its logical and physical sectors,
/// its write cache -- `write back` or `write through` -- and whether it is
/// zoned -- `host-managed` or `none`: what a machine a test lays out for
/// `atomos_hardware`'s reader of the disks has beneath each one.
///
/// # Panics
///
/// Where a file cannot be written: a test's own directory.
pub fn queue(
    root: &Path,
    device: &str,
    (rotational, logical, physical): (bool, u32, u32),
    (cache, zoned): (&str, &str),
) {
    let queue = root.join(device).join("queue");
    std::fs::create_dir_all(&queue).expect("the queue's directory");
    for (file, said) in [
        ("rotational", u8::from(rotational).to_string()),
        ("logical_block_size", logical.to_string()),
        ("physical_block_size", physical.to_string()),
        ("write_cache", cache.to_owned()),
        ("zoned", zoned.to_owned()),
    ] {
        std::fs::write(queue.join(file), format!("{said}\n")).expect("written");
    }
}

/// The queue of a plain disk at `device` under `root`, as [`queue`] lays
/// it out: rotating, of 512-byte sectors, with a volatile write cache, not
/// zoned -- as the kernel shows a virtio disk.
///
/// # Panics
///
/// As [`queue`].
pub fn plain_queue(root: &Path, device: &str) {
    queue(root, device, (true, 512, 512), ("write back", "none"));
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::FileTypeExt as _;

    #[test]
    fn a_disk_found_is_a_block_device_the_kernel_lists_as_a_whole_disk() {
        // Technique: example, on whatever machine the test runs. Oracle:
        // the kernel's own list of whole disks, and what is at the name.
        // A machine without a disk has nothing to hold: no test of a
        // refused device runs there either.
        let Some(disk) = super::a_disk_of_this_machine() else {
            return;
        };
        let name = disk.file_name().expect("a name");
        assert!(
            std::path::Path::new("/sys/block").join(name).exists(),
            "{}",
            disk.display()
        );
        assert!(
            std::fs::metadata(&disk)
                .expect("there")
                .file_type()
                .is_block_device(),
            "{}",
            disk.display()
        );
    }
}
