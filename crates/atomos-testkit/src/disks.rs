// SPDX-License-Identifier: Apache-2.0

//! A whole disk of the machine a test runs on, as its kernel names it under
//! `/dev`: what a test that is not root is refused writing onto, held to
//! the installer's admission and to the command line's writers alike, made
//! one way for both (§5d rule 30).

use std::path::{Path, PathBuf};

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
