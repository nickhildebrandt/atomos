// SPDX-License-Identifier: Apache-2.0

//! The kernel's mount table, read by `atomos installer write` and `atomos
//! install` before they write a device, by the build sandbox, and by the
//! test daemon inside an image (§7:
//! every parser boundary). What the kernel writes there is bytes, a path of
//! anybody's naming among them: the reading ends in mounts or in a message,
//! never in a panic.
//!
//! Checksums: none.

use std::os::unix::ffi::OsStrExt as _;

/// One run: the table, and each mount's place, options and source looked
/// at -- the source as the feed of the central search reads a home
/// dataset's name in it.
fn exercise(data: &[u8]) {
    if let Ok(mounts) = atomos_mounts::read(data) {
        for mount in mounts {
            let _ = mount.point.starts_with("/");
            let _ = mount.options.iter().any(|option| option == "ro");
            let _ = mount.source.as_bytes().split(|byte| *byte == b'/').nth(1)
                == Some(b"atomos-homes".as_slice());
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
