// SPDX-License-Identifier: GPL-3.0-or-later

//! The lock's record as systemd keeps it for the compositor
//! (`atomos_compositor::lock_record`): made as a compositor stores it, and
//! read back as systemd holds it.

use std::fs::File;
use std::os::unix::fs::FileExt as _;

use atomos_syscall::fs::{MemfdFlags, SealFlags};

/// A record holding `byte`, as a compositor stores it and systemd keeps
/// it: one byte of a memfd sealed against growing, shrinking and further
/// seals.
#[expect(
    clippy::disallowed_methods,
    reason = "a record as the compositor stores it, sealed against no write (decision 0365)"
)]
pub(crate) fn holding(byte: u8) -> File {
    let record = File::from(
        atomos_syscall::fs::memfd_create(c"atomos-compositor-lock", MemfdFlags::ALLOW_SEALING)
            .expect("a memfd"),
    );
    record.write_all_at(&[byte], 0).expect("written");
    atomos_syscall::fs::fcntl_add_seals(
        &record,
        SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL,
    )
    .expect("sealed");
    record
}

/// What the record `file` holds.
pub(crate) fn holds(file: &File) -> Vec<u8> {
    let mut bytes = [0; 4];
    let length = file.read_at(&mut bytes, 0).expect("read");
    bytes[..length].to_vec()
}
