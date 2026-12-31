// SPDX-License-Identifier: Apache-2.0

//! The log QEMU writes of a disk's writes (`blklogwrites`, in
//! `dm-log-writes`' format), read as a test reads it to lay a disk back up
//! to any write (`atomos_qemu::writes`; §7: every parser boundary): its
//! entries, or why it is no such log -- never a panic. What is read is held
//! to the log: every write's data lies within it, a flush holds no bytes,
//! and no entry names a byte past the disk a byte can name.
//!
//! Checksums: none.

use std::io::Cursor;

use atomos_qemu::writes::{Kind, Log};

/// One run: the bytes read as a log, and what is read held to them.
fn exercise(data: &[u8]) {
    let Ok(log) = Log::read(&mut Cursor::new(data)) else {
        return;
    };
    let length = u64::try_from(data.len()).unwrap_or(u64::MAX);
    assert!(log.sector.is_power_of_two(), "{}", log.sector);
    for entry in &log.entries {
        match entry.kind {
            Kind::Written { data } => assert!(data + entry.bytes <= length, "{entry:?}"),
            Kind::Flushed => assert_eq!(entry.bytes, 0, "{entry:?}"),
            Kind::Discarded => {}
        }
        assert!(entry.at.checked_add(entry.bytes).is_some(), "{entry:?}");
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
