// SPDX-License-Identifier: Apache-2.0

//! A recorded disk's log, in the kernel's dm-log-writes format that QEMU's
//! `blklogwrites` writes, read as the crash tests read it before they
//! rebuild the disk from it (§7: every parser boundary; roadmap M0.136).
//! Whatever the bytes, the reading ends in a log or in a message, never in
//! a panic; a log read has each write's data within the bytes and its
//! points in order, the last its end; and a replay of it into a disk of
//! a few sectors, through every point in turn, ends at the end or names
//! the entry that lies past the disk -- never a panic, never a point it
//! went back to. Read to its last whole entry -- as a recorder that did
//! not end cleanly leaves it -- the bytes end likewise in a log or in a
//! message, the log held to the same, and where the strict reading reads
//! a log, it is the very log, nothing stopped.
//!
//! Checksums: none.

use atomos_qemu::write_log::replay::{Error, Replay};
use atomos_qemu::write_log::{Log, Request};

/// The disk replayed into: a few sectors, so that most writes fit and
/// some lie past it.
const DISK: usize = 64 << 10;

/// One run: the log read strictly and to its last whole entry, each
/// held to the same, and the two the same where the strict one reads.
fn exercise(data: &[u8]) {
    let last_whole = Log::read_to_last_whole(data);
    if let Ok(read) = &last_whole {
        held(&read.log, data);
    }
    let Ok(log) = Log::read(data) else {
        return;
    };
    let read =
        last_whole.unwrap_or_else(|why| panic!("read strictly, not to its last whole: {why}"));
    assert_eq!(read.log, log, "read to its last whole entry, another log");
    assert!(read.stopped.is_none(), "read strictly, and stopped");
}

/// The log read from `data`: its writes' data within it, its points, and
/// its replay through each.
fn held(log: &Log, data: &[u8]) {
    for entry in &log.entries {
        if let Request::Write {
            data: at, length, ..
        } = entry.request
        {
            assert!(
                at.checked_add(length)
                    .is_some_and(|end| end <= data.len() as u64),
                "a write's data lies past the log"
            );
        }
    }
    let points = log.points();
    assert!(
        points
            .windows(2)
            .all(|pair| pair[0].entries < pair[1].entries),
        "the points are not each once and in order"
    );
    assert_eq!(
        points.last().map(|point| point.entries),
        Some(log.entries.len()),
        "the last point is not the log's end"
    );
    let mut disk = vec![0; DISK];
    let mut replay = Replay::of(log);
    for point in points {
        match replay.to(point, data, &mut disk) {
            Ok(()) => assert_eq!(replay.applied(), point.entries),
            Err(Error::Beyond { entry, .. }) => {
                assert_eq!(replay.applied(), entry);
                return;
            }
            Err(why) => panic!("a log read is not replayed: {why}"),
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
