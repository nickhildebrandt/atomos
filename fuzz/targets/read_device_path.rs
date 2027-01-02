// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-BOOT-274. Technique: property. Oracle: invariant.
//!
//! The device path of the device the firmware loaded atomos's own stub
//! from, as `atomos_stub::device_path::read` reads the partition it
//! names (§7: every parser boundary; the firmware and every driver before
//! the stub wrote its nodes): any bytes, nodes of any length, ended or
//! not. Whatever they say, the reading ends in a partition's GUID or in
//! none, never in a panic, and a GUID it answers with is a hard drive
//! node's signature within the bytes.
//!
//! Checksums: none: a device path carries none.

use atomos_stub::device_path;

/// One run: the input read as a device path.
fn exercise(data: &[u8]) {
    if let Some(guid) = device_path::read(data) {
        // The same sixteen bytes may come earlier too: one of their places
        // is past a node's header and its first fields.
        assert!(
            data.windows(16)
                .enumerate()
                .any(|(at, window)| at >= 24 && window == guid),
            "the GUID is bytes of the path, after a node's header and fields"
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
