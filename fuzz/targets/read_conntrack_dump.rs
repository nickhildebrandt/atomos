// SPDX-License-Identifier: Apache-2.0

//! What `atomos-feeds settle` reads of the kernel's connection tracker
//! (§7: every parser boundary, decision 0092): a read of a `ctnetlink` dump
//! and the kernel's answer to a delete, as netlink messages.
//!
//! What reads is an entry with both ends of its original direction, named
//! by attributes the read held, and the request that deletes it carries
//! them after its headers.

use atomos_feeds::conntrack::{acknowledged, read, request};

/// One run: read the input as a read of the tracker's answers.
fn exercise(data: &[u8]) {
    let mut found = Vec::new();
    if read(data, &mut found).is_ok() {
        for entry in &found {
            assert!(entry.named.len() <= data.len());
            let asked = request(0x0102, 0x0005, &entry.named);
            assert_eq!(asked.len(), 20 + entry.named.len());
            assert_eq!(&asked[20..], entry.named.as_slice());
        }
    }
    let _ = acknowledged(data);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
