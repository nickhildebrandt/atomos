// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-NETLINK-46. Technique: property. Oracle: invariant.
//!
//! The kernel's answer to a transaction of `nf_tables` (§7: every parser
//! boundary; roadmap M21.19), read raw: a datagram of acknowledgements and
//! refusals, as `atomos_netlink::nftables::batch::Commit` reads it for the
//! firewall's owner -- each message's header, its code and, where the
//! kernel says why, its extended acknowledgement.
//!
//! What reads is a commit only where every change was acknowledged, and a
//! refusal at a change names one of the batch's changes.
//!
//! Checksums: none.

use atomos_netlink::Heard;
use atomos_netlink::Requests;
use atomos_netlink::nftables::batch::{Batch, Commit, Ownership, Refused};
use atomos_netlink::nftables::sets::{Element, Field, Flags, Key, Set};
use atomos_netlink::nftables::{TableFamily, TableName};

/// One run: read the input as the answer to a socket's first batch -- a
/// table, a set and an element, numbered 1 to 5 -- which the seeds answer.
fn exercise(data: &[u8]) {
    let table = TableName {
        family: TableFamily::Inet,
        name: "atomos".to_owned(),
    };
    let key = Key::of(Field::Ipv4);
    let mut requests = Requests::default();
    let mut batch = Batch::new(&mut requests);
    batch
        .table(&table, Ownership::OwnedPersistent)
        .expect("a table")
        .declare(
            &table,
            &Set {
                name: "listed".to_owned(),
                key: key.clone(),
                flags: Flags::default(),
                timeout: None,
                size: None,
                gc_interval: None,
            },
        )
        .expect("a set")
        .add(
            &table,
            "listed",
            &[Element {
                key: vec![192, 0, 2, 1],
                ends: false,
                timeout: None,
                data: None,
            }],
        )
        .expect("an element");
    let transaction = batch.ended();
    let mut commit: Commit = transaction.answer();
    match commit.read(data) {
        Ok(Heard::Acknowledged) => assert!(data.len() >= 3 * 20),
        Err(Refused::At { index, .. }) => assert!(index < transaction.changes()),
        Ok(_) | Err(Refused::Whole(_)) => {}
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
