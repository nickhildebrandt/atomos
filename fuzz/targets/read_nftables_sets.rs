// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-NETLINK-43. Technique: property. Oracle: invariant.
//!
//! What the firewall's owner reads back of `nf_tables` (§7: every parser
//! boundary; roadmap M21.19): a datagram of the kernel's answer to the dump
//! of a table's sets and to the dump of a set's elements, as
//! `atomos_netlink` frames and reads them -- each message's `nfgenmsg` and
//! its attributes in network byte order, the elements nested in their list.
//!
//! What reads is sets named by bytes the input held, each key of the
//! length the kernel holds it in, and elements each with a key the input
//! held; ranges read from any elements of a key of their length are
//! merged, in order, apart.
//!
//! Checksums: none.

use atomos_netlink::Requests;
use atomos_netlink::nftables::sets::{self, Elements, Field, Key, Read, SetElements, Sets};
use atomos_netlink::nftables::{TableFamily, TableName};

fn held(data: &[u8], bytes: &[u8]) -> bool {
    bytes.is_empty() || data.windows(bytes.len()).any(|window| window == bytes)
}

/// One run: read the input as a datagram of the answer to a socket's first
/// request, the dump of a table's sets, and then of a set's elements.
fn exercise(data: &[u8]) {
    let table = TableName {
        family: TableFamily::Inet,
        name: "atomos".to_owned(),
    };
    let mut answer = Requests::default()
        .framed(&Sets::of(&table).expect("a name"), 0)
        .answer();
    let mut read: Vec<Read> = Vec::new();
    if answer.read(data, |message| read.push(message)).is_ok() {
        for message in &read {
            match message {
                Read::Set { table, set } => {
                    assert!(held(data, table.as_bytes()) && held(data, set.name.as_bytes()));
                    assert!(set.key.length() <= 64);
                }
                Read::Anonymous { table, name } | Read::Foreign { table, name } => {
                    assert!(held(data, table.as_bytes()) && held(data, name.as_bytes()));
                }
            }
        }
    }
    let mut answer = Requests::default()
        .framed(&SetElements::of(&table, "listed").expect("names"), 0)
        .answer();
    let mut lists: Vec<Elements> = Vec::new();
    if answer.read(data, |message| lists.push(message)).is_err() {
        return;
    }
    for list in &lists {
        let mut keys = Vec::new();
        for held_element in &list.elements {
            assert!(held(data, &held_element.element.key));
            keys.push(held_element.element.clone());
        }
        let key = Key::of(Field::Ipv4);
        let fitting = keys
            .into_iter()
            .filter(|element| element.key.len() == key.length())
            .collect::<Vec<_>>();
        let ranges = sets::ranges(&key, &fitting).expect("each of the key's length");
        for pair in ranges.windows(2) {
            assert!(pair[0].last < pair[1].first);
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
