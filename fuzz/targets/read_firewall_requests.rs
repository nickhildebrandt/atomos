// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-FIREWALL-228, REQ-FIREWALL-230. Technique: property. Oracle: invariant.
//!
//! What the packet filter's owner reads of a caller (§7: every parser
//! boundary; roadmap M21.19, `read_firewall_requests`): a message of its
//! Varlink socket, raw, read as Varlink's message, then as the interface's
//! `Change`, then admitted against a declaration -- the link attestation's
//! set of an address and a port, a set of IPv6 addresses, a set of
//! hardware addresses -- for the user every set lists.
//!
//! What reads is a change within the interface's bounds, and what is
//! admitted is elements of the named set's key, each its length, as many
//! as were asked, with a timeout only where the set takes one and within
//! a day.
//!
//! Checksums: none.

use std::collections::BTreeSet;
use std::time::Duration;

use atomos_firewall::admission::{LONGEST_TIMEOUT, admitted};
use atomos_firewall::declaration::{Declaration, Declared};
use atomos_firewall_interface::call::{self, MOST_ELEMENTS};
use atomos_netlink::nftables::sets::{Field, Flags, Key, Set};
use atomos_netlink::nftables::{TableFamily, TableName};
use atomos_varlink::message::{self, Message};

/// The user every set lists.
const WRITER: u32 = 990;

fn declaration() -> Declaration {
    let set = |name: &str, fields: Vec<Field>, timeout: bool| Declared {
        set: Set {
            name: name.to_owned(),
            key: Key::new(fields).expect("a key"),
            flags: Flags {
                timeout,
                ..Flags::default()
            },
            timeout: None,
            size: Some(64),
            gc_interval: None,
        },
        writers: BTreeSet::from([WRITER]),
    };
    Declaration::new(
        TableName {
            family: TableFamily::Inet,
            name: "atomos".to_owned(),
        },
        vec![
            set("attested", vec![Field::Ipv4, Field::Port], true),
            set("pods_own", vec![Field::Ipv6], false),
            set("seen", vec![Field::Ether], false),
        ],
    )
    .expect("a declaration")
}

/// One run: the input as a message of the owner's socket.
fn exercise(data: &[u8]) {
    let Ok(Message::Call(asked)) = message::read(data) else {
        return;
    };
    let Ok(change) = call::read(&asked) else {
        return;
    };
    assert!((1..=MOST_ELEMENTS).contains(&(change.add.len() + change.remove.len())));
    let declaration = declaration();
    let Ok(admitted) = admitted(&change, WRITER, &declaration) else {
        return;
    };
    let declared = declaration.set(admitted.set()).expect("a declared set");
    assert_eq!(admitted.add().len(), change.add.len());
    assert_eq!(admitted.remove().len(), change.remove.len());
    for element in admitted.add().iter().chain(admitted.remove()) {
        assert_eq!(element.key.len(), declared.set.key.length());
        assert!(!element.ends);
        if let Some(timeout) = element.timeout {
            assert!(declared.set.flags.timeout);
            assert!(timeout <= Duration::from_secs(u64::from(LONGEST_TIMEOUT)));
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
