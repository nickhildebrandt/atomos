// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-NETLINK-21, REQ-NETLINK-22. Technique: property. Oracle: invariant.
//!
//! What every program that asks a generic family reads of its controller
//! (§7: every parser boundary, decision 0360): a datagram of the
//! controller's answer to a dump of the families, as `atomos_netlink`
//! frames and reads it -- each message's generic header, then the
//! controller's attributes: a family's name, number, version and groups --
//! and what the families' cache keeps of it.
//!
//! What reads is families each of which a message of the input said, the
//! cache knowing no family by a name or number no message said.

use atomos_netlink::Requests;
use atomos_netlink::generic::Generic;
use atomos_netlink::generic::controller::{self, Controller, Families};

/// The headers before a family's attributes: netlink's and the generic
/// family's.
const HEADERS: usize = 16 + 4;

/// One run: read the input as a datagram of the answer to a socket's first
/// request -- the dump of the families, which the seeds' messages answer.
fn exercise(data: &[u8]) {
    let mut requests = Requests::default();
    let asked = controller::family("nl80211").expect("a short name");
    let mut answer = requests.framed(asked, 0).answer();
    let mut said: Vec<Controller> = Vec::new();
    if answer
        .read(data, |message: Generic<Controller>| {
            said.push(message.message)
        })
        .is_err()
    {
        return;
    }
    assert!(said.len() * HEADERS <= data.len());
    let mut families = Families::new();
    for message in &said {
        families.heard(message);
    }
    for (name, family) in families.known() {
        assert!(name.len() <= data.len());
        assert!(said.iter().any(|message| matches!(
            message,
            Controller::Family(described)
                if described.name == name && described.number == family.number
        )));
    }
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_generic_netlink: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
