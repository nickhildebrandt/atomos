// SPDX-License-Identifier: Apache-2.0

//! Kea's lease file as `atomos-ingress clients` reads it to know who holds a
//! lease, and as `atomos-lease-names` reads it for the leases themselves
//! (§7: every parser boundary, decisions 0086 and 0076): a header naming the
//! columns, then a line a change of a lease, the last of an address its
//! lease. The text is read whole and again split in two at its middle line,
//! as two files Kea reads one after the other; no more leases are held, and
//! no more clients said to hold one, than there are lines after the header,
//! each lease begins no later than it ends, the clients are exactly the
//! leases with a hardware address, each under its subnet, and a time a lease
//! ends is read only where a client holds one.

use std::collections::{BTreeMap, BTreeSet};

use atomos_ingress::xdp::leases::{self, Hardware};

/// One run: the bytes as what is read.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let texts = [text.to_owned()];
    let whole = leases::read(&texts, 0);
    let held = leases::leases(&texts, 0);
    let lines: Vec<&str> = text.lines().collect();
    let (first, second) = lines.split_at(lines.len() / 2);
    let halves = [first.join("\n"), second.join("\n")];
    let _ = leases::read(&halves, u64::MAX);
    let _ = leases::leases(&halves, u64::MAX);
    // A lease is a line of its own: no more leases, and no more clients,
    // than lines after the header.
    assert!(
        held.len() < lines.len().max(1),
        "{} leases read off {} lines",
        held.len(),
        lines.len()
    );
    let clients: usize = whole.clients.values().map(BTreeSet::len).sum();
    assert!(
        clients < lines.len().max(1),
        "{clients} clients read off {} lines",
        lines.len()
    );
    for (address, lease) in &held {
        assert_eq!(*address, lease.address, "{lease:?} held at {address}");
        assert!(lease.start <= lease.end, "{lease:?} ends before it begins");
    }
    // Who holds a lease is read off the same leases: those with a hardware
    // address, each under its subnet.
    let mut expected: BTreeMap<u32, BTreeSet<Hardware>> = BTreeMap::new();
    for lease in held.values() {
        if let Some(hardware) = lease.hardware {
            expected.entry(lease.subnet).or_default().insert(hardware);
        }
    }
    assert_eq!(whole.clients, expected, "the clients of {held:?}");
    assert_eq!(
        whole.until.is_some(),
        clients > 0,
        "{:?} as the first end of {clients} leases",
        whole.until
    );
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
        eprintln!("read_kea_leases: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
