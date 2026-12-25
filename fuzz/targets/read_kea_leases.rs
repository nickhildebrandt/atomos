// SPDX-License-Identifier: Apache-2.0

//! Kea's lease file as `atomos-ingress clients` reads it to know who holds a lease
//! (§7: every parser boundary, decision 0086): a header naming the
//! columns, then a line a change of a lease, the last of an address its
//! lease. The text is read whole and again split in two at its middle line,
//! as two files Kea reads one after the other; no more clients are said to
//! hold a lease than there are lines after the header, and a time a lease
//! ends is read only where a client holds one.
//!
//! Checksums: none.

/// One run: the bytes as what is read.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let whole = atomos_ingress::xdp::leases::read(&[text.to_owned()], 0);
    let lines: Vec<&str> = text.lines().collect();
    let (first, second) = lines.split_at(lines.len() / 2);
    let _ = atomos_ingress::xdp::leases::read(&[first.join("\n"), second.join("\n")], u64::MAX);
    // A lease is a line of its own: no more clients than lines after the
    // header.
    let clients: usize = whole
        .clients
        .values()
        .map(std::collections::BTreeSet::len)
        .sum();
    assert!(
        clients < lines.len().max(1),
        "{clients} clients read off {} lines",
        lines.len()
    );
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
