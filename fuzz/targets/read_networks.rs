// SPDX-License-Identifier: Apache-2.0

//! What `atomos-feeds` reads of Spamhaus's DROP list (§7: every parser
//! boundary, decision 0092), as its publisher serves it over the network
//! and as the loader reads it again from what the fetcher kept: a network
//! a line, `; ` comments.
//!
//! What reads is in order, each network once, none shorter than the
//! shortest the reader takes, and written again as the loader's
//! transaction -- whose cover holds every address the list did, and the
//! list with the machine's resolvers taken out of it none of those.
//!
//! Checksums: none.

use std::net::Ipv4Addr;

use atomos_feeds::networks::{self, Network, SHORTEST};
use atomos_feeds::sets::{Filled, transaction};

/// One run: read the input as a list of networks.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(listed) = networks::read(text) else {
        return;
    };
    assert!(listed.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(listed.iter().all(|network| network.length() >= SHORTEST));
    assert_eq!(
        networks::read(&networks::written(&[], &listed))
            .ok()
            .as_ref(),
        Some(&listed)
    );
    let covered = networks::cover(
        listed
            .iter()
            .map(|network| (network.first(), network.last())),
    );
    for network in &listed {
        for address in [network.first(), network.last()] {
            assert!(covered.iter().any(|held| held.holds(address)), "{address}");
            assert!(networks::holding(&covered, address), "{address}");
        }
    }
    assert_eq!(networks::reach(&listed), networks::reach(&covered));
    let needed: Vec<Ipv4Addr> = listed
        .iter()
        .take(4)
        .map(|network| network.last())
        .collect();
    let kept: Vec<Network> = networks::excluding(&covered, &needed);
    for address in &needed {
        assert!(!kept.iter().any(|held| held.holds(*address)), "{address}");
    }
    let _ = transaction(
        &[],
        &[Filled {
            set: "blocked.drop".to_owned(),
            networks: kept,
        }],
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
        eprintln!("read_networks: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
