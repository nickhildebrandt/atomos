// SPDX-License-Identifier: Apache-2.0

//! What `atomos-feeds` reads of DB-IP's IP to Country Lite database
//! (§7: every parser boundary, decision 0092): the file packed with gzip,
//! as its publisher serves it over the network, unpacked within its
//! bound; and the table, `first,last,country` a line, as the fetcher
//! unpacked it and as the loader reads it again from what was kept.
//!
//! The first byte says which: odd, the rest is unpacked first; even, it is
//! the table's text. What reads is in order, no range overlapping the next,
//! no range of a country wider than `countries::WIDEST`, written again as
//! it was read, and every country's networks hold the first and last
//! address of each of its ranges.
//!
//! Checksums: the CRC32 and the length that end a gzip member, read whole
//! before the table, on the branch the first byte makes compressed.

use atomos_feeds::countries::{self, Country};
use atomos_feeds::fetch;

/// One run: read the rest as the first byte says.
fn exercise(data: &[u8]) {
    let Some((&which, rest)) = data.split_first() else {
        return;
    };
    let text = if which % 2 == 1 {
        match fetch::unpacked(rest) {
            Ok(text) => text,
            Err(_) => return,
        }
    } else {
        match std::str::from_utf8(rest) {
            Ok(text) => text.to_owned(),
            Err(_) => return,
        }
    };
    let Ok(table) = countries::read(&text) else {
        return;
    };
    assert!(table.windows(2).all(|pair| pair[0].last < pair[1].first));
    // No range of a country -- its neighbours of the same country joined
    // to it -- wider than the bound; `ZZ`, where DB-IP knows none, may be.
    assert!(table.iter().all(|located| {
        located.country.code() == "ZZ"
            || u64::from(u32::from(located.last)) - u64::from(u32::from(located.first)) + 1
                <= countries::WIDEST
    }));
    assert_eq!(
        countries::read(&countries::written(&[], &table))
            .ok()
            .as_ref(),
        Some(&table)
    );
    let Some(first) = table.first() else {
        return;
    };
    let wanted: [Country; 1] = [first.country];
    assert_eq!(countries::missing(&table, &wanted), None);
    let networks = countries::of(&table, &wanted);
    for located in table
        .iter()
        .filter(|located| located.country == first.country)
    {
        for address in [located.first, located.last] {
            assert!(
                networks.iter().any(|network| network.holds(address)),
                "{address}"
            );
        }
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
        eprintln!("read_country_table: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
