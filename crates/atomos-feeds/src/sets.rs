// SPDX-License-Identifier: Apache-2.0

//! The firewall's sets the lists are loaded into (decision 0092): their
//! names, which the ruleset the build writes declares them by and the
//! loader fills them by, and the transaction that fills them.
//!
//! Every set is an interval set of IPv4 addresses in the machine's one
//! table, [`TABLE`]. A feed the firewall drops by is a set of its own,
//! [`blocked`]; the countries a public service is narrowed to are one,
//! [`countries`], whichever services name the same countries.
//!
//! The loader writes one file, [`transaction`], which `nft -f` reads as one
//! transaction: every set flushed and filled again, all of them or none --
//! a packet meets the sets as they were or as they are, never one half
//! loaded. A set is loaded with the fewest prefixes that hold exactly what
//! its list holds ([`crate::networks::cover`]): no two of its elements
//! overlap, which an interval set refuses.

use std::fmt::Write as _;
use std::net::Ipv4Addr;

use crate::countries::Country;
use crate::feed::Feed;
use crate::networks::Network;

/// The table every set is declared in, family and name, as the ruleset
/// writes it: `table inet atomos`.
pub const TABLE: &str = "inet atomos";

/// How many elements one statement adds: a set of a country's ranges holds
/// tens of thousands, and a line of each is kept to a size every reader
/// takes.
pub const AT_ONCE: usize = 1024;

/// The set the firewall drops what `feed` lists by.
#[must_use]
pub fn blocked(feed: Feed) -> String {
    format!("blocked.{}", feed.word())
}

/// The address every set of `feed`'s holds beside what the feed lists,
/// once a version of it is believed and loaded: one of TEST-NET-1's (RFC
/// 5737), which no host has and no packet is ever sent to -- what a claim
/// on a running machine asks, whatever the feed lists that day, as the
/// resolver's canary name is.
#[must_use]
pub fn canary(feed: Feed) -> Ipv4Addr {
    let index = Feed::ALL
        .iter()
        .position(|known| *known == feed)
        .unwrap_or_default();
    Ipv4Addr::new(192, 0, 2, u8::try_from(index + 1).unwrap_or(u8::MAX))
}

/// The set of what `countries` hold, which a service narrowed to them is
/// reached from: their codes in lower case, in order, `countries.at.ch.de`.
#[must_use]
pub fn countries(countries: &[Country]) -> String {
    let mut codes: Vec<String> = countries
        .iter()
        .map(|country| country.code().to_ascii_lowercase())
        .collect();
    codes.sort_unstable();
    codes.dedup();
    format!("countries.{}", codes.join("."))
}

/// What one set holds once loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filled {
    /// Its name.
    pub set: String,
    /// What it holds: none for a set emptied.
    pub networks: Vec<Network>,
}

/// The transaction that fills every set of `filled`, in order, after
/// `about`'s lines as comments: each set flushed, then given its networks
/// [`AT_ONCE`] at a time.
#[must_use]
pub fn transaction(about: &[String], filled: &[Filled]) -> String {
    let mut out = String::new();
    for line in about {
        let _ = writeln!(out, "# {line}");
    }
    for set in filled {
        let _ = writeln!(out, "flush set {TABLE} {}", set.set);
        for chunk in set.networks.chunks(AT_ONCE) {
            let elements: Vec<String> = chunk.iter().map(ToString::to_string).collect();
            let _ = writeln!(
                out,
                "add element {TABLE} {} {{ {} }}",
                set.set,
                elements.join(", ")
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::{AT_ONCE, Filled, blocked, canary, countries, transaction};
    use crate::feed::Feed;
    use crate::networks::Network;

    /// Verifies: REQ-FIREWALL-109. Technique: partition. Oracle: specification.
    #[test]
    fn each_set_is_named_for_what_fills_it() {
        assert_eq!(blocked(Feed::Feodo), "blocked.feodo");
        assert_eq!(blocked(Feed::Drop), "blocked.drop");
        assert_eq!(canary(Feed::Feodo), Ipv4Addr::new(192, 0, 2, 1));
        assert_eq!(canary(Feed::Drop), Ipv4Addr::new(192, 0, 2, 4));
        assert!(
            Feed::ALL
                .iter()
                .all(|feed| canary(*feed).is_documentation())
        );
        let said = |codes: &[&str]| {
            countries(
                &codes
                    .iter()
                    .map(|code| code.parse().expect("a country"))
                    .collect::<Vec<_>>(),
            )
        };
        assert_eq!(said(&["DE", "AT", "CH"]), "countries.at.ch.de");
        assert_eq!(said(&["CH", "DE", "AT", "DE"]), "countries.at.ch.de");
    }

    /// Verifies: REQ-FIREWALL-104. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn every_set_is_flushed_and_filled_in_one_transaction() {
        let networks: Vec<Network> = (0..=u32::try_from(AT_ONCE).expect("small"))
            .map(|n| Network::single(Ipv4Addr::from(0x0100_0000 + n)))
            .collect();
        let written = transaction(
            &["Written by atomos-feeds.".to_owned()],
            &[
                Filled {
                    set: "blocked.feodo".to_owned(),
                    networks: Vec::new(),
                },
                Filled {
                    set: "blocked.drop".to_owned(),
                    networks,
                },
            ],
        );
        let lines: Vec<&str> = written.lines().collect();
        assert_eq!(lines[0], "# Written by atomos-feeds.");
        assert_eq!(lines[1], "flush set inet atomos blocked.feodo");
        assert_eq!(lines[2], "flush set inet atomos blocked.drop");
        assert!(
            lines[3].starts_with("add element inet atomos blocked.drop { 1.0.0.0/32, 1.0.0.1/32, ")
        );
        assert_eq!(
            lines[4],
            "add element inet atomos blocked.drop { 1.0.4.0/32 }"
        );
        assert_eq!(lines.len(), 5);
    }
}
