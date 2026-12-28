// SPDX-License-Identifier: Apache-2.0

//! Networks of the internet's, as a firewall set holds them: an IPv4 prefix
//! each -- IPv6 is off as a stack on every atomos machine, so no list of
//! its addresses is fetched or loaded.
//!
//! [`read`] reads Spamhaus's DROP list as Spamhaus publishes it, `drop.txt`
//! -- a prefix a line, `;` before a comment -- and the lists the fetcher
//! keeps for the firewall, which it writes in the same form ([`written`]).
//! Every prefix has to be one of the internet's: a list that names a
//! network of somebody's own, the loopback or a multicast group is no list
//! of hijacked netblocks, and refuses the whole version -- a set that held
//! one would cut the machine off from its own networks. A prefix shorter
//! than [`SHORTEST`] refuses it as well: no hijacked netblock is a
//! sixteen-millionth of the internet, and a list that names one is
//! poisoned.
//!
//! [`covered`] names the addresses the machine needs a version holds, which
//! [`excluding`] takes out of it; [`cover`] writes any set of ranges as the
//! fewest prefixes that hold exactly their addresses -- what a firewall set
//! is loaded with -- [`reach`] counts the addresses a list holds, which a
//! version is bounded by, and [`holding`] asks a cover for one address.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

use crate::settings::Needed;

/// The shortest prefix a list may name: a `/8`, 16,777,216 addresses.
pub const SHORTEST: u8 = 8;

/// An IPv4 network: its first address and how many leading bits name it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Network {
    /// Its first address, every bit past the prefix nought.
    address: Ipv4Addr,
    /// How many leading bits name it, 0 to 32.
    length: u8,
}

impl Network {
    /// The network of `address` whose prefix is `length` bits long, where
    /// `address` is its first.
    #[must_use]
    pub fn new(address: Ipv4Addr, length: u8) -> Option<Self> {
        (length <= 32 && u32::from(address) & !mask(length) == 0)
            .then_some(Self { address, length })
    }

    /// The network that is `address` alone, a `/32`.
    #[must_use]
    pub fn single(address: Ipv4Addr) -> Self {
        Self {
            address,
            length: 32,
        }
    }

    /// Its first address.
    #[must_use]
    pub fn first(self) -> Ipv4Addr {
        self.address
    }

    /// Its last address.
    #[must_use]
    pub fn last(self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.address) | !mask(self.length))
    }

    /// How many leading bits name it.
    #[must_use]
    pub fn length(self) -> u8 {
        self.length
    }

    /// Whether `address` is one of its.
    #[must_use]
    pub fn holds(self, address: Ipv4Addr) -> bool {
        u32::from(address) & mask(self.length) == u32::from(self.address)
    }
}

impl fmt::Display for Network {
    /// As a prefix, `1.10.16.0/20`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.address, self.length)
    }
}

/// The bits a prefix of `length` names, as a mask.
fn mask(length: u8) -> u32 {
    match length {
        0 => 0,
        // At most 32: shifting by 32 - length never overflows.
        _ => u32::MAX << (32 - u32::from(length.min(32))),
    }
}

/// Why a version is no list of networks.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("line {line}, {text:?}, is no network of the internet's: {why}")]
pub struct Error {
    /// Its number, from one.
    pub line: usize,
    /// What it says, cut to 80 characters.
    pub text: String,
    /// What about it.
    pub why: &'static str,
}

impl Network {
    /// Whether it holds any address the internet does not route, at either
    /// end or within: `172.0.0.0/8` holds RFC 1918's `172.16.0.0/12`, of
    /// which neither its first nor its last address is.
    pub(crate) fn unrouted(self) -> bool {
        crate::addresses::UNROUTED_V4
            .iter()
            .any(|&(address, length)| {
                let reserved = Self { address, length };
                reserved.first() <= self.last() && self.first() <= reserved.last()
            })
    }
}

/// The networks `text` lists, each once, in order: a prefix a line, a `;`
/// and a comment after it or on a line of its own.
///
/// # Errors
///
/// [`Error`] at the first line that is not one prefix of the internet's,
/// or names one shorter than [`SHORTEST`].
pub fn read(text: &str) -> Result<Vec<Network>, Error> {
    let mut networks = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let content = line
            .split_once(';')
            .map_or(line, |(before, _)| before)
            .trim();
        if content.is_empty() {
            continue;
        }
        let refused = |why| Error {
            line: index + 1,
            text: line.chars().take(80).collect(),
            why,
        };
        let (address, length) = content
            .split_once('/')
            .ok_or_else(|| refused("not a prefix, an address and its length"))?;
        let address: Ipv4Addr = address
            .parse()
            .map_err(|_| refused("not a prefix of IPv4"))?;
        let length: u8 = length
            .parse()
            .ok()
            .filter(|length: &u8| *length <= 32 && !content.contains('+'))
            .ok_or_else(|| refused("its length is not 0 to 32"))?;
        let network =
            Network::new(address, length).ok_or_else(|| refused("bits past its prefix are set"))?;
        if length < SHORTEST {
            return Err(refused("shorter than a /8, which no hijacked netblock is"));
        }
        if network.unrouted() {
            return Err(refused(
                "it holds a network of somebody's own, the loopback, a multicast group or \
                 another the internet does not route",
            ));
        }
        networks.push(network);
    }
    networks.sort_unstable();
    networks.dedup();
    Ok(networks)
}

/// `networks` written as [`read`] reads them, a prefix a line, after
/// `about`'s lines as comments.
#[must_use]
pub fn written(about: &[String], networks: &[Network]) -> String {
    let mut out = String::new();
    for line in about {
        out.push_str("; ");
        out.push_str(line);
        out.push('\n');
    }
    for network in networks {
        out.push_str(&network.to_string());
        out.push('\n');
    }
    out
}

/// The fewest networks that hold every address of `ranges` -- each its
/// first and last address -- and no other, in order.
#[must_use]
pub fn cover(ranges: impl IntoIterator<Item = (Ipv4Addr, Ipv4Addr)>) -> Vec<Network> {
    let mut ranges: Vec<(u64, u64)> = ranges
        .into_iter()
        .map(|(first, last)| (u64::from(u32::from(first)), u64::from(u32::from(last))))
        .filter(|(first, last)| first <= last)
        .collect();
    ranges.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (first, last) in ranges {
        match merged.last_mut() {
            Some((_, end)) if first <= *end + 1 => *end = (*end).max(last),
            _ => merged.push((first, last)),
        }
    }
    let mut out = Vec::new();
    for (mut first, last) in merged {
        while first <= last {
            // The longest block aligned at `first` that ends by `last`.
            let mut size: u64 = if first == 0 {
                1 << 32
            } else {
                1 << first.trailing_zeros().min(32)
            };
            while first + size - 1 > last {
                size >>= 1;
            }
            let length = 32 - u8::try_from(size.trailing_zeros()).unwrap_or(32);
            // Never past the last of IPv4: `first` is at most `last`.
            out.push(Network {
                address: Ipv4Addr::from(u32::try_from(first).unwrap_or(u32::MAX)),
                length,
            });
            first += size;
        }
    }
    out
}

/// The fewest networks that hold every address of `networks` but `holes`,
/// in order: a list with the addresses the machine needs taken out of it.
#[must_use]
pub fn excluding(networks: &[Network], holes: &[Ipv4Addr]) -> Vec<Network> {
    let mut holes: Vec<u64> = holes
        .iter()
        .map(|hole| u64::from(u32::from(*hole)))
        .collect();
    holes.sort_unstable();
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    for network in networks {
        let (start, last) = (
            u64::from(u32::from(network.first())),
            u64::from(u32::from(network.last())),
        );
        let mut first = start;
        // In order, so each hole is at or past where the last one left off.
        for &hole in holes.iter().filter(|hole| (start..=last).contains(*hole)) {
            if hole > first {
                ranges.push((first, hole - 1));
            }
            first = hole + 1;
        }
        if first <= last {
            ranges.push((first, last));
        }
    }
    // Each end an address: no range runs past the last of IPv4.
    let address = |at: u64| Ipv4Addr::from(u32::try_from(at).unwrap_or(u32::MAX));
    cover(
        ranges
            .into_iter()
            .map(|(first, last)| (address(first), address(last))),
    )
}

/// The addresses of `needed` that `listed` holds, in order: what a version
/// would drop that the machine reaches -- each said, and taken out of every
/// set ([`excluding`]). An IPv6 address no IPv4 network holds.
#[must_use]
pub fn covered<'a>(listed: &[Network], needed: &'a [Needed]) -> Vec<&'a Needed> {
    // Every network asked: a list as Spamhaus publishes it may name one
    // inside another, and the needed are a few dozen.
    needed
        .iter()
        .filter(|needed| match needed.address {
            IpAddr::V4(address) => listed.iter().any(|network| network.holds(address)),
            IpAddr::V6(_) => false,
        })
        .collect()
}

/// How many addresses `networks` hold together, each once, however they
/// overlap: what a version of networks is bounded by, beside its count.
#[must_use]
pub fn reach(networks: &[Network]) -> u64 {
    cover(
        networks
            .iter()
            .map(|network| (network.first(), network.last())),
    )
    .iter()
    .map(|network| 1u64 << (32 - u32::from(network.length())))
    .sum()
}

/// Whether `cover` -- disjoint networks in order, as [`cover`] gives them --
/// holds `address`: one binary search, for a cover of a hundred thousand
/// networks asked of every connection the machine tracks.
#[must_use]
pub fn holding(cover: &[Network], address: Ipv4Addr) -> bool {
    let at = cover.partition_point(|network| network.first() <= address);
    at > 0 && cover[at - 1].holds(address)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use proptest::prelude::{any, proptest};

    use super::{Error, Network, cover, covered, excluding, holding, reach, read, written};
    use crate::settings::Needed;

    /// `text` as a network the tests know to be one.
    fn network(text: &str) -> Network {
        let (address, length) = text.split_once('/').expect("a prefix");
        Network::new(
            address.parse().expect("an address"),
            length.parse().expect("a length"),
        )
        .expect("a network")
    }

    #[test]
    fn spamhaus_s_list_is_read_once_each_in_order() {
        let read = read(
            "; Spamhaus DROP List 2026/12/15 - (c) 2026 The Spamhaus Project SLU\n\
             ; https://www.spamhaus.org/drop/drop.txt\n\
             1.19.0.0/16 ; SBL434604\n\
             1.10.16.0/20 ; SBL256894\n\
             \n\
             45.33.32.156/32\n\
             1.10.16.0/20\n",
        )
        .expect("a list");
        let said: Vec<String> = read.iter().map(ToString::to_string).collect();
        assert_eq!(said, ["1.10.16.0/20", "1.19.0.0/16", "45.33.32.156/32"]);
        assert_eq!(read[0].first(), Ipv4Addr::new(1, 10, 16, 0));
        assert_eq!(read[0].last(), Ipv4Addr::new(1, 10, 31, 255));
        assert_eq!(read[0].length(), 20);
        assert!(read[0].holds(Ipv4Addr::new(1, 10, 20, 1)));
        assert!(!read[0].holds(Ipv4Addr::new(1, 10, 32, 0)));
        assert_eq!(
            super::read("; empty\n").expect("empty"),
            Vec::<Network>::new()
        );
    }

    #[test]
    fn what_the_fetcher_writes_is_read_back_as_it_was() {
        let networks = vec![
            network("1.10.16.0/20"),
            Network::single(Ipv4Addr::new(45, 33, 32, 156)),
        ];
        let text = written(&["Spamhaus DROP.".to_owned()], &networks);
        assert_eq!(text, "; Spamhaus DROP.\n1.10.16.0/20\n45.33.32.156/32\n");
        assert_eq!(read(&text), Ok(networks));
    }

    /// Verifies: REQ-FIREWALL-119. Technique: partition, boundary.
    /// Oracle: specification (no prefix shorter than /8, no address the internet does not route).
    #[test]
    fn a_line_that_is_no_network_of_the_internet_s_refuses_the_version() {
        let refused = |text: &str| read(text).expect_err("refused");
        assert_eq!(
            refused("1.10.16.0/20\n1.2.3.4\n"),
            Error {
                line: 2,
                text: "1.2.3.4".to_owned(),
                why: "not a prefix, an address and its length",
            }
        );
        assert_eq!(refused("2a01::/32").why, "not a prefix of IPv4");
        assert_eq!(refused("1.2.3.0/33").why, "its length is not 0 to 32");
        assert_eq!(refused("1.2.3.0/+24").why, "its length is not 0 to 32");
        assert_eq!(refused("1.2.3.0/x").why, "its length is not 0 to 32");
        assert_eq!(refused("1.2.3.1/24").why, "bits past its prefix are set");
        assert_eq!(
            refused("0.0.0.0/0 ; everything").why,
            "shorter than a /8, which no hijacked netblock is"
        );
        assert_eq!(
            refused("4.0.0.0/7").why,
            "shorter than a /8, which no hijacked netblock is"
        );
        for text in [
            "10.0.0.0/8",
            "192.168.0.0/24",
            "100.64.0.0/10",
            "224.0.0.0/8",
            "127.0.0.0/8",
            "11.255.255.0/24\n172.16.0.0/12",
        ] {
            assert!(refused(text).why.contains("does not route"), "{text}");
        }
        // A network that begins on the internet and ends in a private one.
        assert!(
            refused("8.0.0.0/8\n9.0.0.0/8\n10.0.0.0/9")
                .why
                .contains("does not route")
        );
        // And one whose first and last addresses are the internet's, and
        // which holds a network that is not: RFC 1918's, RFC 6598's, the
        // link's own, the benchmarks' and the documentation's.
        for text in [
            "172.0.0.0/8",
            "100.0.0.0/8",
            "169.0.0.0/8",
            "198.0.0.0/8",
            "203.0.0.0/8",
            "203.0.112.0/23",
        ] {
            assert!(refused(text).why.contains("does not route"), "{text}");
        }
        // Its neighbours are the internet's.
        assert_eq!(
            read("172.32.0.0/11\n100.128.0.0/9\n203.0.114.0/23\n")
                .expect("read")
                .len(),
            3
        );
        assert!(
            refused("x")
                .to_string()
                .starts_with("line 1, \"x\", is no network of the internet's")
        );
    }

    #[test]
    fn ranges_are_covered_by_the_fewest_prefixes_and_nothing_more() {
        let said =
            |ranges: &[(&str, &str)]| -> Vec<String> {
                cover(ranges.iter().map(|(first, last)| {
                    (first.parse().expect("first"), last.parse().expect("last"))
                }))
                .iter()
                .map(ToString::to_string)
                .collect()
            };
        assert_eq!(said(&[("1.0.0.0", "1.0.0.255")]), ["1.0.0.0/24"]);
        // Adjacent and overlapping ranges are one.
        assert_eq!(
            said(&[
                ("1.0.1.0", "1.0.3.255"),
                ("1.0.0.0", "1.0.0.255"),
                ("1.0.2.0", "1.0.2.9")
            ]),
            ["1.0.0.0/22"]
        );
        assert_eq!(
            said(&[("1.0.0.1", "1.0.0.6")]),
            ["1.0.0.1/32", "1.0.0.2/31", "1.0.0.4/31", "1.0.0.6/32"]
        );
        assert_eq!(said(&[("0.0.0.0", "255.255.255.255")]), ["0.0.0.0/0"]);
        assert_eq!(
            said(&[("255.255.255.255", "255.255.255.255")]),
            ["255.255.255.255/32"]
        );
        // A range that ends before it begins holds nothing.
        assert_eq!(said(&[("1.0.0.9", "1.0.0.1")]), Vec::<String>::new());
    }

    /// Verifies: REQ-FIREWALL-105. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn the_addresses_the_machine_needs_a_version_holds_are_named() {
        let listed = vec![network("1.10.16.0/20"), network("9.9.9.0/24")];
        let needed = |address: &str, what: &str| Needed {
            address: address.parse::<IpAddr>().expect("an address"),
            what: what.to_owned(),
        };
        let all = vec![
            needed("2001:4860::1", "a resolver"),
            needed("9.9.9.9", "a resolver the machine asks upstream"),
            needed("1.10.15.255", "a clock"),
            needed("1.10.31.255", "a backup hub"),
        ];
        assert_eq!(covered(&listed, &all), [&all[1], &all[3]]);
        assert_eq!(covered(&[], &all), Vec::<&Needed>::new());
    }

    #[test]
    fn a_list_reaches_each_address_once_however_its_networks_overlap() {
        assert_eq!(reach(&[]), 0);
        assert_eq!(reach(&[network("1.10.16.0/20")]), 4096);
        assert_eq!(
            reach(&[
                network("1.10.16.0/20"),
                network("1.10.16.0/24"),
                network("1.10.32.0/32")
            ]),
            4097
        );
        assert_eq!(reach(&[network("0.0.0.0/0")]), 1 << 32);
    }

    #[test]
    fn a_cover_is_asked_for_an_address_by_one_search() {
        let cover = vec![
            network("1.10.16.0/20"),
            network("9.9.9.8/31"),
            network("200.0.0.0/8"),
        ];
        let held = |address: &str| holding(&cover, address.parse().expect("an address"));
        assert!(held("1.10.16.0"));
        assert!(held("1.10.31.255"));
        assert!(!held("1.10.32.0"));
        assert!(!held("1.0.0.0"));
        assert!(held("9.9.9.9"));
        assert!(!held("9.9.9.10"));
        assert!(held("200.255.255.255"));
        assert!(!held("255.255.255.255"));
        assert!(!holding(&[], Ipv4Addr::UNSPECIFIED));
    }

    #[test]
    fn a_network_is_made_only_of_its_first_address() {
        assert_eq!(
            Network::new(Ipv4Addr::new(1, 2, 3, 0), 24).map(Network::length),
            Some(24)
        );
        assert_eq!(Network::new(Ipv4Addr::new(1, 2, 3, 4), 24), None);
        assert_eq!(Network::new(Ipv4Addr::new(1, 2, 3, 4), 33), None);
        assert_eq!(
            Network::new(Ipv4Addr::UNSPECIFIED, 0).map(Network::last),
            Some(Ipv4Addr::BROADCAST)
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-FIREWALL-119. Technique: property. Oracle: invariant.
        #[test]
        fn any_text_is_read_or_refused_and_never_ends_the_reader(text in any::<String>()) {
            if let Ok(networks) = read(&text) {
                assert!(networks.windows(2).all(|pair| pair[0] < pair[1]));
                assert!(networks.iter().all(|network| network.length() >= super::SHORTEST));
            }
        }

        #[test]
        fn a_cover_holds_exactly_the_addresses_of_its_ranges(
            ranges in proptest::collection::vec((any::<u32>(), 0_u32..5_000), 0..6),
            probes in proptest::collection::vec(any::<u32>(), 0..40),
        ) {
            let ranges: Vec<(Ipv4Addr, Ipv4Addr)> = ranges
                .iter()
                .map(|(first, span)| {
                    (Ipv4Addr::from(*first), Ipv4Addr::from(first.saturating_add(*span)))
                })
                .collect();
            let covered = cover(ranges.clone());
            assert!(covered.windows(2).all(|pair| u32::from(pair[0].last()) < u32::from(pair[1].first())));
            let edges = ranges.iter().flat_map(|(first, last)| {
                [u32::from(*first), u32::from(*last), u32::from(*last).saturating_add(1), u32::from(*first).saturating_sub(1)]
            });
            for probe in probes.into_iter().chain(edges).map(Ipv4Addr::from) {
                let wanted = ranges.iter().any(|(first, last)| (*first..=*last).contains(&probe));
                let held = covered.iter().any(|network| network.holds(probe));
                assert_eq!(wanted, held, "{probe}");
                // One search finds what a walk through the cover finds.
                assert_eq!(holding(&covered, probe), held, "{probe}");
            }
            // The cover reaches as many addresses as the ranges do, each once.
            let mut merged: Vec<(u64, u64)> = ranges
                .iter()
                .map(|(first, last)| (u64::from(u32::from(*first)), u64::from(u32::from(*last))))
                .collect();
            merged.sort_unstable();
            let mut counted = 0_u64;
            let mut end: Option<u64> = None;
            for (first, last) in merged {
                let from = end.map_or(first, |end| first.max(end + 1));
                if last >= from {
                    counted += last - from + 1;
                }
                end = Some(end.map_or(last, |end| end.max(last)));
            }
            assert_eq!(reach(&covered), counted);
            // And covering a cover changes nothing.
            assert_eq!(cover(covered.iter().map(|network| (network.first(), network.last()))), covered);
        }

        /// Verifies: REQ-FIREWALL-105. Technique: property. Oracle: invariant.
        #[test]
        fn a_list_without_its_holes_holds_every_other_address_it_held(
            networks in proptest::collection::vec((any::<u32>(), 20_u8..=32), 0..5),
            holes in proptest::collection::vec(any::<u32>(), 0..5),
            probes in proptest::collection::vec(any::<u32>(), 0..40),
        ) {
            let networks: Vec<Network> = networks
                .iter()
                .filter_map(|(address, length)| {
                    let mask = u32::MAX.checked_shl(32 - u32::from(*length)).unwrap_or(0);
                    Network::new(Ipv4Addr::from(address & mask), *length)
                })
                .collect();
            // Holes inside the networks, at their edges, and anywhere.
            let holes: Vec<Ipv4Addr> = holes
                .iter()
                .copied()
                .chain(networks.iter().flat_map(|network| [u32::from(network.first()), u32::from(network.last())]).take(3))
                .map(Ipv4Addr::from)
                .collect();
            let kept = excluding(&networks, &holes);
            let edges = networks.iter().flat_map(|network| [network.first(), network.last()]);
            for probe in probes.into_iter().map(Ipv4Addr::from).chain(edges).chain(holes.iter().copied()) {
                let wanted = !holes.contains(&probe) && networks.iter().any(|network| network.holds(probe));
                assert_eq!(kept.iter().any(|network| network.holds(probe)), wanted, "{probe}");
            }
        }
    }

    /// Verifies: REQ-FIREWALL-105. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn the_addresses_the_machine_needs_are_taken_out_of_a_list() {
        // One address out of a /30, the first and last of IPv4 out of the
        // whole of it, and a hole outside every network changes nothing.
        assert_eq!(
            excluding(
                &[network("198.51.100.0/30")],
                &["198.51.100.1".parse().expect("an address")]
            ),
            [network("198.51.100.0/32"), network("198.51.100.2/31")]
        );
        let everything = Network::new(Ipv4Addr::UNSPECIFIED, 0).expect("a network");
        let ends = excluding(&[everything], &[Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST]);
        assert_eq!(
            ends.first().map(|network| network.first()),
            Some(Ipv4Addr::new(0, 0, 0, 1))
        );
        assert_eq!(
            ends.last().map(|network| network.last()),
            Some(Ipv4Addr::new(255, 255, 255, 254))
        );
        assert_eq!(
            excluding(
                &[network("198.51.100.0/30")],
                &[Ipv4Addr::new(192, 0, 2, 1)]
            ),
            [network("198.51.100.0/30")]
        );
    }
}
