// SPDX-License-Identifier: Apache-2.0

//! Where a learnt network's lease's routes live, and which rules ask them
//! (decision 0137 sections 5 and 6, Q-330, Q-272; finding acts-r5-1, the
//! study leasewayout): one function, [`learnt_routing`], for the network at
//! its place among a machine's learnt networks -- the plan's, in the order
//! of their names --, read by every writer of a lease's routing: the
//! profile NetworkManager reads (`atomos_settings`), the intended state of
//! the atomos Network Manager (`atomos_network_manager::intended`), and the
//! claims that ask the kernel which table answered (`atomos_config`).
//!
//! **A network that is no way out** (the internet not behind it, Q-330)
//! answers for the private ranges alone ([`atomos_ip_address::private_blocks`])
//! and its own written range, and only by a route of its lease's that lies
//! wholly inside one -- never before the machine's own routes. A lease's
//! routes go where its server sends them; what keeps them from being a way
//! out is where the rules ask them, never a filter of what a provider may
//! legitimately send (the ruling attack-r7-1). On the path of today's
//! NetworkManager, whose lease puts every route the server sends (options
//! 121, 249 and 33, `never-default` keeping only its `0.0.0.0/0` off) and
//! the link's own prefix into the network's table ([`LearntRouting::table`]),
//! the profile's rules ([`LearntRouting::private`]) say it in the kernel's
//! selectors:
//!
//! - **R0**, on a machine whose one way out has no place, or that has no
//!   way out: `main` asked first with its default passed over
//!   (`suppress_prefixlength 0`), so that a route the machine itself has --
//!   its way out's own network and router, a served network's prefix -- is
//!   answered before any of the lease's. On a machine with places `main`
//!   holds no default and is asked first anyway.
//! - **One rule for each private block K**, `to K`, passing over a route of
//!   the table shorter than K (`suppress_prefixlength` K's length less one):
//!   for an address in K, the table's longest match answers only where it
//!   lies inside K. A `0.0.0.0/1`, a `10.0.0.0/7` or a public `/24` is in
//!   the table and answers nothing.
//! - **One rule for the network's written range**, the same way, where the
//!   configuration says one (`networks.range`): its own subnet, its DHCP
//!   server's included, answered by it where it is numbered from public
//!   space -- else a server answering a renewal by unicast (RFC 2131
//!   section 4.1) is answered by the way out, and the lease lost at its end
//!   (the study's G1, measured).
//!
//! The atomos Network Manager's own DHCP client keeps only such routes in
//! the first place (`atomos_dhcp::lease`'s policy), so its rule asks the
//! table whole -- after `main` (decision 0137 section 6), and before the
//! table of a machine's one way out without a place, whose lease's default
//! is in a table of its own there: so that the network's routes are asked
//! before the way out's default (section 5), whatever the networks' names.

use atomos_ip_address::{Family, Prefix, private_blocks};

use crate::tunnels::RULE_MAIN;

/// Where the routing tables of a machine's learnt networks begin, the first
/// learnt network's this, the next the next -- of a way out of several, its
/// place's table instead: after every way out's place's
/// (`atomos_config::schema::networks::ROUTE_TABLES`, 1,000, and a byte),
/// before every tunnel's ([`crate::TUNNEL_TABLES`], 3,000), and clear of
/// every table k3s, its embedded kube-router and flannel use on a member,
/// which keep their routes in `main` (docs/modules/networks.md).
pub const LEARNT_TABLES: u32 = 2_000;

/// How many networks a machine learns its address on, at most: forty-four,
/// which keeps the last one's rules before `main` on a machine whose one
/// way out has no place ([`RULE_ASIDE`], six rules each), and so every
/// table below the tunnels'. The plan's reader refuses a plan of more, and
/// both writers a machine of more.
pub const LEARNT_AT_MOST: u32 = 44;

/// The rule that asks a learnt network's table whole in the atomos Network
/// Manager, the next network the next: after `main` (32,766), so that a
/// route the plan wrote or the kernel made for a subnet is asked first, and
/// before every way out's place (33,000, `RULE_NEIGHBOURS`), so that a
/// lease's route to a network is asked before another link's default. A
/// machine's one way out without a place is asked after them all, at this,
/// [`LEARNT_AT_MOST`] and its own place among the learnt networks, so that
/// its default is never asked before a network that is no way out
/// (decision 0137 section 5).
///
/// Rules are asked in order and the first table with a route answers, so
/// a lease's route asked early would carry what a narrower route of a table
/// asked later is for -- a split tunnel's subnet in its way out's place
/// (`TunnelVision`, CVE-2024-3661). No rule's place keeps the longest prefix
/// across tables; the intended state refuses such a lease's route instead.
pub const RULE_LEARNT: u32 = 32_800;

/// Where the rules of a learnt network that is no way out begin on
/// NetworkManager's path, on a machine whose one way out has no place or
/// that has no way out, six for each learnt network in its place: after
/// every tunnel's ([`crate::RULE_TUNNELS`], 31,000 and a thousand), after
/// the rules from 32,000 to 32,499, which the networks a machine serves are
/// kept for (the brief servedfirst: a machine's own prefixes asked before
/// any lease's), and before `main` (32,766), which holds the one way out's
/// default.
pub const RULE_ASIDE: u32 = 32_500;

/// Where the rules of a learnt network that is no way out begin on
/// NetworkManager's path on a machine with places (Q-272), five for each
/// learnt network in its place: after every place's marked rule
/// (`atomos_config::schema::networks::RULE_MARKED`, 34,000 and a byte), so
/// that what the firewall marked as a way out's leaves by it, and before
/// every place's table whole (`RULE_IN_ITS_PLACE`, 35,000), which holds
/// the ways out's defaults. `main` holds no default there, and every place's
/// neighbours are asked before (`RULE_NEIGHBOURS`, 33,000).
pub const RULE_ASIDE_OF_PLACES: u32 = 34_500;

/// The rules a learnt network that is no way out is given on a machine
/// whose one way out has no place: R0, a private block's each, its range's.
const RULES_ASIDE: u32 = 6;

/// The rules it is given on a machine with places: no R0.
const RULES_ASIDE_OF_PLACES: u32 = 5;

/// The table `main` (`RT_TABLE_MAIN`): the one way out's default is in it
/// on NetworkManager's path, and R0 asks it.
pub const MAIN: u32 = 254;

/// The first rule of the places' own table asked whole (Q-272), before which
/// the rules of a machine with places end.
const RULE_IN_ITS_PLACE: u32 = 35_000;

// The last learnt network's rules on either path end before what they are
// to be asked before -- `main` or the ways out's places' tables whole --,
// and the atomos Network Manager's last rule before the places'
// neighbours.
const _: () = assert!(
    RULE_ASIDE + RULES_ASIDE * LEARNT_AT_MOST <= RULE_MAIN
        && RULE_ASIDE_OF_PLACES + RULES_ASIDE_OF_PLACES * LEARNT_AT_MOST <= RULE_IN_ITS_PLACE
        && RULE_LEARNT + 2 * LEARNT_AT_MOST <= 33_000
        && crate::RULE_TUNNELS + crate::TUNNELS_AT_MOST < RULE_ASIDE
        && LEARNT_TABLES + LEARNT_AT_MOST < crate::TUNNEL_TABLES
);

/// What a learnt network is to the machine, as [`learnt_routing`] places
/// its lease's routes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Learning {
    /// A way out (Q-330): of several, in the place whose table is this
    /// (Q-272), whose rules the place has; none for a machine's one way
    /// out, whose lease's routes NetworkManager keeps in `main`.
    WayOut {
        /// Its place's table.
        place: Option<u32>,
    },
    /// No way out: what its lease may route to is the private ranges and
    /// `range`, the subnet the configuration says it is numbered from,
    /// where it says one.
    Aside {
        /// Its written range, its network's address and length.
        range: Option<Prefix>,
    },
}

/// One rule [`learnt_routing`] gives a learnt network that is no way out on
/// NetworkManager's path, as a profile's `routing-ruleN` and the kernel's
/// `ip rule` say it: `priority`, `to` where it asks for one prefix's
/// addresses alone, `table`, and `suppress_prefixlength`: it passes over a
/// route of that many bits or fewer -- the default route at least. Of IPv4.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AsideRule {
    /// Its priority, the order the kernel asks it in.
    pub priority: u32,
    /// The addresses it is asked for, none for every address.
    pub destination: Option<Prefix>,
    /// The table it asks.
    pub table: u32,
    /// The longest prefix of the table it passes over: 0 and more, so that
    /// a default route the table holds never answers it.
    pub suppress_prefix_length: u8,
}

/// Where a learnt network's lease's routes live, and the rules that ask
/// them: [`learnt_routing`]'s answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LearntRouting {
    /// The table its lease's routes are in: its place's for a way out of
    /// several; else [`LEARNT_TABLES`] and its place among the learnt
    /// networks -- the atomos Network Manager's for a machine's one way out,
    /// NetworkManager's `main` there.
    pub table: u32,
    /// The priority of the rule that asks the table whole in the atomos
    /// Network Manager ([`RULE_LEARNT`]): none for a way out of several,
    /// whose place's rules ask it.
    pub asked: Option<u32>,
    /// The rules that ask the table on NetworkManager's path, for a network
    /// that is no way out: R0 where the machine has no places, one for each
    /// private block, one for its written range -- in order. Empty for a
    /// way out, whose routes NetworkManager keeps as a way out's.
    pub private: Vec<AsideRule>,
}

/// Where the lease's routes of the learnt network at `index` among a
/// machine's learnt networks (from 0, the plan's order: by their names) go,
/// and which rules ask them, it being `learning` on a machine with ways out
/// in `places` or not. None past [`LEARNT_AT_MOST`], whose rules would be
/// asked after what they are to be asked before.
#[must_use]
pub fn learnt_routing(index: usize, learning: Learning, places: bool) -> Option<LearntRouting> {
    let index = u32::try_from(index)
        .ok()
        .filter(|index| *index < LEARNT_AT_MOST)?;
    let own = LEARNT_TABLES + index;
    Some(match learning {
        Learning::WayOut { place: Some(table) } => LearntRouting {
            table,
            asked: None,
            private: Vec::new(),
        },
        Learning::WayOut { place: None } => LearntRouting {
            table: own,
            asked: Some(RULE_LEARNT + LEARNT_AT_MOST + index),
            private: Vec::new(),
        },
        Learning::Aside { range } => LearntRouting {
            table: own,
            asked: Some(RULE_LEARNT + index),
            private: aside(own, index, range, places),
        },
    })
}

/// The rules that ask the table `table` of the learnt network at `index`
/// that is no way out, `range` its written range, on a machine with places
/// or not: [`LearntRouting::private`].
fn aside(table: u32, index: u32, range: Option<Prefix>, places: bool) -> Vec<AsideRule> {
    let first = if places {
        RULE_ASIDE_OF_PLACES + RULES_ASIDE_OF_PLACES * index
    } else {
        RULE_ASIDE + RULES_ASIDE * index
    };
    // A rule for every address of `prefix` and a route of the table inside
    // it alone: one shorter is passed over, and a default route always -- a
    // range of every address leads to its lease's default route no more.
    let inside = |priority: u32, prefix: Prefix| AsideRule {
        priority,
        destination: Some(prefix.network()),
        table,
        suppress_prefix_length: prefix.length().saturating_sub(1),
    };
    let zero = (!places).then_some(AsideRule {
        priority: first,
        destination: None,
        table: MAIN,
        suppress_prefix_length: 0,
    });
    let after = first + u32::from(!places);
    let blocks = private_blocks(Family::Ipv4);
    let ranged = u32::try_from(blocks.len()).unwrap_or(u32::MAX);
    zero.into_iter()
        .chain(
            (after..)
                .zip(blocks)
                .map(|(priority, block)| inside(priority, block)),
        )
        .chain(range.map(|range| inside(after + ranged, range)))
        .collect()
}

#[cfg(test)]
mod tests {
    use atomos_ip_address::Prefix;

    use super::{
        AsideRule, LEARNT_AT_MOST, LEARNT_TABLES, Learning, LearntRouting, MAIN, RULE_ASIDE,
        RULE_ASIDE_OF_PLACES, RULE_LEARNT, learnt_routing,
    };

    fn prefix(text: &str) -> Prefix {
        text.parse().expect("a prefix")
    }

    /// The rules of `routing` as `ip rule` says them, in order.
    fn said(routing: &LearntRouting) -> Vec<String> {
        routing
            .private
            .iter()
            .map(|rule| {
                let AsideRule {
                    priority,
                    destination,
                    table,
                    suppress_prefix_length: length,
                } = rule;
                let to = destination.map_or_else(String::new, |to| format!(" to {to}"));
                format!("{priority}:{to} table {table} suppress_prefixlength {length}")
            })
            .collect()
    }

    /// Verifies: REQ-NET-872, REQ-NET-873. Technique: partition. Oracle: reference.
    /// A learnt network that is no way out, on a machine whose one way out has
    /// no place, is asked by R0 and a rule for each private block, passing over
    /// every route of its table shorter than the block, and by one for its
    /// written range (Q-330, the study leasewayout's form B). Inputs: the first
    /// and the second learnt network, with and without a range. Decided by: the
    /// form the study measured, by hand.
    #[test]
    fn a_network_aside_without_places_is_asked_by_r0_its_blocks_and_its_range() {
        let first = learnt_routing(0, Learning::Aside { range: None }, false).expect("tabled");
        assert_eq!((first.table, first.asked), (2000, Some(32_800)));
        assert_eq!(
            said(&first),
            [
                "32500: table 254 suppress_prefixlength 0",
                "32501: to 10.0.0.0/8 table 2000 suppress_prefixlength 7",
                "32502: to 100.64.0.0/10 table 2000 suppress_prefixlength 9",
                "32503: to 172.16.0.0/12 table 2000 suppress_prefixlength 11",
                "32504: to 192.168.0.0/16 table 2000 suppress_prefixlength 15",
            ]
        );
        let range = Some(prefix("192.0.2.0/24"));
        let second = learnt_routing(1, Learning::Aside { range }, false).expect("tabled");
        assert_eq!((second.table, second.asked), (2001, Some(32_801)));
        assert_eq!(
            said(&second),
            [
                "32506: table 254 suppress_prefixlength 0",
                "32507: to 10.0.0.0/8 table 2001 suppress_prefixlength 7",
                "32508: to 100.64.0.0/10 table 2001 suppress_prefixlength 9",
                "32509: to 172.16.0.0/12 table 2001 suppress_prefixlength 11",
                "32510: to 192.168.0.0/16 table 2001 suppress_prefixlength 15",
                "32511: to 192.0.2.0/24 table 2001 suppress_prefixlength 23",
            ]
        );
    }

    /// Verifies: REQ-NET-872. Technique: boundary. Oracle: invariant.
    /// No rule of a network that is no way out lets its table's default
    /// route answer: a range of every address still passes over it, and of a
    /// /1 over it alone. Inputs: the ranges /0 and /1, the boundary below
    /// `atomos validate`'s /8. Decided by: `suppress_prefixlength`, the
    /// longest route passed over.
    #[test]
    fn a_range_of_every_address_passes_over_its_lease_s_default_route() {
        for (range, suppressed) in [("0.0.0.0/0", 0), ("0.0.0.0/1", 0)] {
            let range = Some(prefix(range));
            for places in [false, true] {
                let routing = learnt_routing(0, Learning::Aside { range }, places).expect("tabled");
                let ranged = routing.private.last().expect("its range's rule");
                assert_eq!(ranged.destination, range);
                assert_eq!(ranged.suppress_prefix_length, suppressed);
            }
        }
    }

    /// Verifies: REQ-NET-872. Technique: boundary. Oracle: specification.
    /// On a machine with places (Q-272), a network that is no way out is asked
    /// by its blocks and range alone, between the places' marked rules and
    /// their tables whole; no R0. Inputs: the first and the forty-fourth.
    /// Decided by: the places' bands, 34,000 to 34,255 and 35,000 on.
    #[test]
    fn a_network_aside_beside_places_is_asked_after_the_marked_and_before_the_places() {
        let range = Some(prefix("198.51.100.0/24"));
        let first = learnt_routing(0, Learning::Aside { range }, true).expect("tabled");
        assert_eq!(
            said(&first),
            [
                "34500: to 10.0.0.0/8 table 2000 suppress_prefixlength 7",
                "34501: to 100.64.0.0/10 table 2000 suppress_prefixlength 9",
                "34502: to 172.16.0.0/12 table 2000 suppress_prefixlength 11",
                "34503: to 192.168.0.0/16 table 2000 suppress_prefixlength 15",
                "34504: to 198.51.100.0/24 table 2000 suppress_prefixlength 23",
            ]
        );
        let last = learnt_routing(43, Learning::Aside { range }, true).expect("tabled");
        let priorities: Vec<u32> = last.private.iter().map(|rule| rule.priority).collect();
        assert_eq!(priorities, [34_715, 34_716, 34_717, 34_718, 34_719]);
        assert!(last.private.iter().all(|rule| rule.table == 2043));
    }

    /// Verifies: REQ-NET-874. Technique: partition. Oracle: specification.
    /// A way out keeps its routes as a way out's -- its place's table, or for a
    /// machine's one way out a table of its own in the atomos Network Manager
    /// asked after every network that is no way out, whatever its name
    /// (decision 0137 section 5, the study's F2) -- and NetworkManager is given
    /// no rule of this function's for it. Inputs: each kind of way out at the
    /// first place. Decided by: the constants' bands.
    #[test]
    fn a_way_out_is_asked_after_every_network_aside() {
        assert_eq!(
            learnt_routing(0, Learning::WayOut { place: Some(1001) }, true),
            Some(LearntRouting {
                table: 1001,
                asked: None,
                private: Vec::new(),
            })
        );
        let one = learnt_routing(0, Learning::WayOut { place: None }, false).expect("tabled");
        assert_eq!((one.table, one.private), (LEARNT_TABLES, Vec::new()));
        let last_aside = learnt_routing(43, Learning::Aside { range: None }, false)
            .and_then(|routing| routing.asked)
            .expect("asked");
        assert!(one.asked.is_some_and(|asked| asked > last_aside));
    }

    /// Verifies: REQ-NET-872. Technique: boundary. Oracle: specification.
    /// The forty-fourth learnt network is routed and the next is refused, its
    /// rules asked after `main` otherwise. Inputs: the bound's two sides, and
    /// the largest index. Decided by: [`LEARNT_AT_MOST`].
    #[test]
    fn the_forty_fourth_learnt_network_is_routed_and_the_next_is_not() {
        let last = usize::try_from(LEARNT_AT_MOST - 1).expect("an index");
        let aside = Learning::Aside {
            range: Some(prefix("192.0.2.0/24")),
        };
        let routed = learnt_routing(last, aside, false).expect("tabled");
        assert_eq!(
            routed.private.last().map(|rule| rule.priority),
            Some(32_763)
        );
        for learning in [aside, Learning::WayOut { place: None }] {
            for places in [false, true] {
                assert_eq!(learnt_routing(last + 1, learning, places), None);
                assert_eq!(learnt_routing(usize::MAX, learning, places), None);
            }
        }
    }

    /// The bands as `(first, last)`, each inclusive, that a rule of the
    /// machine's own is in: the breakers' at 1, the tunnels', the served
    /// networks', `main`, the atomos Network Manager's learnt networks',
    /// the places' three.
    const OTHERS: [(u32, u32); 7] = [
        (1, 1),
        (31_000, 31_999),
        (32_000, 32_499),
        (32_766, 32_766),
        (33_000, 33_255),
        (34_000, 34_255),
        (35_000, 35_255),
    ];

    /// Verifies: REQ-NET-872, REQ-NET-874. Technique: exhaustive. Oracle: invariant.
    /// Every rule of every learnt network is in its own band, none shared with
    /// another network's, and each band clear of every other rule of the
    /// machine's -- tunnels', served networks', `main`, the places' -- and of
    /// k3s's, kube-router's and flannel's, which write none (00-routeleak
    /// measured them); every table clear of the places' and the tunnels'.
    /// Inputs: partition -- every index, both kinds of machine, a range and
    /// none. Decided by: the bands, by hand.
    #[test]
    fn every_rule_and_table_is_in_a_band_of_its_own() {
        let mut seen = std::collections::BTreeSet::new();
        for places in [false, true] {
            seen.clear();
            for index in 0..usize::try_from(LEARNT_AT_MOST).expect("an index") {
                let routing = learnt_routing(
                    index,
                    Learning::Aside {
                        range: Some(prefix("192.0.2.0/24")),
                    },
                    places,
                )
                .expect("tabled");
                assert!((LEARNT_TABLES..3000).contains(&routing.table));
                assert!(!(1000..=1255).contains(&routing.table));
                let band = if places {
                    RULE_ASIDE_OF_PLACES..35_000
                } else {
                    RULE_ASIDE..32_766
                };
                for rule in &routing.private {
                    assert!(band.contains(&rule.priority), "{rule:?}");
                    assert!(seen.insert(rule.priority), "{rule:?} twice");
                    assert!(
                        OTHERS
                            .iter()
                            .all(|&(first, last)| !(first..=last).contains(&rule.priority)),
                        "{rule:?}"
                    );
                    assert!(rule.table == MAIN || rule.table == routing.table);
                }
                let asked = routing.asked.expect("asked");
                assert!((RULE_LEARNT..33_000).contains(&asked));
            }
        }
    }
}
