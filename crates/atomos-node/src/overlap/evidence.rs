// SPDX-License-Identifier: Apache-2.0

//! The rule, pure: a way out's network, as the kernel holds the address a
//! lease handed it, overlaps a prefix a tunnel carries where one of the two
//! covers the other ([`overlaps`]); and the findings it raises and clears,
//! one for each such pair ([`Findings`]).

use std::collections::BTreeSet;

use atomos_interface_name::InterfaceName;
use atomos_ip_address::Prefix;
use atomos_netlink::route::KernelAddress;

use super::settings::Carried;

/// A way out's network that overlaps a prefix a tunnel carries.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Overlap {
    /// The way out, by its interface's name.
    pub way: InterfaceName,
    /// Its network, as the address the kernel holds on it says it.
    pub network: Prefix,
    /// The tunnel, by its interface's name.
    pub tunnel: InterfaceName,
    /// The prefix it carries.
    pub carried: Prefix,
}

/// Every overlap of the ways out `ways` -- each with the index its
/// interface has now, none where it is not there -- by the `addresses` the
/// kernel holds, with what the tunnels carry, `carried`. An address that
/// failed duplicate address detection is none the way out uses, and is
/// passed over; so is an address of another family than a prefix's, which
/// overlaps nothing of it.
#[must_use]
pub fn overlaps(
    ways: &[(&InterfaceName, Option<u32>)],
    addresses: &[KernelAddress],
    carried: &[Carried<'_>],
) -> BTreeSet<Overlap> {
    let mut found = BTreeSet::new();
    for (way, index) in ways {
        let Some(index) = index else {
            continue;
        };
        for address in addresses
            .iter()
            .filter(|address| address.link == *index && !address.failed)
        {
            let network = address.local.network();
            for carried in carried {
                if network.family() == carried.prefix.family() && network.overlaps(carried.prefix) {
                    found.insert(Overlap {
                        way: (*way).clone(),
                        network,
                        tunnel: carried.tunnel.clone(),
                        carried: carried.prefix,
                    });
                }
            }
        }
    }
    found
}

/// A finding raised or cleared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// The pair overlaps, where it did not.
    Raised(Overlap),
    /// The pair overlaps no more.
    Cleared(Overlap),
}

/// The findings open: one for each overlap, from the round it was raised
/// in until a round finds it gone.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Findings {
    open: BTreeSet<Overlap>,
}

impl Findings {
    /// The overlaps whose finding is open.
    pub fn open(&self) -> impl Iterator<Item = &Overlap> {
        self.open.iter()
    }

    /// The findings moved to `now`, a round's [`overlaps`]: what is to be
    /// said -- each overlap gone, cleared, then each new one, raised, each
    /// in order. An overlap that lasts is said nothing of, however often
    /// the lease is renewed: one finding for one cause (Q-338).
    pub fn moved(&mut self, now: BTreeSet<Overlap>) -> Vec<Change> {
        let cleared = self.open.difference(&now).cloned().map(Change::Cleared);
        let raised = now.difference(&self.open).cloned().map(Change::Raised);
        let changes = cleared.chain(raised).collect();
        self.open = now;
        changes
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::net::{IpAddr, Ipv4Addr};

    use atomos_interface_name::InterfaceName;
    use atomos_ip_address::Prefix;
    use atomos_netlink::route::KernelAddress;
    use proptest::prelude::{any, prop, proptest};

    use super::{Change, Findings, Overlap, overlaps};
    use crate::overlap::settings::Carried;

    /// The way out's interface.
    const UPLINK: u32 = 2;

    /// The way out's name.
    static WAY: InterfaceName = InterfaceName::new("uplink");

    /// Another way out's, not there.
    static LTE: InterfaceName = InterfaceName::new("lte");

    /// The tunnel that carries the other site's network.
    static BER_HAM: InterfaceName = InterfaceName::new("ber-ham");

    /// Another tunnel.
    static VPN: InterfaceName = InterfaceName::new("vpn");

    fn prefix(text: &str) -> Prefix {
        text.parse().expect("a prefix")
    }

    fn address(link: u32, text: &str) -> KernelAddress {
        KernelAddress {
            link,
            local: prefix(text),
            protocol: 0,
            failed: false,
        }
    }

    fn carried() -> [Carried<'static>; 2] {
        [
            Carried {
                tunnel: &BER_HAM,
                prefix: prefix("192.168.39.0/24"),
            },
            Carried {
                tunnel: &VPN,
                prefix: prefix("10.8.0.0/24"),
            },
        ]
    }

    fn overlap(network: &str, tunnel: &InterfaceName, carried: &str) -> Overlap {
        Overlap {
            way: WAY.clone(),
            network: prefix(network),
            tunnel: tunnel.clone(),
            carried: prefix(carried),
        }
    }

    /// Verifies: REQ-NET-848 -- a way out's network overlaps a carried prefix where either
    /// covers the other -- the same network, a narrower or a wider one --
    /// and not where they are apart or only touch; an address on another
    /// interface, one that failed detection, a way out not there and an
    /// address of the other family say nothing. Technique: partition over
    /// how two networks lie and where the address is. Oracle: RFC 4632's
    /// prefixes (two networks share an address only where one covers the
    /// other).
    #[test]
    fn a_way_out_s_network_overlaps_where_either_covers_the_other() {
        let ways = [(&WAY, Some(UPLINK)), (&LTE, None)];
        for (on, held, found) in [
            // The same network as the other site's.
            (
                UPLINK,
                "192.168.39.10/24",
                vec![overlap("192.168.39.0/24", &BER_HAM, "192.168.39.0/24")],
            ),
            // A narrower network inside it.
            (
                UPLINK,
                "192.168.39.130/25",
                vec![overlap("192.168.39.128/25", &BER_HAM, "192.168.39.0/24")],
            ),
            // A wider one around both tunnels' prefixes.
            (
                UPLINK,
                "0.0.0.1/0",
                vec![
                    overlap("0.0.0.0/0", &BER_HAM, "192.168.39.0/24"),
                    overlap("0.0.0.0/0", &VPN, "10.8.0.0/24"),
                ],
            ),
            // Its neighbour, which only touches it.
            (UPLINK, "192.168.38.10/24", vec![]),
            (UPLINK, "192.168.40.10/24", vec![]),
            // Apart.
            (UPLINK, "198.18.0.10/24", vec![]),
            // Another interface's address.
            (3, "192.168.39.10/24", vec![]),
            // The other family.
            (UPLINK, "fd00::1/8", vec![]),
        ] {
            let found: BTreeSet<Overlap> = found.into_iter().collect();
            assert_eq!(
                overlaps(&ways, &[address(on, held)], &carried()),
                found,
                "{held} on {on}"
            );
        }
        let mut failed = address(UPLINK, "192.168.39.10/24");
        failed.failed = true;
        assert!(overlaps(&ways, &[failed], &carried()).is_empty());
        let gone = [(&WAY, None)];
        assert!(overlaps(&gone, &[address(UPLINK, "192.168.39.10/24")], &carried()).is_empty());
    }

    /// Verifies: each overlap is raised once, said nothing of while it
    /// lasts -- a lease renewed --, cleared once when it is gone, and an
    /// address moved within the prefix clears one and raises the other.
    /// Technique: state transition over five rounds. Oracle: Q-338 (one
    /// finding for one cause) and the coordinator's ruling of finding 7
    /// (once per change).
    #[test]
    fn an_overlap_is_raised_once_and_cleared_once() {
        let whole = overlap("192.168.39.0/24", &BER_HAM, "192.168.39.0/24");
        let half = overlap("192.168.39.128/25", &BER_HAM, "192.168.39.0/24");
        let mut findings = Findings::default();
        assert_eq!(
            findings.moved([whole.clone()].into()),
            [Change::Raised(whole.clone())]
        );
        assert_eq!(findings.moved([whole.clone()].into()), []);
        assert_eq!(
            findings.moved([half.clone()].into()),
            [Change::Cleared(whole), Change::Raised(half.clone())]
        );
        assert_eq!(findings.open().collect::<Vec<_>>(), [&half]);
        assert_eq!(findings.moved(BTreeSet::new()), [Change::Cleared(half)]);
        assert_eq!(findings.moved(BTreeSet::new()), []);
        assert_eq!(findings.open().count(), 0);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-NET-848 -- for any address on the way out and any carried
        /// prefix, an overlap is found exactly where some address of the
        /// way out's network is one of the prefix's. Technique: property.
        /// Oracle: the networks' ends compared as numbers.
        #[test]
        fn an_overlap_is_found_exactly_where_the_networks_share_an_address(
            held in any::<u32>(),
            held_length in 0_u8..=32,
            carried_at in any::<u32>(),
            carried_length in 0_u8..=32,
        ) {
            let held = Prefix::new(IpAddr::V4(Ipv4Addr::from(held)), held_length)
                .expect("a length of IPv4");
            let prefix = Prefix::new(IpAddr::V4(Ipv4Addr::from(carried_at)), carried_length)
                .expect("a length of IPv4")
                .network();
            let number = atomos_ip_address::number;
            let network = held.network();
            let shared = number(network.address()) <= number(prefix.last())
                && number(prefix.address()) <= number(network.last());
            let found = overlaps(
                &[(&WAY, Some(UPLINK))],
                &[KernelAddress { link: UPLINK, local: held, protocol: 0, failed: false }],
                &[Carried { tunnel: &BER_HAM, prefix }],
            );
            assert_eq!(!found.is_empty(), shared, "{held} and {prefix}");
        }

        /// Verifies: whatever the rounds find, the findings open after
        /// each are the round's overlaps, and every change said is one of
        /// them coming or going. Technique: property over sequences of
        /// rounds. Oracle: the set difference.
        #[test]
        fn the_findings_follow_the_rounds(
            rounds in prop::collection::vec(prop::collection::btree_set(0_u8..4, 0..4), 1..8),
        ) {
            let pair = |at: u8| overlap(
                &format!("192.168.39.{at}/32"),
                &BER_HAM,
                "192.168.39.0/24",
            );
            let mut findings = Findings::default();
            let mut before: BTreeSet<Overlap> = BTreeSet::new();
            for round in rounds {
                let now: BTreeSet<Overlap> = round.into_iter().map(pair).collect();
                for change in findings.moved(now.clone()) {
                    match change {
                        Change::Raised(raised) => {
                            assert!(now.contains(&raised) && !before.contains(&raised));
                        }
                        Change::Cleared(cleared) => {
                            assert!(before.contains(&cleared) && !now.contains(&cleared));
                        }
                    }
                }
                assert_eq!(findings.open().cloned().collect::<BTreeSet<_>>(), now);
                before = now;
            }
        }
    }
}
