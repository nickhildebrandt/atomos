// SPDX-License-Identifier: Apache-2.0

//! The rule of the isolation leak (research network-isolation §6.1), and
//! the findings it raises and clears -- pure: what the kernel's neighbour
//! table holds in, what is to be said out.
//!
//! **The rule.** On a network kept apart, this machine's neighbours there
//! -- the entries of its neighbour table on the network's interface -- in a
//! state the kernel confirmed ([`confirmed`]: reachable, stale, delay or
//! probe) each resolve to a hardware address the provider answers with:
//! the one its socket is named by, where the project names it so
//! ([`super::settings::Kept::answers`]), and otherwise the one the kernel
//! holds for one of the provider's own addresses
//! ([`super::settings::Kept::providers`]). A confirmed neighbour under any
//! other hardware address is a leak: the kernel learned that address from a
//! frame of the device's own, which reached this machine without passing
//! the provider -- or from an access point answering for its station with
//! the station's address (Hotspot 2.0's proxy ARP), which on a network kept
//! apart is the provider's to answer, and is said as the leak of isolation
//! it stands for. A neighbour being resolved or one that failed
//! (incomplete, failed) holds no frame of the device's; an entry written by
//! hand or one of a link without neighbours (permanent, noarp) holds none
//! the kernel saw: none of them is evidence.
//!
//! **Where the project names no hardware address of the provider's and
//! its address is not resolved,** nothing is judged ([`Verdict::Unjudged`]):
//! the provider's hardware address is what every other is measured by, and
//! there it is learned from the kernel. A machine reaches its provider
//! first -- its router, its resolver, its DHCP server -- so this is the
//! moment after the interface comes up, or while the provider is away; a
//! finding open then stays open, as nothing proves the leak ended.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;

use atomos_interface_name::InterfaceName;
use atomos_netlink::route::KernelNeighbour;
use atomos_netlink::route::NeighbourState;

use super::settings::Kept;

/// A link-layer address: six bytes on Ethernet and Wi-Fi, as the kernel
/// holds it for a neighbour.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HardwareAddress(pub Vec<u8>);

impl HardwareAddress {
    /// The address `text` writes as six hexadecimal pairs joined by `:`, as
    /// Ethernet's and Wi-Fi's are written (IEEE 802), of either case: none
    /// where it is not one.
    #[must_use]
    pub fn read(text: &str) -> Option<Self> {
        let pairs: Vec<&str> = text.split(':').collect();
        if pairs.len() != 6 || pairs.iter().any(|pair| pair.len() != 2) {
            return None;
        }
        let bytes = atomos_hexadecimal::decode_either_case(pairs.concat()).ok()?;
        Some(Self(bytes))
    }
}

/// As `ip neigh` writes one: lower-case hexadecimal pairs joined by `:`.
impl fmt::Display for HardwareAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let pairs: Vec<String> = self
            .0
            .iter()
            .map(|byte| atomos_hexadecimal::encode([*byte]))
            .collect();
        formatter.write_str(&pairs.join(":"))
    }
}

/// Whether the kernel confirmed a neighbour in `state` by a frame of its
/// own (RFC 4861 §7.3.2's states, which Linux keeps for ARP as well):
/// reachable, or stale, delay or probe -- each of which it reached only
/// from reachable, or from a frame the neighbour sent this machine (a
/// request for this machine's address, an unsolicited answer).
#[must_use]
pub fn confirmed(state: NeighbourState) -> bool {
    matches!(
        state,
        NeighbourState::Reachable
            | NeighbourState::Stale
            | NeighbourState::Delay
            | NeighbourState::Probe
    )
}

/// A leak of one network: the first neighbour that proves it, and what the
/// provider answers with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leak {
    /// The neighbour's address: the lowest of those that prove the leak.
    pub peer: IpAddr,
    /// Its hardware address.
    pub hardware: HardwareAddress,
    /// The hardware addresses the provider answers with there.
    pub provider: BTreeSet<HardwareAddress>,
    /// How many neighbours prove it.
    pub peers: usize,
}

/// What a round finds of one network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Nothing judged: the network's interface is not there, or the
    /// provider's own address is not resolved on it -- evidence neither of
    /// a leak nor of its end.
    Unjudged,
    /// Every confirmed neighbour on the network resolves to a hardware
    /// address the provider answers with.
    Apart,
    /// A neighbour reaches this machine directly.
    Leaks(Leak),
}

impl Verdict {
    /// The leak, where the network leaks.
    #[must_use]
    pub fn leak(&self) -> Option<&Leak> {
        match self {
            Self::Leaks(leak) => Some(leak),
            Self::Unjudged | Self::Apart => None,
        }
    }
}

/// The network `kept`, as `neighbours` -- every entry of the kernel's
/// neighbour table, of any link and family -- show it on its interface, of
/// index `link`: apart where every confirmed neighbour there resolves to a
/// hardware address the provider answers with.
///
/// What the provider answers with is what the project names its socket by
/// ([`Kept::answers`]), where it does: then an entry for the provider's own
/// address under any other hardware address is a leak as well -- a device
/// answering for the provider. Where the project names none, it is what the
/// kernel holds for the provider's own addresses, and the network is
/// unjudged where it holds none confirmed.
#[must_use]
pub fn leak(kept: &Kept, link: u32, neighbours: &[KernelNeighbour]) -> Verdict {
    let seen: Vec<(&IpAddr, HardwareAddress)> = neighbours
        .iter()
        .filter(|neighbour| neighbour.link == link && confirmed(neighbour.state))
        .filter_map(|neighbour| {
            let hardware = neighbour.link_layer.as_ref()?;
            Some((&neighbour.address, HardwareAddress(hardware.clone())))
        })
        .collect();
    let provider: BTreeSet<HardwareAddress> = if kept.answers.is_empty() {
        seen.iter()
            .filter(|(address, _)| kept.providers.contains(address))
            .map(|(_, hardware)| hardware.clone())
            .collect()
    } else {
        kept.answers.iter().cloned().collect()
    };
    if provider.is_empty() {
        return Verdict::Unjudged;
    }
    let mut proving: Vec<(&IpAddr, HardwareAddress)> = seen
        .into_iter()
        .filter(|(_, hardware)| !provider.contains(hardware))
        .collect();
    proving.sort();
    let peers = proving.len();
    let Some((peer, hardware)) = proving.into_iter().next() else {
        return Verdict::Apart;
    };
    Verdict::Leaks(Leak {
        peer: *peer,
        hardware,
        provider,
        peers,
    })
}

/// Every network's verdict: of each of `networks`, as its interface's
/// index is now -- unjudged where the interface is not there, which leaves
/// the kernel no neighbour on it.
#[must_use]
pub fn leaks(
    networks: &[(&Kept, Option<u32>)],
    neighbours: &[KernelNeighbour],
) -> BTreeMap<InterfaceName, Verdict> {
    networks
        .iter()
        .map(|(kept, link)| {
            let verdict = link.map_or(Verdict::Unjudged, |link| leak(kept, link, neighbours));
            (kept.network.clone(), verdict)
        })
        .collect()
}

/// What changed of the findings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// The network leaks, where it did not.
    Raised {
        /// The network.
        network: InterfaceName,
        /// Its leak.
        leak: Leak,
    },
    /// The network leaks no more.
    Cleared {
        /// The network.
        network: InterfaceName,
    },
}

/// The findings open: one for each network that leaks, from the round it
/// was raised in until a round finds the network apart.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Findings {
    open: BTreeSet<InterfaceName>,
}

impl Findings {
    /// The networks whose finding is open.
    pub fn open(&self) -> impl Iterator<Item = &str> {
        self.open.iter().map(InterfaceName::as_str)
    }

    /// The findings moved to `now`, a round's [`leaks`]: what is to be said
    /// -- each network that leaks now and did not, raised; each that did and
    /// is apart now, cleared; in the order of their names. A network that
    /// leaks on is said nothing of, whichever neighbour proves it now: one
    /// finding for one cause (Q-338); nor is one unjudged, whose finding
    /// stays as it was.
    pub fn moved(&mut self, now: BTreeMap<InterfaceName, Verdict>) -> Vec<Change> {
        let mut changes = Vec::new();
        for (network, verdict) in now {
            match verdict {
                Verdict::Unjudged => {}
                Verdict::Apart => {
                    if self.open.remove(&network) {
                        changes.push(Change::Cleared { network });
                    }
                }
                Verdict::Leaks(leak) => {
                    if self.open.insert(network.clone()) {
                        changes.push(Change::Raised { network, leak });
                    }
                }
            }
        }
        changes
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use atomos_interface_name::InterfaceName;
    use atomos_netlink::route::KernelNeighbour;
    use atomos_netlink::route::NeighbourState;
    use proptest::prelude::{Just, Strategy, prop, prop_oneof, proptest};

    use super::{Change, Findings, HardwareAddress, Leak, Verdict, confirmed, leak, leaks};
    use crate::isolation::settings::Kept;

    /// The interface the network is on.
    const LINK: u32 = 3;

    /// The network's name, its interface's.
    const LAN: InterfaceName = InterfaceName::new("lan");

    /// The provider's address on it.
    const PROVIDER: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 10, 1));

    /// The provider's hardware address.
    const PROVIDER_HARDWARE: [u8; 6] = [0x52, 0x54, 0, 0, 0x10, 1];

    /// A peer's.
    const PEER_HARDWARE: [u8; 6] = [0x52, 0x54, 0, 0, 0x10, 0x17];

    fn lan() -> Kept {
        Kept {
            network: LAN,
            answers: Vec::new(),
            providers: vec![PROVIDER],
        }
    }

    fn neighbour(
        address: IpAddr,
        hardware: Option<[u8; 6]>,
        state: NeighbourState,
    ) -> KernelNeighbour {
        KernelNeighbour {
            link: LINK,
            address,
            link_layer: hardware.map(|bytes| bytes.to_vec()),
            state,
        }
    }

    fn peer(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 168, 10, last))
    }

    /// The provider resolved, as every round after the first finds it.
    fn the_provider() -> KernelNeighbour {
        neighbour(PROVIDER, Some(PROVIDER_HARDWARE), NeighbourState::Reachable)
    }

    /// Every state the kernel says a neighbour is in.
    const STATES: [NeighbourState; 9] = [
        NeighbourState::Incomplete,
        NeighbourState::Reachable,
        NeighbourState::Stale,
        NeighbourState::Delay,
        NeighbourState::Probe,
        NeighbourState::Failed,
        NeighbourState::NoArp,
        NeighbourState::Permanent,
        NeighbourState::None,
    ];

    /// The hardware a neighbour resolves to: the provider's, a peer's, or
    /// none.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Class {
        Provider,
        Peer,
        Unresolved,
    }

    impl Class {
        fn hardware(self) -> Option<[u8; 6]> {
            match self {
                Self::Provider => Some(PROVIDER_HARDWARE),
                Self::Peer => Some(PEER_HARDWARE),
                Self::Unresolved => None,
            }
        }
    }

    /// Verifies: §6.1's evidence rule, every state against every class of
    /// hardware address, on a network kept apart -- a network that is not
    /// (`isolation: none`) the build names to the observer not at all, which
    /// `crates/atomos-config/tests/project/apart.rs` holds. Technique:
    /// partition, combinatorial over states x classes. Oracle: §6.1 -- a
    /// leak exactly where the kernel confirmed a neighbour under a hardware
    /// address that is not the provider's.
    #[test]
    fn a_leak_is_a_confirmed_neighbour_under_a_hardware_address_that_is_not_the_provider_s() {
        let kept = lan();
        for state in STATES {
            for class in [Class::Provider, Class::Peer, Class::Unresolved] {
                let table = [the_provider(), neighbour(peer(23), class.hardware(), state)];
                let expected = if confirmed(state) && class == Class::Peer {
                    Verdict::Leaks(Leak {
                        peer: peer(23),
                        hardware: HardwareAddress(PEER_HARDWARE.to_vec()),
                        provider: BTreeSet::from([HardwareAddress(PROVIDER_HARDWARE.to_vec())]),
                        peers: 1,
                    })
                } else {
                    Verdict::Apart
                };
                assert_eq!(leak(&kept, LINK, &table), expected, "{state:?} {class:?}");
            }
        }
    }

    /// Verifies: the states the rule takes as confirmed are RFC 4861's that
    /// follow a frame of the neighbour's. Technique: partition over every
    /// state. Oracle: RFC 4861 §7.3.2 and the brief's list (reachable,
    /// stale, delay, probe; never incomplete or failed).
    #[test]
    fn only_reachable_stale_delay_and_probe_are_confirmed() {
        let held: Vec<NeighbourState> = STATES
            .into_iter()
            .filter(|state| confirmed(*state))
            .collect();
        assert_eq!(
            held,
            [
                NeighbourState::Reachable,
                NeighbourState::Stale,
                NeighbourState::Delay,
                NeighbourState::Probe
            ]
        );
        assert!(!confirmed(NeighbourState::Other(0x22)));
    }

    /// Verifies: the provider's hardware address is what the kernel holds
    /// for the provider's own address, and nothing is judged without it.
    /// Technique: state transition (the provider unresolved, then
    /// resolved). Oracle: the module's rule.
    #[test]
    fn nothing_is_judged_until_the_provider_s_own_address_is_resolved() {
        let kept = lan();
        let peer_seen = neighbour(peer(23), Some(PEER_HARDWARE), NeighbourState::Stale);
        for unresolved in [
            neighbour(PROVIDER, None, NeighbourState::Incomplete),
            neighbour(PROVIDER, Some(PROVIDER_HARDWARE), NeighbourState::Failed),
        ] {
            assert_eq!(
                leak(&kept, LINK, &[unresolved, peer_seen.clone()]),
                Verdict::Unjudged
            );
        }
        assert_eq!(
            leak(&kept, LINK, std::slice::from_ref(&peer_seen)),
            Verdict::Unjudged
        );
        assert!(matches!(
            leak(&kept, LINK, &[the_provider(), peer_seen]),
            Verdict::Leaks(_)
        ));
    }

    /// Verifies: a neighbour the provider answers for -- proxy ARP, as on a
    /// wireless network -- resolves to the provider's hardware address and
    /// is no leak; a neighbour of another link, or of another interface's
    /// index, is no neighbour of the network's. Technique: partition over
    /// links and over the provider's addresses of either family. Oracle:
    /// §6.1 ("every IPv4 neighbour ... resolves to the provider's MAC").
    #[test]
    fn a_neighbour_answered_for_by_the_provider_or_on_another_link_is_no_leak() {
        let kept = Kept {
            network: LAN,
            answers: Vec::new(),
            providers: vec![
                PROVIDER,
                IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
            ],
        };
        let proxied = neighbour(peer(23), Some(PROVIDER_HARDWARE), NeighbourState::Reachable);
        assert_eq!(
            leak(&kept, LINK, &[the_provider(), proxied]),
            Verdict::Apart
        );
        let mut elsewhere = neighbour(peer(24), Some(PEER_HARDWARE), NeighbourState::Reachable);
        elsewhere.link = LINK + 1;
        assert_eq!(
            leak(&kept, LINK, &[the_provider(), elsewhere.clone()]),
            Verdict::Apart
        );
        // The provider seen by its IPv6 address alone is the provider too.
        let mut by_six = the_provider();
        by_six.address = kept.providers[1];
        let seen = neighbour(peer(25), Some(PEER_HARDWARE), NeighbourState::Delay);
        assert_eq!(
            leak(&kept, LINK, &[by_six, seen])
                .leak()
                .map(|leak| leak.peer),
            Some(peer(25))
        );
        // And no interface, no neighbour: nothing of the network is judged.
        assert_eq!(
            leaks(&[(&kept, None)], &[the_provider(), elsewhere]),
            BTreeMap::from([(LAN, Verdict::Unjudged)])
        );
    }

    /// Verifies: where the project names the hardware address the provider
    /// answers with, every neighbour is judged by it alone -- the network is
    /// judged before the provider's address is resolved, and an entry for
    /// the provider's own address under any other hardware address, a
    /// device answering for the provider, is a leak itself. Technique:
    /// partition over the provider's entry (none, its own, another's).
    /// Oracle: the brief's provider set -- what the build knows it answers
    /// with -- and §6.1.
    #[test]
    fn a_provider_s_named_hardware_address_is_the_one_measure() {
        let kept = Kept {
            answers: vec![HardwareAddress(PROVIDER_HARDWARE.to_vec())],
            ..lan()
        };
        assert_eq!(leak(&kept, LINK, &[]), Verdict::Apart);
        assert_eq!(leak(&kept, LINK, &[the_provider()]), Verdict::Apart);
        let spoofed = neighbour(PROVIDER, Some(PEER_HARDWARE), NeighbourState::Reachable);
        let found = leak(&kept, LINK, std::slice::from_ref(&spoofed));
        assert_eq!(
            found
                .leak()
                .map(|leak| (leak.peer, leak.hardware.clone(), leak.provider.clone())),
            Some((
                PROVIDER,
                HardwareAddress(PEER_HARDWARE.to_vec()),
                BTreeSet::from([HardwareAddress(PROVIDER_HARDWARE.to_vec())])
            ))
        );
        // Learned from the kernel instead, the same entry is the measure,
        // and hides itself: what the named address ends.
        assert_eq!(leak(&lan(), LINK, &[spoofed]), Verdict::Apart);
    }

    /// Verifies: a hardware address is read as six hexadecimal pairs joined
    /// by colons, of either case, and nothing else is one. Technique:
    /// boundary (five and seven pairs, one and three digits) and partition
    /// over what is no pair. Oracle: IEEE 802's written form, and `Display`
    /// writing back what was read.
    #[test]
    fn a_hardware_address_is_six_hexadecimal_pairs() {
        let read = HardwareAddress::read("52:54:00:AB:10:01").expect("an address");
        assert_eq!(read, HardwareAddress(vec![0x52, 0x54, 0, 0xab, 0x10, 1]));
        assert_eq!(read.to_string(), "52:54:00:ab:10:01");
        for refused in [
            "",
            "52:54:00:00:10",
            "52:54:00:00:10:01:02",
            "52:54:00:00:10:1",
            "52:54:00:00:10:001",
            "52:54:00:00:10:0g",
            "52-54-00-00-10-01",
        ] {
            assert_eq!(HardwareAddress::read(refused), None, "{refused:?}");
        }
    }

    /// Verifies: one finding per network, naming the lowest address that
    /// proves it and counting them all (Q-338). Technique: boundary (one
    /// proving neighbour, then three). Oracle: the proportionate-findings
    /// rule.
    #[test]
    fn several_neighbours_that_prove_a_leak_are_one_finding_naming_the_lowest() {
        let kept = lan();
        let table = [
            neighbour(peer(40), Some([2, 0, 0, 0, 0, 40]), NeighbourState::Stale),
            the_provider(),
            neighbour(peer(30), Some([2, 0, 0, 0, 0, 30]), NeighbourState::Probe),
            neighbour(
                peer(50),
                Some([2, 0, 0, 0, 0, 50]),
                NeighbourState::Reachable,
            ),
        ];
        let found = leaks(&[(&kept, Some(LINK))], &table);
        assert_eq!(found.len(), 1);
        let leak = found[&LAN].leak().expect("a leak");
        assert_eq!(
            (leak.peer, leak.hardware.to_string(), leak.peers),
            (peer(30), "02:00:00:00:00:1e".to_owned(), 3)
        );
    }

    /// Verifies: a finding is said once when raised and once when cleared,
    /// and a network that leaks on through another neighbour is said
    /// nothing of. Technique: state transition over rounds. Oracle: §6.1
    /// ("raise and clear") and Q-338.
    #[test]
    fn a_finding_is_raised_once_kept_while_it_leaks_and_cleared_once() {
        let kept = lan();
        let mut findings = Findings::default();
        let first = [
            the_provider(),
            neighbour(peer(23), Some(PEER_HARDWARE), NeighbourState::Stale),
        ];
        let changes = findings.moved(leaks(&[(&kept, Some(LINK))], &first));
        assert!(
            matches!(changes.as_slice(), [Change::Raised { network, leak }]
            if *network == LAN && leak.peer == peer(23))
        );
        let other = [
            the_provider(),
            neighbour(
                peer(24),
                Some([2, 0, 0, 0, 0, 24]),
                NeighbourState::Reachable,
            ),
        ];
        assert_eq!(findings.moved(leaks(&[(&kept, Some(LINK))], &other)), []);
        assert_eq!(findings.open().collect::<Vec<_>>(), ["lan"]);
        assert_eq!(
            findings.moved(leaks(&[(&kept, Some(LINK))], &[the_provider()])),
            [Change::Cleared { network: LAN }]
        );
        assert_eq!(findings.moved(BTreeMap::new()), []);
        assert_eq!(findings.open().count(), 0);
    }

    /// Verifies: a round that judges nothing -- the provider away, its
    /// entry failed, or the interface gone -- leaves an open finding open
    /// and raises none, and the next round judged moves it. Technique:
    /// state transition (raised, unjudged, unjudged, apart). Oracle: the
    /// module's rule -- nothing proves the leak ended while the provider's
    /// hardware address is unknown.
    #[test]
    fn a_round_that_judges_nothing_leaves_the_findings_as_they_were() {
        let kept = lan();
        let mut findings = Findings::default();
        let peer_seen = neighbour(peer(23), Some(PEER_HARDWARE), NeighbourState::Stale);
        let raised = findings.moved(leaks(
            &[(&kept, Some(LINK))],
            &[the_provider(), peer_seen.clone()],
        ));
        assert_eq!(raised.len(), 1);
        let provider_away = [
            neighbour(PROVIDER, Some(PROVIDER_HARDWARE), NeighbourState::Failed),
            peer_seen,
        ];
        assert_eq!(
            findings.moved(leaks(&[(&kept, Some(LINK))], &provider_away)),
            []
        );
        assert_eq!(findings.moved(leaks(&[(&kept, None)], &[])), []);
        assert_eq!(findings.open().collect::<Vec<_>>(), ["lan"]);
        assert_eq!(
            findings.moved(leaks(&[(&kept, Some(LINK))], &[the_provider()])),
            [Change::Cleared { network: LAN }]
        );
        // And unjudged from the start, nothing is raised.
        let mut fresh = Findings::default();
        assert_eq!(fresh.moved(leaks(&[(&kept, None)], &[])), []);
        assert_eq!(fresh, Findings::default());
    }

    /// A neighbour of the network's interface, or of another's, in any
    /// state, under the provider's hardware address, a peer's or none, at
    /// an address of the network's.
    fn any_neighbour() -> impl Strategy<Value = KernelNeighbour> {
        (
            prop_oneof![Just(LINK), Just(LINK + 1)],
            prop::sample::select(STATES.to_vec()),
            prop_oneof![
                Just(Class::Provider),
                Just(Class::Peer),
                Just(Class::Unresolved)
            ],
            1u8..=254,
        )
            .prop_map(|(link, state, class, last)| KernelNeighbour {
                link,
                address: peer(last),
                link_layer: class.hardware().map(|bytes| bytes.to_vec()),
                state,
            })
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: a table whose confirmed entries all resolve into the
        /// provider's set raises nothing. Technique: property over
        /// generated tables. Oracle: §6.1.
        #[test]
        fn a_table_resolving_into_the_provider_s_set_raises_nothing(
            table in prop::collection::vec(any_neighbour(), 0..24),
        ) {
            let into: Vec<KernelNeighbour> = table
                .into_iter()
                .filter(|neighbour| {
                    !confirmed(neighbour.state)
                        || neighbour.link_layer.as_deref() != Some(&PEER_HARDWARE[..])
                })
                .chain([the_provider()])
                .collect();
            assert_eq!(
                leaks(&[(&lan(), Some(LINK))], &into),
                BTreeMap::from([(LAN, Verdict::Apart)])
            );
        }

        /// Verifies: any table raises at most one finding per network, and
        /// the one it raises is proved by a confirmed neighbour of that
        /// network's link outside the provider's set. Technique: property.
        /// Oracle: Q-338 and §6.1.
        #[test]
        fn any_table_raises_at_most_one_finding_per_network_each_proved(
            table in prop::collection::vec(any_neighbour(), 0..24),
        ) {
            let office = Kept {
                network: InterfaceName::new("office"),
                answers: Vec::new(),
                providers: vec![peer(1)],
            };
            let networks = [(&lan(), Some(LINK)), (&office, Some(LINK + 1))];
            let networks: Vec<(&Kept, Option<u32>)> =
                networks.iter().map(|(kept, link)| (*kept, *link)).collect();
            let found = leaks(&networks, &table);
            assert_eq!(found.len(), networks.len());
            for (network, leak) in found
                .iter()
                .filter_map(|(network, verdict)| Some((network, verdict.leak()?)))
            {
                let link = if *network == LAN { LINK } else { LINK + 1 };
                assert!(table.iter().any(|neighbour| {
                    neighbour.link == link
                        && neighbour.address == leak.peer
                        && confirmed(neighbour.state)
                        && neighbour.link_layer.as_deref() == Some(&leak.hardware.0[..])
                }));
                assert!(!leak.provider.contains(&leak.hardware));
            }
        }

        /// Verifies: raised, then cleared, the findings return to none, and
        /// every round's changes leave open exactly the networks that leak.
        /// Technique: state transition over generated rounds. Oracle: the
        /// findings' definition.
        #[test]
        fn rounds_leave_open_exactly_what_leaks_and_end_where_they_began(
            rounds in prop::collection::vec(prop::collection::vec(any_neighbour(), 0..12), 1..8),
        ) {
            let kept = lan();
            let mut findings = Findings::default();
            let mut open: BTreeSet<InterfaceName> = BTreeSet::new();
            for round in rounds {
                let mut table = round;
                table.push(the_provider());
                let now = leaks(&[(&kept, Some(LINK))], &table);
                for change in findings.moved(now.clone()) {
                    match change {
                        Change::Raised { network, .. } => assert!(open.insert(network)),
                        Change::Cleared { network } => assert!(open.remove(&network)),
                    }
                }
                let leaking: BTreeSet<InterfaceName> = now
                    .iter()
                    .filter(|(_, verdict)| verdict.leak().is_some())
                    .map(|(network, _)| network.clone())
                    .collect();
                assert_eq!(open, leaking);
            }
            let cleared = findings.moved(BTreeMap::from([(LAN, Verdict::Apart)]));
            assert_eq!(cleared.len(), open.len());
            assert_eq!(findings, Findings::default());
        }
    }
}
