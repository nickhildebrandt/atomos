// SPDX-License-Identifier: Apache-2.0

//! The servers of each served network's link that are not this machine,
//! as findings (roadmap M5.285, finding attack-r11-2): `rogue-ipv6-router`
//! and `rogue-dhcp-server` of a network, each raised by its first server
//! and said again for every new one, and cleared once the last one's
//! lifetime has run out -- the lifetime its own messages gave the clients
//! ([`crate::decode::link::Lifetime`]), never a clock of the engine's.
//!
//! **Nothing is blocked.** The router cannot hold a foreign switch's ports
//! and does not pretend to: the findings say what the router saw and what
//! to switch on at the switch (D-20261223-0423-2: detect and warn, never
//! repair), and nothing is answered, dropped or deconfigured.
//!
//! **Only where this machine serves, and never its partner.** A network
//! this machine joins, as an uplink, has its provider's DHCP server and
//! router, which are no rogues: nothing is judged there. On a network it
//! serves, a frame from the card of a partner -- the other member of its
//! router pair, whose DHCP server is the project's own (decision 0128) --
//! is never another's server, and the IPv4 addresses the partner's frames
//! come from are known as its own: a client's choice of one is no rogue,
//! and a server a client's choice alone found there is let go once they
//! are known.
//!
//! **Bounded.** A finding keeps at most [`MOST_SERVERS`] servers. Where it
//! is full, a server heard from its own card takes the place of one that a
//! client's choice alone found -- a client, which any device can be,
//! names a server by an address it writes itself, so sixteen forged
//! choices never hide a server that answers. Past that, the first frame of
//! one more is said, as the finding crowded, once for each time it fills,
//! and every frame of more counted -- so that a device that forges a new
//! address with every frame says seventeen lines and a count, never a line
//! a frame, and the crowding is said whenever it starts again; the clear
//! says how many frames went uncounted, whose servers may serve still.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use atomos_packet::ethernet;

use crate::decode::Packet;
use crate::decode::link::{self, Direction, Evidence, Lifetime, LinkServer, Role};
use crate::network::{NetworkId, Networks};
use crate::{Moment, SECOND};

/// The most servers one finding keeps.
pub const MOST_SERVERS: usize = 16;

/// The most addresses of its partners a network knows from their frames.
pub const MOST_PARTNER_ADDRESSES: usize = 16;

/// A server a finding keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Kept {
    /// The address the clients know it by.
    pub address: IpAddr,
    /// How it was first seen.
    pub evidence: Evidence,
    /// When what it told the clients runs out.
    pub until: Until,
}

/// When what a server told the clients runs out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Until {
    /// At this moment.
    At(Moment),
    /// Never: it gave a lifetime of all ones.
    Ever,
    /// Not said by any message of it that reached this machine: kept until
    /// one says, or for as long as the engine runs.
    Unsaid,
}

impl Until {
    /// The end `lifetime`, given at `now`, says.
    #[must_use]
    pub fn of(lifetime: Lifetime, now: Moment) -> Self {
        match lifetime {
            Lifetime::Seconds(seconds) => {
                Self::At(now.after(u64::from(seconds).saturating_mul(SECOND)))
            }
            Lifetime::Infinite => Self::Ever,
            Lifetime::Unsaid => Self::Unsaid,
        }
    }

    /// The later of this end and `other`: for ever over any moment, the
    /// later moment of two, a moment over one unsaid.
    #[must_use]
    pub fn later(self, other: Self) -> Self {
        match (self, other) {
            (Self::Ever, _) | (_, Self::Ever) => Self::Ever,
            (Self::At(one), Self::At(two)) => Self::At(one.max(two)),
            (Self::At(at), Self::Unsaid) | (Self::Unsaid, Self::At(at)) => Self::At(at),
            (Self::Unsaid, Self::Unsaid) => Self::Unsaid,
        }
    }

    /// Whether it has run out at `now`.
    #[must_use]
    pub fn ran_out(self, now: Moment) -> bool {
        matches!(self, Self::At(at) if at <= now)
    }
}

/// A change of a network's finding, to be said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    /// A server not kept before, or one first seen by a client's choice
    /// whose own card is now heard: the finding raised where it is the
    /// first.
    Raised {
        /// The network.
        network: NetworkId,
        /// The finding's role.
        role: Role,
        /// The server.
        server: Kept,
        /// Whether it raised the finding: no other was kept.
        first: bool,
    },
    /// The first frame of a server past the [`MOST_SERVERS`] the finding
    /// keeps, once for each time it fills: it and every later one are
    /// counted, not said, until a kept one's lifetime runs out.
    Crowded {
        /// The network.
        network: NetworkId,
        /// The finding's role.
        role: Role,
    },
    /// The last kept server's lifetime ran out, or the last one a client's
    /// choice alone had found is known as a partner's: the finding cleared.
    Cleared {
        /// The network.
        network: NetworkId,
        /// The finding's role.
        role: Role,
        /// The frames of servers it had no room to keep while it was
        /// raised.
        unkept: u64,
        /// The partner's address a client's choice alone had found, where
        /// it ended so rather than by its servers' lifetimes.
        partner: Option<IpAddr>,
    },
}

/// One network's finding of one role, while it is raised.
#[derive(Debug, Clone, Default)]
struct Finding {
    kept: Vec<Kept>,
    unkept: u64,
    crowded: bool,
}

/// What a served network's frames are judged by.
#[derive(Debug, Clone)]
struct Served {
    /// The cards of this machine's partners.
    partners: Vec<ethernet::Address>,
    /// This machine's own IPv4 addresses on it, then its partners' as
    /// their frames came from them.
    known: Vec<Ipv4Addr>,
    /// How many of `known` are this machine's own.
    own: usize,
}

/// The findings of every network.
#[derive(Debug, Clone)]
pub struct Servers {
    served: Vec<Option<Served>>,
    findings: BTreeMap<(NetworkId, Role), Finding>,
}

impl Servers {
    /// No finding yet, on `networks`: each one this machine serves with
    /// its own addresses and its partners' cards, each it joins judged
    /// never.
    #[must_use]
    pub fn new(networks: &Networks) -> Self {
        let served = (0..networks.len())
            .map(|index| {
                u16::try_from(index)
                    .ok()
                    .and_then(|index| networks.get(NetworkId(index)))
                    .filter(|network| network.serves())
                    .map(|network| Served {
                        partners: network.partners().to_vec(),
                        known: network.own().to_vec(),
                        own: network.own().len(),
                    })
            })
            .collect();
        Self {
            served,
            findings: BTreeMap::new(),
        }
    }

    /// The frame `packet`, read on `network` and come by `direction` at
    /// `now`, taken in: the change it makes, where it says a server not
    /// kept before, or a partner's address that lets one go. A frame of a
    /// network this machine does not serve, or that the engine was never
    /// told of, is judged never.
    pub fn observe(
        &mut self,
        network: NetworkId,
        packet: &Packet<'_>,
        direction: Direction,
        now: Moment,
    ) -> Option<Change> {
        let served = self.served.get_mut(usize::from(network.0))?.as_mut()?;
        if served.partners.contains(&packet.source) {
            let Some(IpAddr::V4(address)) = packet.ip.map(|ip| ip.source) else {
                return None;
            };
            let learned = served.known.len().saturating_sub(served.own);
            if address.is_unspecified()
                || served.known.contains(&address)
                || learned == MOST_PARTNER_ADDRESSES
            {
                return None;
            }
            served.known.push(address);
            return self.forget(network, IpAddr::V4(address));
        }
        let found = link::server(packet, direction, &served.known)?;
        self.saw(network, &found, now)
    }

    /// The server at `address`, which a client's choice alone had found
    /// on `network`, let go as a partner's: the finding cleared where it
    /// keeps no other.
    fn forget(&mut self, network: NetworkId, address: IpAddr) -> Option<Change> {
        let key = (network, Role::DhcpServer);
        let finding = self.findings.get_mut(&key)?;
        finding
            .kept
            .retain(|kept| kept.address != address || !matches!(kept.evidence, Evidence::Named(_)));
        if !finding.kept.is_empty() {
            return None;
        }
        let unkept = self
            .findings
            .remove(&key)
            .map_or(0, |finding| finding.unkept);
        Some(Change::Cleared {
            network,
            role: Role::DhcpServer,
            unkept,
            partner: Some(address),
        })
    }

    /// `server`, seen on `network` at `now`, taken in: a server kept
    /// before keeps the later of its two ends ([`Until::later`]) -- a
    /// client's request, which says no lease, never extends what the
    /// server's own answer said -- and, where a client's choice alone had
    /// found it, is said again once its own card is heard; a new one is
    /// kept where there is room -- one heard from its own card in the
    /// place of one a client's choice alone found, where there is no
    /// other -- and counted where there is none, the first so counted
    /// once the finding filled said.
    pub fn saw(&mut self, network: NetworkId, server: &LinkServer, now: Moment) -> Option<Change> {
        let until = Until::of(server.lifetime, now);
        let finding = self.findings.entry((network, server.role)).or_default();
        if let Some(kept) = finding
            .kept
            .iter_mut()
            .find(|kept| kept.address == server.address)
        {
            kept.until = kept.until.later(until);
            let heard = matches!(
                (kept.evidence, server.evidence),
                (Evidence::Named(_), Evidence::Sent(_))
            );
            if !heard {
                return None;
            }
            kept.evidence = server.evidence;
            return Some(Change::Raised {
                network,
                role: server.role,
                server: *kept,
                first: false,
            });
        }
        if finding.kept.len() == MOST_SERVERS {
            let chosen = finding
                .kept
                .iter()
                .position(|kept| matches!(kept.evidence, Evidence::Named(_)));
            if let (Evidence::Sent(_), Some(chosen)) = (server.evidence, chosen) {
                finding.kept.remove(chosen);
            } else {
                finding.unkept += 1;
                let crowded = std::mem::replace(&mut finding.crowded, true);
                return (!crowded).then_some(Change::Crowded {
                    network,
                    role: server.role,
                });
            }
        }
        let kept = Kept {
            address: server.address,
            evidence: server.evidence,
            until,
        };
        finding.kept.push(kept);
        Some(Change::Raised {
            network,
            role: server.role,
            server: kept,
            first: finding.kept.len() == 1,
        })
    }

    /// Every server whose lifetime has run out at `now` let go, and each
    /// finding left with none cleared.
    pub fn expire(&mut self, now: Moment) -> Vec<Change> {
        let mut cleared = Vec::new();
        self.findings.retain(|(network, role), finding| {
            finding.kept.retain(|kept| !kept.until.ran_out(now));
            if finding.kept.len() < MOST_SERVERS {
                finding.crowded = false;
            }
            if !finding.kept.is_empty() {
                return true;
            }
            cleared.push(Change::Cleared {
                network: *network,
                role: *role,
                unkept: finding.unkept,
                partner: None,
            });
            false
        });
        cleared
    }

    /// The servers `network`'s finding of `role` keeps, none where it is
    /// not raised.
    #[must_use]
    pub fn kept(&self, network: NetworkId, role: Role) -> &[Kept] {
        self.findings
            .get(&(network, role))
            .map_or(&[], |finding| finding.kept.as_slice())
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use atomos_dhcp::message::Kind;
    use atomos_packet::ethernet;

    use super::{Change, Kept, MOST_SERVERS, Servers, Until};
    use crate::decode::link::tests::{
        BROADCAST, CLIENT, OWN, ROGUE, ROGUE_ADDRESS, answer, dhcp, request,
    };
    use crate::decode::link::{Direction, Evidence, Lifetime, LinkServer, Role};
    use crate::decode::read;
    use crate::network::{Network, NetworkId, Networks};
    use crate::{Moment, SECOND};

    /// The household's network, where this machine holds [`OWN`].
    fn networks() -> Networks {
        let mut networks = Networks::new();
        networks
            .add(
                Network::new(
                    "household",
                    vec!["192.168.1.0/24".parse().expect("a prefix")],
                )
                .on("pci-0000:03:00.0", vec![OWN])
                .serving(vec![PARTNER]),
            )
            .expect("added");
        networks
            .add(
                Network::new("uplink", vec!["198.51.100.0/24".parse().expect("a prefix")])
                    .on("pci-0000:04:00.0", vec![Ipv4Addr::new(198, 51, 100, 7)]),
            )
            .expect("added");
        networks
    }

    /// The card of this machine's partner on the household's network.
    const PARTNER: [u8; 6] = [0x02, 0, 0, 0, 0, 0x02];

    /// The partner's address there.
    const PARTNER_ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 2);

    /// The uplink, which this machine joins.
    const UPLINK: NetworkId = NetworkId(1);

    /// A DHCP server at `192.168.1.<host>` whose lease is `lifetime`.
    fn server(host: u8, lifetime: Lifetime) -> LinkServer {
        LinkServer {
            role: Role::DhcpServer,
            address: IpAddr::V4(Ipv4Addr::new(192, 168, 1, host)),
            evidence: Evidence::Sent(ROGUE),
            lifetime,
        }
    }

    /// The moment `seconds` after the engine's start.
    fn at(seconds: u64) -> Moment {
        Moment(seconds * SECOND)
    }

    const LAN: NetworkId = NetworkId(0);

    /// Verifies: REQ-IDS-40. Technique: state transition. Oracle: the
    /// brief's states -- none, seen, its lifetime run out, seen again --
    /// and RFC 2131 section 3.3 (a lease ends when its time has passed):
    /// a finding raised by its first server, said for each new one, kept
    /// for the later of two lifetimes a server gives, and cleared once the
    /// last one's has run out, never before.
    #[test]
    fn a_finding_is_raised_by_its_first_server_and_cleared_when_the_last_lifetime_runs_out() {
        let mut servers = Servers::new(&networks());
        assert_eq!(servers.expire(at(0)), []);
        let first = servers.saw(LAN, &server(66, Lifetime::Seconds(60)), at(0));
        assert_eq!(
            first,
            Some(Change::Raised {
                network: LAN,
                role: Role::DhcpServer,
                server: Kept {
                    address: IpAddr::V4(ROGUE_ADDRESS),
                    evidence: Evidence::Sent(ROGUE),
                    until: Until::At(at(60)),
                },
                first: true,
            })
        );
        // The same server again, with a longer lease: nothing said, kept
        // longer; a shorter one does not shorten it.
        assert_eq!(
            servers.saw(LAN, &server(66, Lifetime::Seconds(100)), at(10)),
            None
        );
        assert_eq!(
            servers.saw(LAN, &server(66, Lifetime::Seconds(1)), at(20)),
            None
        );
        assert_eq!(
            servers.kept(LAN, Role::DhcpServer)[0].until,
            Until::At(at(110))
        );
        // A second server: said, not raising the finding.
        let second = servers.saw(LAN, &server(67, Lifetime::Seconds(30)), at(20));
        assert!(matches!(second, Some(Change::Raised { first: false, .. })));
        assert_eq!(servers.kept(LAN, Role::Ipv6Router), &[]);
        // The second runs out; the finding stays while the first lasts.
        assert_eq!(servers.expire(at(50)), []);
        assert_eq!(servers.kept(LAN, Role::DhcpServer).len(), 1);
        assert_eq!(servers.expire(at(109)), []);
        assert_eq!(
            servers.expire(at(110)),
            [Change::Cleared {
                network: LAN,
                role: Role::DhcpServer,
                unkept: 0,
                partner: None,
            }]
        );
        assert_eq!(servers.kept(LAN, Role::DhcpServer), &[]);
        // Seen again: raised again.
        assert!(matches!(
            servers.saw(LAN, &server(66, Lifetime::Seconds(60)), at(200)),
            Some(Change::Raised { first: true, .. })
        ));
    }

    /// Verifies: REQ-IDS-40. Technique: state transition, decision
    /// table. Oracle: RFC 4861 section 4.6.2 and RFC 2131 section 3.3 (a
    /// lifetime of all ones lasts for ever), and RFC 2131 section 4.3.2 (a
    /// client's request says no lease of the server's): a server that gives
    /// what lasts for ever keeps its finding raised whatever else it says;
    /// one known only by a client's choice is kept until a message of its
    /// own says how long, and such a choice never extends what the server
    /// said.
    #[test]
    fn an_end_for_ever_holds_an_unsaid_one_waits_for_the_server_s_word() {
        let mut servers = Servers::new(&networks());
        assert!(
            servers
                .saw(LAN, &server(66, Lifetime::Infinite), at(0))
                .is_some()
        );
        assert_eq!(
            servers.saw(LAN, &server(66, Lifetime::Seconds(5)), at(1)),
            None
        );
        assert_eq!(servers.saw(LAN, &server(66, Lifetime::Unsaid), at(1)), None);
        assert_eq!(servers.expire(Moment(u64::MAX)), []);
        assert_eq!(servers.kept(LAN, Role::DhcpServer)[0].until, Until::Ever);
        // Known by a client's choice: kept until the server says how long.
        assert!(
            servers
                .saw(LAN, &server(67, Lifetime::Unsaid), at(0))
                .is_some()
        );
        assert_eq!(servers.expire(Moment(u64::MAX)), []);
        assert_eq!(
            servers.saw(LAN, &server(67, Lifetime::Seconds(5)), at(1)),
            None
        );
        assert_eq!(
            servers.kept(LAN, Role::DhcpServer)[1].until,
            Until::At(at(6))
        );
        // Then chosen again: the server's word stands.
        assert_eq!(servers.saw(LAN, &server(67, Lifetime::Unsaid), at(2)), None);
        assert_eq!(
            servers.kept(LAN, Role::DhcpServer)[1].until,
            Until::At(at(6))
        );
        // Bounded first, for ever later: for ever.
        assert_eq!(
            servers.saw(LAN, &server(67, Lifetime::Infinite), at(3)),
            None
        );
        assert_eq!(servers.expire(Moment(u64::MAX)), []);
        assert_eq!(servers.kept(LAN, Role::DhcpServer).len(), 2);
        // The table of `later` whole.
        let (early, late) = (Until::At(at(1)), Until::At(at(2)));
        for (one, two, later) in [
            (early, late, late),
            (late, early, late),
            (early, Until::Unsaid, early),
            (Until::Unsaid, early, early),
            (Until::Unsaid, Until::Unsaid, Until::Unsaid),
            (early, Until::Ever, Until::Ever),
            (Until::Ever, Until::Unsaid, Until::Ever),
        ] {
            assert_eq!(one.later(two), later, "{one:?} {two:?}");
        }
        assert!(early.ran_out(at(1)) && !early.ran_out(Moment(at(1).0 - 1)));
        assert!(!Until::Ever.ran_out(Moment(u64::MAX)));
        assert!(!Until::Unsaid.ran_out(Moment(u64::MAX)));
    }

    /// Verifies: REQ-IDS-40, REQ-IDS-41. Technique: state transition.
    /// Oracle: RFC 2131 section 4.3.2 (a client's request names the server
    /// by its address alone) and the brief's finding, which names each
    /// sender's hardware address: a server found by a client's choice is
    /// said again, once, when its own card is heard, and a later choice
    /// takes back nothing.
    #[test]
    fn a_server_found_by_a_client_s_choice_is_said_again_by_its_own_card() {
        let mut servers = Servers::new(&networks());
        let named = LinkServer {
            evidence: Evidence::Named(CLIENT),
            ..server(66, Lifetime::Unsaid)
        };
        assert!(matches!(
            servers.saw(LAN, &named, at(0)),
            Some(Change::Raised { first: true, .. })
        ));
        assert_eq!(servers.saw(LAN, &named, at(1)), None);
        assert_eq!(
            servers.saw(LAN, &server(66, Lifetime::Seconds(5)), at(2)),
            Some(Change::Raised {
                network: LAN,
                role: Role::DhcpServer,
                server: Kept {
                    address: IpAddr::V4(ROGUE_ADDRESS),
                    evidence: Evidence::Sent(ROGUE),
                    until: Until::At(at(7)),
                },
                first: false,
            })
        );
        assert_eq!(
            servers.saw(LAN, &server(66, Lifetime::Seconds(5)), at(3)),
            None
        );
        assert_eq!(servers.saw(LAN, &named, at(4)), None);
        assert_eq!(
            servers.kept(LAN, Role::DhcpServer)[0].evidence,
            Evidence::Sent(ROGUE)
        );
    }

    /// Verifies: REQ-IDS-40. Technique: boundary, state transition.
    /// Oracle: the bound of [`MOST_SERVERS`]: sixteen servers said, the
    /// first frame past them said as the finding crowded and every later
    /// one counted and never said, the crowding said again each time the
    /// finding fills again, and room again once one has run out.
    #[test]
    fn a_finding_keeps_sixteen_servers_and_counts_the_frames_of_more() {
        let mut servers = Servers::new(&networks());
        for host in 0..MOST_SERVERS {
            let host = u8::try_from(host).expect("few") + 100;
            assert!(
                servers
                    .saw(LAN, &server(host, Lifetime::Seconds(10)), at(0))
                    .is_some()
            );
        }
        assert_eq!(
            servers.saw(LAN, &server(200, Lifetime::Seconds(60)), at(0)),
            Some(Change::Crowded {
                network: LAN,
                role: Role::DhcpServer,
            })
        );
        assert_eq!(
            servers.saw(LAN, &server(201, Lifetime::Seconds(60)), at(0)),
            None
        );
        assert_eq!(
            servers.saw(LAN, &server(200, Lifetime::Seconds(60)), at(0)),
            None
        );
        assert_eq!(servers.kept(LAN, Role::DhcpServer).len(), MOST_SERVERS);
        // An expiry that frees no room: the crowding is not said again.
        assert_eq!(servers.expire(at(1)), []);
        assert_eq!(
            servers.saw(LAN, &server(204, Lifetime::Seconds(60)), at(1)),
            None
        );
        // One kept runs out, its place taken again: crowded again.
        let longer = |host| server(host, Lifetime::Seconds(10));
        let mut servers_again = Servers::new(&networks());
        for host in 100..116 {
            let lifetime = if host == 100 { 5 } else { 10 };
            servers_again.saw(LAN, &server(host, Lifetime::Seconds(lifetime)), at(0));
        }
        assert!(matches!(
            servers_again.saw(LAN, &longer(200), at(0)),
            Some(Change::Crowded { .. })
        ));
        assert_eq!(servers_again.expire(at(5)), []);
        assert!(matches!(
            servers_again.saw(LAN, &longer(201), at(6)),
            Some(Change::Raised { first: false, .. })
        ));
        assert!(matches!(
            servers_again.saw(LAN, &longer(202), at(6)),
            Some(Change::Crowded { .. })
        ));
        assert_eq!(servers_again.saw(LAN, &longer(203), at(6)), None);
        assert_eq!(
            servers.expire(at(10)),
            [Change::Cleared {
                network: LAN,
                role: Role::DhcpServer,
                unkept: 4,
                partner: None,
            }]
        );
        assert!(
            servers
                .saw(LAN, &server(200, Lifetime::Seconds(60)), at(11))
                .is_some()
        );
    }

    /// Verifies: REQ-IDS-40. Technique: state transition. Oracle: RFC 2131
    /// section 4.3.2 (a client names its server by an address it writes
    /// itself): sixteen servers a client's choice alone found keep no
    /// server that answers from its own card unsaid -- each such one takes
    /// the place of a chosen one, until none is left.
    #[test]
    fn a_server_heard_from_its_own_card_takes_the_place_of_one_only_chosen() {
        let mut servers = Servers::new(&networks());
        let chosen = |host| LinkServer {
            evidence: Evidence::Named(CLIENT),
            ..server(host, Lifetime::Unsaid)
        };
        for host in 100..116 {
            assert!(servers.saw(LAN, &chosen(host), at(0)).is_some());
        }
        assert!(matches!(
            servers.saw(LAN, &chosen(150), at(0)),
            Some(Change::Crowded { .. })
        ));
        for host in 200..216 {
            assert!(
                matches!(
                    servers.saw(LAN, &server(host, Lifetime::Seconds(60)), at(1)),
                    Some(Change::Raised { first: false, .. })
                ),
                "{host}"
            );
        }
        assert!(
            servers
                .kept(LAN, Role::DhcpServer)
                .iter()
                .all(|kept| kept.evidence == Evidence::Sent(ROGUE))
        );
        // Then full of servers that answered: counted.
        assert_eq!(
            servers.saw(LAN, &server(220, Lifetime::Seconds(60)), at(1)),
            None
        );
    }

    /// Verifies: REQ-IDS-39, REQ-IDS-40, REQ-IDS-41. Technique: partition,
    /// state transition. Oracle: the coordinator's decision of 2026-12-30
    /// 22:51 (finding 3 of the review, (a)) and decision 0128 (a router
    /// pair's partner serves the same network): an uplink this machine
    /// joins has its provider's DHCP server, which is no rogue; a
    /// partner's frames are never another's server, the addresses they
    /// come from are known as the partner's, a client's choice of one is
    /// no rogue, and one a client's choice alone had found is let go,
    /// clearing the finding where it was the last.
    #[test]
    fn a_joined_uplink_s_server_and_a_partner_s_are_no_rogues() {
        let mut servers = Servers::new(&networks());
        let provider = Ipv4Addr::new(198, 51, 100, 1);
        let renewal = dhcp(
            ROGUE,
            provider,
            (67, 68),
            BROADCAST,
            &answer(Kind::Ack, Some(provider), Some(3_600)),
        );
        let packet = read(&renewal, None);
        assert_eq!(
            servers.observe(UPLINK, &packet, Direction::Arrived, at(0)),
            None
        );
        assert_eq!(servers.kept(UPLINK, Role::DhcpServer), &[]);
        // The partner chosen before its frames were heard: said.
        let chose_partner = dhcp(
            CLIENT,
            Ipv4Addr::UNSPECIFIED,
            (68, 67),
            BROADCAST,
            &request(Some(PARTNER_ADDRESS), Ipv4Addr::UNSPECIFIED),
        );
        let packet = read(&chose_partner, None);
        assert!(matches!(
            servers.observe(LAN, &packet, Direction::Arrived, at(0)),
            Some(Change::Raised { first: true, .. })
        ));
        // Its own answer, from its card: never a server, and its address
        // known -- the choice let go, the finding cleared.
        let partners = dhcp(
            PARTNER,
            PARTNER_ADDRESS,
            (67, 68),
            BROADCAST,
            &answer(Kind::Offer, Some(PARTNER_ADDRESS), Some(600)),
        );
        let packet = read(&partners, None);
        assert_eq!(
            servers.observe(LAN, &packet, Direction::Arrived, at(1)),
            Some(Change::Cleared {
                network: LAN,
                role: Role::DhcpServer,
                unkept: 0,
                partner: Some(IpAddr::V4(PARTNER_ADDRESS)),
            })
        );
        assert_eq!(
            servers.observe(LAN, &packet, Direction::Arrived, at(1)),
            None
        );
        let packet = read(&chose_partner, None);
        assert_eq!(
            servers.observe(LAN, &packet, Direction::Arrived, at(2)),
            None
        );
        // A rogue's choice beside it stays; learning the partner then
        // takes no other away.
        let rogue = dhcp(
            ROGUE,
            ROGUE_ADDRESS,
            (67, 68),
            BROADCAST,
            &answer(Kind::Offer, Some(ROGUE_ADDRESS), Some(600)),
        );
        let packet = read(&rogue, None);
        assert!(
            servers
                .observe(LAN, &packet, Direction::Arrived, at(3))
                .is_some()
        );
        // The partner's second address: another source of its card's.
        let second = Ipv4Addr::new(192, 168, 1, 3);
        let later = dhcp(
            PARTNER,
            second,
            (67, 68),
            BROADCAST,
            &answer(Kind::Ack, Some(second), Some(600)),
        );
        let packet = read(&later, None);
        assert_eq!(
            servers.observe(LAN, &packet, Direction::Arrived, at(4)),
            None
        );
        assert_eq!(servers.kept(LAN, Role::DhcpServer).len(), 1);
        // A frame of its card with no IPv4 source teaches nothing.
        let nothing = ethernet::write(ethernet::BROADCAST, PARTNER, ethernet::ARP, &[0; 28]);
        let packet = read(&nothing, None);
        assert_eq!(
            servers.observe(LAN, &packet, Direction::Arrived, at(4)),
            None
        );
    }

    /// Verifies: REQ-IDS-40. Technique: boundary. Oracle: the bound of
    /// [`super::MOST_PARTNER_ADDRESSES`]: a partner's card teaches at most
    /// that many addresses, an unspecified one never.
    #[test]
    fn a_partner_teaches_at_most_its_bound_of_addresses() {
        let mut servers = Servers::new(&networks());
        let from = |source: Ipv4Addr| {
            dhcp(
                PARTNER,
                source,
                (67, 68),
                BROADCAST,
                &answer(Kind::Offer, Some(source), Some(600)),
            )
        };
        let unspecified = from(Ipv4Addr::UNSPECIFIED);
        servers.observe(LAN, &read(&unspecified, None), Direction::Arrived, at(0));
        for host in 0..=super::MOST_PARTNER_ADDRESSES {
            let host = u8::try_from(host).expect("few") + 10;
            let frame = from(Ipv4Addr::new(192, 168, 1, host));
            assert_eq!(
                servers.observe(LAN, &read(&frame, None), Direction::Arrived, at(0)),
                None
            );
        }
        let chose = |chosen| {
            dhcp(
                CLIENT,
                Ipv4Addr::UNSPECIFIED,
                (68, 67),
                BROADCAST,
                &request(Some(chosen), Ipv4Addr::UNSPECIFIED),
            )
        };
        let learned = Ipv4Addr::new(192, 168, 1, 25);
        let past = Ipv4Addr::new(192, 168, 1, 26);
        assert_eq!(
            servers.observe(LAN, &read(&chose(learned), None), Direction::Arrived, at(1)),
            None
        );
        assert!(
            servers
                .observe(LAN, &read(&chose(past), None), Direction::Arrived, at(1))
                .is_some()
        );
        assert!(
            servers
                .observe(
                    LAN,
                    &read(&chose(Ipv4Addr::UNSPECIFIED), None),
                    Direction::Arrived,
                    at(1)
                )
                .is_some()
        );
    }

    /// Verifies: REQ-IDS-39, REQ-IDS-40. Technique: example. Oracle: RFC
    /// 2131 section 3.1 and packet(7): a frame read on a network is judged
    /// with that network's own addresses and the way it came -- a rogue's
    /// offer raises the finding, this machine's own sent offer, and a
    /// frame of a network the engine was never told of, nothing.
    #[test]
    fn a_frame_is_judged_on_its_network_by_the_way_it_came() {
        let mut servers = Servers::new(&networks());
        let offer = dhcp(
            ROGUE,
            ROGUE_ADDRESS,
            (67, 68),
            BROADCAST,
            &answer(Kind::Offer, Some(ROGUE_ADDRESS), Some(600)),
        );
        let own = dhcp(
            [2, 0, 0, 0, 0, 1],
            OWN,
            (67, 68),
            BROADCAST,
            &answer(Kind::Offer, Some(OWN), Some(600)),
        );
        let packet = read(&own, None);
        assert_eq!(servers.observe(LAN, &packet, Direction::Sent, at(0)), None);
        let packet = read(&offer, None);
        assert!(matches!(
            servers.observe(LAN, &packet, Direction::Arrived, at(0)),
            Some(Change::Raised { first: true, .. })
        ));
        // A client's choice of this machine's address: nothing; on a
        // network the engine was never told of, nothing judged.
        let chose = dhcp(
            CLIENT,
            Ipv4Addr::UNSPECIFIED,
            (68, 67),
            BROADCAST,
            &request(Some(OWN), Ipv4Addr::UNSPECIFIED),
        );
        let packet = read(&chose, None);
        assert_eq!(
            servers.observe(LAN, &packet, Direction::Arrived, at(0)),
            None
        );
        let elsewhere = NetworkId(9);
        let offer = read(&offer, None);
        assert_eq!(
            servers.observe(elsewhere, &offer, Direction::Arrived, at(0)),
            None
        );
        assert_eq!(servers.kept(elsewhere, Role::DhcpServer), &[]);
    }
}
