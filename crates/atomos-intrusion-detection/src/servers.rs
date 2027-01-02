// SPDX-License-Identifier: Apache-2.0

//! The servers of each served network's link that are not this machine,
//! as findings (roadmap M5.285, finding attack-r11-2): `rogue-ipv6-router`
//! and `rogue-dhcp-server` of a network, each raised by its first server
//! and said again for every new one, and cleared once every server's time
//! has passed -- the latest of the lifetime its own messages gave the
//! clients ([`crate::decode::link::Lifetime`]) and [`LEAST`] after its
//! last frame.
//!
//! **Nothing is blocked.** The router cannot hold a foreign switch's ports
//! and does not pretend to: the findings say what the router saw and what
//! to switch on at the switch (D-20261223-0423-2: detect and warn, never
//! repair), and nothing is answered, dropped or deconfigured.
//!
//! **Only where this machine serves, and never its partner as the
//! configuration names it.** A network this machine joins, as an uplink,
//! has its provider's DHCP server and router, which are no rogues: nothing
//! is judged there. On a network it serves, a partner -- the other member
//! of its router pair, whose DHCP server is the project's own (decision
//! 0128) -- is its card and the addresses the call gives it
//! ([`crate::network::Partner`]); no frame adds one, and no frame ends a
//! finding.
//!
//! **A finding ends by its own time alone.** Whatever lifetime a frame
//! gives -- nought among them --, its server is kept [`LEAST`] after its
//! last frame at the least, and a server kept, or let go by its time while
//! the finding holds by another ([`MOST_SERVERS`] of them remembered), is
//! counted when it comes again, never said again: so a device that sends
//! once an hour, or with lifetimes of nought, is one finding with a count,
//! not a line a frame, and the lines a finding says in any [`LEAST`] are
//! at most [`MOST_LINES`], whatever frames come.
//!
//! **This machine's own offers, as it was seen to make them.** A client's
//! broadcast request that chooses this machine's own identifier is this
//! machine's only where this machine was seen to send that offer -- the
//! same transaction, client and address -- in the [`OFFER_HELD`] before,
//! or before the client's last request for it; the capture hands the
//! frames the card sends, so the offers are read off it ([`link::offer`]),
//! [`MOST_OFFERS`] a network at most. The engine asks no DHCP server:
//! whatever server this machine runs, what it sent is what the client was
//! offered. An offer the capture lost, or one pushed out by more than
//! [`MOST_OFFERS`] newer, is said as a server answering in this machine's
//! name -- in words that say it was not seen and that the DHCP server's
//! own record was not asked, never that it was not made. Asking that
//! record, once the server's interface is built, is roadmap M5.300's.
//!
//! **Bounded.** A finding keeps at most [`MOST_SERVERS`] servers. Where it
//! is full, a server heard from its own card takes the place of one that a
//! client's choice alone found -- a client, which any device can be,
//! names a server by an address it writes itself, so sixteen forged
//! choices never hide a server that answers --, and the one let go, whose
//! end no message of its own said, holds the finding for as long as the
//! engine runs. Past that, the first frame of one more is said, as the
//! finding crowded, once for each time it fills, and every frame of more
//! counted -- so that a device that forges a new address with every frame
//! says seventeen lines and a count, never a line a frame, and the
//! crowding is said whenever it starts again; the clear says how many
//! frames went uncounted, whose servers may serve still.

use std::cell::Cell;
use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr};

use crate::decode::Packet;
use crate::decode::link::{self, Direction, Evidence, Judged, Lifetime, LinkServer, Offer, Role};
use crate::network::{NetworkId, Networks, Partner};
use crate::{Moment, SECOND};

/// The most servers one finding keeps.
pub const MOST_SERVERS: usize = 16;

/// The least time a server holds its finding after its last frame,
/// whatever lifetime the frame gave: an hour, twice the longest interval
/// RFC 4861 lets a router leave between its advertisements
/// (`MaxRtrAdvInterval`, at most 1,800 seconds, section 6.2.1), so that an
/// advertiser keeping to it never lets its finding lapse between two,
/// whatever lifetimes it gives; and the clock that bounds what a finding
/// says ([`MOST_LINES`]).
pub const LEAST: u64 = 3_600 * SECOND;

/// The most lines one finding says in any [`LEAST`]: two for each of its
/// [`MOST_SERVERS`] places -- a server taking it, and a second where a
/// client's choice alone had found the first and its own card is heard,
/// or it takes the place of one only chosen; a server kept there no
/// earlier than the window began outlasts it --, one crowding for each
/// place a server left in the window and one more, and one clear, a
/// finding raised again lasting past the window.
pub const MOST_LINES: usize = 3 * MOST_SERVERS + 2;

/// The most offers of this machine's own a network remembers: more
/// clients than a household's network asks for in [`OFFER_HELD`].
pub const MOST_OFFERS: usize = 256;

/// How long an offer of this machine's own is remembered after it was
/// made, or after the client's last request for it: a selecting client
/// repeats its request, first after 4 seconds and then after each double
/// of the last up to 64, each randomised by a second at most (RFC 2131
/// section 4.1) -- 129 seconds for five, and 65 at most between two --,
/// and the rest to a whole second's margin.
pub const OFFER_HELD: u64 = 130 * SECOND;

/// A server a finding keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Kept {
    /// The address the clients know it by.
    pub address: IpAddr,
    /// How it was first seen, or heard since.
    pub evidence: Evidence,
    /// When what it told the clients runs out.
    pub until: Until,
    /// [`LEAST`] after its last frame.
    pub least: Moment,
}

impl Kept {
    /// Whether its time has passed at `now`: what it told the clients run
    /// out, and [`LEAST`] since its last frame.
    #[must_use]
    pub fn ran_out(&self, now: Moment) -> bool {
        self.until.ran_out(now) && self.least <= now
    }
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
        /// Whether it raised the finding: it was not raised before.
        first: bool,
    },
    /// The first frame of a server past the [`MOST_SERVERS`] the finding
    /// keeps, once for each time it fills: it and every later one are
    /// counted, not said, until a kept one's time has passed.
    Crowded {
        /// The network.
        network: NetworkId,
        /// The finding's role.
        role: Role,
    },
    /// Every kept server's time has passed: the finding cleared.
    Cleared {
        /// The network.
        network: NetworkId,
        /// The finding's role.
        role: Role,
        /// The frames of servers it had no room to keep while it was
        /// raised, and the servers it let go for room.
        unkept: u64,
        /// The frames of its servers heard again while it was raised --
        /// kept, or let go by their time and come back --, each counted,
        /// not said.
        again: u64,
    },
}

/// One network's finding of one role, while it is raised.
#[derive(Debug, Clone, Default)]
struct Finding {
    kept: Vec<Kept>,
    /// The servers let go by their time while it stayed raised, the
    /// oldest first, [`MOST_SERVERS`] at most: one that comes back is
    /// counted, not said again. Each was heard from its own card: one a
    /// client's choice alone found has no time of its own to pass.
    lapsed: VecDeque<IpAddr>,
    unkept: u64,
    again: u64,
    crowded: bool,
    /// Whether it let a server go for room: one a client's choice alone
    /// had found, whose end no message of its own said, so that the
    /// finding holds for as long as the engine runs.
    outlived: bool,
}

/// What a served network's frames are judged by.
#[derive(Debug, Clone)]
struct Served {
    /// This machine's partners on it.
    partners: Vec<Partner>,
    /// This machine's own IPv4 addresses on it.
    own: Vec<Ipv4Addr>,
    /// The offers this machine was seen to send on it, the oldest first,
    /// each with its moment.
    offers: VecDeque<(Moment, Offer)>,
}

impl Served {
    /// `offer`, sent at `now`, remembered, and every offer past
    /// [`OFFER_HELD`] or the [`MOST_OFFERS`] newest forgotten.
    fn remember(&mut self, offer: Offer, now: Moment) {
        self.offers.push_back((now, offer));
        while self.offers.len() > MOST_OFFERS
            || self
                .offers
                .front()
                .is_some_and(|(at, _)| now.since(*at) > OFFER_HELD)
        {
            self.offers.pop_front();
        }
    }

    /// Whether this machine was seen to send `offer` in the
    /// [`OFFER_HELD`] before `now`, or before the client's last request
    /// for it.
    fn offered(&self, offer: &Offer, now: Moment) -> bool {
        self.offers
            .iter()
            .any(|(at, made)| made == offer && now.since(*at) <= OFFER_HELD)
    }

    /// `offer`, which a client asked for again at `now`, remembered from
    /// `now`.
    fn asked_again(&mut self, offer: Offer, now: Moment) {
        self.offers.retain(|(_, made)| *made != offer);
        self.remember(offer, now);
    }
}

/// The findings of every network.
#[derive(Debug, Clone)]
pub struct Servers {
    served: Vec<Option<Served>>,
    findings: BTreeMap<(NetworkId, Role), Finding>,
}

impl Servers {
    /// No finding yet, on `networks`: each one this machine serves with
    /// its own addresses and its partners, each it joins judged never.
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
                        own: network.own().to_vec(),
                        offers: VecDeque::new(),
                    })
            })
            .collect();
        Self {
            served,
            findings: BTreeMap::new(),
        }
    }

    /// The frame `packet`, read on `network` and come by `direction` at
    /// `now`, taken in: an offer this machine sent remembered, and the
    /// change another server makes, where it says one not kept before. A
    /// frame of a network this machine does not serve, or that the engine
    /// was never told of, is judged never.
    pub fn observe(
        &mut self,
        network: NetworkId,
        packet: &Packet<'_>,
        direction: Direction,
        now: Moment,
    ) -> Option<Change> {
        let served = self.served.get_mut(usize::from(network.0))?.as_mut()?;
        if let Some(offer) = link::offer(packet, direction) {
            served.remember(offer, now);
            return None;
        }
        let asked = Cell::new(None);
        let offered = |offer: &Offer| {
            let made = served.offered(offer, now);
            if made {
                asked.set(Some(*offer));
            }
            made
        };
        let judged = Judged {
            own: &served.own,
            partners: &served.partners,
            offered: &offered,
        };
        let found = link::server(packet, direction, &judged);
        if let Some(offer) = asked.get() {
            served.asked_again(offer, now);
        }
        self.saw(network, &found?, now)
    }

    /// `server`, seen on `network` at `now`, taken in: a server kept
    /// before keeps the later of its two ends ([`Until::later`]) -- a
    /// client's request, which says no lease, never extends what the
    /// server's own answer said -- and [`LEAST`] from now, is counted,
    /// and, where a client's choice alone had found it, is said again once
    /// its own card is heard; a new one is kept where there is room -- one
    /// heard from its own card in the place of one a client's choice alone
    /// found, where there is no other -- and counted where there is none,
    /// the first so counted once the finding filled said; one let go by
    /// its time while the finding held is kept again as a new one is, but
    /// counted, not said.
    pub fn saw(&mut self, network: NetworkId, server: &LinkServer, now: Moment) -> Option<Change> {
        let until = Until::of(server.lifetime, now);
        let least = now.after(LEAST);
        let finding = self.findings.entry((network, server.role)).or_default();
        if let Some(kept) = finding
            .kept
            .iter_mut()
            .find(|kept| kept.address == server.address)
        {
            kept.until = kept.until.later(until);
            kept.least = kept.least.max(least);
            if kept.evidence.heard() || !server.evidence.heard() {
                finding.again += 1;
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
        // Forgotten as let go only once it is kept again: one that comes
        // back while the finding is full stays counted, never said anew.
        let lapsed = finding.lapsed.contains(&server.address);
        let first = finding.kept.is_empty() && !finding.outlived;
        if finding.kept.len() == MOST_SERVERS {
            let chosen = finding.kept.iter().position(|kept| !kept.evidence.heard());
            finding.unkept += 1;
            if let (true, Some(chosen)) = (server.evidence.heard(), chosen) {
                finding.kept.remove(chosen);
                finding.outlived = true;
            } else {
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
            least,
        };
        finding.kept.push(kept);
        if lapsed {
            finding.lapsed.retain(|lapsed| *lapsed != server.address);
            finding.again += 1;
            return None;
        }
        Some(Change::Raised {
            network,
            role: server.role,
            server: kept,
            first,
        })
    }

    /// Every server whose time has passed at `now` let go, and each
    /// finding left with none cleared, unless it let one go for room.
    pub fn expire(&mut self, now: Moment) -> Vec<Change> {
        let mut cleared = Vec::new();
        self.findings.retain(|(network, role), finding| {
            for kept in finding.kept.extract_if(.., |kept| kept.ran_out(now)) {
                if finding.lapsed.len() == MOST_SERVERS {
                    finding.lapsed.pop_front();
                }
                finding.lapsed.push_back(kept.address);
            }
            if finding.kept.len() < MOST_SERVERS {
                finding.crowded = false;
            }
            if !finding.kept.is_empty() || finding.outlived {
                return true;
            }
            cleared.push(Change::Cleared {
                network: *network,
                role: *role,
                unkept: finding.unkept,
                again: finding.again,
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
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use atomos_dhcp::message::Kind;
    use atomos_packet::ethernet;
    use proptest::prelude::{Just, Strategy, prop_assert, prop_assert_eq, prop_oneof, proptest};

    use super::{
        Change, Kept, LEAST, MOST_LINES, MOST_OFFERS, MOST_SERVERS, OFFER_HELD, Servers, Until,
    };
    use crate::decode::link::tests::{
        BROADCAST, CLIENT, OWN, PARTNER_ADDRESS, PARTNER_CARD, ROGUE, ROGUE_ADDRESS,
        VIRTUAL_ADDRESS, advertisement, answer, dhcp, first_fragment, partner, request,
        servers_for,
    };
    use crate::decode::link::{Direction, Evidence, Lifetime, LinkServer, Role};
    use crate::decode::read;
    use crate::network::{Network, NetworkId, Networks};
    use crate::{Moment, SECOND};

    /// The household's network, where this machine holds [`OWN`] and its
    /// partner is [`partner`].
    fn networks() -> Networks {
        let mut networks = Networks::new();
        networks
            .add(
                Network::new(
                    "household",
                    vec!["192.168.1.0/24".parse().expect("a prefix")],
                )
                .on("pci-0000:03:00.0", vec![OWN])
                .serving(vec![partner()]),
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

    /// The uplink, which this machine joins.
    const UPLINK: NetworkId = NetworkId(1);

    const LAN: NetworkId = NetworkId(0);

    /// [`LEAST`] in seconds.
    const HOUR: u64 = LEAST / SECOND;

    /// A DHCP server at `192.168.1.<host>` whose lease is `lifetime`.
    fn server(host: u8, lifetime: Lifetime) -> LinkServer {
        LinkServer {
            role: Role::DhcpServer,
            address: IpAddr::V4(Ipv4Addr::new(192, 168, 1, host)),
            evidence: Evidence::Sent(ROGUE),
            lifetime,
        }
    }

    /// A DHCP server at `192.168.1.<host>` a client's choice alone found.
    fn chosen(host: u8) -> LinkServer {
        LinkServer {
            evidence: Evidence::Named(CLIENT),
            ..server(host, Lifetime::Unsaid)
        }
    }

    /// Whether the household's finding of `role` is raised in `servers`.
    fn raised(servers: &Servers, role: Role) -> bool {
        servers.findings.contains_key(&(LAN, role))
    }

    /// The moment `seconds` after the engine's start.
    fn at(seconds: u64) -> Moment {
        Moment(seconds * SECOND)
    }

    /// Verifies: REQ-IDS-40. Technique: state transition, boundary.
    /// Oracle: the brief linkcontrolplane2's item 2 (a finding holds for a
    /// least time whatever lifetime the frame gave, and a server that
    /// comes back is the same finding with a count) and RFC 2131 section
    /// 3.3 (a lease ends when its time has passed): a finding raised by
    /// its first server, said for each new one, each server kept for the
    /// later of two lifetimes it gives and [`LEAST`] after its last frame,
    /// its frames again counted and never said, and cleared once every
    /// server's time has passed, never before, the count said.
    #[test]
    fn a_finding_is_raised_by_its_first_server_and_cleared_once_every_server_s_time_passed() {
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
                    least: at(HOUR),
                },
                first: true,
            })
        );
        // The same server again, with a longer lease: counted, not said,
        // kept longer; a shorter one does not shorten it; nor does a lease
        // of nought end it.
        assert_eq!(
            servers.saw(LAN, &server(66, Lifetime::Seconds(100)), at(10)),
            None
        );
        assert_eq!(
            servers.saw(LAN, &server(66, Lifetime::Seconds(0)), at(100)),
            None
        );
        let kept = servers.kept(LAN, Role::DhcpServer)[0];
        assert_eq!(
            (kept.until, kept.least),
            (Until::At(at(110)), at(100 + HOUR))
        );
        // A second server: said, not raising the finding.
        let second = servers.saw(LAN, &server(67, Lifetime::Seconds(30)), at(20));
        assert!(matches!(second, Some(Change::Raised { first: false, .. })));
        assert_eq!(servers.kept(LAN, Role::Ipv6Router), &[]);
        // Its lease run out, it stays its least time; then goes while the
        // first lasts.
        assert_eq!(servers.expire(at(51)), []);
        assert_eq!(servers.kept(LAN, Role::DhcpServer).len(), 2);
        assert_eq!(servers.expire(at(20 + HOUR)), []);
        assert_eq!(servers.kept(LAN, Role::DhcpServer).len(), 1);
        assert!(raised(&servers, Role::DhcpServer));
        assert_eq!(servers.expire(at(99 + HOUR)), []);
        assert_eq!(
            servers.expire(at(100 + HOUR)),
            [Change::Cleared {
                network: LAN,
                role: Role::DhcpServer,
                unkept: 0,
                again: 2,
            }]
        );
        assert_eq!(servers.kept(LAN, Role::DhcpServer), &[]);
        assert!(!raised(&servers, Role::DhcpServer));
        // Seen again: raised again. A lease longer than the least time
        // holds the finding past it.
        assert!(matches!(
            servers.saw(LAN, &server(66, Lifetime::Seconds(7_200)), at(10_000)),
            Some(Change::Raised { first: true, .. })
        ));
        assert_eq!(servers.expire(at(10_000 + HOUR)), []);
        assert_eq!(servers.expire(at(17_199)), []);
        assert_eq!(servers.expire(at(17_200)).len(), 1);
        let kept = Kept {
            address: IpAddr::V4(OWN),
            evidence: Evidence::Sent(ROGUE),
            until: Until::At(at(5)),
            least: at(9),
        };
        assert!(!kept.ran_out(at(8)) && kept.ran_out(at(9)));
        let longer = Kept {
            until: Until::At(at(10)),
            ..kept
        };
        assert!(!longer.ran_out(at(9)) && longer.ran_out(at(10)));
    }

    /// Verifies: REQ-IDS-40. Technique: state-transition, decision-table.
    /// Oracle: RFC 4861 section 4.6.2 and RFC 2131 section 3.3 (a lifetime
    /// of all ones lasts for ever), and RFC 2131 section 4.3.2 (a client's
    /// request says no lease of the server's): a server that gives what
    /// lasts for ever keeps its finding raised whatever else it says; one
    /// known only by a client's choice is kept until a message of its own
    /// says how long, and such a choice never extends what the server said.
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
        assert!(servers.saw(LAN, &chosen(67), at(0)).is_some());
        assert_eq!(servers.expire(Moment(u64::MAX)), []);
        assert!(matches!(
            servers.saw(LAN, &server(67, Lifetime::Seconds(5)), at(1)),
            Some(Change::Raised { first: false, .. })
        ));
        assert_eq!(
            servers.kept(LAN, Role::DhcpServer)[1].until,
            Until::At(at(6))
        );
        // Then chosen again: the server's word stands.
        assert_eq!(servers.saw(LAN, &chosen(67), at(2)), None);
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

    /// Verifies: REQ-IDS-40. Technique: state-transition, boundary.
    /// Oracle: the brief linkcontrolplane2's item 2 (a server that comes
    /// back is the same finding with a count, not a new line): a server
    /// let go by its time while another holds the finding is counted when
    /// it comes back, never said again, and the count said at the clear --
    /// one that comes back while the finding is full too, once there is
    /// room for it --; of such servers the [`MOST_SERVERS`] last let go are
    /// remembered, one let go before them said again as one more.
    #[test]
    fn a_server_come_back_while_its_finding_holds_is_counted_not_said_again() {
        let mut servers = Servers::new(&networks());
        let nought = Lifetime::Seconds(0);
        assert!(servers.saw(LAN, &server(66, nought), at(0)).is_some());
        assert!(servers.saw(LAN, &server(67, nought), at(1_800)).is_some());
        assert_eq!(servers.expire(at(HOUR)), []);
        assert_eq!(servers.kept(LAN, Role::DhcpServer).len(), 1);
        assert_eq!(servers.saw(LAN, &server(66, nought), at(HOUR + 1)), None);
        assert_eq!(servers.kept(LAN, Role::DhcpServer).len(), 2);
        assert_eq!(servers.expire(at(1_800 + HOUR)), []);
        assert_eq!(
            servers.expire(at(2 * HOUR + 1)),
            [Change::Cleared {
                network: LAN,
                role: Role::DhcpServer,
                unkept: 0,
                again: 1,
            }]
        );
        // Sixteen let go after it: the first is forgotten.
        let mut many = Servers::new(&networks());
        assert!(
            many.saw(LAN, &server(100, Lifetime::Infinite), at(0))
                .is_some()
        );
        for host in 1..=15 {
            assert!(many.saw(LAN, &server(host, nought), at(0)).is_some());
        }
        assert_eq!(many.expire(at(HOUR)), []);
        for host in 16..=17 {
            assert!(many.saw(LAN, &server(host, nought), at(HOUR)).is_some());
        }
        assert_eq!(many.expire(at(2 * HOUR)), []);
        assert!(matches!(
            many.saw(LAN, &server(1, nought), at(2 * HOUR)),
            Some(Change::Raised { first: false, .. })
        ));
        assert_eq!(many.saw(LAN, &server(2, nought), at(2 * HOUR)), None);
        // One let go that comes back while the finding is full: the
        // crowding said, and once there is room, counted, not said anew.
        let mut full = Servers::new(&networks());
        assert!(
            full.saw(LAN, &server(100, Lifetime::Infinite), at(0))
                .is_some()
        );
        assert!(full.saw(LAN, &server(1, nought), at(0)).is_some());
        assert_eq!(full.expire(at(HOUR)), []);
        for host in 2..=16 {
            assert!(full.saw(LAN, &server(host, nought), at(HOUR)).is_some());
        }
        assert!(matches!(
            full.saw(LAN, &server(1, nought), at(HOUR)),
            Some(Change::Crowded { .. })
        ));
        assert_eq!(full.expire(at(2 * HOUR)), []);
        assert_eq!(full.kept(LAN, Role::DhcpServer).len(), 1);
        assert_eq!(full.saw(LAN, &server(1, nought), at(2 * HOUR)), None);
        assert_eq!(full.kept(LAN, Role::DhcpServer).len(), 2);
    }

    /// Verifies: REQ-IDS-40, REQ-IDS-41. Technique: state transition.
    /// Oracle: RFC 2131 section 4.3.2 (a client's request names the server
    /// by its address alone) and the brief's finding, which names each
    /// sender's hardware address: a server found by a client's choice is
    /// said again, once, when its own card is heard -- in a whole message,
    /// a first fragment or from a partner's card alike --, and a later
    /// choice takes back nothing.
    #[test]
    fn a_server_found_by_a_client_s_choice_is_said_again_by_its_own_card() {
        for heard in [
            Evidence::Sent(ROGUE),
            Evidence::Fragmented(ROGUE),
            Evidence::Partner(PARTNER_CARD),
        ] {
            let mut servers = Servers::new(&networks());
            let named = chosen(66);
            assert!(matches!(
                servers.saw(LAN, &named, at(0)),
                Some(Change::Raised { first: true, .. })
            ));
            assert_eq!(servers.saw(LAN, &named, at(1)), None);
            let card = LinkServer {
                evidence: heard,
                ..server(66, Lifetime::Seconds(5))
            };
            assert_eq!(
                servers.saw(LAN, &card, at(2)),
                Some(Change::Raised {
                    network: LAN,
                    role: Role::DhcpServer,
                    server: Kept {
                        address: IpAddr::V4(ROGUE_ADDRESS),
                        evidence: heard,
                        until: Until::At(at(7)),
                        least: at(2 + HOUR),
                    },
                    first: false,
                })
            );
            assert_eq!(servers.saw(LAN, &card, at(3)), None);
            assert_eq!(servers.saw(LAN, &named, at(4)), None);
            assert_eq!(servers.kept(LAN, Role::DhcpServer)[0].evidence, heard);
        }
    }

    /// Verifies: REQ-IDS-40. Technique: boundary, state transition.
    /// Oracle: the bound of [`MOST_SERVERS`]: sixteen servers said, the
    /// first frame past them said as the finding crowded and every later
    /// one counted and never said, the crowding said again each time the
    /// finding fills again, and room again once one's time has passed.
    #[test]
    fn a_finding_keeps_sixteen_servers_and_counts_the_frames_of_more() {
        let mut servers = Servers::new(&networks());
        for host in 0..MOST_SERVERS {
            let host = u8::try_from(host).expect("few") + 100;
            // The first heard at the start, the others a minute later.
            let seconds = if host == 100 { 0 } else { 60 };
            assert!(
                servers
                    .saw(LAN, &server(host, Lifetime::Seconds(10)), at(seconds))
                    .is_some()
            );
        }
        let crowded = Some(Change::Crowded {
            network: LAN,
            role: Role::DhcpServer,
        });
        assert_eq!(
            servers.saw(LAN, &server(200, Lifetime::Seconds(60)), at(60)),
            crowded
        );
        assert_eq!(
            servers.saw(LAN, &server(201, Lifetime::Seconds(60)), at(60)),
            None
        );
        assert_eq!(
            servers.saw(LAN, &server(200, Lifetime::Seconds(60)), at(60)),
            None
        );
        assert_eq!(servers.kept(LAN, Role::DhcpServer).len(), MOST_SERVERS);
        // An expiry that frees no room: the crowding is not said again.
        assert_eq!(servers.expire(at(61)), []);
        assert_eq!(
            servers.saw(LAN, &server(204, Lifetime::Seconds(60)), at(61)),
            None
        );
        // The first's time passes, its place taken again: crowded again.
        assert_eq!(servers.expire(at(HOUR)), []);
        assert_eq!(servers.kept(LAN, Role::DhcpServer).len(), MOST_SERVERS - 1);
        assert!(matches!(
            servers.saw(LAN, &server(201, Lifetime::Seconds(10)), at(HOUR + 1)),
            Some(Change::Raised { first: false, .. })
        ));
        assert_eq!(
            servers.saw(LAN, &server(202, Lifetime::Seconds(10)), at(HOUR + 1)),
            crowded
        );
        assert_eq!(
            servers.saw(LAN, &server(203, Lifetime::Seconds(10)), at(HOUR + 1)),
            None
        );
        assert_eq!(servers.expire(at(HOUR + 60)), []);
        assert_eq!(
            servers.expire(at(2 * HOUR + 1)),
            [Change::Cleared {
                network: LAN,
                role: Role::DhcpServer,
                unkept: 6,
                again: 0,
            }]
        );
        assert!(
            servers
                .saw(LAN, &server(200, Lifetime::Seconds(60)), at(2 * HOUR + 2))
                .is_some()
        );
    }

    /// Verifies: REQ-IDS-40. Technique: state transition. Oracle: RFC 2131
    /// section 4.3.2 (a client names its server by an address it writes
    /// itself) and the brief linkcontrolplane2's property (no sequence of
    /// an outsider's frames ends a finding before its time): sixteen
    /// servers a client's choice alone found keep no server that answers
    /// from its own card unsaid -- each such one takes the place of a
    /// chosen one, until none is left --, and the finding that let a
    /// chosen one go, whose end no message of its own said, is never
    /// cleared.
    #[test]
    fn a_server_heard_from_its_own_card_takes_the_place_of_one_only_chosen() {
        let mut servers = Servers::new(&networks());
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
                    servers.saw(LAN, &server(host, Lifetime::Seconds(0)), at(1)),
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
        // Every kept one's time passes; the finding holds.
        assert_eq!(servers.expire(Moment(u64::MAX)), []);
        assert!(raised(&servers, Role::DhcpServer));
        assert_eq!(servers.kept(LAN, Role::DhcpServer), &[]);
        // And a server then is one more, never raising it anew.
        assert!(matches!(
            servers.saw(LAN, &server(221, Lifetime::Seconds(60)), at(2)),
            Some(Change::Raised { first: false, .. })
        ));
    }

    /// Verifies: REQ-IDS-39, REQ-IDS-40, REQ-IDS-41. Technique: partition,
    /// state transition. Oracle: the coordinator's decision of 2026-12-30
    /// 22:51 (finding 3 of the review, (a)), decision 0128 (a router
    /// pair's partner serves the same network) and the brief
    /// linkcontrolplane2's item 1 (a partner is who the configuration
    /// names; no frame of a partner clears a finding): an uplink this
    /// machine joins has its provider's DHCP server, which is no rogue; the
    /// partner's frames from its card with its configured addresses are
    /// never a server, a client's choice of one no rogue; and the way round
    /// -- a neighbour forging the partner's card, a client choosing an
    /// address a partner frame says, the partner's card after a rogue --
    /// adds no address, ends no finding, and is said as a server of its
    /// own.
    #[test]
    fn a_joined_uplink_s_server_and_a_configured_partner_s_are_no_rogues() {
        let mut servers = Servers::new(&networks());
        let provider = Ipv4Addr::new(198, 51, 100, 1);
        let renewal = dhcp(
            ROGUE,
            provider,
            (67, 68),
            BROADCAST,
            &answer(Kind::Ack, Some(provider), Some(3_600)),
        );
        assert_eq!(
            servers.observe(UPLINK, &read(&renewal, None), Direction::Arrived, at(0)),
            None
        );
        assert_eq!(servers.kept(UPLINK, Role::DhcpServer), &[]);
        let choice = |chosen| {
            dhcp(
                CLIENT,
                Ipv4Addr::UNSPECIFIED,
                (68, 67),
                BROADCAST,
                &request(Some(chosen), Ipv4Addr::UNSPECIFIED),
            )
        };
        let from_partner = |source: Ipv4Addr| {
            dhcp(
                PARTNER_CARD,
                source,
                (67, 68),
                BROADCAST,
                &answer(Kind::Offer, Some(source), Some(600)),
            )
        };
        // The configured partner: its answers and clients' choices of it.
        for frame in [
            choice(PARTNER_ADDRESS),
            choice(VIRTUAL_ADDRESS),
            from_partner(PARTNER_ADDRESS),
            from_partner(VIRTUAL_ADDRESS),
        ] {
            assert_eq!(
                servers.observe(LAN, &read(&frame, None), Direction::Arrived, at(0)),
                None
            );
        }
        assert!(!raised(&servers, Role::DhcpServer));
        // A client's choice of another address, raised; the partner's card
        // then saying that address is no partner's, and ends nothing.
        let other = Ipv4Addr::new(192, 168, 1, 3);
        assert!(matches!(
            servers.observe(LAN, &read(&choice(other), None), Direction::Arrived, at(1)),
            Some(Change::Raised { first: true, .. })
        ));
        assert_eq!(
            servers.observe(
                LAN,
                &read(&from_partner(other), None),
                Direction::Arrived,
                at(2)
            ),
            Some(Change::Raised {
                network: LAN,
                role: Role::DhcpServer,
                server: Kept {
                    address: IpAddr::V4(other),
                    evidence: Evidence::Partner(PARTNER_CARD),
                    until: Until::At(at(602)),
                    least: at(2 + HOUR),
                },
                first: false,
            })
        );
        // The partner's own frames after: the finding stays, whole.
        for frame in [from_partner(PARTNER_ADDRESS), choice(other)] {
            assert_eq!(
                servers.observe(LAN, &read(&frame, None), Direction::Arrived, at(3)),
                None
            );
        }
        assert_eq!(servers.kept(LAN, Role::DhcpServer).len(), 1);
        assert_eq!(servers.expire(at(1 + HOUR)), []);
        // A frame of its card with no IPv4 source says nothing.
        let nothing = ethernet::write(ethernet::BROADCAST, PARTNER_CARD, ethernet::ARP, &[0; 28]);
        assert_eq!(
            servers.observe(LAN, &read(&nothing, None), Direction::Arrived, at(4)),
            None
        );
        // And the configured address is still the partner's alone.
        assert_eq!(
            servers.observe(
                LAN,
                &read(&choice(PARTNER_ADDRESS), None),
                Direction::Arrived,
                at(5)
            ),
            None
        );
    }

    /// Verifies: REQ-IDS-39, REQ-IDS-40. Technique: state transition,
    /// boundary. Oracle: RFC 2131 sections 4.1 and 4.4.1 (a selecting
    /// client repeats the offer's transaction and address in its request,
    /// retrying for 129 seconds at most) and the brief linkcontrolplane2's
    /// item 5: a client's choice of this machine's identifier is this
    /// machine's own for [`OFFER_HELD`] after it was seen to send that
    /// offer, and for the [`MOST_OFFERS`] newest; past either, or for an
    /// offer it never sent, it is another server answering in its name.
    #[test]
    fn a_client_s_choice_of_this_machine_is_its_own_for_an_offer_it_was_seen_to_send() {
        let own_offer = |transaction: u32| {
            let mut message = answer(Kind::Offer, Some(OWN), Some(600));
            message.transaction = transaction;
            dhcp([2, 0, 0, 0, 0, 1], OWN, (67, 68), BROADCAST, &message)
        };
        let choice = |transaction: u32| {
            let mut message = request(Some(OWN), Ipv4Addr::UNSPECIFIED);
            message.transaction = transaction;
            dhcp(CLIENT, Ipv4Addr::UNSPECIFIED, (68, 67), BROADCAST, &message)
        };
        let mut servers = Servers::new(&networks());
        assert_eq!(
            servers.observe(LAN, &read(&own_offer(7), None), Direction::Sent, at(0)),
            None
        );
        let held = OFFER_HELD / SECOND;
        assert_eq!(
            servers.observe(LAN, &read(&choice(7), None), Direction::Arrived, at(held)),
            None
        );
        assert!(!raised(&servers, Role::DhcpServer));
        let unoffered = |change: Option<Change>| {
            matches!(
                change,
                Some(Change::Raised { server, .. })
                    if server.evidence == Evidence::Unoffered(CLIENT)
                        && server.address == IpAddr::V4(OWN)
            )
        };
        assert!(unoffered(servers.observe(
            LAN,
            &read(&choice(8), None),
            Direction::Arrived,
            at(held)
        )));
        let mut late = Servers::new(&networks());
        late.observe(LAN, &read(&own_offer(7), None), Direction::Sent, at(0));
        assert!(unoffered(late.observe(
            LAN,
            &read(&choice(7), None),
            Direction::Arrived,
            Moment(OFFER_HELD + 1)
        )));
        // The newest offers alone, and those of their time alone.
        let mut many = Servers::new(&networks());
        for transaction in 0..=u32::try_from(MOST_OFFERS).expect("few") {
            many.observe(
                LAN,
                &read(&own_offer(transaction), None),
                Direction::Sent,
                at(0),
            );
        }
        assert_eq!(
            many.observe(LAN, &read(&choice(1), None), Direction::Arrived, at(1)),
            None
        );
        assert!(unoffered(many.observe(
            LAN,
            &read(&choice(0), None),
            Direction::Arrived,
            at(1)
        )));
        // Offers past their time are forgotten as a new one comes.
        let mut aged = Servers::new(&networks());
        aged.observe(LAN, &read(&own_offer(1), None), Direction::Sent, at(0));
        aged.observe(
            LAN,
            &read(&own_offer(900), None),
            Direction::Sent,
            at(held + 1),
        );
        assert_eq!(
            aged.observe(
                LAN,
                &read(&choice(900), None),
                Direction::Arrived,
                at(held + 1)
            ),
            None
        );
        assert!(unoffered(aged.observe(
            LAN,
            &read(&choice(1), None),
            Direction::Arrived,
            at(held + 1)
        )));
        // An offer it sent on an uplink it joins is remembered never.
        let mut joined = Servers::new(&networks());
        assert_eq!(
            joined.observe(UPLINK, &read(&own_offer(7), None), Direction::Sent, at(0)),
            None
        );
    }

    /// Verifies: REQ-IDS-39. Technique: state-transition, boundary.
    /// Oracle: RFC 2131 section 4.1 (a client repeats its request, 65
    /// seconds at most between two): a client that asks for this machine's
    /// offer again keeps it [`OFFER_HELD`] from its last request, however
    /// long it asks; one that asks later than that is answered in this
    /// machine's name by another server, as far as the watch can tell.
    #[test]
    fn a_client_that_asks_again_keeps_this_machine_s_offer_from_its_last_request() {
        let offer = answer(Kind::Offer, Some(OWN), Some(600));
        let offer = dhcp([2, 0, 0, 0, 0, 1], OWN, (67, 68), BROADCAST, &offer);
        let choice = dhcp(
            CLIENT,
            Ipv4Addr::UNSPECIFIED,
            (68, 67),
            BROADCAST,
            &request(Some(OWN), Ipv4Addr::UNSPECIFIED),
        );
        let mut servers = Servers::new(&networks());
        servers.observe(LAN, &read(&offer, None), Direction::Sent, at(0));
        for times in 1..=3 {
            let asked = Moment(times * OFFER_HELD);
            let packet = read(&choice, None);
            assert_eq!(
                servers.observe(LAN, &packet, Direction::Arrived, asked),
                None
            );
        }
        let late = Moment(4 * OFFER_HELD + 1);
        assert!(matches!(
            servers.observe(LAN, &read(&choice, None), Direction::Arrived, late),
            Some(Change::Raised { server, .. }) if server.evidence == Evidence::Unoffered(CLIENT)
        ));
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
            &answer(Kind::Ack, Some(OWN), Some(600)),
        );
        let packet = read(&own, None);
        assert_eq!(servers.observe(LAN, &packet, Direction::Sent, at(0)), None);
        let packet = read(&offer, None);
        assert!(matches!(
            servers.observe(LAN, &packet, Direction::Arrived, at(0)),
            Some(Change::Raised { first: true, .. })
        ));
        let elsewhere = NetworkId(9);
        assert_eq!(
            servers.observe(elsewhere, &packet, Direction::Arrived, at(0)),
            None
        );
        assert_eq!(servers.kept(elsewhere, Role::DhcpServer), &[]);
    }

    /// One frame on the household's wire.
    #[derive(Debug, Clone, Copy)]
    enum Framed {
        /// The server at `192.168.1.<host>`, or at `fe80::<host>` for a
        /// router, of `role` -- heard from the rogue's card with
        /// `lifetime`, or, for a DHCP server where `heard` is false, chosen
        /// by a client's request.
        Outsider {
            role: Role,
            host: u8,
            heard: bool,
            lifetime: Lifetime,
        },
        /// The first fragment of the rogue's DHCP answer.
        Fragment,
        /// An offer from the partner's card naming one of the partner's
        /// addresses where `named`, else the server at
        /// `192.168.1.<host>`.
        Partner { named: bool, host: u8 },
        /// A client's choice of the partner's address.
        ChoosesPartner,
        /// This machine's own offer, sent out of its card.
        OwnOffer,
        /// A client's choice of this machine's identifier for that offer.
        ChoosesOwn,
    }

    /// Any frame of the wire after `pause` seconds: a short pause mostly,
    /// now and then one past the least time; an outsider's mostly, a few
    /// dozen servers, so that findings fill, every kind of lifetime among
    /// them, nought and for ever; and the partner's, this machine's own and
    /// clients' choices of them between.
    fn framed() -> impl Strategy<Value = (u64, Framed)> {
        let pause = prop_oneof![8 => 0..120_u64, 1 => 3_000..8_000_u64];
        let role = prop_oneof![Just(Role::DhcpServer), Just(Role::Ipv6Router)];
        let lifetime = prop_oneof![
            (0..4_000_u32).prop_map(Lifetime::Seconds),
            Just(Lifetime::Seconds(0)),
            Just(Lifetime::Infinite),
            Just(Lifetime::Unsaid),
        ];
        let outsider = (role, 3..40_u8, proptest::bool::weighted(0.8), lifetime).prop_map(
            |(role, host, heard, lifetime)| Framed::Outsider {
                role,
                host,
                heard,
                lifetime,
            },
        );
        let partner = (proptest::bool::ANY, 3..40_u8)
            .prop_map(|(named, host)| Framed::Partner { named, host });
        let frame = prop_oneof![
            12 => outsider,
            1 => Just(Framed::Fragment),
            2 => partner,
            1 => Just(Framed::ChoosesPartner),
            1 => Just(Framed::OwnOffer),
            1 => Just(Framed::ChoosesOwn),
        ];
        (pause, frame)
    }

    /// The bytes of `framed` and the way they came, and the server its
    /// frame says, by its role, address and lifetime -- none for the
    /// partner's frames and this machine's, or a client's choice of them;
    /// `offered` whether this machine's offer is one a client may still
    /// choose.
    fn bytes_of(
        framed: Framed,
        offered: bool,
    ) -> (Vec<u8>, Direction, Option<(Role, IpAddr, Lifetime)>) {
        let at = |host| Ipv4Addr::new(192, 168, 1, host);
        let lease = |lifetime| match lifetime {
            Lifetime::Seconds(seconds) => Some(seconds),
            Lifetime::Infinite => Some(u32::MAX),
            Lifetime::Unsaid => None,
        };
        let chooses = |chosen: Ipv4Addr| {
            let message = request(Some(chosen), Ipv4Addr::UNSPECIFIED);
            dhcp(CLIENT, Ipv4Addr::UNSPECIFIED, (68, 67), BROADCAST, &message)
        };
        let arrived = Direction::Arrived;
        match framed {
            Framed::Outsider {
                role: Role::Ipv6Router,
                host,
                lifetime,
                ..
            } => {
                let source = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, u16::from(host));
                let (router, options, said) = match lifetime {
                    Lifetime::Seconds(seconds) => {
                        (u16::try_from(seconds).expect("short"), Vec::new(), lifetime)
                    }
                    Lifetime::Infinite => (0, servers_for(u32::MAX), lifetime),
                    Lifetime::Unsaid => (0, Vec::new(), Lifetime::Seconds(0)),
                };
                let frame = advertisement(source, 255, 0, router, &options, false);
                let said = (Role::Ipv6Router, IpAddr::V6(source), said);
                (frame, arrived, Some(said))
            }
            Framed::Outsider {
                host,
                heard: true,
                lifetime,
                ..
            } => {
                let message = answer(Kind::Offer, Some(at(host)), lease(lifetime));
                let frame = dhcp(ROGUE, at(host), (67, 68), BROADCAST, &message);
                let said = (Role::DhcpServer, IpAddr::V4(at(host)), lifetime);
                (frame, arrived, Some(said))
            }
            Framed::Outsider { host, .. } => {
                let said = (Role::DhcpServer, IpAddr::V4(at(host)), Lifetime::Unsaid);
                (chooses(at(host)), arrived, Some(said))
            }
            Framed::Fragment => {
                let message = answer(Kind::Offer, Some(ROGUE_ADDRESS), Some(60));
                let frame = first_fragment(&message, (67, 68), 16, 0);
                let said = (
                    Role::DhcpServer,
                    IpAddr::V4(ROGUE_ADDRESS),
                    Lifetime::Unsaid,
                );
                (frame, arrived, Some(said))
            }
            Framed::Partner { named, host } => {
                let (source, identifier) = if named {
                    (PARTNER_ADDRESS, VIRTUAL_ADDRESS)
                } else {
                    (PARTNER_ADDRESS, at(host))
                };
                let message = answer(Kind::Offer, Some(identifier), Some(600));
                let frame = dhcp(PARTNER_CARD, source, (67, 68), BROADCAST, &message);
                let said = (!named).then_some((
                    Role::DhcpServer,
                    IpAddr::V4(identifier),
                    Lifetime::Seconds(600),
                ));
                (frame, arrived, said)
            }
            Framed::ChoosesPartner => (chooses(PARTNER_ADDRESS), arrived, None),
            Framed::OwnOffer => {
                let message = answer(Kind::Offer, Some(OWN), Some(600));
                let frame = dhcp([2, 0, 0, 0, 0, 1], OWN, (67, 68), BROADCAST, &message);
                (frame, Direction::Sent, None)
            }
            Framed::ChoosesOwn => {
                let said =
                    (!offered).then_some((Role::DhcpServer, IpAddr::V4(OWN), Lifetime::Unsaid));
                (chooses(OWN), arrived, said)
            }
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-IDS-40, REQ-IDS-41. Technique: property. Oracle:
        /// invariant (the brief linkcontrolplane2's item 2 and its Tests):
        /// no sequence of frames on the wire, as the capture hands them --
        /// an outsider's, heard or chosen, in fragments or from the
        /// partner's card, the partner's own, this machine's own offers and
        /// clients' choices of either -- ends a finding before its time:
        /// [`LEAST`] after the last frame of a server it kept, and the end
        /// every lifetime a kept server gave says ([`Until::later`], each
        /// one's own); a frame of the partner's or this machine's changes
        /// no finding at all; a finding that let a server go for room is
        /// never cleared; and the lines a finding says in any [`LEAST`]
        /// are at most [`MOST_LINES`].
        #[test]
        fn no_frames_end_a_finding_before_its_time_nor_say_more_lines_than_the_bound(
            frames in proptest::collection::vec(framed(), 1..400),
        ) {
            let mut servers = Servers::new(&networks());
            let mut now = Moment(0);
            // Each role's lines, by their moments; each role's kept
            // servers since it was last raised: an address's end, and its
            // last frame; when this machine's offer was last made or asked
            // for again.
            let mut lines: Vec<(Role, Moment)> = Vec::new();
            let mut owed: Vec<(Role, IpAddr, Until, Moment)> = Vec::new();
            let mut let_go = [false; 2];
            let mut offer: Option<Moment> = None;
            let index = |role: Role| usize::from(role == Role::DhcpServer);
            for (pause, framed) in frames {
                now = now.after(pause * SECOND);
                for change in servers.expire(now) {
                    let (Change::Cleared { role, .. }
                    | Change::Raised { role, .. }
                    | Change::Crowded { role, .. }) = change;
                    prop_assert!(matches!(change, Change::Cleared { .. }), "{change:?}");
                    lines.push((role, now));
                    prop_assert!(!let_go[index(role)], "a finding that let one go cleared");
                    for (_, address, until, last) in owed.iter().filter(|owed| owed.0 == role) {
                        prop_assert!(until.ran_out(now), "{address} cleared before its end");
                        prop_assert!(now.since(*last) >= LEAST, "{address} cleared early");
                    }
                    owed.retain(|owed| owed.0 != role);
                }
                let offered = offer.is_some_and(|at| now.since(at) <= OFFER_HELD);
                let (frame, came, said) = bytes_of(framed, offered);
                match framed {
                    Framed::OwnOffer => offer = Some(now),
                    Framed::ChoosesOwn if offered => offer = Some(now),
                    _ => {}
                }
                let before: Vec<Vec<Kept>> =
                    Role::ALL.iter().map(|role| servers.kept(LAN, *role).to_vec()).collect();
                let change = servers.observe(LAN, &read(&frame, None), came, now);
                let Some((role, address, lifetime)) = said else {
                    prop_assert_eq!(change, None, "{:?}", framed);
                    let after: Vec<Vec<Kept>> =
                        Role::ALL.iter().map(|role| servers.kept(LAN, *role).to_vec()).collect();
                    prop_assert_eq!(&before, &after, "{:?}", framed);
                    continue;
                };
                if change.is_some() {
                    lines.push((role, now));
                }
                let was = &before[usize::from(role == Role::DhcpServer)];
                let was_kept = was.iter().any(|kept| kept.address == address);
                // Full, and a new server raised: one was let go for room.
                let raised = matches!(change, Some(Change::Raised { .. }));
                if was.len() == MOST_SERVERS && !was_kept && raised {
                    let_go[index(role)] = true;
                }
                let kept = servers.kept(LAN, role);
                prop_assert!(
                    kept.len() == MOST_SERVERS || kept.iter().any(|kept| kept.address == address),
                    "{framed:?} neither kept nor crowded"
                );
                if kept.iter().any(|kept| kept.address == address) {
                    let until = Until::of(lifetime, now);
                    match owed.iter_mut().find(|owed| owed.0 == role && owed.1 == address) {
                        Some(owed) => {
                            owed.2 = owed.2.later(until);
                            owed.3 = now;
                        }
                        None => owed.push((role, address, until, now)),
                    }
                }
            }
            for role in Role::ALL {
                let moments: Vec<Moment> =
                    lines.iter().filter(|line| line.0 == role).map(|line| line.1).collect();
                for (place, start) in moments.iter().enumerate() {
                    let within = moments[place..]
                        .iter()
                        .take_while(|moment| moment.since(*start) < LEAST)
                        .count();
                    prop_assert!(within <= MOST_LINES, "{within} lines of {role:?} within an hour");
                }
            }
        }
    }
}
