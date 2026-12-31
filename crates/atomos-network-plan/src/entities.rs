// SPDX-License-Identifier: Apache-2.0

//! The entities of a plan, and the plan that holds them: tables that name
//! each other, as the kernel's own objects do -- a link by its name, an
//! address by the link it is on -- so that each entity is written once and
//! the reconciler compares each with what the kernel says one by one.

use std::net::IpAddr;

use atomos_ip_address::{Family, Prefix};
use serde::{Deserialize, Serialize};

use crate::authentication::Authentication;
use crate::bridge::{Port, Vlans};
use crate::cards::Card;
use crate::names::{Country, InterfaceName, SecretReference, VlanId};
use crate::renewal::{Renewal, Veto};

/// A machine's network plan.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    /// The machine the plan is for, by its host name: said in the journal
    /// beside what the reconciler does, never acted on.
    pub machine: String,
    /// The networks, each once.
    pub networks: Vec<Network>,
    /// Every link the plan declares: the cards the hardware brings, and
    /// what the reconciler makes on them.
    pub links: Vec<Link>,
    /// The addresses the machine has of its own on its links, whatever
    /// learns none from its network.
    pub addresses: Vec<Address>,
    /// The routes the plan declares; a learnt network's routes are facts
    /// of its lease, not the plan's.
    pub routes: Vec<Route>,
    /// The routing rules: the ways out's places (Q-272).
    pub rules: Vec<Rule>,
    /// The `PPPoE` sessions a provider is dialled with (Q-112).
    pub sessions: Vec<Session>,
    /// The wireless networks the machine joins.
    pub wlans: Vec<Wlan>,
    /// What the machine is as a member of a router pair: its VRRP groups
    /// and what it holds them by (RFC 9568; decision 0151); none where it
    /// is no member.
    pub vrrp: Option<Vrrp>,
    /// The units whose run defers a session's renewal (roadmap M21.33):
    /// the machine's backups, replications and updates, each once.
    pub vetoes: Vec<Veto>,
    /// The country the machine is in, whose regulatory domain its radios
    /// obey (Q-067, Q-518): none where the configuration derives none, and
    /// the kernel keeps its world domain, the most restrictive.
    pub country: Option<Country>,
}

impl Plan {
    /// The links whose neighbours the machine hears by LLDP (IEEE
    /// 802.1AB): every wired card the plan declares, in the order it
    /// declares them -- the one answer every step that differs by it reads
    /// (roadmap M21.6), and no setting of its own.
    ///
    /// Derived, as decision 0085 has it: LLDP is received on every port and
    /// never sent, and what leads to a provider is confirmed by what its
    /// side tells. A neighbour's frame goes to a group address no bridge
    /// forwards, so it is heard on the card it came in by and nowhere else:
    /// on a card that is a bridge's port or a bond's member as on one of its
    /// own -- the kernel passes a frame of a link-local address up on the
    /// card it came by (`br_handle_frame`, `bond_handle_frame`) --, never on
    /// the bridge, the bond or a link made on a card. A wireless card hears
    /// its access point, which sends no LLDP.
    pub fn neighbours_heard(&self) -> impl Iterator<Item = &InterfaceName> {
        self.links
            .iter()
            .filter(|link| matches!(link.kind, LinkKind::Ethernet { .. }))
            .map(|link| &link.name)
    }

    /// The secret `network` comes up with, and the vault entry it is in:
    /// a `PPPoE` session's password, a wireless network's passphrase, or
    /// the private key of the `WireGuard` link the network is on -- none
    /// for a network that needs none, or that the plan does not declare.
    ///
    /// The one answer of which network's secret is which (REQ-VAULT-138):
    /// the keyring answers the atomos Network Manager's request for a
    /// network's secret by it alone, and the reconciler asks by it.
    #[must_use]
    pub fn secret(&self, network: &InterfaceName) -> Option<(Secret, &SecretReference)> {
        if let Some(session) = self
            .sessions
            .iter()
            .find(|session| &session.network == network)
        {
            return Some((Secret::Password, &session.password));
        }
        if let Some(wlan) = self.wlans.iter().find(|wlan| &wlan.network == network) {
            return Some((Secret::Passphrase, &wlan.passphrase));
        }
        let link = &self
            .networks
            .iter()
            .find(|declared| &declared.name == network)?
            .link;
        self.links
            .iter()
            .find(|declared| &declared.name == link)
            .and_then(|declared| match &declared.kind {
                LinkKind::Wireguard { key, .. } => Some((Secret::PrivateKey, key)),
                _ => None,
            })
    }
}

/// What a network's secret is, by what it brings the network up with
/// ([`Plan::secret`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Secret {
    /// A `PPPoE` session's password, which its line's engine
    /// authenticates with (RFC 1334, RFC 1994).
    Password,
    /// A wireless network's passphrase, which its card joins with (WPA2 or
    /// WPA3 Personal).
    Passphrase,
    /// The private key of the `WireGuard` link the network is on.
    PrivateKey,
}

impl Secret {
    /// Every kind of secret.
    pub const ALL: [Self; 3] = [Self::Password, Self::Passphrase, Self::PrivateKey];

    /// How it is said.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Passphrase => "passphrase",
            Self::PrivateKey => "private key",
        }
    }
}

/// A network: its name, the link its traffic is on, how it is addressed
/// and whether the machine leaves through it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    /// Its name, which every rule and service names it by.
    pub name: InterfaceName,
    /// The link its addresses are on: a link of the plan, or -- for a
    /// network that is a `PPPoE` session -- the session's own, which is made
    /// when the session is, and named after the network.
    pub link: InterfaceName,
    /// How it is addressed.
    pub addressing: Addressing,
    /// Whether the machine leaves through it, and in which place.
    pub way_out: Option<WayOut>,
    /// The resolvers it is told to ask beside an address of its own, which
    /// no server of the network tells it.
    pub resolvers: Vec<IpAddr>,
}

/// How a network is addressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Addressing {
    /// By the plan's [`Address`]es, on the network's link: the machine is
    /// the network's authority for them (RFC 5227, section 2.4).
    Fixed,
    /// By the network's DHCP server, learnt by its link's engine.
    Learnt,
    /// By the session its [`Session`] dials.
    Session,
}

/// A way out: a network the internet is behind, which the machine's
/// default route leaves through (Q-330).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WayOut {
    /// Its place among several ways out (Q-272); none for a machine's one
    /// way out, whose default route is the main table's.
    pub place: Option<Place>,
    /// The TCP congestion control its default routes name -- the plan's
    /// and the one its lease makes --, which the kernel loads as the route
    /// is written ([`CongestionControl`]); none where they keep the
    /// kernel's default.
    pub congestion: Option<CongestionControl>,
}

/// A TCP congestion control a way out's default routes name
/// (`RTAX_CC_ALGO`), by the name the kernel registers it under: a fact of
/// the image the build writes into the plan, never a list the service
/// reads of the kernel -- which names only what is loaded, and the module
/// of one built as a module is loaded by the route that names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CongestionControl {
    /// BBR (Cardwell et al., "BBR: Congestion-Based Congestion Control",
    /// ACM Queue 14(5), 2016; `tcp_bbr` since Linux 4.9): it models the
    /// path's bottleneck rate and round trip rather than reading a lost
    /// packet as congestion.
    Bbr,
}

impl CongestionControl {
    /// Every congestion control a plan may name.
    pub const ALL: [Self; 1] = [Self::Bbr];

    /// Its word: the name the kernel registers it under, which a route
    /// names.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Bbr => "bbr",
        }
    }

    /// The kernel's module that registers it: the one the kernel loads
    /// itself for a writer of a route that names it and holds
    /// `CAP_NET_ADMIN` in the first user namespace
    /// (`tcp_ca_find_autoload`, `request_module("tcp_%s")`; measurement
    /// 0397), and which every image's kernel carries.
    #[must_use]
    pub fn module(self) -> &'static str {
        match self {
            Self::Bbr => "tcp_bbr",
        }
    }
}

/// The congestion control the build names on every way out's default
/// routes (roadmap M5.26, D-20261224-0545-5, measurement 0397): what the
/// machine itself sends and serves over a long path that loses a packet
/// now and then keeps its rate, where CUBIC, the kernel's default, reads
/// each loss as congestion. Every other route keeps the kernel's default.
pub const WAY_OUT_CONGESTION: CongestionControl = CongestionControl::Bbr;

/// The place of one of several ways out (Q-272): its routes in a table of
/// its own, and the three rules that ask that table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Place {
    /// The metric of its default route.
    pub metric: u32,
    /// Its routing table, which is also the firewall's mark for it.
    pub table: u32,
}

/// A link: a card the hardware brings, or one the reconciler makes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Link {
    /// Its name.
    pub name: InterfaceName,
    /// What it is.
    pub kind: LinkKind,
    /// The bond or bridge it is a member of.
    pub master: Option<InterfaceName>,
}

/// What a link is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum LinkKind {
    /// A wired card, named by the `.link` file of its socket: the hardware
    /// makes it, and nothing deletes it.
    Ethernet {
        /// How the hardware knows it, whatever it is named.
        card: Card,
    },
    /// A wireless card, named the same way.
    Wireless {
        /// How the hardware knows it, whatever it is named.
        card: Card,
    },
    /// A bond of cards (Q-116), whose members name it as their master.
    Bond {
        /// How its members share the traffic.
        mode: BondMode,
    },
    /// A VLAN device on its parent.
    Vlan {
        /// The link it is on.
        parent: InterfaceName,
        /// Its id.
        id: VlanId,
    },
    /// A bridge, whose ports name it as their master.
    Bridge {
        /// Whether its ports filter by VLAN.
        vlan_filtering: bool,
        /// Whether it learns the source of a link-local frame
        /// (`01:80:c2:00:00:0X`, the kernel's `no_linklocal_learn` off):
        /// off on a bridge whose ports authenticate by IEEE 802.1X, so that
        /// an unauthorised supplicant's EAPOL frames make no entry of its
        /// forwarding database (REQ-NET-623, roadmap M5.72).
        link_local_learning: bool,
        /// Its own VLANs, as the machine's port onto it: those the
        /// machine's own links on it -- the bridge, its VLAN devices --
        /// send and receive. None where it does not filter by VLAN.
        vlans: Vlans,
        /// Its ports as the plan sets them, each once; a member the plan
        /// sets nothing of is a port as it joined ([`Port::joined`]).
        ports: Vec<Port>,
    },
    /// A link that carries nothing out: an address of the machine's own
    /// that no card has to be up for.
    Dummy,
    /// A link of its own hardware address on its parent.
    Macvlan {
        /// The link it is on.
        parent: InterfaceName,
        /// How it shares its parent.
        mode: MacvlanMode,
    },
    /// A `WireGuard` interface (Q-132).
    Wireguard {
        /// The UDP port it answers on.
        port: u16,
        /// The vault entry its private key is.
        key: SecretReference,
        /// Its peers.
        peers: Vec<Peer>,
        /// The link of the network whose wire it is beside (Q-017, Q-132):
        /// the wire's clients reach its peers as neighbours, the wire
        /// answering ARP for them. None for a tunnel of its own.
        beside: Option<InterfaceName>,
    },
}

/// How a bond's members share the traffic (Q-116), as the kernel's bonding
/// driver names each mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BondMode {
    /// IEEE 802.3ad, negotiated with the switch: `802.3ad`.
    Lacp,
    /// One member carries everything: `active-backup`.
    ActiveBackup,
    /// Every member in turn: `balance-rr`.
    BalanceRr,
    /// A member chosen by a hash of the addresses: `balance-xor`.
    BalanceXor,
    /// Outgoing traffic shared by load: `balance-tlb`.
    BalanceTlb,
    /// Both directions shared by load: `balance-alb`.
    BalanceAlb,
}

/// How a macvlan link shares its parent, as the kernel names each mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MacvlanMode {
    /// Its frames to another macvlan link of the parent go out and are
    /// not delivered to it: `private`.
    Private,
    /// Its frames to another macvlan link of the parent go to the switch:
    /// `vepa`.
    Vepa,
    /// The links of one parent reach each other directly: `bridge`.
    Bridge,
    /// The one link of its parent, which hands it every frame the kernel
    /// gives no VLAN device of the parent, wearing the parent's hardware
    /// address: `passthru`. The interface of a network that arrives
    /// untagged on a port that carries VLANs as well, so that no packet tap
    /// of the network's sees a VLAN's frame (measurement 0487). Made with
    /// `nopromisc`: the parent keeps the card's filter of hardware
    /// addresses, as it had with the network on it, rather than being put
    /// into promiscuous mode, which hands the machine every frame the
    /// switch floods.
    Passthru,
}

/// One peer of a `WireGuard` link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Peer {
    /// Its public key, as `wg pubkey` prints it: a name, which is no secret.
    pub public: String,
    /// What it may send from.
    pub allowed: Vec<Prefix>,
    /// Where it is reached, `<host>:<port>`, where this machine dials it.
    pub endpoint: Option<String>,
    /// How often the way to it is kept open, in seconds, where nothing
    /// reaches this machine but what it sends.
    pub keepalive: Option<u16>,
}

/// An address of the machine's own on a link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Address {
    /// The link it is on.
    pub link: InterfaceName,
    /// The address, and the length of its network's prefix.
    pub local: Prefix,
}

/// A route the plan declares.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    /// Where to.
    pub destination: Prefix,
    /// The router it goes through, of the destination's family; none for a
    /// destination on the link itself.
    pub gateway: Option<IpAddr>,
    /// The link it leaves by.
    pub link: InterfaceName,
    /// Its table: the main table, 254, a way out's own, or a tunnel's.
    pub table: u32,
    /// Its metric: the lower is taken first.
    pub metric: u32,
}

/// The metric the kernel holds a route of `family` at, asked with
/// `metric`: an IPv6 route asked with none has the user's default, 1024
/// (`IP6_RT_PRIO_USER`); every other as it was asked.
#[must_use]
pub fn held_metric(family: Family, metric: u32) -> u32 {
    match (family, metric) {
        (Family::Ipv6, 0) => 1024,
        _ => metric,
    }
}

impl Route {
    /// Its metric as the kernel holds it ([`held_metric`]).
    #[must_use]
    pub fn held_metric(&self) -> u32 {
        held_metric(self.destination.family(), self.metric)
    }
}

/// A routing rule, of one family: the kernel keeps each family's rules
/// apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// The family whose packets it applies to.
    pub family: Family,
    /// When it is asked: the lower first.
    pub priority: u32,
    /// The table it asks.
    pub table: u32,
    /// The firewall's mark a packet must carry for it to apply, if any.
    pub mark: Option<u32>,
    /// A route of a prefix this long or shorter found by it is passed over:
    /// `0` asks the table for everything but its default route.
    pub suppress_prefix_length: Option<u8>,
}

/// How long a `PPPoE` session's line may receive nothing before an
/// LCP Echo-Request asks whether it is there (decision 0145, the watch):
/// the one value of every writer -- NetworkManager's profile today, the
/// engine's client from roadmap M21.9 on.
pub const WATCH_INTERVAL: std::time::Duration = std::time::Duration::from_secs(10);

/// How many Echo-Requests in a row go unanswered, while nothing else came,
/// before a `PPPoE` session's line is dead (decision 0145, the watch).
pub const WATCH_FAILURES: u8 = 3;

/// A `PPPoE` session (Q-112): a network the machine dials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Session {
    /// The network the session is.
    pub network: InterfaceName,
    /// The link it is dialled over.
    pub over: InterfaceName,
    /// The account it logs in as.
    pub username: String,
    /// The methods it proves who it is by: CHAP, and PAP beside it only
    /// where the configuration acknowledges it (A-7, Q-547's answer).
    pub authentication: Authentication,
    /// The vault entry its password is.
    pub password: SecretReference,
    /// When it is renewed before its provider's deadline (roadmap M21.33,
    /// Q-588).
    pub renewal: Renewal,
}

/// A wireless network the machine joins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Wlan {
    /// The network it is.
    pub network: InterfaceName,
    /// The card it is joined with.
    pub link: InterfaceName,
    /// Its SSID.
    pub ssid: String,
    /// The vault entry its passphrase is.
    pub passphrase: SecretReference,
}

/// What the machine is as a member of a router pair (RFC 9568; decision
/// 0151): its VRRP groups, which move together, and what it holds all of
/// them by, once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Vrrp {
    /// This member's priority, 2 to 254: the highest eligible member is
    /// active, and 1 is what an ineligible one says.
    pub priority: u8,
    /// Its partner's priority, 2 to 254, never its own.
    pub partner: u8,
    /// The time between the members' life signs, in centiseconds: 1 to
    /// 4095 (RFC 9568, section 5.2.7), the same on both members.
    pub interval: u16,
    /// The intervals this member is eligible for before it preempts its
    /// partner (decision 0151, whose default is ten).
    pub preemption_delay: u16,
    /// Its groups, one at least.
    pub groups: Vec<VrrpGroup>,
}

/// A VRRP group the machine is a member of (RFC 9568).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VrrpGroup {
    /// The link it is on.
    pub link: InterfaceName,
    /// Its virtual router's id, 1 to 255, once among the member's groups.
    pub id: u8,
    /// The addresses its active member holds.
    pub addresses: Vec<Prefix>,
}

/// An element of one of the firewall's sets, as enforcement puts it there
/// (research section 4.6, layer E): a run-time entity, never a plan's, and
/// defined here so that the reconciler, the firewall's writer and the
/// agents that ask for one share it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnforcementElement {
    /// The set, by the name the ruleset gives it.
    pub set: String,
    /// The addresses it holds.
    pub element: Prefix,
    /// How long it holds them, in seconds; none for as long as the machine
    /// runs.
    pub timeout: Option<u32>,
    /// Why: the decision that put it there, said in the journal.
    pub cause: String,
}
