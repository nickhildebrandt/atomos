// SPDX-License-Identifier: Apache-2.0

//! The networks the engine watches, each its own (strand C section 2 of the
//! study ownids): one program for every network, each with its own
//! `HOME_NET` -- the prefixes the plan gives it -- and `EXTERNAL_NET`,
//! everything else, so that a flow from the guests' network into the
//! household's is the household's inbound and the guests' outbound, as a
//! tenant per network would judge it, at the memory of one engine.
//!
//! A network also names the router's socket its frames come by, as the
//! machine's settings name it, and this machine's own IPv4 addresses on
//! it, so that what the engine says of a server of the link that is not
//! this machine ([`crate::servers`]) names the port to look at and tells a
//! client's request of this machine's DHCP server from one of another's.
//! It says whether this machine serves it -- its DHCP server and its
//! router -- or joins it, as an uplink is joined: only on a network it
//! serves is another server a rogue, as on an uplink the provider's server
//! is the one the machine asks. And it names this machine's partners
//! there, the other member of a router pair, whose DHCP server is the
//! project's own (decision 0128): each by its card and its IPv4 addresses
//! there -- its own and the pair's virtual one --, as the configuration
//! gives them, never as a frame says ([`Partner`]).
//!
//! A network also says how its hosts join overlapping fragments and
//! segments: a [`Policy`] per prefix of its destinations, the longest
//! prefix deciding, and [`Policy::Linux`] where none is named -- a router
//! knows its networks' hosts only by their class.

use std::net::{IpAddr, Ipv4Addr};

use atomos_ip_address::Prefix;
use atomos_packet::ethernet;

use crate::policy::Policy;

/// A partner of this machine on a network it serves, the other member of
/// its router pair (decision 0128), as the configuration names it: a
/// frame is its only where it comes from its card and says one of its
/// addresses; no frame adds to them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Partner {
    /// Its card's hardware address.
    pub card: ethernet::Address,
    /// Its IPv4 addresses on the network: its own and the pair's virtual
    /// one, which its DHCP server may name itself by.
    pub addresses: Vec<Ipv4Addr>,
}

/// A network's number in its [`Networks`]: what a flow is keyed by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct NetworkId(pub u16);

/// A network the engine watches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Network {
    name: String,
    home: Vec<Prefix>,
    policies: Vec<(Prefix, Policy)>,
    socket: String,
    own: Vec<Ipv4Addr>,
    serves: bool,
    partners: Vec<Partner>,
}

impl Network {
    /// The network `name` whose own addresses are `home`, its hosts of
    /// the default policy.
    #[must_use]
    pub fn new(name: &str, home: Vec<Prefix>) -> Self {
        Self {
            name: name.to_owned(),
            home: home.into_iter().map(Prefix::network).collect(),
            policies: Vec::new(),
            socket: String::new(),
            own: Vec::new(),
            serves: false,
            partners: Vec::new(),
        }
    }

    /// The network with its frames coming by the router's socket
    /// `socket`, as the machine's settings name it -- its card's hardware
    /// address or its slot -- and `own` this machine's IPv4 addresses on
    /// it, none where it holds none there.
    #[must_use]
    pub fn on(mut self, socket: &str, own: Vec<Ipv4Addr>) -> Self {
        socket.clone_into(&mut self.socket);
        self.own = own;
        self
    }

    /// The network served by this machine, `partners` the other members
    /// of its router pair there, none where it has none.
    #[must_use]
    pub fn serving(mut self, partners: Vec<Partner>) -> Self {
        self.serves = true;
        self.partners = partners;
        self
    }

    /// Whether this machine serves it, rather than joins it.
    #[must_use]
    pub const fn serves(&self) -> bool {
        self.serves
    }

    /// This machine's partners on it.
    #[must_use]
    pub fn partners(&self) -> &[Partner] {
        &self.partners
    }

    /// The router's socket its frames come by; empty where none is named.
    #[must_use]
    pub fn socket(&self) -> &str {
        &self.socket
    }

    /// This machine's own IPv4 addresses on it.
    #[must_use]
    pub fn own(&self) -> &[Ipv4Addr] {
        &self.own
    }

    /// The network with the hosts of `prefix` joining by `policy`.
    #[must_use]
    pub fn with_policy(mut self, prefix: Prefix, policy: Policy) -> Self {
        self.policies.push((prefix.network(), policy));
        self.policies
            .sort_by_key(|(prefix, _)| std::cmp::Reverse(prefix.length()));
        self
    }

    /// Its name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Its own prefixes.
    #[must_use]
    pub fn home(&self) -> &[Prefix] {
        &self.home
    }

    /// The policies of overlap named for its hosts, the longest prefix
    /// first.
    #[must_use]
    pub fn policies(&self) -> &[(Prefix, Policy)] {
        &self.policies
    }

    /// Whether `address` is one of its own (`HOME_NET`).
    #[must_use]
    pub fn is_home(&self, address: IpAddr) -> bool {
        self.home.iter().any(|prefix| prefix.contains(address))
    }

    /// The policy the host `destination` joins overlaps by: that of the
    /// longest of its prefixes that holds it, else [`Policy::default`].
    #[must_use]
    pub fn policy(&self, destination: IpAddr) -> Policy {
        self.policies
            .iter()
            .find(|(prefix, _)| prefix.contains(destination))
            .map_or_else(Policy::default, |(_, policy)| *policy)
    }

    /// The two address variables a rule's header names, as the rule
    /// reader's table takes them: `HOME_NET` the network's prefixes as a
    /// group, `EXTERNAL_NET` everything else.
    #[must_use]
    pub fn variables(&self) -> [(&'static str, String); 2] {
        let home = self
            .home
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        [
            ("HOME_NET", format!("[{home}]")),
            ("EXTERNAL_NET", "!$HOME_NET".to_owned()),
        ]
    }
}

/// Every network the engine watches, each at its number.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Networks {
    networks: Vec<Network>,
}

/// More networks than a [`NetworkId`] numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("more than 65,536 networks to watch")]
pub struct TooManyNetworks;

impl Networks {
    /// None yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// `network` added: its number.
    ///
    /// # Errors
    ///
    /// [`TooManyNetworks`] past 65,536 of them.
    pub fn add(&mut self, network: Network) -> Result<NetworkId, TooManyNetworks> {
        let id = u16::try_from(self.networks.len()).map_err(|_| TooManyNetworks)?;
        self.networks.push(network);
        Ok(NetworkId(id))
    }

    /// The network of number `id`.
    #[must_use]
    pub fn get(&self, id: NetworkId) -> Option<&Network> {
        self.networks.get(usize::from(id.0))
    }

    /// How many there are.
    #[must_use]
    pub fn len(&self) -> usize {
        self.networks.len()
    }

    /// Whether there is none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.networks.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use atomos_ip_address::Prefix;

    use super::{Network, NetworkId, Networks, Partner, TooManyNetworks};
    use crate::policy::Policy;

    fn prefix(text: &str) -> Prefix {
        text.parse().expect("a prefix")
    }

    fn address(text: &str) -> IpAddr {
        text.parse().expect("an address")
    }

    /// Verifies: REQ-IDS-20, REQ-IDS-41. Technique: partition. Oracle: specification.
    #[test]
    fn a_network_s_variables_are_its_own_prefixes_and_everything_else() {
        let network = Network::new(
            "household",
            vec![prefix("192.168.1.7/24"), prefix("2001:db8:1::5/64")],
        );
        assert_eq!(network.name(), "household");
        assert_eq!(
            network.variables(),
            [
                ("HOME_NET", "[192.168.1.0/24,2001:db8:1::/64]".to_owned()),
                ("EXTERNAL_NET", "!$HOME_NET".to_owned()),
            ]
        );
        assert_eq!(network.home().len(), 2);
        assert_eq!((network.socket(), network.own()), ("", &[][..]));
        let on = network.clone().on(
            "pci-0000:03:00.0",
            vec!["192.168.1.1".parse().expect("an address")],
        );
        assert_eq!(on.socket(), "pci-0000:03:00.0");
        assert_eq!(
            on.own(),
            ["192.168.1.1"
                .parse::<std::net::Ipv4Addr>()
                .expect("an address")]
        );
        // Joined, as an uplink is, until served; served with its partners.
        assert!(!on.serves());
        let partner = Partner {
            card: [0x02, 0, 0, 0, 0, 0x02],
            addresses: vec!["192.168.1.2".parse().expect("an address")],
        };
        let served = on.serving(vec![partner.clone()]);
        assert!(served.serves());
        assert_eq!(served.partners(), [partner]);
        assert!(network.is_home(address("192.168.1.200")));
        assert!(network.is_home(address("2001:db8:1::9")));
        assert!(!network.is_home(address("192.168.2.1")));
        assert!(!network.is_home(address("2001:db8:2::9")));
    }

    /// Verifies: REQ-IDS-17. Technique: partition. Oracle: specification.
    #[test]
    fn a_destination_s_policy_is_its_longest_prefix_s_else_linux() {
        let network = Network::new("household", vec![prefix("10.0.0.0/8")])
            .with_policy(prefix("10.0.0.0/8"), Policy::Windows)
            .with_policy(prefix("10.1.0.0/16"), Policy::Bsd);
        assert_eq!(network.policy(address("10.1.2.3")), Policy::Bsd);
        assert_eq!(network.policy(address("10.2.2.3")), Policy::Windows);
        assert_eq!(network.policy(address("192.0.2.1")), Policy::Linux);
    }

    /// Verifies: REQ-IDS-20. Technique: boundary. Oracle: specification.
    #[test]
    fn networks_are_numbered_in_their_order_up_to_65536() {
        let mut networks = Networks::new();
        assert!(networks.is_empty());
        for expected in 0..=u16::MAX {
            let id = networks.add(Network::new("n", Vec::new())).expect("added");
            assert_eq!(id, NetworkId(expected));
        }
        assert_eq!(networks.len(), 65_536);
        assert_eq!(
            networks.add(Network::new("n", Vec::new())),
            Err(TooManyNetworks)
        );
        assert_eq!(networks.get(NetworkId(7)).map(Network::name), Some("n"));
        assert_eq!(Networks::new().get(NetworkId(0)), None);
    }
}
