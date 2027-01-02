// SPDX-License-Identifier: Apache-2.0

//! A configuration built for one machine, whose wiring is known when it is
//! built (Q-034, Q-052).
//!
//! An image describes a system, and which socket each network is on is the
//! machine's -- recorded in its settings file, by the installer, against the
//! machine in front of it. A virtual machine's sockets are whatever its
//! hypervisor was told: for it the build is given the settings, and writes the profiles
//! the installer would. Or the configuration names the sockets itself, when
//! every machine it builds has the same ones (Q-119). Made by whoever reads
//! the settings -- this crate depends on nothing (§5) -- and carried here, so
//! that the modules that write them see one configuration.

use atomos_network_plan::{Card, Found, HardwareAddress};

use crate::schema::Config;

/// What a configuration knows once it is built for one machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Machine {
    /// The machine's name, as its settings give it.
    pub hostname: String,
    /// The files that bind its networks to its sockets.
    pub profiles: Vec<Profile>,
    /// The networks those files bind: every one, or -- on a machine an
    /// installer will bind the rest of -- those the configuration names a
    /// socket for.
    pub bound: Vec<String>,
    /// The networks that arrive on their socket tagged with their VLAN id. One
    /// that arrives untagged is the socket itself -- or a link of its own
    /// above it, where the socket carries a tagged one as well (measurement
    /// 0487) -- and carries no tag on this machine, whatever id the network
    /// has.
    pub tagged: Vec<String>,
    /// The networks whose socket is a bond of sockets (Q-116).
    pub bonds: Vec<Bonded>,
    /// The socket each bound network is on, as the settings name it: a
    /// hardware address, a PCI slot (`pci-0000:00:10.0`) or a bond's name.
    /// What a test run gives the machine to find its networks on.
    pub sockets: Vec<(String, String)>,
    /// Where the machine found each card its settings bind by its hardware
    /// address, as the settings' `adapters` and the configuration's record
    /// it (attack-r13-2): an address alone is any adapter's that says it.
    pub adapters: Vec<(HardwareAddress, Found)>,
}

/// The atomos Network Manager's unit, on a machine whose links it owns
/// ([`Subsystem::AtomosNetworkManager`]).
pub const NETWORK_MANAGER_UNIT: &str = "atomos-network-manager.service";

/// What owns a machine's links, addresses and routes: the one choice every
/// step of an image that differs between the two reads ([decision
/// 0338](../../../docs/decisions/0338-the-network-manager-s-preview-is-a-parameter-of-the-test-world.md)).
/// Never both: no image carries two subsystems.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Subsystem {
    /// NetworkManager, from one keyfile per network: every image that
    /// ships until the switch (roadmap M21.27).
    NetworkManager,
    /// The atomos Network Manager, from the network plan (decision 0121):
    /// the preview, which only `atomos test`'s world asks for, until the
    /// switch makes it every image's and this choice goes.
    AtomosNetworkManager,
}

impl Subsystem {
    /// What owns `config`'s links: the subsystem the build that reads it
    /// was asked for ([`Config::subsystem`]) -- NetworkManager for every
    /// image that ships. The one function every step that differs asks.
    #[must_use]
    pub const fn of(config: &Config) -> Self {
        config.subsystem
    }

    /// The unit the network is up by where this subsystem owns the links:
    /// NetworkManager's, or the atomos Network Manager's.
    #[must_use]
    pub const fn unit(self) -> &'static str {
        match self {
            Self::NetworkManager => crate::schema::networks::BACKEND_UNIT,
            Self::AtomosNetworkManager => NETWORK_MANAGER_UNIT,
        }
    }
}

/// A network whose socket is a bond of sockets: the bond's device has the
/// network's name, or its port's where the bond carries a tagged network as
/// well and the network is a link above it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bonded {
    /// The network.
    pub network: String,
    /// The mode, as the kernel's bonding driver calls it: `802.3ad`.
    pub mode: String,
    /// The sockets it bundles, each by its hardware address or its PCI
    /// slot, as the settings name them: the cards the XDP ingress program
    /// judges the bond's networks on (decision 0086).
    pub sockets: Vec<String>,
}

/// One file of a machine's profiles, and where in the image it goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    /// Where it goes, without a leading slash.
    pub path: String,
    /// Its mode.
    pub mode: u32,
    /// What is in it.
    pub contents: String,
}

/// The settings and the configuration name the machine differently.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "the settings call the machine {settings} and the configuration calls it {configured}: a \
     machine has one name -- write the same in both, or leave `hostname` out"
)]
pub struct TwoNames {
    /// What the settings say.
    pub settings: String,
    /// What the configuration says.
    pub configured: String,
}

impl Machine {
    /// Whether this network is bound to its socket in this image.
    #[must_use]
    pub fn binds(&self, network: &str) -> bool {
        self.bound.iter().any(|bound| bound == network)
    }

    /// Whether the network arrives untagged on a socket that carries a
    /// tagged network as well. Its socket is then named as the network's
    /// port, `<network>_port`: the network is a link of its own above it
    /// (measurement 0487), or a session dialled over it, whose socket is
    /// named so in any case -- which [`Config::socket_device`] says of
    /// both.
    #[must_use]
    pub fn beside_vlans(&self, network: &str) -> bool {
        let tagged = |name: &str| self.tagged.iter().any(|tagged| tagged == name);
        !tagged(network)
            && self.socket_of(network).is_some_and(|socket| {
                self.sockets
                    .iter()
                    .any(|(other, on)| on == socket && tagged(other))
            })
    }

    /// The bond the network arrives on: the bond that is its socket, or
    /// the one the socket it is tagged on is -- a VLAN on the bond. None
    /// for a network on a card of its own, or not bound.
    #[must_use]
    pub fn bond_of(&self, network: &str) -> Option<&Bonded> {
        let socket = self.socket_of(network);
        self.bonds.iter().find(|bond| {
            bond.network == network
                || socket.is_some_and(|on| self.socket_of(&bond.network) == Some(on))
        })
    }

    /// The sockets the network arrives on, as the settings name them: its
    /// card, or the cards of its bond. None where it is not bound.
    #[must_use]
    pub fn hardware_of(&self, network: &str) -> Vec<String> {
        self.arrives_on(network)
            .into_iter()
            .map(str::to_owned)
            .collect()
    }

    /// Every card the machine is bound to by its hardware address, each
    /// with the networks that arrive on it, in the order the settings bind
    /// them: a network's own card, the card a tagged network shares, and
    /// each card of a bond (Q-116) -- what a virtual machine's hypervisor is
    /// to give it (roadmap M11.8). A socket named by its PCI slot is no
    /// address a hypervisor is told.
    #[must_use]
    pub fn cards(&self) -> Vec<(&str, Vec<&str>)> {
        let mut cards: Vec<(&str, Vec<&str>)> = Vec::new();
        for (network, _) in &self.sockets {
            for socket in self.arrives_on(network) {
                if !atomos_network_plan::is_hardware_address(socket) {
                    continue;
                }
                match cards.iter_mut().find(|(address, _)| *address == socket) {
                    Some((_, networks)) => networks.push(network),
                    None => cards.push((socket, vec![network.as_str()])),
                }
            }
        }
        cards
    }

    /// The card the socket `socket` names, as the hardware knows it: its
    /// slot, or its address and where [`Machine::adapters`] records it was
    /// found -- what every match of the card is made by (REQ-NET-888). None
    /// for a bond's name, and for an address no adapter records, which the
    /// settings' check refuses before a machine is bound.
    #[must_use]
    pub fn card_of(&self, socket: &str) -> Option<Card> {
        Card::of(socket, |address| {
            self.adapters
                .iter()
                .find(|(recorded, _)| *recorded == address)
                .map(|(_, found)| found.clone())
        })
        .ok()
    }

    /// The sockets `network` arrives on: its own, or its bond's.
    fn arrives_on(&self, network: &str) -> Vec<&str> {
        match (self.bond_of(network), self.socket_of(network)) {
            (Some(bond), _) => bond.sockets.iter().map(String::as_str).collect(),
            (None, Some(socket)) => vec![socket],
            (None, None) => Vec::new(),
        }
    }

    /// The socket the settings bind `network` to: a hardware address, a PCI
    /// slot or a bond's name.
    pub(crate) fn socket_of(&self, network: &str) -> Option<&str> {
        self.sockets
            .iter()
            .find(|(bound, _)| bound == network)
            .map(|(_, socket)| socket.as_str())
    }
}

impl Config {
    /// The name the socket of `network` -- its card, or its bond -- has
    /// where the network arrives untagged on it: the network's port,
    /// `<network>_port`, where the network dials a session over it or, on
    /// a bound machine, the socket carries a tagged network as well
    /// ([`Machine::beside_vlans`]); else the network's own name.
    #[must_use]
    pub fn socket_device(&self, network: &str) -> String {
        let dials = self
            .networks
            .iter()
            .any(|declared| declared.name.value == network && declared.dials());
        let beside = self
            .machine
            .as_ref()
            .is_some_and(|machine| machine.beside_vlans(network));
        if dials || beside {
            atomos_network_plan::pppoe_port(network)
        } else {
            network.to_owned()
        }
    }

    /// Build this configuration for one machine.
    ///
    /// # Errors
    ///
    /// [`TwoNames`] when the configuration names the machine otherwise.
    pub fn bind(&mut self, machine: Machine) -> Result<(), TwoNames> {
        if let Some(configured) = self
            .hostname
            .as_ref()
            .filter(|hostname| hostname.value != machine.hostname)
        {
            return Err(TwoNames {
                settings: machine.hostname,
                configured: configured.value.clone(),
            });
        }
        self.machine = Some(machine);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use atomos_network_plan::{Card, Found, UsbDevice};

    use super::{Bonded, Machine};

    /// A machine bound by `sockets`, with `bonds`.
    fn wired(sockets: &[(&str, &str)], bonds: Vec<Bonded>) -> Machine {
        Machine {
            hostname: "runner".to_owned(),
            profiles: Vec::new(),
            bound: sockets
                .iter()
                .map(|(network, _)| (*network).to_owned())
                .collect(),
            tagged: Vec::new(),
            bonds,
            sockets: sockets
                .iter()
                .map(|(network, socket)| ((*network).to_owned(), (*socket).to_owned()))
                .collect(),
            adapters: vec![
                ("02:00:00:00:00:01".parse().expect("an address"), Found::Pci),
                (
                    "a4:bb:6d:00:1f:02".parse().expect("an address"),
                    Found::Usb(UsbDevice {
                        vendor: 0x0bda_u16.into(),
                        product: 0x8153_u16.into(),
                        serial: None,
                    }),
                ),
            ],
        }
    }

    #[test]
    fn every_card_bound_by_its_hardware_address_is_listed_once_with_its_networks() {
        // Requirement: what a virtual machine's hypervisor is to give it is
        // every card it is bound to by an address, each once (roadmap M11.8,
        // REQ-CONFIG-504). Technique: one of each way a network is on a
        // socket -- a card of its own, a card it shares tagged, a bond of
        // two cards, a PCI slot -- and none. Oracle: the cards written here.
        let machine = wired(
            &[
                ("wired", "a4:bb:6d:00:1f:02"),
                ("lan", "52:05:71:43:ec:69"),
                ("voice", "a4:bb:6d:00:1f:02"),
                ("uplink", "uplink"),
                ("slot", "pci-0000:00:10.0"),
            ],
            vec![Bonded {
                network: "uplink".to_owned(),
                mode: "802.3ad".to_owned(),
                sockets: vec![
                    "02:00:00:00:00:01".to_owned(),
                    "02:00:00:00:00:02".to_owned(),
                ],
            }],
        );
        assert_eq!(
            machine.cards(),
            [
                ("a4:bb:6d:00:1f:02", vec!["wired", "voice"]),
                ("52:05:71:43:ec:69", vec!["lan"]),
                ("02:00:00:00:00:01", vec!["uplink"]),
                ("02:00:00:00:00:02", vec!["uplink"]),
            ]
        );
        assert_eq!(
            machine.hardware_of("uplink"),
            ["02:00:00:00:00:01", "02:00:00:00:00:02"]
        );
        assert_eq!(machine.hardware_of("absent"), [] as [String; 0]);
        assert_eq!(wired(&[], Vec::new()).cards(), [] as [(&str, Vec<&str>); 0]);
    }

    #[test]
    fn a_card_is_its_slot_or_its_address_where_its_adapter_was_found() {
        // Requirement: REQ-NET-888 -- every match that names a card holds
        // the address and where it was found. Technique: partition -- a
        // slot, an address found on PCI, one found on USB, one no adapter
        // records, a bond's name. Oracle: the adapters written in `wired`.
        let machine = wired(&[], Vec::new());
        assert_eq!(
            machine.card_of("pci-0000:00:10.0"),
            Some(Card::Path("pci-0000:00:10.0".parse().expect("a slot")))
        );
        assert_eq!(
            machine.card_of("02:00:00:00:00:01"),
            Some(Card::PermanentAddress {
                address: "02:00:00:00:00:01".parse().expect("an address"),
                found: Found::Pci,
            })
        );
        assert_eq!(
            machine
                .card_of("a4:bb:6d:00:1f:02")
                .and_then(|card| card.word()),
            Some("a4:bb:6d:00:1f:02~usb~0bda~8153".to_owned())
        );
        assert_eq!(machine.card_of("02:00:00:00:00:02"), None);
        assert_eq!(machine.card_of("uplink"), None);
    }
}
