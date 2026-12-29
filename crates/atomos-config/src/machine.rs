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
        match (self.bond_of(network), self.socket_of(network)) {
            (Some(bond), _) => bond.sockets.clone(),
            (None, Some(socket)) => vec![socket.to_owned()],
            (None, None) => Vec::new(),
        }
    }

    /// The socket the settings bind `network` to: a hardware address, a PCI
    /// slot or a bond's name.
    fn socket_of(&self, network: &str) -> Option<&str> {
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
            crate::schema::networks::pppoe_port(network)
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
