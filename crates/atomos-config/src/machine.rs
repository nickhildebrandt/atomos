// SPDX-License-Identifier: Apache-2.0

//! A configuration built for one machine, whose wiring is known when it is
//! built (Q-034, Q-052).
//!
//! An image describes a system, and which socket each network is on is the
//! machine's -- recorded in its settings file, by the installer, against the
//! machine in front of it. A machine that boots over the network has no
//! installer, and a virtual machine's sockets are whatever its hypervisor was
//! told: for those the build is given the settings, and writes the profiles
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
    /// that arrives untagged is the socket itself, and carries no tag on this
    /// machine, whatever id the network has.
    pub tagged: Vec<String>,
    /// The networks whose port is a bond of sockets (Q-116).
    pub bonds: Vec<Bonded>,
    /// The socket each bound network is on, as the settings name it: a
    /// hardware address, a PCI slot (`pci-0000:00:10.0`) or a bond's name.
    /// What a test run gives the machine to find its networks on.
    pub sockets: Vec<(String, String)>,
}

/// A network whose port is a bond of sockets: the bond's device has the
/// network's name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bonded {
    /// The network.
    pub network: String,
    /// The mode, as the kernel's bonding driver calls it: `802.3ad`.
    pub mode: String,
    /// How many sockets it bundles.
    pub ports: usize,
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
     machine has one name -- write the same in both, or leave `system.hostname` out"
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
}

impl Config {
    /// Build this configuration for one machine.
    ///
    /// # Errors
    ///
    /// [`TwoNames`] when the configuration names the machine otherwise.
    pub fn bind(&mut self, machine: Machine) -> Result<(), TwoNames> {
        if let Some(configured) = self
            .system
            .as_ref()
            .and_then(|system| system.hostname.as_ref())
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
