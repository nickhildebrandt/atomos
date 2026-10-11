// SPDX-License-Identifier: Apache-2.0

//! The settings file: **which machine** this image is running on.
//!
//! Two descriptions, and the separation is the whole concept (master prompt
//! section 10):
//!
//! | File | Answers | Applies to |
//! | --- | --- | --- |
//! | The image's YAML | What is this system? | Every machine alike |
//! | This file | Which machine does it run on? | Exactly this one |
//!
//! The image is built; this comes into being when a machine is installed, lives
//! on its disk, and **survives every update**: an update replaces the UKI, not
//! the machine's bindings.
//!
//! ## Why it is a crate of its own
//!
//! Three sides read it and they do not know each other: the installer writes
//! it, `atomos build` reads it for a machine whose wiring is known in advance
//! (the PXE case of `Q-034`), and the target reads it at every boot. A format
//! read in several places belongs in exactly one, or two parsers drift and the
//! difference is a machine that does not come up (§5, `Q-054`).
//!
//! It depends on nothing of this project. Whoever may read the settings may not
//! inherit half the build through them.
//!
//! ## What is in it, and what can never be
//!
//! The name, the wiring, the disks, how the vault is opened, and the checksum of
//! the storage layout it was installed against. **No secret, ever** — and that
//! is structural rather than a rule to keep: there is no field here that could
//! hold one. A passphrase, a key, a `PPPoE` password: all of them are the vault's
//! (master prompt section 20, `Q-047`).
//!
//! ```text
//! hostname: gw01
//!
//! bonds:
//!   - name: uplink
//!     mode: lacp
//!     ports: [a4:bb:6d:00:1f:01, a4:bb:6d:00:1f:03]
//!
//! networks:
//!   - name: wan
//!     port: uplink
//!     tagged: false
//!   - name: private
//!     port: a4:bb:6d:00:1f:02
//!     tagged: false
//!   - name: guests
//!     port: a4:bb:6d:00:1f:02
//!     tagged: true
//!
//! storage:
//!   - pool: data
//!     disks: [S3Z8NB0KA12345, S3Z8NB0KA67890]
//!     adopt: false
//!
//! vault:
//!   unlock: passphrase
//!
//! layout: 0e5c1d2b9a7f4e63
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod check;
mod profiles;
mod text;

pub use check::{Error, Named};
pub use profiles::{Address, Authentication, Declared, File, Unbound, port_of, profiles, vlan_of};

/// A settings file refused, and where in it.
#[derive(Debug, thiserror::Error)]
#[error("{}{error}", position.map(|(line, column)| format!("{line}:{column}: ")).unwrap_or_default())]
pub struct Refused {
    /// The line and column of what the refusal is about, when it is about one
    /// place. A file that does not parse says its own place in the error.
    pub position: Option<(u64, u64)>,
    /// What is wrong.
    pub error: Error,
}

impl Refused {
    /// The refusal, at the place in the file the thing it names was written.
    pub(crate) fn at(error: Error, places: &text::Places) -> Self {
        let position = match &error {
            Error::Unreadable { at, .. } => *at,
            Error::Unusable { field, value, .. } => match *field {
                "hostname" => places.hostname,
                "vault.unlock" => places.unlock,
                "layout" => places.layout,
                "bonds.name" => places.bonds.get(value).copied(),
                "bonds.mode" => places.modes.get(value).copied(),
                "networks.port" | "bonds.ports" => places.ports.get(value).copied(),
                "storage.pool" => places.pools.get(value).copied(),
                "storage.disks" => places.disks.get(value).copied(),
                _ => places.networks.get(value).copied(),
            },
            Error::Twice {
                what: Named::Pool,
                name,
            } => places.pools.get(name).copied(),
            Error::Twice {
                what: Named::Network,
                name,
            } => places.networks.get(name).copied(),
            Error::Twice {
                what: Named::Bond,
                name: bond,
            }
            | Error::BondLikeANetwork { name: bond }
            | Error::TooFewPorts { bond, .. }
            | Error::IdleBond { bond } => places.bonds.get(bond).copied(),
            Error::PortTwice { port, .. } | Error::NoNativeNetwork { port, .. } => {
                places.ports.get(port).copied()
            }
            Error::TwoNativeNetworks { second, .. } => places.networks.get(second).copied(),
            Error::DiskTwice { disk, .. } => places.disks.get(disk).copied(),
            Error::NoDisks { pool } => places.pools.get(pool).copied(),
        };
        Self { position, error }
    }
}

/// Everything a machine knows about itself that its image cannot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// What this machine is called.
    ///
    /// Here rather than in the image, because a name is the property of a
    /// machine and not of a system: two machines built from one configuration
    /// are two machines. The installer always asks for one.
    pub hostname: String,
    /// Sockets bundled into one port (Q-116): what a network's `port` may
    /// name instead of a hardware address.
    pub bonds: Vec<Bond>,
    /// Which socket each logical network is on, and whether it is tagged there.
    pub networks: Vec<Wiring>,
    /// Which disks each pool is made of.
    pub storage: Vec<Pool>,
    /// How the vault is opened on this machine.
    pub vault: Unlocking,
    /// The checksum of the storage layout this machine was installed against,
    /// or none before there is any storage.
    ///
    /// Opaque here on purpose: what goes into it is the storage block's
    /// business (master prompt section 9), and this file only has to say what it
    /// was so that an update can refuse to change it silently.
    pub layout: Option<String>,
}

/// One logical network, and the socket it is on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wiring {
    /// The network, by the name the image gave it.
    pub name: String,
    /// The port, by the hardware address of the interface on it, by the PCI
    /// slot it is in (`pci-0000:03:00.0`, Q-119) -- or by the name of a
    /// [`Bond`] of several.
    ///
    /// Either rather than a kernel name: `enp3s0` is a name the kernel invents
    /// from a bus position, and a machine that gets a second card renames the
    /// first. A `.link` file matches the address or the slot, and
    /// `systemd-udevd` gives the socket the network's name before anything else
    /// looks.
    pub port: String,
    /// Whether this network arrives on that port with its VLAN tag.
    ///
    /// Exactly one network per port arrives **untagged** — that is the port
    /// rule, and it is required rather than conventional (§11c) — and any
    /// number arrive tagged on top of it.
    pub tagged: bool,
}

/// Two or more sockets bundled into one port (Q-116).
///
/// The bond **is** the port: a network's `port` names it as it names a
/// hardware address, the port rule holds for it unchanged -- exactly one
/// network untagged, whose name the bond's device takes -- and its sockets
/// carry nothing but the bond.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bond {
    /// What a network's `port` calls it. Not a device's name: the device is
    /// named after the network that arrives on it untagged, like a socket.
    pub name: String,
    /// How the sockets share the traffic.
    pub mode: Mode,
    /// The sockets, by hardware address or PCI slot.
    pub ports: Vec<String>,
}

/// How a bond's sockets share the traffic, under names that say so rather
/// than the kernel's abbreviations; [`Mode::kernel`] is what the kernel calls
/// each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// IEEE 802.3ad link aggregation, negotiated with the switch, which has to
    /// be set up to match: every socket carries traffic, and one that fails is
    /// dropped by both sides. The default.
    Lacp,
    /// One socket carries everything, and another takes over when it fails:
    /// works with any switch.
    ActiveBackup,
    /// Every socket in turn, packet by packet: the switch has to bundle the
    /// ports statically.
    BalanceRr,
    /// A socket chosen by a hash of the addresses: static bundling on the
    /// switch.
    BalanceXor,
    /// Outgoing traffic shared by load, incoming on one socket: no switch
    /// support needed.
    BalanceTlb,
    /// Both directions shared by load, incoming by answering ARP per peer: no
    /// switch support needed.
    BalanceAlb,
}

impl Mode {
    /// Every mode, in the order they are offered.
    pub const ALL: [Self; 6] = [
        Self::Lacp,
        Self::ActiveBackup,
        Self::BalanceRr,
        Self::BalanceXor,
        Self::BalanceTlb,
        Self::BalanceAlb,
    ];

    /// The word the settings file writes.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Lacp => "lacp",
            Self::ActiveBackup => "active-backup",
            Self::BalanceRr => "balance-rr",
            Self::BalanceXor => "balance-xor",
            Self::BalanceTlb => "balance-tlb",
            Self::BalanceAlb => "balance-alb",
        }
    }

    /// What the kernel's bonding driver calls it.
    #[must_use]
    pub fn kernel(self) -> &'static str {
        match self {
            Self::Lacp => "802.3ad",
            other => other.word(),
        }
    }
}

/// One pool, and the disks it is made of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pool {
    /// The pool, by the name the image gave it.
    pub pool: String,
    /// The disks, by serial number.
    ///
    /// A serial rather than `/dev/sda`: the path is where the kernel happened
    /// to find it this boot, and a machine whose pool depends on the order two
    /// controllers answered in is a machine that eventually does not start.
    pub disks: Vec<String>,
    /// Whether this pool is being **taken over** rather than created.
    ///
    /// Adoption is not creation: the installer has to recognise a pool it did
    /// not make and leave every byte in it alone, which is a different set of
    /// refusals from "make a pool here".
    pub adopt: bool,
}

/// How the vault is opened on this machine.
///
/// The choice is made when the image is built; what is bound here is which of
/// the two this machine uses. Neither carries anything secret: a passphrase is
/// typed and a sealed key is the TPM's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unlocking {
    /// Which way.
    pub by: Key,
}

/// The two ways a vault is opened (master prompt section 20, `Q-014`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    /// Somebody types it on the console.
    Passphrase,
    /// The TPM releases it, sealed to the boot measurements.
    Tpm,
}

impl Key {
    /// The word this is written as.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Passphrase => "passphrase",
            Self::Tpm => "tpm",
        }
    }
}

impl Settings {
    /// Read a settings file, and refuse one that contradicts itself.
    ///
    /// Reading and checking are one step on purpose: a file that parses and
    /// then says two networks arrive untagged on one socket is not settings
    /// somebody can act on, and the moment to say so is now rather than at the
    /// next boot.
    ///
    /// # Errors
    ///
    /// [`Refused`]: the [`Error`], naming the field and what is wrong with it,
    /// and the line and column of what it is about (§6).
    pub fn read(written: &str) -> Result<Self, Refused> {
        let (settings, places) = text::read(written)?;
        check::everything(&settings).map_err(|error| Refused::at(error, &places))?;
        Ok(settings)
    }

    /// Refuse settings that contradict themselves: what [`Settings::read`]
    /// asks of a file, asked of settings put together some other way -- the
    /// bindings a configuration writes itself, alone or with a file's (Q-119),
    /// held to the one rule rather than to a second copy of it.
    ///
    /// # Errors
    ///
    /// [`Error`], the first one found, naming the thing.
    pub fn check(&self) -> Result<(), Error> {
        check::everything(self)
    }

    /// [`Self::check`], and the one rule that needs the image as well: the
    /// port rule. Every port carries exactly one untagged network, whose
    /// name it answers to -- or only `PPPoE` sessions, each tagged, and is
    /// named after the first (Q-121): which networks those are, only the image
    /// says.
    ///
    /// # Errors
    ///
    /// The first [`Error`] found.
    pub fn check_with(&self, declared: &[Declared]) -> Result<(), Error> {
        check::everything(self)?;
        check::ports(self, declared)
    }

    /// [`Self::check_with`], but for the name: for settings a configuration
    /// made of the sockets it names itself, whose name is the configuration's
    /// and already held to its own schema's rules.
    ///
    /// # Errors
    ///
    /// The first [`Error`] found.
    pub fn check_bindings_with(&self, declared: &[Declared]) -> Result<(), Error> {
        check::bindings(self)?;
        check::ports(self, declared)
    }

    /// Whether a port names a socket -- by its hardware address or its PCI
    /// slot -- rather than a bond.
    #[must_use]
    pub fn is_a_socket(port: &str) -> bool {
        check::socket(port)
    }

    /// The settings as they are written down.
    ///
    /// Deterministic: the same settings, in the same order, are the same bytes
    /// (§13), and reading them back gives the same settings. Two machines bound
    /// the same way by the same installer have identical files, which is what
    /// makes a difference worth looking at.
    #[must_use]
    pub fn written(&self) -> String {
        text::write(self)
    }

    /// The untagged network on a port, which is the name that port answers to.
    ///
    /// What a tagged network's `parent` is: the port carries exactly one
    /// untagged network, `systemd-udevd` renames the socket to it, and every
    /// tagged network on the same port sits on top of that name.
    #[must_use]
    pub fn port_is_called(&self, port: &str) -> Option<&str> {
        self.networks
            .iter()
            .find(|wiring| wiring.port == port && !wiring.tagged)
            .map(|wiring| wiring.name.as_str())
    }

    /// The bond a network's port names, when it names one.
    #[must_use]
    pub fn bond(&self, port: &str) -> Option<&Bond> {
        self.bonds.iter().find(|bond| bond.name == port)
    }
}
