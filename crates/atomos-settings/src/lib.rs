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
//! on its disk, and **survives every update**: an update writes the system into
//! the slot the machine does not run from and its UKI beside the one that runs
//! (decision 0067), never the machine's bindings.
//!
//! ## Why it is a crate of its own
//!
//! Three sides read it and they do not know each other: the installer writes
//! it, `atomos build` reads it for a machine whose wiring is known in advance
//! (a virtual machine's, `Q-052`), and the target reads it at every boot. A format
//! read in several places belongs in exactly one, or two parsers drift and the
//! difference is a machine that does not come up (§5, `Q-054`).
//!
//! It depends on none of the build's crates -- not the configuration's
//! schema, not the engine -- only on the leaves it needs: the YAML reader the
//! configuration is read with, the network plan's entities its networks
//! become, the cryptography a profile's uuid and a virtual machine's
//! card's address are derived by ([`hardware_address`]), DNS's one rule of
//! the names it binds, and the error's saying. Whoever may read the
//! settings may not inherit half the build through them.
//!
//! ## What is in it, and what can never be
//!
//! The name, the wiring, the disks of its boot set and of its pools, and the checksum of the
//! storage layout it
//! was installed against. How the vault opens is not here: the image says it
//! (Q-123). **No secret, ever** — and that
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
//!     sockets: [a4:bb:6d:00:1f:01, a4:bb:6d:00:1f:03]
//!
//! networks:
//!   - network: wan
//!     socket: uplink
//!     tagged: false
//!   - network: private
//!     socket: a4:bb:6d:00:1f:02
//!     tagged: false
//!   - network: guests
//!     socket: a4:bb:6d:00:1f:02
//!     tagged: true
//!
//! boot: [S3Z8NB0KA12345, S3Z8NB0KA67890]
//!
//! pools:
//!   - pool: data
//!     disks: [S3Z8NB0KA12345, S3Z8NB0KA67890]
//!     adopt: false
//!
//! layout: 0e5c1d2b9a7f4e63
//! ```

#![forbid(unsafe_code)]

mod check;
mod derived;
mod plan;
mod profiles;
mod text;

pub use check::{Error, Named};
pub use derived::hardware_address;
pub use plan::{plan, plan_files};
pub use profiles::{
    Address, Declared, File, Peer, Place, Routing, Tunnel, Unbound, Wlan, profiles, with_peer,
};

/// A settings file refused, and where in it.
#[derive(Debug, thiserror::Error)]
#[error("{}{error}", position.map_or_default(|(line, column)| format!("{line}:{column}: ")))]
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
            // Nothing written has no place in the file.
            Error::Unnamed => None,
            Error::NamedInAClass { .. } => places.hostname,
            Error::Unusable { field, value, .. } => match *field {
                "hostname" => places.hostname,
                "layout" => places.layout,
                "bonds.name" => places.bonds.get(value).copied(),
                "bonds.mode" => places.modes.get(value).copied(),
                "networks.socket" | "bonds.sockets" => places.sockets.get(value).copied(),
                "pools.pool" => places.pools.get(value).copied(),
                "pools.disks" => places.disks.get(value).copied(),
                "boot" => places.boot.get(value).copied(),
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
            | Error::TooFewSockets { bond, .. }
            | Error::IdleBond { bond } => places.bonds.get(bond).copied(),
            Error::SocketTwice { socket, .. } | Error::NoNativeNetwork { socket, .. } => {
                places.sockets.get(socket).copied()
            }
            Error::TwoNativeNetworks { second, .. } => places.networks.get(second).copied(),
            Error::DiskTwice { disk, .. } => places.disks.get(disk).copied(),
            Error::BootDiskTwice { disk } => places.boot.get(disk).copied(),
            Error::NoDisks { pool } => places.pools.get(pool).copied(),
        };
        Self { position, error }
    }
}

/// Who names the machine a settings file is for: its image says, which the
/// file alone cannot know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Naming {
    /// A single machine: its settings name it.
    Itself,
    /// A machine of a class: its image names it at boot, by the class's name
    /// and its machine ID (Q-273), and its settings name nothing -- a name
    /// written there would be one device's in the image every device boots.
    ByItsImage,
}

/// Everything a machine knows about itself that its image cannot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// What this machine is called, where the file names it.
    ///
    /// Here rather than in the image, because a name is the property of a
    /// machine and not of a system: two machines built from one configuration
    /// are two machines. A single machine's settings name it; a machine of a
    /// class is named by its image at boot, by the class's name and its
    /// machine ID (Q-273), and its settings name nothing -- which only the
    /// image can say ([`Settings::read_for`]).
    pub hostname: Option<String>,
    /// Sockets bundled into one (Q-116): what a network's `socket` may name
    /// instead of a hardware address.
    pub bonds: Vec<Bond>,
    /// Which socket each logical network is on, and whether it is tagged there.
    pub networks: Vec<Wiring>,
    /// The disks of the boot set, by serial number, in the order the
    /// firmware is to try them (Q-508; decisions 0003 and 0061 as amended
    /// 2026-12-20): each carries the boot region -- the ESP and both slots
    /// -- before any pool's member it holds; every other disk of a pool
    /// carries its member alone. As many as the image's boot set has, which
    /// the installer holds them to. Setup's proposal of them (the storage
    /// design's §3.4) is roadmap M19.32's, and a later act that changes
    /// them M19.23's.
    pub boot: Vec<String>,
    /// Which disks each pool is made of.
    pub pools: Vec<Pool>,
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
    pub network: String,
    /// The socket, by the hardware address of the interface on it, by the PCI
    /// slot it is in (`pci-0000:03:00.0`, Q-119) -- or by the name of a
    /// [`Bond`] of several.
    ///
    /// Either rather than a kernel name: `enp3s0` is a name the kernel invents
    /// from a bus position, and a machine that gets a second card renames the
    /// first. A `.link` file matches the address or the slot, and
    /// `systemd-udevd` gives the socket the network's name before anything else
    /// looks.
    pub socket: String,
    /// Whether this network arrives on that socket with its VLAN tag.
    ///
    /// Exactly one network per socket arrives **untagged** — that is the
    /// socket rule, and it is required rather than conventional (§11c) — and
    /// any number arrive tagged on top of it.
    pub tagged: bool,
}

/// Two or more sockets bundled into one (Q-116).
///
/// The bond **is** the socket: a network's `socket` names it as it names a
/// hardware address, the socket rule holds for it unchanged -- exactly one
/// network untagged, whose name the bond's device takes -- and its sockets
/// carry nothing but the bond.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bond {
    /// What a network's `socket` calls it. Not a device's name: the device is
    /// named after the network that arrives on it untagged, like a socket.
    pub name: String,
    /// How the sockets share the traffic.
    pub mode: Mode,
    /// The sockets, by hardware address or PCI slot.
    pub sockets: Vec<String>,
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

/// Whether a network the image `declared` is addressed by `PPPoE`, by its
/// name: what the socket rule asks of the image (Q-121).
fn pppoe(declared: &[Declared]) -> impl Fn(&str) -> bool + '_ {
    |name| {
        declared
            .iter()
            .any(|network| network.name == name && matches!(network.address, Address::Pppoe { .. }))
    }
}

/// What a disk carries, by its roles (Q-508; decision 0061 as amended
/// 2026-12-20): the boot region, a pool's member `M`, or both -- never
/// neither, which no disk is named for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role<M> {
    /// A disk of the boot set that carries no pool's member: the boot region
    /// alone.
    Boot,
    /// A disk of the boot set that carries a pool's member after the boot
    /// region.
    BootAndMember(M),
    /// A disk that carries a pool's member alone, no boot region on it.
    Member(M),
}

impl<M> Role<M> {
    /// Whether it is a disk of the boot set, which carries the boot region.
    #[must_use]
    pub fn boot(&self) -> bool {
        matches!(self, Self::Boot | Self::BootAndMember(_))
    }

    /// The pool's member it carries, where it carries one.
    #[must_use]
    pub fn member(&self) -> Option<&M> {
        match self {
            Self::Boot => None,
            Self::BootAndMember(member) | Self::Member(member) => Some(member),
        }
    }

    /// The same roles, the member made `made` of it.
    pub fn map<N>(self, made: impl FnOnce(M) -> N) -> Role<N> {
        match self {
            Self::Boot => Role::Boot,
            Self::BootAndMember(member) => Role::BootAndMember(made(member)),
            Self::Member(member) => Role::Member(made(member)),
        }
    }

    /// The same roles, the member as it is named in words: of the boot set,
    /// of the pool `pool(member)`, or of both -- as a message says it after
    /// the disk.
    pub fn said(&self, pool: impl FnOnce(&M) -> &str) -> String {
        match self {
            Self::Boot => " of the boot set".to_owned(),
            Self::BootAndMember(member) => {
                format!(" of the boot set and of the pool {}", pool(member))
            }
            Self::Member(member) => format!(" of the pool {}", pool(member)),
        }
    }
}

/// One disk the settings name, by its serial and its roles
/// ([`Settings::disks`]): the pool's member it carries named by the pool and
/// its number in the pool's list, from one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Disk<'a> {
    /// Its serial number.
    pub serial: &'a str,
    /// What it carries.
    pub role: Role<(&'a str, u32)>,
}

impl Settings {
    /// The sockets it binds a network to, by hardware address or PCI slot,
    /// a bond's by each of its own, each once and in order: what the
    /// installer holds to the machine's drivers and says not detected where
    /// the machine installing it has none of them (M8.46).
    #[must_use]
    pub fn sockets_named(&self) -> Vec<String> {
        let mut named: Vec<String> = Vec::new();
        for wiring in &self.networks {
            let sockets = self
                .bonds
                .iter()
                .find(|bond| bond.name == wiring.socket)
                .map_or_else(|| vec![wiring.socket.clone()], |bond| bond.sockets.clone());
            for socket in sockets {
                if !named.contains(&socket) {
                    named.push(socket);
                }
            }
        }
        named
    }

    /// Every disk named, once, with its roles: the boot set's first, in its
    /// order, then each pool's not among them, in the pools' order. A
    /// member's number is its disk's place in its pool's list, from one.
    #[must_use]
    pub fn disks(&self) -> Vec<Disk<'_>> {
        let member = |serial: &str| {
            self.pools.iter().find_map(|pool| {
                (1..)
                    .zip(&pool.disks)
                    .find(|(_, disk)| *disk == serial)
                    .map(|(number, _)| (pool.pool.as_str(), number))
            })
        };
        let mut disks: Vec<Disk<'_>> = self
            .boot
            .iter()
            .map(|serial| Disk {
                serial,
                role: member(serial).map_or(Role::Boot, Role::BootAndMember),
            })
            .collect();
        for pool in &self.pools {
            for (number, serial) in (1..).zip(&pool.disks) {
                if !self.boot.contains(serial) {
                    disks.push(Disk {
                        serial,
                        role: Role::Member((pool.pool.as_str(), number)),
                    });
                }
            }
        }
        disks
    }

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
    ///
    /// Whether the file has to name the machine is the image's to say, and so
    /// not asked here: [`Settings::read_for`] asks it.
    pub fn read(written: &str) -> Result<Self, Refused> {
        let (settings, places) = text::read(written)?;
        check::everything(&settings).map_err(|error| Refused::at(error, &places))?;
        Ok(settings)
    }

    /// [`Settings::read`], for a machine `naming` says who names: a single
    /// machine's settings name it, and a class's machine's name nothing.
    ///
    /// # Errors
    ///
    /// As [`Settings::read`]; and a single machine's settings without a
    /// `hostname`, or a class's machine's with one, at its line.
    pub fn read_for(written: &str, naming: Naming) -> Result<Self, Refused> {
        let (settings, places) = text::read(written)?;
        check::everything(&settings)
            .and_then(|()| check::named(&settings, naming))
            .map_err(|error| Refused::at(error, &places))?;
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
    /// socket rule. Every socket carries exactly one untagged network, whose
    /// name it answers to -- or only `PPPoE` sessions, each tagged, and is
    /// named after the first (Q-121): which networks those are, only the image
    /// says.
    ///
    /// # Errors
    ///
    /// The first [`Error`] found.
    pub fn check_with(&self, declared: &[Declared]) -> Result<(), Error> {
        check::everything(self)?;
        check::sockets(self, &pppoe(declared))
    }

    /// The socket rule alone, the networks the image addresses by `PPPoE`
    /// named `sessions`: what an image declares of itself for its
    /// installation, where the configuration is not there to say it
    /// (`atomos_installer::declared`).
    ///
    /// # Errors
    ///
    /// The first [`Error`] found.
    pub fn check_sessions(&self, sessions: &[String]) -> Result<(), Error> {
        check::sockets(self, &|name| sessions.iter().any(|session| session == name))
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
        check::sockets(self, &pppoe(declared))
    }

    /// The machine a settings file names, read from its `hostname` alone:
    /// every other key let be, whatever it holds, so that a file of an
    /// earlier or a later form of the settings still tells whose it is --
    /// what atomos Setup asks of a disk before it erases it (roadmap
    /// M8.50). None where the text is no YAML, names no machine, or names
    /// one by a name no configuration gives.
    #[must_use]
    pub fn machine_named(written: &str) -> Option<String> {
        text::named(written)
    }

    /// Where the settings file `written` names the disk `serial`: the line
    /// and column its serial begins at, as the one reader of the file
    /// places it ([`Settings::read`], each value's `Spanned`) -- the line
    /// a refusal of a disk the settings name points a person at (the
    /// installer's of a serial no disk attached has). None where the text
    /// does not read or names no disk by that serial.
    #[must_use]
    pub fn disk_written_at(written: &str, serial: &str) -> Option<(u64, u64)> {
        text::read(written)
            .ok()
            .and_then(|(_, places)| places.disks.get(serial).copied())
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

    /// The untagged network on a socket, which is the name that socket
    /// answers to.
    ///
    /// What a tagged network's `parent` is: the socket carries exactly one
    /// untagged network, `systemd-udevd` renames the socket to it -- or to
    /// its port's name, `_port` after it, where the socket carries tagged
    /// networks as well ([`Settings::carries_vlans`]) -- and every tagged
    /// network on the same socket sits on top of that name.
    #[must_use]
    pub fn socket_is_called(&self, socket: &str) -> Option<&str> {
        self.networks
            .iter()
            .find(|wiring| wiring.socket == socket && !wiring.tagged)
            .map(|wiring| wiring.network.as_str())
    }

    /// Whether `socket` carries a tagged network: then the network that
    /// arrives on it untagged has a link of its own above it, a `passthru`
    /// macvlan link, which the kernel hands no frame of a VLAN the socket
    /// carries. On the socket itself every packet tap sees each VLAN's frames
    /// as untagged ones before the VLAN's device does, and a DHCP server's
    /// packet socket there serves every VLAN of the socket as its own network
    /// (measurement 0487).
    #[must_use]
    pub fn carries_vlans(&self, socket: &str) -> bool {
        self.networks
            .iter()
            .any(|wiring| wiring.socket == socket && wiring.tagged)
    }

    /// The bond a network's `socket` names, when it names one.
    #[must_use]
    pub fn bond(&self, socket: &str) -> Option<&Bond> {
        self.bonds.iter().find(|bond| bond.name == socket)
    }
}
