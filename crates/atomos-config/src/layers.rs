// SPDX-License-Identifier: Apache-2.0

//! The layers a machine's services stand in, and the slice each layer runs
//! in (decision 0152).
//!
//! What a machine provides at a lower layer -- its clock, its storage, its
//! network, its keys, the agent that looks after it -- never depends on what
//! runs above it: k3s, databases, applications, a kiosk's browser (the
//! owner's principle of 2026-12-20, F11 generalised). The rule is the same
//! on every machine, with no case for a router or a server; a machine whose
//! upper layer is empty has an empty slice, and nothing changes.
//!
//! Each layer is a slice of systemd's, and the slices are one tree:
//! `base.slice`, with a child for each base layer above the clock, and
//! `workload.slice` beside it. What protects the base is said on the slices
//! and nowhere else (the `layers` module), and what is protected is the
//! slice, not a service: a unit is placed by its name, here, once.
//!
//! **A unit is in the workload unless it is declared in the base.**
//! Protection is a privilege, and a privilege is declared: a service the
//! operator declares, or one nobody placed, is limited and unprotected, never
//! the other way round. The units atomos writes under names of its own are
//! all declared, a layer each, and a test holds every unit any example
//! writes to that.

/// A layer of a machine's services, the lowest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Layer {
    /// The clock the machine keeps before any network: the real-time
    /// clock, the time saved, the build's epoch, and the hypervisor's clock
    /// where the machine is a guest.
    Clock,
    /// Pools, their import and keys, and what looks after them.
    Storage,
    /// The firewall, the links, addresses, routes, the resolver, DHCP and
    /// the clock taken from the network.
    Network,
    /// The vault and the keyring, and what holds the machine's identity.
    Trust,
    /// What looks after the machine: logins over SSH, telemetry, updates,
    /// backups, its health.
    Agent,
    /// Everything above the base: the operator's services, k3s, databases,
    /// the plane, a kiosk.
    Workload,
}

impl Layer {
    /// Every layer, the lowest first.
    pub const ALL: [Self; 6] = [
        Self::Clock,
        Self::Storage,
        Self::Network,
        Self::Trust,
        Self::Agent,
        Self::Workload,
    ];

    /// The slice its units run in: a child of [`BASE`] for each base layer
    /// above the clock -- systemd reads a dash in a slice's name as a step
    /// down its tree -- and [`WORKLOAD`].
    #[must_use]
    pub fn slice(self) -> &'static str {
        match self {
            Self::Clock => BASE,
            Self::Storage => "base-storage.slice",
            Self::Network => "base-network.slice",
            Self::Trust => "base-trust.slice",
            Self::Agent => "base-agent.slice",
            Self::Workload => WORKLOAD,
        }
    }

    /// The word the layer is written with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Clock => "clock",
            Self::Storage => "storage",
            Self::Network => "network",
            Self::Trust => "trust",
            Self::Agent => "agent",
            Self::Workload => "workload",
        }
    }

    /// Whether it is part of the base, which the machine protects.
    #[must_use]
    pub fn is_base(self) -> bool {
        self != Self::Workload
    }
}

/// The slice the base runs in, and protects: its floor of memory is said
/// here, and every base layer's slice is a child of it.
pub const BASE: &str = "base.slice";

/// The slice everything above the base runs in, and is limited in.
pub const WORKLOAD: &str = "workload.slice";

/// How a unit's name is matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Name {
    /// The unit, by its whole name.
    Exactly(&'static str),
    /// Every unit whose name begins so: a template's instances, or a unit
    /// written for each pool or each machine.
    Beginning(&'static str),
}

impl Name {
    /// Whether `unit` is named so.
    fn names(self, unit: &str) -> bool {
        match self {
            Self::Exactly(name) => unit == name,
            Self::Beginning(start) => unit.starts_with(start),
        }
    }
}

/// The units atomos writes or confines under names of its own, and the
/// layer each stands in. Not sorted by name but by layer, which is what a
/// reader looks for.
const PLACED: &[(Name, Layer)] = &[
    // The clock before any network: the hypervisor's, read where the
    // machine is a guest (the dependency model's L2).
    (Name::Exactly("atomos-ptp-kvm.service"), Layer::Clock),
    // Storage: the pools, made, imported, their room kept, their keys
    // loaded -- the early key's among them -- and looked after; a restore
    // carried out before the datasets mount, and what it leaves taken away.
    (Name::Beginning("atomos-pool-"), Layer::Storage),
    (Name::Exactly("atomos-early-key.service"), Layer::Storage),
    (Name::Exactly("atomos-early-unlock.service"), Layer::Storage),
    (Name::Beginning("atomos-scrub-"), Layer::Storage),
    (Name::Beginning("atomos-trim-"), Layer::Storage),
    (Name::Beginning("atomos-device-errors-"), Layer::Storage),
    (Name::Beginning("atomos-restore-"), Layer::Storage),
    (Name::Exactly("zfs-zed.service"), Layer::Storage),
    // The network: the firewall and its sets, links and addresses, the
    // ingress program in front of DHCP, DHCP, the resolver and the names it
    // is told, and the clock taken from the network.
    (Name::Exactly("nftables.service"), Layer::Network),
    (Name::Exactly("atomos-feeds-sets.service"), Layer::Network),
    (Name::Exactly("atomos-feeds-load.service"), Layer::Network),
    (Name::Exactly("NetworkManager.service"), Layer::Network),
    (Name::Exactly("wpa_supplicant.service"), Layer::Network),
    (Name::Beginning("atomos-ingress"), Layer::Network),
    (Name::Beginning("atomos-kea@"), Layer::Network),
    (Name::Exactly("atomos-lease-names.service"), Layer::Network),
    (Name::Exactly("unbound.service"), Layer::Network),
    (Name::Exactly("chrony.service"), Layer::Network),
    // Trust: the vault, the keyring, the agent that asks a person on a
    // serial console for its passphrase, and the machine's SSH host key.
    (Name::Exactly("atomos-keyring.service"), Layer::Trust),
    (
        Name::Exactly("atomos-ask-password-serial.service"),
        Layer::Trust,
    ),
    (
        Name::Exactly("atomos-ssh-host-key-agent.service"),
        Layer::Trust,
    ),
    // The agent: logins, the journal's sealing and shipping, the machine's
    // health, its updates, its backups, its domain, and the feeds it
    // fetches for the firewall and the resolver.
    (Name::Exactly("ssh.service"), Layer::Agent),
    (Name::Exactly("sshd-keygen.service"), Layer::Agent),
    (Name::Exactly("atomos-journal-seal.service"), Layer::Agent),
    (Name::Exactly("atomos-node-journal.service"), Layer::Agent),
    (Name::Exactly("atomos-sensors.service"), Layer::Agent),
    (Name::Exactly("atomos-memory-errors.service"), Layer::Agent),
    (Name::Exactly("smartmontools.service"), Layer::Agent),
    (Name::Beginning("atomos-update"), Layer::Agent),
    (Name::Beginning("atomos-backup-"), Layer::Agent),
    (Name::Exactly("atomos-dyndns.service"), Layer::Agent),
    (Name::Exactly("atomos-feeds.service"), Layer::Agent),
    // Above the base, by name: a kiosk's browser, and what wakes a
    // suspended desktop for a person's alarm.
    (Name::Exactly("atomos-kiosk.service"), Layer::Workload),
    (Name::Exactly("atomos-wake.service"), Layer::Workload),
];

/// The layer `unit` -- a unit's whole name, `unbound.service` -- is
/// declared in, if it is one atomos names.
#[must_use]
pub fn declared(unit: &str) -> Option<Layer> {
    PLACED
        .iter()
        .find(|(name, _)| name.names(unit))
        .map(|(_, layer)| *layer)
}

/// The names the build writes units under itself, rather than a module:
/// the early unlock's, the keyring's, the serial line's password agent and
/// the updater's, which no module's golden case shows.
pub const WRITTEN_BY_THE_BUILD: &[&str] = &[
    "atomos-early-unlock.service",
    "atomos-keyring.service",
    "atomos-ask-password-serial.service",
    "atomos-update",
];

/// Every name a layer is declared for, as the table has it: the name, and
/// whether it is the unit's whole name rather than how the names of a
/// family of units begin -- for a test that each is placed where an image
/// writes it.
pub fn declarations() -> impl Iterator<Item = (&'static str, bool)> {
    PLACED.iter().map(|(name, _)| match *name {
        Name::Exactly(name) => (name, true),
        Name::Beginning(start) => (start, false),
    })
}

/// The layer `unit` stands in: the one it is declared in, and
/// [`Layer::Workload`] for any other -- an operator's service, or one
/// nobody placed.
#[must_use]
pub fn of(unit: &str) -> Layer {
    declared(unit).unwrap_or(Layer::Workload)
}

/// The line that places `unit` in its layer's slice, as a `[Service]`
/// section says it.
#[must_use]
pub fn placing(unit: &str) -> String {
    format!("Slice={}", of(unit).slice())
}

/// The least of the machine's memory the base's floor is, in bytes: what
/// the measured base of a machine of one service needs, with room
/// (measurement 0140). `atomos_init::layers` works the floor out at every
/// start, and a test holds the two to the same numbers.
pub const FLOOR_LEAST: u64 = 128 << 20;

/// The most the base's floor is, in bytes.
pub const FLOOR_MOST: u64 = 1 << 30;

/// The share of the memory the base's floor is, between [`FLOOR_LEAST`]
/// and [`FLOOR_MOST`]: one part in this many.
pub const FLOOR_PARTS: u64 = 8;

/// The room kept beside the base and the workload for the kernel and
/// everything else, at least: one part of the memory in this many.
pub const HEADROOM_PARTS: u64 = 20;

/// The room kept besides, at least, where the memory is large enough:
/// 1 GiB, or a quarter of the memory, whichever is less.
pub const HEADROOM_LEAST: u64 = 1 << 30;

/// The base's share of the processors when they are busy, against
/// [`WORKLOAD_CPU`] (`CPUWeight=`): ten times the workload's, which kept a
/// base service at its whole pace beside a workload that took every
/// processor (measurement 0140).
pub const BASE_CPU: u16 = 1000;

/// The workload's share of the processors when they are busy: systemd's
/// default, said.
pub const WORKLOAD_CPU: u16 = 100;

/// The workload's swap is one part of the memory in this many
/// (`atomos_init::layers`).
pub const SWAP_PARTS: u64 = 8;

/// The workload is throttled one part of the memory in this many below its
/// bound.
pub const THROTTLE_PARTS: u64 = 20;

/// Where `atomos-init` lays the base's floor over its slice, for one boot
/// (`atomos_init::layers::BASE_MEMORY`, held equal by a test).
pub const BASE_MEMORY: &str = "/run/systemd/system/base.slice.d/50-atomos-memory.conf";

/// Where `atomos-init` lays the workload's bounds over its slice, for one
/// boot (`atomos_init::layers::WORKLOAD_MEMORY`).
pub const WORKLOAD_MEMORY: &str = "/run/systemd/system/workload.slice.d/50-atomos-memory.conf";

/// Where the image carries the text of [`BASE_MEMORY`], as the unit module
/// writes it, its numbers left for `atomos-init` to fill in
/// (`atomos_init::layers::BASE_MEMORY_TEXT`).
pub const BASE_MEMORY_TEXT: &str = "/usr/lib/atomos/layers/base-memory.conf";

/// Where the image carries the text of [`WORKLOAD_MEMORY`], its numbers
/// left for `atomos-init` (`atomos_init::layers::WORKLOAD_MEMORY_TEXT`).
pub const WORKLOAD_MEMORY_TEXT: &str = "/usr/lib/atomos/layers/workload-memory.conf";

#[cfg(test)]
mod tests {
    use super::{BASE, Layer, PLACED, WORKLOAD, declared, of, placing};

    #[test]
    fn each_base_layer_but_the_clock_is_a_child_of_the_base_slice() {
        for layer in Layer::ALL {
            let slice = layer.slice();
            match layer {
                Layer::Clock => assert_eq!(slice, BASE),
                Layer::Workload => assert_eq!(slice, WORKLOAD),
                _ => assert_eq!(slice, format!("base-{}.slice", layer.word()), "{layer:?}"),
            }
            assert_eq!(layer.is_base(), layer != Layer::Workload, "{layer:?}");
        }
        let words: Vec<&str> = Layer::ALL.iter().map(|layer| layer.word()).collect();
        assert_eq!(
            words,
            ["clock", "storage", "network", "trust", "agent", "workload"]
        );
    }

    #[test]
    fn a_unit_nobody_declared_is_in_the_workload() {
        assert_eq!(declared("echo.service"), None);
        assert_eq!(of("echo.service"), Layer::Workload);
        assert_eq!(placing("echo.service"), "Slice=workload.slice");
    }

    #[test]
    fn units_are_placed_by_their_whole_name_or_by_how_it_begins() {
        assert_eq!(of("unbound.service"), Layer::Network);
        assert_eq!(of("unbound.service.d"), Layer::Workload, "a whole name");
        assert_eq!(of("atomos-kea@lan.service"), Layer::Network);
        assert_eq!(of("atomos-pool-import-data.service"), Layer::Storage);
        assert_eq!(of("atomos-keyring.service"), Layer::Trust);
        assert_eq!(of("atomos-update-fallback.service"), Layer::Agent);
        assert_eq!(of("atomos-kiosk.service"), Layer::Workload);
        assert_eq!(declared("atomos-kiosk.service"), Some(Layer::Workload));
        assert_eq!(placing("ssh.service"), "Slice=base-agent.slice");
    }

    #[test]
    fn no_unit_is_named_by_two_entries() {
        // A name matched by two entries would be placed by whichever came
        // first, which a reader of the table could not tell.
        let names: Vec<&str> = PLACED
            .iter()
            .map(|(name, _)| match name {
                super::Name::Exactly(name) | super::Name::Beginning(name) => *name,
            })
            .collect();
        for (index, (name, _)) in PLACED.iter().enumerate() {
            for (other, written) in names.iter().enumerate() {
                if other != index {
                    assert!(!name.names(written), "{written} is named twice");
                }
            }
        }
    }
}
