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
//! slice, not a service: a unit is placed in its layer where it is written,
//! by a [`Layer`] the unit module's builder takes and says as `Slice=`.
//!
//! **A unit is in the workload unless it is declared in the base.**
//! Protection is a privilege, and a privilege is declared: a service the
//! operator declares, or one nobody placed, is limited and unprotected, never
//! the other way round. The units atomos writes in the base each declare
//! their layer, and a test holds every unit any example writes to the layer
//! decision 0152 assigns it.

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
    use super::{BASE, Layer, WORKLOAD};

    /// Requirement: decision 0152 §1 -- six layers, each a slice; every
    /// base layer above the clock a child of `base.slice`, as systemd
    /// reads a dash in a slice's name. Technique: exhaustive over
    /// [`Layer::ALL`]. Oracle: systemd.slice(5)'s naming of a child slice.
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
}
