// SPDX-License-Identifier: Apache-2.0

//! The types of a claim's fields that say more than a word, a number or a
//! path, each a kind's own: what a path has to be ([`PathKind`],
//! `path-is`), a slice's units held to a property of their resource
//! control, with the unit that stands in for them there ([`SliceUnits`],
//! [`StandIn`], `slice-units-hold`), and the slices a generator lays its
//! numbers over at a reload ([`LaidSlices`], [`LaidSlice`], [`LayerNumber`],
//! `slices-laid-at-reload`). Apart from the checks themselves, which
//! `mod.rs` holds at its bound of lines (§5d rule 10).

/// What a path has to be for a [`Check::PathIs`](super::Check::PathIs) to
/// hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathKind {
    /// Anything at all: a file, a directory, a link.
    Anything,
    /// A regular file.
    File,
    /// A directory.
    Directory,
    /// A character device: a node of the kernel's, such as ZFS's
    /// `/dev/zfs`, and no file laid in its place.
    CharacterDevice,
}

impl PathKind {
    /// The word the claim is written with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Anything => "anything",
            Self::File => "file",
            Self::Directory => "directory",
            Self::CharacterDevice => "character-device",
        }
    }
}

/// What a [`Check::SliceUnitsHold`](super::Check::SliceUnitsHold) holds:
/// every service a unit file places in `slice` or a slice beneath it
/// (`<slice's name>-*.slice`) that runs, starts or waits for its restart --
/// a transient unit is none --, and the stand-in `stand_in` starts there
/// where it names one, holds its resource control's `property` at `value`,
/// as its manager says it over D-Bus (`systemd.resource-control(5)`, a
/// number systemd says as `t`), and, where it has a control group, the
/// group's `file` holds `value` too; and `slice` enables `controller` below
/// it, its group's `cgroup.subtree_control` naming it. Each stated as data,
/// so that another claim on a unit's resource control is the same kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SliceUnits {
    /// The slice, as systemd names its unit: `workload.slice`.
    pub slice: String,
    /// The controller the slice enables below it, whose file `file` is:
    /// `cpu`.
    pub controller: String,
    /// The property, as systemd names it: `CPUWeight`.
    pub property: String,
    /// The value every unit holds it at, and its group's `file`.
    pub value: u64,
    /// The file of each unit's control group that holds the value:
    /// `cpu.weight`.
    pub file: String,
    /// The unit the daemon starts in the slice while it asks, so that a
    /// slice with no unit of its own is asked too; none for none.
    pub stand_in: Option<StandIn>,
}

/// The unit a [`SliceUnits`] claim starts while it is asked, as a unit
/// placed in its slice is started: a service of the daemon's own that
/// sleeps, killed with `SIGKILL`, stopped once the claim is asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StandIn {
    /// Its name, a service's: `atomos-layers-upper.service`.
    pub unit: String,
    /// The directives it is started with, each its name and its value, as
    /// a unit placed there says them ([`crate::layers::Layer::placement`]):
    /// `Slice=workload.slice`, `CPUWeight=100`.
    pub placement: Vec<(String, String)>,
}

/// What a [`Check::SlicesLaidAtReload`](super::Check::SlicesLaidAtReload)
/// holds: once systemd's manager has reloaded its units -- which empties
/// its generators' first directory, `directory`, and runs every generator
/// again (systemd.generator(7)) -- each slice of `slices` loads the
/// drop-in `drop_in` of its directory of drop-ins there,
/// `<directory>/<slice>.d/<drop_in>`, among its `DropInPaths`, and its
/// manager says each of its properties at the number of decision 0152's
/// layers named beside it, as the layers' one arithmetic
/// (`atomos_layer_memory::of`) works it out for the machine. Each stated as
/// data, so that another slice a generator lays its numbers over is the
/// same kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaidSlices {
    /// The generators' first directory: `/run/systemd/generator`.
    pub directory: String,
    /// The name of the drop-in laid over each slice there:
    /// `50-atomos-memory.conf`.
    pub drop_in: String,
    /// Each slice, with what is laid over it.
    pub slices: Vec<LaidSlice>,
}

/// A slice of a [`LaidSlices`] claim, and the properties laid over it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaidSlice {
    /// The slice, as systemd names its unit: `base.slice`.
    pub slice: String,
    /// Each property of its resource control laid over it, as systemd
    /// names it (`systemd.resource-control(5)`, a number it says as `t`),
    /// and the number of the layers it is laid at: `MemoryMin`, the floor.
    pub properties: Vec<(String, LayerNumber)>,
}

/// A number of decision 0152's layers on a machine, as the layers' one
/// arithmetic works it out (`atomos_layer_memory::Memory`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayerNumber {
    /// The base's floor, in bytes.
    Floor,
    /// Where the workload is throttled, in bytes.
    High,
    /// Where the workload is stopped, in bytes.
    Most,
    /// What the workload may swap, in bytes.
    Swap,
    /// The most tasks the workload may hold.
    Tasks,
}

impl LayerNumber {
    /// The word the claim is written with: the name of the number's field
    /// in `atomos_layer_memory::Memory`.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Floor => "floor",
            Self::High => "high",
            Self::Most => "most",
            Self::Swap => "swap",
            Self::Tasks => "tasks",
        }
    }
}
