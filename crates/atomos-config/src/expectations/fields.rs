// SPDX-License-Identifier: Apache-2.0

//! The types of a claim's fields that say more than a word, a number or a
//! path, each a kind's own: what a path has to be ([`PathKind`],
//! `path-is`), and a slice's units held to a property of their resource
//! control, with the unit that stands in for them there ([`SliceUnits`],
//! [`StandIn`], `slice-units-hold`). Apart from the checks themselves, which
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
