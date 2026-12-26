// SPDX-License-Identifier: Apache-2.0

//! What a machine's image needs of its hardware, derived from its
//! configuration and from what the build made (the owner's decision of
//! 2026-12-16, extending Q-289, Q-318 and Q-343; decision 0099): the one
//! place each part of a machine contributes its need, which the build
//! records and signs, which every check holds a machine to
//! ([`atomos_hardware::judged`]), and which the documentation is written
//! from ([`CONTRIBUTORS`]).
//!
//! Each contributor is a function of the configuration and the image, and
//! says where its numbers come from: a measurement -- and of what -- an
//! exact derivation, or an estimate, said as one. A part atomos builds
//! counts from the day it is built: what its units held at most in the
//! acceptance runs ([`Measured`], measurement 0240), which those runs hold
//! it to. A part not built yet is a contributor too, contributing nothing
//! and naming the open roadmap row that brings it -- never a number nobody
//! measured.
//!
//! Beside the parts, a machine may be held to a **floor** ([`FLOORS`]): what
//! it has at least in a dimension, whatever its parts add -- a figure the
//! owner decided for what the machine carries, standing until the
//! measurement it names replaces it: the Management Plane's machine, 16 GiB
//! of memory and an `NVMe` disk of 256 GB (Q-513, amended by Q-622; roadmap
//! M9.57 measures it). A floor is raised to, never added to: the plane's
//! 16 GiB are the machine's, its system's among them. A floor holds from
//! the day it is written: it is what the owner holds a machine to, not what
//! a built part was measured to need, so nothing it waits for (decision
//! 0099). One floor is derived instead, and holds from the day its rule is
//! written as well: a workload that declares what it needs -- k3s on a
//! member of a site's cluster, as measured -- holds the machine to the least
//! memory whose workload's bound holds it, by the rule `atomos-init` bounds the workload by, the
//! image's other slices keeping what they keep (decision 0152 as amended
//! 2026-12-26): the sum of the base's floor, the room, the workload's need
//! and every share an image's slices keep, checked when the image is built.
//!
//! A machine below the recommended level raises a held finding of the
//! catalogue's `below-recommended-*` (decision 0154): the installer writes
//! nothing until the machine's configuration acknowledges it -- raised by
//! whatever knows the machine, the installer, `atomos doctor` and the
//! updater, never by a build ([`Acknowledged`]). So does a finding of a
//! rule of the hardware's ([`atomos_hardware::fitness::RULES`]), each the
//! catalogue's entry of its identifier, the rules applying by what the
//! configuration contains ([`configuration`]).

use std::collections::BTreeMap;
use std::num::{NonZeroU32, NonZeroU64};

use atomos_hardware::asked::{Above, Asked, BOOT_COPIES, InPhase, Kept, MEMORY_STEP};
use atomos_hardware::capability::Capability;
use atomos_hardware::fitness::{Configuration, Finding, RULES, Uses};
use atomos_hardware::judged::{Dimension, Judgement, Shortfall};
use atomos_hardware::requirements::{Bound, Level, Requirements};
use atomos_ingress_definition::attachment::Protection;

use crate::schema::hardware::Hardware;
use crate::schema::networks::Role;
use crate::schema::update;
use crate::schema::{Config, Target};
use crate::warnings::{self, Said, Warning};

/// The least a boot disk holds (Q-405, decision 0063): 20 GB, as disks are
/// sold -- the system's fixed share and room for a pool's member beside it.
/// Every disk an image asks for holds at least this, a virtual machine's
/// among them, which its build lays out at this size where its pools need
/// less: a sparse image, which costs nothing it does not hold.
pub const BOOT_DISK: u64 = 20_000_000_000;

/// What a build made that the requirements follow from, beside the
/// configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Image {
    /// The UKI's bytes.
    pub uki: u64,
    /// The least a boot disk holds without a pool: the partition table, the
    /// ESP and both slots (`atomos_image::disk::BOOT_DISK`).
    pub fixed: u64,
}

/// What one part contributes: its need at the minimum and at the
/// recommended level, each in addition to the others'
/// ([`Level::joined`]); its recommended level is never below its own
/// minimum, so a part that recommends nothing beyond its minimum
/// recommends that.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Contribution {
    /// Below it, refused.
    pub minimum: Level,
    /// Below it, a finding the machine's file acknowledges or the installer
    /// refuses (decision 0154).
    pub recommended: Level,
    /// A share of the machine's whole memory the part keeps, whatever else
    /// runs there, beside what it adds: none for a part that keeps none.
    pub kept: Option<Kept>,
    /// The copies of the UKI it holds whole while the machine runs, beside
    /// its minimum: the boot image's, and a part's that holds the UKI
    /// ([`Measured::uki`]), which follow from the UKI alone.
    pub copies: u32,
    /// What it adds in a phase of its own alone ([`Peaks::In`]), its copies
    /// of the UKI among it: the most of the phases is needed, not their
    /// sum.
    pub phases: BTreeMap<Phase, InPhase>,
}

/// When a measured part holds its peak.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Peaks {
    /// While the machine runs: whether it meets every other part's peak is
    /// not known, so it is added to them.
    Running,
    /// In a phase of its own: with every part that peaks while the machine
    /// runs, never with another phase's.
    In(Phase),
}

/// A phase of a machine's life a part peaks in alone of the phases.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Phase {
    /// Its start: the vault opened, its key derived, before a push can
    /// arrive.
    Start,
    /// A push: a version received, written into the free slot and booted
    /// into, on a machine that has started.
    Push,
}

/// The ARC's floor, as OpenZFS 2.4 sets it where nothing sets
/// `zfs_arc_min`, which atomos does not: a 32nd of the memory, and twice
/// its largest block -- 32 MiB -- at the least (`arc_c_min` in
/// `module/zfs/arc.c`), read back in the acceptance runs (measurement
/// 0240).
pub const ARC_FLOOR: Kept = Kept {
    parts: NonZeroU64::MIN.saturating_add(31),
    least: 32 << 20,
};

/// What a contributor's number waits for, where it is not known yet: a
/// part atomos builds counts by its measured or derived need from the day
/// it is built, so the one thing a number waits for is its part.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Waits {
    /// Known: measured or derived, as its basis says.
    Nothing,
    /// Not built yet: the open row of the roadmap that brings it, which a
    /// test holds to be there and not dropped.
    Building(&'static str),
}

/// One part of a machine that contributes to what its image needs.
#[derive(Debug)]
pub struct Contributor {
    /// What it is, as the documentation names it.
    pub name: &'static str,
    /// What it contributes and where each number comes from.
    pub basis: &'static str,
    /// What its number waits for: where it does, it contributes nothing.
    pub waits: Waits,
    /// Its contribution to the machine `config` describes, every boot disk
    /// of which holds the fixed share given -- known before the image is,
    /// the UKI's copies counted as copies, which the record
    /// ([`atomos_hardware::asked::Asked`]) is closed over the UKI by.
    pub contributes: fn(&Config, u64) -> Contribution,
}

/// A floor a machine is held to at least, whatever its parts add: a
/// figure decided for what it carries, until the measurement named
/// replaces it.
#[derive(Debug)]
pub struct Floor {
    /// What it is for, as the documentation names it.
    pub name: &'static str,
    /// What it holds a machine to, and who decided it.
    pub basis: &'static str,
    /// What it holds the machine `config` describes to: nothing where it
    /// does not apply.
    pub holds: fn(&Config) -> Level,
}

/// The memory the Management Plane's machine has at least (Q-513, amended
/// by Q-622): 16 GiB, as memory is sold -- the plane beside the router
/// foundation and Suricata on its networks, by project-core's estimate
/// until roadmap M9.57 measures it.
pub const PLANE_MEMORY: u64 = 16 << 30;

/// The least the `NVMe` disk of the Management Plane's machine holds (Q-513):
/// 256 GB, as disks are sold.
pub const PLANE_NVME: u64 = 256_000_000_000;

/// Every floor, in the order the documentation lists them.
pub static FLOORS: &[Floor] = &[
    Floor {
        name: "the Management Plane",
        basis: "The machine the project's plane runs on (`plane`): 16 GiB of memory and a \
                local NVMe disk, on PCI Express, of 256 GB or more, the owner's floor of 2026-12-17 (Q-513) -- a router \
                that runs the plane held to it as any machine (Q-622) -- from the estimate of the \
                plane, k3s, its build and Suricata on three networks, until roadmap M9.57 measures \
                it; below it, the plane runs on another machine",
        holds: plane,
    },
    Floor {
        name: "the workload's declared need",
        basis: "Memory: on a machine whose workload declares what it needs -- k3s on a \
                member of a site's cluster, as measured (measurement 0136) -- the least \
                memory whose workload's bound holds it, by the rule `atomos-init` bounds the \
                workload by at every start: the memory less the base's floor, the room kept \
                with the workload's swap, and the floors and protections the image's other \
                slices keep -- a seat session's logins' and services' among them (decision \
                0152 as amended 2026-12-26, measurement 0412); nothing where the workload \
                declares nothing, as a kiosk's and a desktop's do not",
        holds: declared_need,
    },
];

/// The step [`least_memory_holding`] searches the memory in: the step memory is asked
/// for in.
const SEARCH_STEP: u64 = MEMORY_STEP;

/// The most memory [`least_memory_holding`] searches, 1 PiB: a workload no machine of
/// it holds is said to need all there is.
const SEARCH_MOST: u64 = 1 << 50;

/// What the workload of the machine `config` describes declares it needs:
/// k3s on a member of a site's cluster, nothing elsewhere.
fn declared_workload(config: &Config) -> u64 {
    if config.cluster.is_some() {
        K3S.share(1)
    } else {
        0
    }
}

/// What the workload of the machine `config` describes holds the machine
/// to: the least memory whose workload's bound holds what it declares
/// ([`least_memory_holding`]), the image's slices keeping what its shares keep
/// ([`crate::memory::Shares::kept`]); nothing where it declares nothing.
fn declared_need(config: &Config) -> Level {
    Level {
        memory: least_memory_holding(
            declared_workload(config),
            crate::memory::Shares::of(config).kept(),
        ),
        ..Level::default()
    }
}

/// The least memory, in quarters of a gibibyte, whose workload's bound
/// ([`crate::layers::workload_most`]) holds `needs` bytes where the image's
/// other slices keep `kept` percent of it: nothing for nothing, and the most
/// there is where no machine up to [`SEARCH_MOST`] does.
fn least_memory_holding(needs: u64, kept: u8) -> u64 {
    if needs == 0 {
        return 0;
    }
    (1..=SEARCH_MOST / SEARCH_STEP)
        .map(|steps| steps * SEARCH_STEP)
        .find(|memory| crate::layers::workload_most(*memory, kept) >= needs)
        .unwrap_or(u64::MAX)
}

/// A unit of the workload, and the most tasks its files let it hold: its
/// `TasksMax=`, times the instances a socket of its may start at once
/// (`MaxConnections=`) or the image starts of a template -- none where it
/// declares no ceiling, which shares what the others leave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tasking {
    /// The unit's name, an instance's template's for a template.
    pub unit: String,
    /// The most tasks it holds, where it declares a ceiling.
    pub most: Option<u64>,
}

/// What the kernel keeps of a machine's memory before `MemTotal` whatever
/// its size: the firmware's, the kernel's image and its tables beside the
/// memory's own (measurement 0240: 79.0 to 79.7 MiB on 2, 4 and 16 GiB,
/// once the parts below are taken off), the next whole mebibyte.
pub const BEFORE_MEM_TOTAL: u64 = 80 << 20;

/// What the kernel keeps before `MemTotal` of each gibibyte of a machine's
/// memory, in 2048ths of it: its page structures (`struct page`, 64 bytes a
/// 4 KiB page: 16 MiB) and the dentries' and inodes' hash tables (1.5 MiB),
/// 17.5 MiB a gibibyte (measurement 0240).
pub const BEFORE_MEM_TOTAL_PARTS: u64 = 35;

/// What the kernel keeps before `MemTotal` on a machine with memory above
/// 4 GiB ([`BELOW_FOUR_GIB`]): its bounce buffers for devices that reach the
/// lower 4 GiB alone (`swiotlb`, 64 MiB; measurement 0240).
pub const BOUNCE_BUFFERS: u64 = 64 << 20;

/// The `MemTotal` of a machine of `installed` bytes, at the least: what the
/// kernel counts as its memory, and what `atomos-init` works the layers'
/// bounds out of at every start -- the memory less what the kernel keeps
/// before it ([`BEFORE_MEM_TOTAL`], [`BEFORE_MEM_TOTAL_PARTS`],
/// [`BOUNCE_BUFFERS`]). Never above what measurement 0240 read: within 1.1
/// MiB of it on 2, 4 and 16 GiB.
#[must_use]
pub fn mem_total(installed: u64) -> u64 {
    let bounced = if installed > BELOW_FOUR_GIB {
        BOUNCE_BUFFERS
    } else {
        0
    };
    installed
        .saturating_sub(BEFORE_MEM_TOTAL)
        .saturating_sub(installed / 2048 * BEFORE_MEM_TOTAL_PARTS)
        .saturating_sub(bounced)
}

/// The finding of a workload whose units' declared ceilings of tasks,
/// summed, are more than the workload's bound of tasks
/// ([`crate::layers::workload_tasks`]) on a machine of the image's least
/// memory `memory`, worked out of its `MemTotal` ([`mem_total`]) as
/// `atomos-init` works it out, the image's other slices keeping `kept`
/// percent of it, as
/// `declared_need` holds the workload's memory: each unit named with its
/// ceiling, the bound, and the least memory at which the sum fits; and each
/// unit that declares none named as sharing what is left -- never refused
/// for it, as it declares nothing to hold it to. None where the sum fits.
#[must_use]
pub fn tasks_beyond_the_bound(units: &[Tasking], memory: u64, kept: u8) -> Option<Warning> {
    let sum = units
        .iter()
        .filter_map(|unit| unit.most)
        .fold(0_u64, u64::saturating_add);
    let bound = crate::layers::workload_tasks(mem_total(memory), kept);
    if sum <= bound {
        return None;
    }
    let declared: Vec<String> = units
        .iter()
        .filter_map(|unit| Some(format!("{} {}", unit.unit, unit.most?)))
        .collect();
    let sharing: Vec<&str> = units
        .iter()
        .filter(|unit| unit.most.is_none())
        .map(|unit| unit.unit.as_str())
        .collect();
    let fits = least_memory_tasking(sum, kept);
    let fits = if fits == u64::MAX {
        "on no machine".to_owned()
    } else {
        format!("from {} on", atomos_hardware::requirements::mebibytes(fits))
    };
    let shared = if sharing.is_empty() {
        String::new()
    } else {
        let (declare, share) = if sharing.len() == 1 {
            ("declares", "shares")
        } else {
            ("declare", "share")
        };
        format!(
            "; {} {declare} no ceiling and {share} what the others leave",
            sharing.join(", ")
        )
    };
    Some(Warning::new(
        &warnings::WORKLOAD_TASKS_BEYOND_ITS_BOUND,
        format!(
            "the workload's units declare {sum} tasks at most -- {} -- and its bound holds {bound} \
             at the image's least memory, {}: the sum fits {fits}{shared}",
            declared.join(", "),
            atomos_hardware::requirements::mebibytes(memory),
        ),
    ))
}

/// A unit whose `TasksMax=` is a number below the tasks its start holds
/// before its program runs ([`crate::layers::start_tasks`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Starting {
    /// The unit's name.
    pub unit: String,
    /// Its `TasksMax=`.
    pub most: u64,
    /// The tasks its start holds at once.
    pub start: u64,
}

/// The finding of the units `units`, whose ceilings of tasks are below what
/// their starts hold: each named with its ceiling and its start's tasks.
/// None where there is none.
#[must_use]
pub fn ceilings_below_their_starts(units: &[Starting]) -> Option<Warning> {
    if units.is_empty() {
        return None;
    }
    let named: Vec<String> = units
        .iter()
        .map(|unit| {
            format!(
                "{} holds {} at most and its start {}",
                unit.unit, unit.most, unit.start
            )
        })
        .collect();
    Some(Warning::new(
        &warnings::UNIT_TASKS_BELOW_ITS_START,
        format!(
            "{}: systemd's executor and the helpers it forks beside itself while it sets a unit \
             up are refused a task, and the unit fails at every start before its program runs",
            named.join("; ")
        ),
    ))
}

/// The least memory, in quarters of a gibibyte, whose workload's bound of
/// tasks ([`crate::layers::workload_tasks`]) at its `MemTotal`
/// ([`mem_total`]) holds `tasks` where the image's other slices keep `kept`
/// percent of it: the most there is where no machine up to [`SEARCH_MOST`]
/// does.
fn least_memory_tasking(tasks: u64, kept: u8) -> u64 {
    (1..=SEARCH_MOST / SEARCH_STEP)
        .map(|steps| steps * SEARCH_STEP)
        .find(|memory| crate::layers::workload_tasks(mem_total(*memory), kept) >= tasks)
        .unwrap_or(u64::MAX)
}

/// What the machine `config` describes is held to at least: every floor
/// that applies to it, each dimension the highest of them.
#[must_use]
pub fn floor(config: &Config) -> Level {
    FLOORS.iter().fold(Level::default(), |floor, each| {
        floor.at_least(&(each.holds)(config))
    })
}

/// A part of a machine atomos builds, as the acceptance runs measured it
/// (measurement 0240): the units it runs as and what they held at most,
/// which every one of those runs reads on the machine once every claim was
/// answered, and holds to [`Measured::share`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Measured {
    /// What it is, as the measurement names it.
    pub name: &'static str,
    /// The units it runs as, by systemd's names -- a service -- or, ending
    /// in `-`, every unit whose name begins so: one for each pool; ending in
    /// `@`, every instance of the template. An instance runs in its layer's
    /// slice, as every unit a manifest makes, and is counted by itself: for
    /// a part counted once, a template's instances -- each for one
    /// connection, of which a publication makes one at a time, its report
    /// and then its push (decision 0098) -- by the largest of them
    /// (measurement 0240, amended 2026-12-26).
    pub units: &'static [&'static str],
    /// What they held at most in the runs that measured it, in bytes: the
    /// sum of each one's peak, as if all held it at once -- the largest,
    /// where they run in turn ([`Counted::InTurn`]), and a template's
    /// largest instance for a part counted once ([`Measured::units`]).
    pub held: u64,
    /// What it is counted by.
    pub counted: Counted,
    /// What of [`Measured::held`] follows exactly from what the part does
    /// rather than from a measurement, counted as it is: the memory the
    /// key derivation of every vault atomos makes asks for.
    pub exact: u64,
    /// Whether it holds the machine's UKI whole beside what it held -- the
    /// writer, which reads the command line of the very bytes it verified
    /// --, which follows exactly from the image rather than from a
    /// measurement: [`Measured::held`] without the UKI of the run that
    /// measured it, the image's own counted beside it as one of the
    /// record's copies of the UKI ([`Measured::share_with`]).
    pub uki: bool,
    /// When it holds its peak.
    pub peaks: Peaks,
}

/// What a measured part is counted by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Counted {
    /// Once, on a machine that runs it.
    Once,
    /// Once, on a machine that runs it, its units one at a time -- a slot's
    /// writer, then the other's at the next push: what the one that held
    /// the most held.
    InTurn,
    /// Once for each of the things the machine runs a unit whose name
    /// begins with `unit` for -- a network it hands addresses out on, a
    /// network the ingress program is attached to, a pool -- of which the
    /// run that measured it had `measured`.
    Each {
        /// The beginning of the name of the unit run for each.
        unit: &'static str,
        /// How many the run that measured it had.
        measured: NonZeroU32,
    },
}

impl Measured {
    /// What the requirements count it by for `count` of what it is counted
    /// by: for each, what it held beyond what is exact with a quarter to
    /// spare, in whole mebibytes -- measurement 0193's margin over a
    /// measured peak, which a run's peaks stay well inside -- and what is
    /// exact as it is.
    #[must_use]
    pub fn share(&self, count: u32) -> u64 {
        const MIB: u64 = 1 << 20;
        let measured = self.held.saturating_sub(self.exact);
        let each = match self.counted {
            Counted::Once | Counted::InTurn => measured,
            Counted::Each { measured: runs, .. } => measured.div_ceil(u64::from(runs.get())),
        };
        let spared = each
            .saturating_add(each.div_ceil(4))
            .div_ceil(MIB)
            .saturating_mul(MIB);
        spared
            .saturating_add(self.exact)
            .saturating_mul(u64::from(count))
    }

    /// What the requirements count it by for `count` on a machine whose
    /// UKI is `uki` bytes: its [`Measured::share`], and the UKI whole for
    /// each where it holds one ([`Measured::uki`]) -- the record's copies
    /// of the UKI ([`atomos_hardware::asked::Asked`]) closed over it, as a
    /// run's peaks are judged.
    #[must_use]
    pub fn share_with(&self, count: u32, uki: u64) -> u64 {
        let held = if self.uki {
            uki.saturating_mul(u64::from(count))
        } else {
            0
        };
        self.share(count).saturating_add(held)
    }
}

/// The rest of a machine: what it holds beside the parts measured here
/// while it runs -- the kernel and what it keeps for itself, systemd, udev,
/// NetworkManager, D-Bus, logind, the clock keeper and every other unit --
/// read in the acceptance runs as the memory the machine was given less
/// what it has available (`MemAvailable`) and less what the parts that peak
/// while it runs hold at that moment (measurement 0240). It counts for every
/// machine in place of the gibibyte (Q-289) measured before any part counted
/// its own, which held the parts a second time. This is its part that does
/// not grow with the memory; [`the_rest`] counts it for a machine of a size.
pub const THE_REST: Measured = Measured {
    name: "the rest of the machine",
    units: &[],
    // The gateway's, the most of the four machines the runs read, on 2 GiB,
    // less what grows with those 2 GiB ([`THE_REST_GROWS`]): 650,407,576
    // less 55,063,684 bytes.
    held: 595_343_892,
    counted: Counted::Once,
    exact: 0,
    uki: false,
    peaks: Peaks::Running,
};

/// What the rest of a machine holds of each byte of its memory: a 39th of
/// it, 26.3 MiB a gibibyte, kept whatever runs (measurement 0240, amended
/// 2026-12-25). The kernel's own account of 2, 4 and 16 GiB names it: its
/// page structures of the memory (`struct page`, 64 bytes a 4 KiB page, 16
/// MiB a gibibyte) and its hash tables sized by it (the dentries' and the
/// inodes', 1.5 MiB), both of it before `MemTotal`; the reserve each lower
/// zone keeps against the zone above it (`lowmem_reserve_ratio`, a 256th: 4
/// MiB), which `MemAvailable` leaves out; zram's table of a swap half the
/// memory (24 bytes a 4 KiB page: 3 MiB) and the connection tracker's hash
/// table (1.2 MiB). 25.7 MiB a gibibyte, of which a 39th is the next whole
/// part.
pub const THE_REST_GROWS: Kept = Kept {
    parts: NonZeroU64::MIN.saturating_add(38),
    least: 0,
};

/// The most memory a machine has all of below 4 GiB: 2 GiB. The firmware
/// keeps the addresses below 4 GiB for its devices from as low as 2 GiB
/// (QEMU's `q35` from 2 GiB where it has 2.75 GiB or more, a board's
/// firmware where it maps its devices so), and puts the memory above them.
pub const BELOW_FOUR_GIB: u64 = 2 << 30;

/// What the rest of a machine with memory above 4 GiB holds besides
/// (measurement 0240, amended 2026-12-25): the kernel's bounce buffers for
/// devices that reach only the lower 4 GiB (`swiotlb`, 64 MiB), the
/// watermarks of the third zone that memory makes (a page block of 2 MiB
/// for each of 11 kinds of each zone, `min_free_kbytes` under transparent
/// huge pages, kept at its high mark, 1.5 times: 33 MiB, and left out of
/// what is available to its low mark, 1.25 times: 27.5 MiB) and its pages
/// on each processor's lists (15 MiB): 139.5 MiB, of the 141.6 MiB the
/// runs on 2 and 16 GiB showed, which it counts, whole mebibytes.
pub const ABOVE_FOUR_GIB: u64 = 142 << 20;

/// What the rest of a machine of `memory` bytes is counted by: the share of
/// [`THE_REST`], what of the memory [`THE_REST_GROWS`] keeps, and where it
/// has more than [`BELOW_FOUR_GIB`], [`ABOVE_FOUR_GIB`].
#[must_use]
pub fn the_rest(memory: u64) -> u64 {
    let above = if memory > BELOW_FOUR_GIB {
        ABOVE_FOUR_GIB
    } else {
        0
    };
    THE_REST
        .share(1)
        .saturating_add(THE_REST_GROWS.of(memory))
        .saturating_add(above)
}

/// The whole memory that leaves `rest` bytes once every share of `kept` is
/// kept of it ([`whole`](atomos_hardware::asked::whole)) -- with the rest of the machine's growth among
/// them -- and where that whole has more than [`BELOW_FOUR_GIB`], the rest
/// [`ABOVE_FOUR_GIB`] holds besides: the least whole of the two cases that
/// holds itself, in closed form over [`whole`](atomos_hardware::asked::whole).
#[must_use]
pub fn held_whole(kept: &[Kept], rest: u64) -> u64 {
    ABOVE.held_whole(kept, rest)
}

/// What the rest of a machine holds above where the firmware's devices
/// begin, as the one rule that closes what a configuration asks takes it
/// ([`atomos_hardware::asked::Above`]): above [`BELOW_FOUR_GIB`],
/// [`ABOVE_FOUR_GIB`] besides.
pub const ABOVE: Above = Above {
    from: BELOW_FOUR_GIB,
    adds: ABOVE_FOUR_GIB,
};

/// Unbound, the resolver of a machine that forwards or serves names.
pub const UNBOUND: Measured = Measured {
    name: "Unbound",
    units: &["unbound.service"],
    held: 22_360_064,
    counted: Counted::Once,
    exact: 0,
    uki: false,
    peaks: Peaks::Running,
};

/// Kea, one for each network the machine hands addresses out on.
pub const KEA: Measured = Measured {
    name: "Kea",
    units: &["atomos-kea@"],
    held: 17_543_168,
    counted: Counted::Each {
        unit: "atomos-kea@",
        measured: NonZeroU32::MIN.saturating_add(1),
    },
    exact: 0,
    uki: false,
    peaks: Peaks::Running,
};

/// What names the clients that hold a lease, on a machine that hands
/// addresses out.
pub const LEASE_NAMES: Measured = Measured {
    name: "the leases' names",
    units: &["atomos-lease-names.service"],
    held: 5_779_456,
    counted: Counted::Once,
    exact: 0,
    uki: false,
    peaks: Peaks::Running,
};

/// nftables, which loads the machine's ruleset and the feeds' sets, on
/// every machine.
pub const NFTABLES: Measured = Measured {
    name: "nftables",
    units: &["nftables.service"],
    held: 6_316_032,
    counted: Counted::Once,
    exact: 0,
    uki: false,
    peaks: Peaks::Running,
};

/// The XDP ingress program, its maps and its assessment of the boot, on a
/// machine with a network it is attached to.
pub const INGRESS: Measured = Measured {
    name: "the ingress program",
    units: &[
        "atomos-ingress.service",
        "atomos-ingress-assessment.service",
    ],
    held: 21_352_448 + 2_457_600,
    counted: Counted::Once,
    exact: 0,
    uki: false,
    peaks: Peaks::Running,
};

/// The ingress program's attachment, one for each network it is attached
/// to.
pub const INGRESS_ATTACHED: Measured = Measured {
    name: "the ingress program's attachments",
    units: &["atomos-ingress@"],
    held: 2_465_792,
    counted: Counted::Each {
        unit: "atomos-ingress@",
        measured: NonZeroU32::MIN,
    },
    exact: 0,
    uki: false,
    peaks: Peaks::Running,
};

/// What tells the ingress program the clients that hold a lease, where it
/// limits DHCP: on a machine that hands addresses out.
pub const INGRESS_CLIENTS: Measured = Measured {
    name: "the ingress program's clients",
    units: &["atomos-ingress-clients.service"],
    held: 2_572_288,
    counted: Counted::Once,
    exact: 0,
    uki: false,
    peaks: Peaks::Running,
};

/// ZFS's event daemon, on a machine with a pool.
pub const ZED: Measured = Measured {
    name: "ZFS's event daemon",
    units: &[crate::schema::storage::ZED],
    held: 5_640_192,
    counted: Counted::Once,
    exact: 0,
    uki: false,
    peaks: Peaks::Running,
};

/// Each pool's creation at the first start and its import at every one.
pub const POOL: Measured = Measured {
    name: "a pool's creation and import",
    units: &["atomos-pool-create-", "atomos-pool-import-"],
    held: 4_464_640 + 8_298_496,
    counted: Counted::Each {
        unit: "atomos-pool-import-",
        measured: NonZeroU32::MIN,
    },
    exact: 0,
    uki: false,
    peaks: Peaks::Running,
};

/// journald, on every machine.
pub const JOURNAL: Measured = Measured {
    name: "the journal",
    units: &["systemd-journald.service"],
    held: 11_972_608,
    counted: Counted::Once,
    exact: 0,
    uki: false,
    peaks: Peaks::Running,
};

/// The keyring, which opens the vault at boot: of it the key derivation's
/// memory, `m=128 MiB` (`atomos_cryptography::password::Cost::DEFAULT`),
/// which every vault atomos makes asks for.
pub const KEYRING: Measured = Measured {
    name: "the keyring",
    units: &[crate::schema::vault::KEYRING_UNIT],
    held: 137_048_884,
    counted: Counted::Once,
    exact: KEY_DERIVATION,
    uki: false,
    peaks: Peaks::In(Phase::Start),
};

/// The memory the key derivation of every vault atomos makes asks for.
const KEY_DERIVATION: u64 = (atomos_cryptography::password::Cost::DEFAULT.memory() as u64) << 10;

/// The updater, on every machine a project publishes versions for: the
/// TPM's minimum read and raised, the hardware read, and the fallback for a
/// boot that hangs.
pub const UPDATER: Measured = Measured {
    name: "the updater",
    units: &[
        update::FLOOR,
        update::RAISE,
        update::HARDWARE,
        update::FALLBACK,
    ],
    // The floor's as it reads the TPM's minimum first of every unit at a
    // start -- the page cache of the TPM tools' libraries is its own since
    // the image's caches are made by the build and `ldconfig.service` no
    // longer reads them first -- and the raise's by systemd's `MemoryPeak`,
    // the most of the forty runs of 2026-12-27; the hardware's, first read
    // by what it says as it ends, the largest of three pushed runs of
    // 2026-12-26 (measurement 0240, amended 2026-12-26 and 2026-12-27).
    held: 14_249_984 + 2_527_232 + 4_530_176,
    counted: Counted::Once,
    exact: 0,
    uki: false,
    peaks: Peaks::Running,
};

/// What an instance of the receiver held at most whose connection never
/// authenticated -- a stranger's certificate refused at the handshake, or a
/// client that sent plain text -- the largest in the two pushed runs of
/// 2026-12-26 that make both (measurement 0240, amended 2026-12-26): of
/// the socket's connections, all but the one publication a machine carries
/// at a time may be such (decision 0098, amended 2026-12-26).
pub const STRANGER: u64 = 2_723_840;

/// What a machine administrators push versions to runs for a push beside
/// the writer: a version received, the clocks read, the machine rebooted
/// into it and the push reported -- a template's by its largest instance
/// --, and beside the one publication it carries at a time every other
/// connection its receiver's socket takes, each one that never
/// authenticated ([`STRANGER`]).
pub const PUSHES: Measured = Measured {
    name: "a push",
    units: &[
        "atomos-update-receive@",
        update::BRAKE_CLOCK,
        update::REBOOT,
        "atomos-update-report@",
    ],
    // The receiver's and the reboot's of the runs of 2026-12-23; the
    // clocks' and the report's, first read by what each says as it ends,
    // the largest of three pushed runs of 2026-12-26 -- the clocks' only as
    // far as their unit's shell asks the brake, not the TPM's tools it runs
    // after the brake's answer, until the shell goes (roadmap M18.4) --;
    // and the socket's other connections, each a stranger's (measurement
    // 0240, amended 2026-12-26).
    held: 3_460_301
        + 3_399_680
        + 2_097_152
        + 2_625_536
        + (update::RECEIVER_CONNECTIONS.0 as u64 - 1) * STRANGER,
    counted: Counted::Once,
    exact: 0,
    uki: false,
    peaks: Peaks::In(Phase::Push),
};

/// A pushed version written into the free slot, by the slot's writer -- one
/// slot's, then the other's at the next push --, the slot's partitions past
/// the page cache and the UKI it stages a few mebibytes at a time, beside
/// the UKI, which it holds whole.
pub const SLOT_WRITTEN: Measured = Measured {
    name: "a slot written",
    units: &["atomos-update-push-a@", "atomos-update-push-b@"],
    // Its peak in two pushed runs of 2026-12-27, the largest of fourteen
    // writers -- one that took a system up where a cut push left it --,
    // less the UKI of 26,248,552 bytes it held (measurement 0240, amended
    // 2026-12-27).
    held: 38_587_597 - 26_248_552,
    counted: Counted::InTurn,
    exact: 0,
    uki: true,
    peaks: Peaks::In(Phase::Push),
};

/// The threat feeds' fetcher, on a machine that fetches a feed, and what
/// loads what it fetched: the zones into the resolver, the sets into the
/// packet filter.
pub const FEEDS: Measured = Measured {
    name: "the threat feeds",
    units: &[
        "atomos-feeds.service",
        "atomos-feeds-load.service",
        "atomos-feeds-sets.service",
    ],
    held: 3_534_848 + 2_867_200 + 2_502_656,
    counted: Counted::Once,
    exact: 0,
    uki: false,
    peaks: Peaks::Running,
};

/// Every part the acceptance runs measured, which they hold to its share.
pub static MEASURED: &[Measured] = &[
    THE_REST,
    UNBOUND,
    KEA,
    LEASE_NAMES,
    NFTABLES,
    INGRESS,
    INGRESS_ATTACHED,
    INGRESS_CLIENTS,
    FEEDS,
    ZED,
    POOL,
    JOURNAL,
    KEYRING,
    UPDATER,
    PUSHES,
    SLOT_WRITTEN,
];

/// Every contributor, in the order the documentation lists them.
pub static CONTRIBUTORS: &[Contributor] = &[
    Contributor {
        name: "the system",
        basis: "Memory: the boot image three times at the boot's peak -- the firmware's copy, \
                the stub's copy of its initrd, the archive the kernel unpacks -- derived (Q-289), \
                and the rest of the machine beside the parts below -- the kernel and what it \
                keeps for itself, systemd and every unit no part below counts -- measured in \
                the acceptance runs as the memory given less what is available and what those \
                parts held (measurement 0240), and what it holds of the memory -- a 39th of \
                it, and 142 MiB more for memory above 4 GiB, counted from 2 GiB on because a \
                machine's firmware may put memory above 4 GiB from there, not from QEMU's \
                2.75 GiB alone, which the kernel keeps for it (measurement 0240, amended \
                2026-12-25); in quarters of a gibibyte, with every part below. One processor, measured for the configurations `atomos test` boots. x86-64-v3, which everything \
                atomos compiles assumes (CONTRIBUTING §5); AES-NI with PCLMULQDQ, as a \
                table-driven AES -- the kernel's `aes-generic`, OpenZFS's own -- leaks its key \
                through the cache's timing, and every x86-64-v3 processor known has both; TPM \
                2.0, UEFI and Secure Boot, which every device needs (Q-343, decision 0063). \
                Nothing recommended beyond it until a measurement shows a cost",
        waits: Waits::Nothing,
        contributes: system,
    },
    Contributor {
        name: "storage",
        basis: "Disks, derived exactly, one rule for every target: each disk holds the \
                partition table, the ESP and both slots, and the least of each pool's member \
                it carries -- the journal's, the device vault's and the services' state \
                reserved on the state pool's (Q-287) -- and never less than 20 GB (Q-405, \
                decision 0063); without a pool, one such disk; with pools, each pool's disks; a \
                virtual machine's one disk carrying a member of each pool, laid out by the \
                installer at that size, sparse",
        waits: Waits::Nothing,
        contributes: storage,
    },
    Contributor {
        name: "networks",
        basis: "Network ports, derived exactly: each socket the configuration names, a \
                bond's each, and one where a wired network's socket is the settings' alone",
        waits: Waits::Nothing,
        contributes: networks,
    },
    Contributor {
        name: "the services of the networks it serves",
        basis: "Memory: Unbound's on a machine that forwards or serves names, Kea's for each \
                network it hands addresses out on, and what names the clients that hold a \
                lease; each one's peak in the acceptance runs (measurement 0240)",
        waits: Waits::Nothing,
        contributes: served,
    },
    Contributor {
        name: "the packet filter",
        basis: "Memory: nftables' on every machine, loading the ruleset and the feeds' sets, \
                which the kernel counts to it; the XDP ingress program's and its assessment's \
                on a machine with a network, and its attachment's for each network; what tells \
                it the clients that hold a lease, where it limits DHCP; and the threat feeds' \
                fetcher on a machine that fetches a feed, with what loads its zones into the \
                resolver and its sets into the packet filter; each one's peak in the \
                acceptance runs (measurement 0240)",
        waits: Waits::Nothing,
        contributes: filtered,
    },
    Contributor {
        name: "ZFS",
        basis: "Memory, on a machine with a pool: the ARC's floor, which OpenZFS keeps of the \
                whole whatever else runs -- a 32nd of it, 32 MiB at the least (`arc_c_min`), \
                derived; and the event daemon's and each pool's creation and import, each one's \
                peak in the acceptance runs (measurement 0240)",
        waits: Waits::Nothing,
        contributes: zfs,
    },
    Contributor {
        name: "the journal, the vault and the updater",
        basis: "Memory: journald's on every machine; the keyring's where a vault opens at \
                its start, of it the key derivation's 128 MiB, which every vault atomos makes \
                asks for, exact; the updater's where a project publishes versions -- the TPM's \
                minimum read and raised, the hardware read, the fallback for a boot that \
                hangs; and a push's where administrators push them -- a version received, the \
                clocks read, rebooted into and reported -- and the writer's of a slot, one at a \
                time, with the image's UKI, which it holds whole to read the command line of \
                the bytes it verified, exact; each one's peak in the acceptance runs \
                (measurement 0240). The keyring \
                peaks at the start and a push after it, so the more of the two counts, not \
                both",
        waits: Waits::Nothing,
        contributes: journal_vault_and_updater,
    },
    Contributor {
        name: "the IDS",
        basis: "Suricata's memory and processors, per network it watches: measured on the \
                router's hardware when it is built",
        waits: Waits::Building("M5.58"),
        contributes: nothing,
    },
    Contributor {
        name: "containers",
        basis: "k3s itself, before anyone's applications, on a member of a site's cluster: its \
                control plane and etcd as measured -- the highest peak of k3s's unit, the \
                founder's at its first start, in a cluster of three `atomos test` boots, each \
                member asked every claim and one of them taken away and back -- with a \
                quarter beside it, and two processors, k3s's own least for a server \
                (measurement 0136); two gibibytes and four processors recommended, for the \
                workloads a cluster runs, which no measurement has read yet",
        waits: Waits::Nothing,
        contributes: containers,
    },
    Contributor {
        name: "virtual machines",
        basis: "VT-x or AMD-V and an IOMMU the kernel uses at the minimum, and each guest's \
                memory and processors: KubeVirt in k3s",
        waits: Waits::Building("M11.1"),
        contributes: nothing,
    },
    Contributor {
        name: "monitoring",
        basis: "VictoriaMetrics', VictoriaLogs' and Grafana's memory, by what they keep: \
                measured when they are built",
        waits: Waits::Building("M7.6"),
        contributes: nothing,
    },
];

/// The line the generated part of `docs/requirements.md` begins with,
/// after which [`documented`] and the hardware's rules
/// ([`atomos_hardware::fitness::documented`]) are all there is, as [`page`]
/// writes it (the manual's requirements page ends with the first, its page
/// "Hardware for atomos" with the second, as its build writes them).
pub const GENERATED: &str = "<!-- @generated by `cargo xtask generate requirements` from \
                             atomos_config::requirements::CONTRIBUTORS and \
                             atomos_hardware::fitness::RULES, from here to the end; never edited \
                             by hand. -->";

/// The page `text`, its part from [`GENERATED`] on written again from what
/// every contributor adds, the rest as it is: what `cargo xtask generate
/// requirements` writes to `docs/requirements.md`. None for a page without
/// the line.
#[must_use]
pub fn page(text: &str) -> Option<String> {
    let (written, _) = text.split_once(GENERATED)?;
    Some(format!(
        "{written}{GENERATED}\n\n{}\n{}",
        documented(),
        judged_beyond()
    ))
}

/// What the hardware's rules judge beyond the requirements, as the
/// documentation says it ([`atomos_hardware::fitness::documented`]): what
/// `docs/requirements.md` ends with after [`documented`], and the manual's
/// page "Hardware for atomos" as its build writes it.
#[must_use]
pub fn judged_beyond() -> String {
    atomos_hardware::fitness::documented()
}

/// What every contributor contributes, and where each number comes from,
/// as the documentation says it: one place the documentation and the code
/// both come from (Q-318), in Markdown.
#[must_use]
pub fn documented() -> String {
    use std::fmt::Write as _;
    let mut text = String::from(
        "## What each part of a machine needs\n\nEvery build derives what its image needs of a \
         machine from the machine's configuration and from what it built, records it beside \
         the image and signs it into every update's manifest: a **minimum**, below which the \
         installer refuses the machine before it writes anything and the machine refuses an \
         update that asks more than the version it runs, and a **recommended** level, below \
         which each dimension is a finding (`below-recommended-*`) the installer holds the \
         machine to until the machine's file acknowledges it (decision 0154). Each part below \
         adds to it, by its measured or derived need; a part not built yet adds nothing, and \
         names the roadmap row that brings it. A measured need is a part's peak in the \
         acceptance runs with a quarter to spare, in whole mebibytes (measurement 0193's \
         margin), which every one of those runs holds the part to; parts add up, but for \
         those that peak in phases of their own that never meet -- a machine's start and a \
         push -- of which the phase that needs more counts. A floor, below, is what a \
         machine carrying something is held to at least, whatever its parts add.\n\n| Part \
         | What it adds, and where each number comes from | Known |\n| --- | --- | --- |\n",
    );
    for contributor in CONTRIBUTORS {
        let _ = writeln!(
            text,
            "| {} | {} | {} |",
            contributor.name,
            contributor.basis,
            known(contributor.waits)
        );
    }
    text.push_str(
        "\n## What a machine is held to at least\n\nA floor is raised to, never added to: a \
         machine it applies to has at least this in each dimension it names, its system's \
         share among it, from the day the floor is written.\n\n| Floor | What it holds a \
         machine to, and why |\n| --- | --- |\n",
    );
    for floor in FLOORS {
        let _ = writeln!(text, "| {} | {} |", floor.name, floor.basis);
    }
    text
}

/// Whether what `waits` is known, as the documentation's table says it.
fn known(waits: Waits) -> String {
    match waits {
        Waits::Nothing => "yes".to_owned(),
        Waits::Building(row) => format!("not built yet: roadmap {row}"),
    }
}

/// What the image of the machine `config` describes, built as `image`,
/// needs: what its configuration asks ([`asked`]), closed over the UKI it
/// was built with and raised to its [`floor`] by the one rule
/// ([`atomos_hardware::asked::Asked::needs`]) -- which the build records,
/// and atomos Setup holds a machine to from what the image declares.
#[must_use]
pub fn derived(config: &Config, image: &Image) -> Requirements {
    asked(config, image.fixed).needs(&floor(config), image.uki)
}

/// What the configuration `config` asks of its machine's hardware, every
/// boot disk's fixed share `fixed`, before its UKI is known: every
/// contributor's need, joined -- each one's recommended level at least its
/// minimum, so one part's recommendation adds to the others' minimums
/// rather than hiding in them; what peaks while the machine runs added, the
/// phases a part peaks in alone each, the shares a part keeps of the whole,
/// and the copies of the UKI each holds. What an image declares of itself
/// for its installation (`atomos_installer::declared`), as it is laid
/// before its UKI is made.
#[must_use]
pub fn asked(config: &Config, fixed: u64) -> Asked {
    let (mut minimum, mut recommended) = (Level::default(), Level::default());
    let (mut kept, mut phases, mut copies) = (Vec::new(), BTreeMap::<Phase, InPhase>::new(), 0);
    for contributor in CONTRIBUTORS {
        let contribution = (contributor.contributes)(config, fixed);
        minimum = minimum.joined(&contribution.minimum);
        recommended = recommended.joined(&contribution.recommended.at_least(&contribution.minimum));
        kept.extend(contribution.kept);
        copies = u32::saturating_add(copies, contribution.copies);
        for (phase, need) in contribution.phases {
            let adds = phases.entry(phase).or_default();
            adds.memory = adds.memory.saturating_add(need.memory);
            adds.copies = adds.copies.saturating_add(need.copies);
        }
    }
    Asked {
        minimum,
        recommended,
        copies,
        // A phase no part of this machine peaks in needs nothing: the
        // record carries the phases that do.
        phases: phases
            .into_values()
            .filter(|phase| *phase != InPhase::default())
            .collect(),
        kept,
        above: ABOVE,
    }
}

/// The memory a machine whose UKI is `uki` bytes boots and runs in, as the
/// system contributes it alone, in bytes: what a test of an image boots it
/// in where no build's record asks for more.
#[must_use]
pub fn memory(uki: u64) -> u64 {
    held_whole(
        &[THE_REST_GROWS],
        uki.saturating_mul(u64::from(BOOT_COPIES))
            .saturating_add(THE_REST.share(1)),
    )
    .div_ceil(MEMORY_STEP)
    .saturating_mul(MEMORY_STEP)
}

/// The least a disk of the machine `config` describes holds where it
/// carries members of its pools whose least are `members` bytes together,
/// its fixed share `fixed`: one rule for every disk of every target.
#[must_use]
pub fn disk(fixed: u64, members: u64) -> u64 {
    BOOT_DISK.max(fixed.saturating_add(members))
}

/// The reasons the configuration of a machine acknowledged its hardware's
/// findings with -- what a build records beside its image, so that `atomos
/// doctor`, which reads the record and no configuration, holds the machine
/// as the installer does.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Acknowledged {
    /// Each finding of the hardware's the configuration acknowledges, with
    /// its reason: by its identifier, and one with a subject by its
    /// identifier, ` of ` and the subject -- `device-without-driver of
    /// 0000:02:00.0`.
    pub reasons: BTreeMap<String, String>,
}

/// The entry of the catalogue a machine below the recommended level in
/// `dimension` raises.
fn entry(dimension: Dimension) -> &'static atomos_catalogue::Entry {
    match dimension {
        Dimension::Memory => &warnings::BELOW_RECOMMENDED_MEMORY,
        Dimension::Processors => &warnings::BELOW_RECOMMENDED_PROCESSORS,
        Dimension::Capabilities => &warnings::BELOW_RECOMMENDED_CAPABILITIES,
        Dimension::Disks => &warnings::BELOW_RECOMMENDED_DISKS,
        Dimension::Ports => &warnings::BELOW_RECOMMENDED_PORTS,
    }
}

/// The entry of the catalogue a finding of the hardware's rule `id`
/// raises: the one of the same identifier (`processor-vulnerable`).
fn of_rule(id: &str) -> Option<&'static atomos_catalogue::Entry> {
    warnings::entry(id).filter(|entry| entry.known == atomos_catalogue::Known::Hardware)
}

/// What the configuration `config` says that the hardware's rules apply by
/// ([`atomos_hardware::fitness::Configuration`]): what its build records,
/// so that the installer and `atomos doctor` judge a machine by the same.
#[must_use]
pub fn configuration(config: &Config) -> Configuration {
    Configuration {
        microcode: crate::proprietary::parts(config).microcode_and_firmware,
        uses: uses(config),
        sockets: sockets(config).into_iter().map(str::to_owned).collect(),
    }
}

/// The sockets `config` binds its wired networks to, as it names them --
/// a hardware address, a PCI slot, a bond's own each -- in order, each
/// once; a wired network whose socket the machine's settings say names
/// none here.
fn sockets(config: &Config) -> Vec<&str> {
    let mut named: Vec<&str> = Vec::new();
    for socket in config
        .networks
        .iter()
        .filter(|network| network.wifi.is_none())
        .filter_map(|network| network.socket.as_ref())
    {
        let bundled = config
            .bonds
            .iter()
            .find(|bond| bond.name.value == socket.value)
            .map_or_else(
                || vec![socket.value.as_str()],
                |bond| {
                    bond.sockets
                        .iter()
                        .map(|socket| socket.value.as_str())
                        .collect()
                },
            );
        for socket in bundled {
            if !named.contains(&socket) {
                named.push(socket);
            }
        }
    }
    named
}

/// The functions of a machine's devices `config` uses beyond its disks and
/// its wired sockets (M8.46), derived from what it contains as the firmware
/// and drivers an image carries are (Q-466): a screen where a person's
/// session or a kiosk draws on one; sound and a camera where a person's
/// session is; and each hardware category it names -- until roadmap M3.51
/// derives the categories, they are what decides (M3.51 as changed
/// 2026-12-20): Wi-Fi by its category, which a wireless network joined
/// needs (the coherence of networks), and Bluetooth only by its category,
/// which a session does not derive (decision 0226). The categories read
/// are those the drivers module carries drivers for; once M3.51's
/// derivation of them lands (M24.15), this is a call of it, never a second
/// derivation beside it.
#[must_use]
pub fn uses(config: &Config) -> Uses {
    let named = |category: Hardware| config.hardware.iter().any(|named| named.value == category);
    let session = config.desktop.is_some();
    Uses {
        wireless: named(Hardware::Wifi),
        display: session
            || config.kiosk.is_some()
            || config
                .hardware
                .iter()
                .any(|named| named.value.is_graphics()),
        sound: session || named(Hardware::Audio),
        camera: session,
        bluetooth: named(Hardware::Bluetooth),
    }
}

/// The reasons the configuration `config` acknowledges its hardware's
/// findings with: of each dimension below its recommended level, and of
/// each rule's finding -- of an entry with subjects, each subject the
/// configuration acknowledges, one acknowledgement a subject (decision
/// 0154).
#[must_use]
pub fn acknowledged(config: &Config) -> Acknowledged {
    let subjects = |entry: &'static atomos_catalogue::Entry| -> Vec<Warning> {
        if entry.subject.is_none() {
            return vec![Warning::new(entry, String::new())];
        }
        config
            .acknowledge
            .iter()
            .filter(|acknowledged| acknowledged.warning.value == entry.id)
            .filter_map(|acknowledged| acknowledged.subject.as_ref())
            .map(|subject| Warning::new(entry, String::new()).of(subject.value.clone()))
            .collect()
    };
    let raised = Dimension::ALL
        .into_iter()
        .map(entry)
        .chain(RULES.iter().filter_map(|rule| of_rule(rule.id)))
        .flat_map(subjects)
        .collect();
    Acknowledged {
        reasons: warnings::said(config, raised, None)
            .into_iter()
            .filter_map(|said| Some((reason_key(&said.warning), said.because?)))
            .collect(),
    }
}

/// Where [`Acknowledged::reasons`] keeps the reason of `warning`: its
/// identifier, and where it is about a subject, ` of ` and the subject
/// ([`atomos_hardware::judged::Acknowledged::of`] reads it so).
fn reason_key(warning: &Warning) -> String {
    match &warning.subject {
        None => warning.id().to_owned(),
        Some(subject) => format!("{} of {subject}", warning.id()),
    }
}

/// The finding a machine below the image's recommended level in one
/// dimension is.
#[must_use]
pub fn below_recommended(shortfall: &Shortfall) -> Warning {
    Warning::new(entry(shortfall.dimension), shortfall.to_string())
}

/// The finding of the catalogue a finding of a rule of the hardware's is:
/// its rule's entry, saying what the rule found. None for a rule whose
/// identifier names no entry the hardware raises, which no rule of
/// [`RULES`] is.
#[must_use]
pub fn of_finding(finding: &Finding) -> Option<Warning> {
    of_rule(finding.rule().id).map(|entry| {
        let warning = Warning::new(entry, finding.said());
        match finding.subject() {
            Some(subject) => warning.of(subject),
            None => warning,
        }
    })
}

/// What of a machine's hardware `judgement` needed and could not read: one
/// operational finding naming each fact, its file and its error (decision
/// 0308, detect and warn) -- none where nothing failed.
fn unread(judgement: &Judgement) -> Option<Warning> {
    let unread: Vec<String> = judgement
        .not_judged
        .iter()
        .filter(|unknown| unknown.unread())
        .map(ToString::to_string)
        .collect();
    (!unread.is_empty()).then(|| Warning::new(&warnings::HARDWARE_UNREAD, unread.join("; ")))
}

/// Each shortfall of `judgement` below the recommended level -- a held
/// finding of the catalogue's `below-recommended-*` -- each finding of a
/// rule, and what could not be read of what it needed, with the
/// configuration's reason where `acknowledged` has one: what
/// [`atomos_hardware::judged::held`] holds a machine to, and what `atomos doctor` says whether or not the machine
/// falls short of the minimum.
#[must_use]
pub fn said(acknowledged: &Acknowledged, judgement: &Judgement) -> Vec<Said> {
    judgement
        .below(Bound::Recommended)
        .map(below_recommended)
        .chain(judgement.findings.iter().filter_map(of_finding))
        .chain(unread(judgement))
        .map(|warning| {
            Said {
                because: acknowledged.reasons.get(&reason_key(&warning)).cloned(),
                // What lapsed was left out of the reasons as they were read
                // (`warnings::said`).
                lapsed: None,
                warning,
            }
        })
        .collect()
}

/// What the configuration `config` acknowledges of what a machine's
/// hardware raises: each dimension below its image's recommended level and
/// each rule's finding, by the finding's identifier --
/// `below-recommended-<dimension>` ([`Dimension::finding`]), or the rule's
/// own: what the image declares for its installation, which holds the
/// machine it runs on to them ([`atomos_hardware::judged::held`]).
#[must_use]
pub fn acknowledged_findings(config: &Config) -> atomos_hardware::judged::Acknowledged {
    atomos_hardware::judged::Acknowledged::of(acknowledged(config).reasons.keys())
}

/// What every image needs: what [`THE_REST`] counts, and the boot image's
/// copies, which follow from the UKI ([`BOOT_COPIES`]).
fn system(_: &Config, _: u64) -> Contribution {
    Contribution {
        minimum: Level {
            memory: THE_REST.share(1),
            cores: 1,
            capabilities: [
                Capability::MicroarchitectureLevel,
                Capability::Aes,
                Capability::Tpm2,
                Capability::Uefi,
                Capability::SecureBoot,
            ]
            .into(),
            ..Level::default()
        },
        recommended: Level::default(),
        kept: Some(THE_REST_GROWS),
        copies: BOOT_COPIES,
        phases: BTreeMap::new(),
    }
}

/// What the machine's disks hold: one rule for every disk ([`disk`]).
fn storage(config: &Config, fixed: u64) -> Contribution {
    let disks = if config.target.value == Target::Vm {
        // The one disk the installer writes, a member of each pool on it.
        let members = config.virtual_partitions().into_iter();
        vec![disk(
            fixed,
            members
                .map(|partition| partition.bytes)
                .fold(0, u64::saturating_add),
        )]
    } else if config.pools.is_empty() {
        vec![disk(fixed, 0)]
    } else {
        config
            .pools
            .iter()
            .flat_map(|pool| {
                let least = config.least_member(&pool.name.value);
                let count = usize::try_from(pool.disks.value).unwrap_or(usize::MAX);
                std::iter::repeat_n(disk(fixed, least), count)
            })
            .collect()
    };
    Contribution {
        minimum: Level {
            disks,
            ..Level::default()
        },
        recommended: Level::default(),
        kept: None,
        copies: 0,
        phases: BTreeMap::new(),
    }
}

/// The wired ports the machine's networks are on: each socket the
/// configuration names, and one at least where a wired network is.
fn networks(config: &Config, _: u64) -> Contribution {
    let wired = config.networks.iter().any(|network| network.wifi.is_none());
    let ports = u32::try_from(sockets(config).len())
        .unwrap_or(u32::MAX)
        .max(u32::from(wired));
    Contribution {
        minimum: Level {
            ports,
            ..Level::default()
        },
        recommended: Level::default(),
        kept: None,
        copies: 0,
        phases: BTreeMap::new(),
    }
}

/// What the memory of `parts`, each with how many of what it is counted by
/// the machine runs, adds to the minimum: while the machine runs, or in the
/// phase a part peaks in alone -- and the UKI's copies a part that holds it
/// holds beside its share, one for each ([`Measured::uki`]).
fn measured<const N: usize>(parts: [(&Measured, usize); N]) -> Contribution {
    let mut contribution = Contribution::default();
    for (part, count) in parts {
        let count = u32::try_from(count).unwrap_or(u32::MAX);
        let share = part.share(count);
        let copies = if part.uki { count } else { 0 };
        match part.peaks {
            Peaks::Running => {
                contribution.minimum.memory = contribution.minimum.memory.saturating_add(share);
                contribution.copies = contribution.copies.saturating_add(copies);
            }
            Peaks::In(phase) => {
                let adds = contribution.phases.entry(phase).or_default();
                adds.memory = adds.memory.saturating_add(share);
                adds.copies = adds.copies.saturating_add(copies);
            }
        }
    }
    contribution
}

/// The networks the machine hands addresses out on: Kea serves each.
fn handed_out(config: &Config) -> usize {
    config
        .networks
        .iter()
        .filter(|network| network.role.value == Role::Provider && network.dhcp.is_some())
        .count()
}

/// The services of the networks the machine serves: Unbound where it
/// forwards or serves names, Kea for each network it hands addresses out
/// on, and what names the clients that hold a lease.
fn served(config: &Config, _: u64) -> Contribution {
    let serves = config
        .networks
        .iter()
        .any(|network| network.role.value == Role::Provider);
    let handed = handed_out(config);
    measured([
        (&UNBOUND, usize::from(config.dns.is_some() || serves)),
        (&KEA, handed),
        (&LEASE_NAMES, usize::from(handed > 0)),
    ])
}

/// The packet filter: nftables on every machine, the ingress program on
/// each network it is attached to, its clients where it limits DHCP, and
/// the threat feeds where a feed is fetched.
fn filtered(config: &Config, _: u64) -> Contribution {
    let attachments = crate::ingress::attachments(config);
    let limits = attachments
        .iter()
        .any(|attachment| attachment.protections.contains(&Protection::Dhcp));
    measured([
        (&NFTABLES, 1),
        (&INGRESS, usize::from(!attachments.is_empty())),
        (&INGRESS_ATTACHED, attachments.len()),
        (&INGRESS_CLIENTS, usize::from(limits)),
        (
            &FEEDS,
            usize::from(crate::threats::fetched(config).is_some()),
        ),
    ])
}

/// ZFS, on a machine with a pool: its event daemon, each pool's creation
/// and import, and the ARC's floor of the whole.
fn zfs(config: &Config, _: u64) -> Contribution {
    let pools = config.pools.len();
    Contribution {
        kept: (pools > 0).then_some(ARC_FLOOR),
        ..measured([(&ZED, usize::from(pools > 0)), (&POOL, pools)])
    }
}

/// What the Management Plane's machine is held to (Q-513): [`PLANE_MEMORY`]
/// and an `NVMe` disk of [`PLANE_NVME`]; nothing on any other machine.
fn plane(config: &Config) -> Level {
    use crate::project::plane::Management;
    match config.management {
        Management::Plane { .. } => Level {
            memory: PLANE_MEMORY,
            nvme: PLANE_NVME,
            ..Level::default()
        },
        Management::Image | Management::Consumer { .. } => Level::default(),
    }
}

/// k3s on a member of a site's cluster -- k3s itself, before anyone's
/// applications: its control plane and etcd, no pod running, at the
/// founder's first start, the highest unit peak of a cluster of three
/// `atomos test` boots (measurement 0136).
pub const K3S: Measured = Measured {
    name: "k3s",
    units: &["k3s.service"],
    held: 701_128_704,
    counted: Counted::Once,
    exact: 0,
    uki: false,
    peaks: Peaks::Running,
};

/// The memory recommended for k3s on a member, for the workloads a cluster
/// runs beside k3s itself, which no measurement has read yet (measurement
/// 0136, open until M5.9): two gibibytes.
pub const CLUSTER_RECOMMENDED: u64 = 2 << 30;

/// What a member of a site's cluster needs for k3s: its measured memory
/// ([`K3S`]) and two processors, k3s's own least for a server, at the
/// least; [`CLUSTER_RECOMMENDED`] and four processors recommended
/// (measurement 0136); nothing for any other machine.
fn containers(config: &Config, _: u64) -> Contribution {
    if config.cluster.is_none() {
        return Contribution::default();
    }
    let mut contribution = measured([(&K3S, 1)]);
    contribution.minimum.cores = 2;
    contribution.recommended = Level {
        memory: CLUSTER_RECOMMENDED,
        cores: 4,
        ..Level::default()
    };
    contribution
}

/// The journal on every machine, the keyring where a vault opens at boot,
/// the updater where a project publishes versions, and a push where
/// administrators push them.
fn journal_vault_and_updater(config: &Config, _: u64) -> Contribution {
    measured([
        (&JOURNAL, 1),
        (
            &KEYRING,
            usize::from(config.vault_opened_at_boot().is_some()),
        ),
        (&UPDATER, usize::from(config.published.is_some())),
        (&PUSHES, usize::from(config.receives_pushes())),
        (&SLOT_WRITTEN, usize::from(config.receives_pushes())),
    ])
}

/// What a part not built yet contributes: nothing.
fn nothing(_: &Config, _: u64) -> Contribution {
    Contribution::default()
}

#[cfg(test)]
mod tests {
    use atomos_hardware::asked::{BOOT_COPIES, MEMORY_STEP};
    use atomos_hardware::capability::Capability;
    use atomos_hardware::fact::Reading;
    use atomos_hardware::fitness::{self, Running, Uses};
    use atomos_hardware::level::BASELINE;

    use super::{
        BOOT_DISK, CONTRIBUTORS, Configuration, GENERATED, Image, RULES, derived, documented,
        memory,
    };
    use crate::schema::Config;

    const MIB: u64 = 1 << 20;
    const GIB: u64 = 1 << 30;

    /// The fixed share of every boot disk, as atomos-image lays one out.
    const FIXED: u64 = 18_794_676_224;

    fn config(text: &str) -> Config {
        crate::recommended::alone("gw.atomos.yaml", "gw", text)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    fn image() -> Image {
        Image {
            uki: 100 * MIB,
            fixed: FIXED,
        }
    }

    /// The memory the minimum of `config` needs before it is asked for in
    /// quarters of a gibibyte: every contributor's, as [`derived`] joins
    /// them.
    fn needs(config: &Config) -> u64 {
        super::asked(config, FIXED).memory(image().uki)
    }

    /// What every machine needs of memory, of an image of [`image`]: 300
    /// MiB of boot image and the rest of the machine, and the journal and
    /// nftables, which every machine runs.
    fn every_machine() -> u64 {
        300 * MIB + super::THE_REST.share(1) + super::JOURNAL.share(1) + super::NFTABLES.share(1)
    }

    /// The whole memory a machine needs whose parts but those that keep a
    /// share of the whole add up to `rest`: what the rest of the machine
    /// holds of the memory among it ([`super::held_whole`]).
    fn grown(rest: u64) -> u64 {
        super::held_whole(&[super::THE_REST_GROWS], rest)
    }

    #[test]
    fn a_bare_machine_needs_what_every_image_needs() {
        let bare = derived(&config(""), &image());
        // Technique: oracle -- the boot image three times, the rest of the
        // machine and the two parts every machine runs, in quarters of a
        // gibibyte; nothing counted twice.
        assert_eq!(bare.minimum.boot, 300 * MIB);
        assert_eq!(needs(&config("")), grown(every_machine()));
        assert_eq!(
            bare.minimum.memory,
            grown(every_machine()).div_ceil(256 * MIB) * (256 * MIB)
        );
        assert_eq!(bare.minimum.cores, 1);
        assert_eq!(
            bare.minimum.capabilities,
            [
                Capability::MicroarchitectureLevel,
                Capability::Aes,
                Capability::Tpm2,
                Capability::Uefi,
                Capability::SecureBoot
            ]
            .into()
        );
        // Nothing recommended beyond it, nothing being measured to cost.
        assert_eq!(bare.recommended, bare.minimum);
        assert_eq!(bare.minimum.disks, [BOOT_DISK]);
        assert_eq!(bare.minimum.ports, 0);
    }

    /// A gateway's project of two networks it hands addresses out on and
    /// one it serves without, behind a way out, with a resolver: its
    /// machine's file's `more` after its networks.
    fn gateway(more: &str) -> Config {
        crate::recommended::on(
            "domain: office.example.com\nnetworks:\n  - name: uplink\n    internet: exposed\n  \
             - name: private\n    range: 192.168.10.0/24\n    vlan: 10\n    dhcp: \
             192.168.10.100-192.168.10.200\n  - name: dmz\n    range: 172.16.20.0/24\n    vlan: \
             20\n  - name: voice\n    range: 10.30.0.0/24\n    vlan: 30\n    dhcp: \
             10.30.0.100-10.30.0.150\n",
            &format!(
                "networks:\n  - network: uplink\n    socket: pci-0000:00:10.0\n    tagged: \
                 false\n  - network: private\n    role: provider\n    socket: \
                 pci-0000:00:11.0\n    tagged: false\n  - network: dmz\n    role: provider\n    \
                 socket: pci-0000:00:12.0\n    tagged: false\n  - network: voice\n    role: \
                 provider\n    socket: pci-0000:00:11.0\n    tagged: true\ndns:\n  upstream: \
                 [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\n{more}"
            ),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    #[test]
    fn a_gateway_needs_the_services_of_its_networks_and_its_packet_filter_beside_every_part() {
        // Requirement: makeshift C1-08 -- every built part counts by its
        // measured memory, in the minimum derived, once. Technique:
        // partition over machines that serve networks, hand addresses out
        // and fetch feeds and that do not; oracle: measurement 0240's
        // numbers, summed by hand.
        let gateway = gateway("");
        assert_eq!(crate::ingress::attachments(&gateway).len(), 4);
        assert!(crate::threats::fetched(&gateway).is_some());
        assert!(gateway.published.is_none());
        assert_eq!(
            needs(&gateway),
            grown(
                every_machine()
                    + super::UNBOUND.share(1)
                    + super::KEA.share(2)
                    + super::LEASE_NAMES.share(1)
                    + super::INGRESS.share(1)
                    + super::INGRESS_ATTACHED.share(4)
                    + super::INGRESS_CLIENTS.share(1)
                    + super::FEEDS.share(1)
                    + super::KEYRING.share(1)
            )
        );
        // Networks it hands no address out on, nor serves: attached to
        // each, no DHCP limited, no feed fetched, no resolver of its own.
        let quiet = crate::recommended::on(
            "networks:\n  - name: wan\n    internet: outbound\n  - name: lan\n    internet: \
             none\n",
            "networks:\n  - network: wan\n    address: dhcp\n    socket: pci-0000:01:00.0\n    \
             tagged: false\n  - network: lan\n    socket: pci-0000:02:00.0\n    tagged: false\n",
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(crate::threats::fetched(&quiet).is_none());
        assert_eq!(
            needs(&quiet),
            grown(every_machine() + super::INGRESS.share(1) + super::INGRESS_ATTACHED.share(2))
        );
    }

    /// A machine of two pools, one of them encrypted, and the vault that
    /// keeps its key.
    fn pooled() -> Config {
        config(
            "pools:\n  - name: tank\n    disks: 3\n    encrypted: true\n    datasets:\n      - \
             name: srv\n        path: /srv\n  - name: data\n    disks: 1\n    mirrored: false\n    \
             datasets:\n      - name: more\n        path: /more\nvault:\n  unlock: passphrase\n",
        )
    }

    /// What a machine of [`pooled`] needs but its pools: every machine's,
    /// and the keyring's.
    fn vaulted() -> u64 {
        every_machine() + super::KEYRING.share(1)
    }

    #[test]
    fn zfs_counts_on_a_machine_with_a_pool_its_daemon_each_pool_and_the_arc_s_floor() {
        // Technique: partition over machines with pools and without;
        // oracle: measurement 0240's numbers and OpenZFS's `arc_c_min`.
        let pooled = pooled();
        let zfs = super::zfs(&pooled, FIXED);
        assert_eq!(zfs.kept, Some(super::ARC_FLOOR));
        assert_eq!(
            super::zfs(&config(""), FIXED),
            super::Contribution::default()
        );
        // The floor of the whole: what leaves the rest once a 32nd of it,
        // and 32 MiB at the least, is kept.
        let arc = [super::ARC_FLOOR];
        assert_eq!(atomos_hardware::asked::whole(&arc, 992 * MIB), GIB);
        assert_eq!(atomos_hardware::asked::whole(&arc, 31 * MIB), 63 * MIB);
        assert_eq!(atomos_hardware::asked::whole(&arc, 0), 32 * MIB);
        assert_eq!(atomos_hardware::asked::whole(&[], 5 * MIB), 5 * MIB);
        // A share that keeps the whole, or shares that keep more than it,
        // leave nothing: no whole is enough, and the most there is says so.
        let all = atomos_hardware::asked::Kept {
            parts: std::num::NonZeroU64::MIN,
            least: 0,
        };
        assert_eq!(atomos_hardware::asked::whole(&[all], 1), u64::MAX);
        assert_eq!(atomos_hardware::asked::whole(&[all, all], 1), u64::MAX);
        // The whole the machine needs: what everything else adds, its event
        // daemon and each pool's among it, and the ARC's floor of it.
        assert_eq!(
            needs(&pooled),
            super::held_whole(
                &[super::THE_REST_GROWS, super::ARC_FLOOR],
                vaulted() + super::ZED.share(1) + super::POOL.share(2)
            )
        );
    }

    /// A machine with a vault, of a project that publishes versions for it.
    fn vaulted_and_published() -> Config {
        let mut published = pooled();
        published.published = Some(crate::schema::update::Published {
            project: "office".to_owned(),
            at: crate::error::Location { line: 1, column: 1 },
            administrators: Vec::new(),
            recovery: None,
            brake: atomos_brake::limits::Limits::default(),
            entries: atomos_brake::kept::Kept::default(),
        });
        published
    }

    #[test]
    fn the_keyring_counts_where_a_vault_opens_the_updater_where_published_a_push_where_pushed() {
        // Technique: partition over the vault, a project publishing and
        // administrators pushing; oracle: measurement 0240's numbers, the
        // key derivation's cost, and the phases a part peaks in alone.
        let pools = super::ZED.share(1) + super::POOL.share(2);
        let mut unvaulted = pooled();
        unvaulted.vault = None;
        unvaulted.pools.clear();
        assert_eq!(needs(&unvaulted), grown(every_machine()));
        let published = vaulted_and_published();
        assert!(!published.receives_pushes());
        assert_eq!(
            needs(&published),
            super::held_whole(
                &[super::THE_REST_GROWS, super::ARC_FLOOR],
                vaulted() + pools + super::UPDATER.share(1)
            )
        );
        // Pushed to: a push and the writer of a slot, which peak after the
        // start, never while the keyring derives its key -- the more of the
        // two phases is needed, not both; the writer with the UKI it holds
        // whole.
        let mut pushed = vaulted_and_published();
        pushed.updates =
            crate::project::image("gw.atomos.yaml", "updates: { reachable_from: [lan] }\n")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
                .updates;
        assert!(pushed.receives_pushes());
        let push = super::PUSHES.share(1) + super::SLOT_WRITTEN.share(1) + image().uki;
        assert_eq!(
            needs(&pushed),
            super::held_whole(
                &[super::THE_REST_GROWS, super::ARC_FLOOR],
                every_machine()
                    + pools
                    + super::UPDATER.share(1)
                    + super::KEYRING.share(1).max(push)
            )
        );
        // The key derivation's memory is counted as it is, the rest of the
        // keyring's with a quarter to spare.
        let measured = super::KEYRING.held - 128 * MIB;
        assert_eq!(
            super::KEYRING.share(1) - 128 * MIB,
            (measured + measured.div_ceil(4)).div_ceil(MIB) * MIB
        );
    }

    #[test]
    fn a_part_of_a_phase_of_its_own_adds_to_that_phase_alone() {
        // Technique: equivalence classes of `Peaks`; oracle: the shares,
        // placed by hand.
        let contribution = super::measured([
            (&super::JOURNAL, 1),
            (&super::KEYRING, 1),
            (&super::PUSHES, 1),
            (&super::SLOT_WRITTEN, 1),
        ]);
        assert_eq!(contribution.minimum.memory, super::JOURNAL.share(1));
        assert_eq!(contribution.copies, 0);
        assert_eq!(
            contribution.phases,
            std::collections::BTreeMap::from([
                (
                    super::Phase::Start,
                    super::InPhase {
                        memory: super::KEYRING.share(1),
                        copies: 0,
                    }
                ),
                (
                    super::Phase::Push,
                    // The writer holds the UKI whole beside its share.
                    super::InPhase {
                        memory: super::PUSHES.share(1) + super::SLOT_WRITTEN.share(1),
                        copies: 1,
                    }
                ),
            ])
        );
        // A part a machine does not run adds nothing, to no phase.
        assert_eq!(
            super::measured([(&super::KEYRING, 0)]).phases,
            std::collections::BTreeMap::from([(super::Phase::Start, super::InPhase::default())])
        );
    }

    #[test]
    fn every_measured_part_holds_what_its_measurement_records() {
        // The number and its record are one: each part's peak is the one
        // measurement 0240's table gives it, in bytes.
        let record = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../docs/measurements/0240-the-memory-each-built-part-holds.md"),
        )
        .expect("measurement 0240");
        for part in super::MEASURED {
            let row = record
                .lines()
                .find(|line| line.starts_with(&format!("| {} |", part.name)))
                .unwrap_or_else(|| panic!("measurement 0240 has no row of {}", part.name));
            let held: String = row
                .split('|')
                .nth(3)
                .unwrap_or_default()
                .chars()
                .filter(char::is_ascii_digit)
                .collect();
            assert_eq!(held, part.held.to_string(), "{}: {row}", part.name);
        }
    }

    #[test]
    fn a_share_is_what_was_held_with_a_quarter_to_spare_in_mebibytes_for_each_counted() {
        // Technique: boundary values around a quarter crossing a whole
        // mebibyte; oracle: measurement 0193's margin, computed by hand.
        let part = super::Measured {
            name: "a part",
            units: &["a.service"],
            held: 2 * 4 * MIB,
            counted: super::Counted::Each {
                unit: "a@",
                measured: std::num::NonZeroU32::MIN.saturating_add(1),
            },
            exact: 0,
            uki: false,
            peaks: super::Peaks::Running,
        };
        // 4 MiB each, 5 with a quarter.
        assert_eq!(part.share(1), 5 * MIB);
        assert_eq!(part.share(3), 15 * MIB);
        assert_eq!(part.share(0), 0);
        // Counted once, or its units in turn: 8 MiB, 10 with a quarter.
        for counted in [super::Counted::Once, super::Counted::InTurn] {
            assert_eq!(super::Measured { counted, ..part }.share(1), 10 * MIB);
        }
        let once = super::Measured {
            counted: super::Counted::Once,
            ..part
        };
        // 0.8 MiB is a mebibyte with a quarter; a byte more is two.
        let fifths = 4 * MIB / 5;
        assert_eq!(
            super::Measured {
                held: fifths,
                ..once
            }
            .share(1),
            MIB
        );
        assert_eq!(
            super::Measured {
                held: fifths + 1,
                ..once
            }
            .share(1),
            2 * MIB
        );
        // What is exact is counted as it is.
        let exact = super::Measured {
            held: 100 * MIB + 4 * MIB,
            exact: 100 * MIB,
            ..once
        };
        assert_eq!(exact.share(1), 105 * MIB);
        // The UKI a part holds whole is the image's own, a copy for each it
        // is counted for; no other part counts it.
        let holding = super::Measured { uki: true, ..exact };
        let counted = super::measured([(&holding, 2)]);
        assert_eq!((counted.minimum.memory, counted.copies), (2 * 105 * MIB, 2));
        let counted = super::measured([(&exact, 2)]);
        assert_eq!((counted.minimum.memory, counted.copies), (2 * 105 * MIB, 0));
        assert_eq!(
            holding.share_with(2, 40 * MIB),
            2 * 105 * MIB + 2 * 40 * MIB
        );
        assert_eq!(exact.share_with(2, 40 * MIB), 2 * 105 * MIB);
        // Nothing held at all is nothing.
        assert_eq!(super::Measured { held: 0, ..once }.share(1), 0);
    }

    #[test]
    fn every_pool_member_is_a_boot_disk_with_its_partition() {
        let pooled = config(
            "pools:\n  - name: tank\n    disks: 3\n    encrypted: true\n    datasets:\n      - \
             name: srv\n        path: /srv\n  - name: data\n    disks: 1\n    mirrored: false\n    \
             datasets:\n      - name: more\n        path: /more\nvault:\n  unlock: passphrase\n",
        );
        let needs = derived(&pooled, &image());
        let first = pooled.least_member("tank");
        assert_eq!(needs.minimum.disks.len(), 4);
        assert_eq!(needs.minimum.disks[0], BOOT_DISK.max(FIXED + first));
        assert!(needs.minimum.disks.iter().all(|disk| *disk >= BOOT_DISK));
        assert_eq!(super::disk(FIXED, first), needs.minimum.disks[0]);
    }

    #[test]
    fn a_virtual_machine_needs_the_one_disk_its_build_makes() {
        let vm = config(
            "target: vm\npools:\n  - name: data\n    disks: 1\n    mirrored: false\n    \
             capacity: 8GiB\n    datasets:\n      - name: srv\n        path: /srv\n  - name: \
             logs\n    disks: 1\n    mirrored: false\n    capacity: 1GiB\n    datasets:\n      - name: more\n        \
             path: /more\n",
        );
        let needs = derived(&vm, &image());
        assert_eq!(needs.minimum.disks, [FIXED + (9 << 30)]);
        // One with a small pool is held to 20 GB like every disk, which its
        // build lays it out at.
        let small = config(
            "target: vm\npools:\n  - name: data\n    disks: 1\n    mirrored: false\n    \
             capacity: 1GiB\n    datasets:\n      - name: srv\n        path: /srv\n",
        );
        assert_eq!(derived(&small, &image()).minimum.disks, [BOOT_DISK]);
        assert_eq!(
            derived(&config("target: vm\n"), &image()).minimum.disks,
            [BOOT_DISK]
        );
    }

    #[test]
    fn each_socket_named_is_a_port_and_a_bond_its_sockets() {
        let lans = "networks:\n  - name: wan\n    internet: outbound\n  - name: lan\n    \
                    internet: none\n  - name: guests\n    internet: none\n    vlan: 10\n";
        let wired = crate::recommended::on(
            lans,
            "bonds:\n  - name: uplink\n    mode: lacp\n    sockets: [pci-0000:01:00.0, pci-0000:01:00.1]\n\
             networks:\n  - network: wan\n    address: dhcp\n    socket: uplink\n    tagged: \
             false\n  - network: lan\n    socket: pci-0000:02:00.0\n    tagged: false\n  - \
             network: guests\n    socket: pci-0000:02:00.0\n    tagged: true\n",
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(derived(&wired, &image()).minimum.ports, 3);
        // The build's record carries them, a bond's each, the shared one
        // once: what `atomos doctor` holds the machine's drivers to.
        assert_eq!(
            super::configuration(&wired).sockets,
            ["pci-0000:01:00.0", "pci-0000:01:00.1", "pci-0000:02:00.0"]
        );
        // A wired network whose socket the settings name: one port at least.
        let unnamed = crate::recommended::on(lans, "networks:\n  - network: lan\n")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(derived(&unnamed, &image()).minimum.ports, 1);
        assert_eq!(super::configuration(&unnamed).sockets, Vec::<String>::new());
    }

    /// A machine as its hardware's record says it, read as the writer reads
    /// one ([`atomos_hardware::inventory::read`]): `memory`, `cores`, every
    /// capability every image needs at its minimum, Secure Boot on, a disk
    /// of 64 GB, the processor's flaws as `flaws` writes them and the
    /// capabilities not known as `not_known` does.
    fn recorded(
        memory: u64,
        cores: u32,
        (not_known, flaws): (&str, &str),
    ) -> atomos_hardware::inventory::Inventory {
        let unknown: Vec<&str> = not_known
            .split(',')
            .filter_map(|said| said.split(':').next())
            .collect();
        let had: Vec<&str> = ["x86-64-v3", "aes", "tpm-2.0", "uefi", "secure-boot"]
            .into_iter()
            .filter(|word| !unknown.contains(word))
            .collect();
        atomos_hardware::inventory::read(&format!(
            "memory {memory}\ncores {cores}\ncapabilities {}\ncapabilities-not-known \
             {not_known}\nsecure-boot on\nflaws {flaws}\ndisk sda 64000000000 [sda] hdd 512/512 \
             write-back not-reported:none not-reported:none no-raid\n",
            had.join(",")
        ))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// An image that takes the processors' microcode.
    const TAKEN: Option<&fitness::Image> = Some(&fitness::Image {
        configuration: &Configuration {
            microcode: true,
            uses: Uses::NONE,
            sockets: Vec::new(),
        },
        running: Running::Another,
        drivers: &Reading::Host,
    });

    #[test]
    fn a_machine_is_refused_below_the_minimum_and_warned_below_the_recommended() {
        use atomos_hardware::judged::{held, judged};

        let mut needs = derived(&config(""), &image());
        needs.recommended.cores = 8;
        let machine = |memory: u64| recorded(memory, 4, ("none", "known"));
        // Short of memory: refused, whatever is acknowledged.
        let short = judged(&needs, TAKEN, &machine(256 * MIB));
        let refused = held(
            &short,
            &machine(256 * MIB),
            &super::acknowledged_findings(&config("")),
        )
        .expect_err("refused");
        assert_eq!(
            refused.to_string(),
            format!(
                "the machine falls short of what the image needs at the minimum -- memory: {} \
                 MiB at the minimum, and the machine has 256 MiB -- and it would not run there",
                needs.minimum.memory >> 20
            )
        );
        // Fewer processors than recommended: held, on any machine, until
        // acknowledged -- the risk analysis never makes it a warning that
        // lets the install go on (decision 0154).
        let modest = judged(&needs, TAKEN, &machine(4 * GIB));
        let unacknowledged = held(
            &modest,
            &machine(4 * GIB),
            &super::acknowledged_findings(&config("")),
        )
        .expect_err("unacknowledged");
        let said = unacknowledged.to_string();
        assert!(
            said.contains("processors: 8 processors at the recommended")
                && said.contains("`acknowledge: [{ warning: below-recommended-processors"),
            "{said}"
        );
        let acknowledging = config(
            "acknowledge:\n  - warning: below-recommended-processors\n    because: a router of \
             four cores, measured fast enough\n",
        );
        assert_eq!(
            super::acknowledged(&acknowledging)
                .reasons
                .get("below-recommended-processors")
                .map(String::as_str),
            Some("a router of four cores, measured fast enough")
        );
        let acknowledged = super::acknowledged_findings(&acknowledging);
        assert_eq!(
            acknowledged.dimensions,
            [atomos_hardware::judged::Dimension::Processors].into()
        );
        let said = held(&modest, &machine(4 * GIB), &acknowledged).expect("acknowledged");
        assert_eq!(said.shortfalls.len(), 1);
        assert_eq!(
            said.shortfalls[0].dimension,
            atomos_hardware::judged::Dimension::Processors
        );
        // A machine that meets every level: nothing said.
        let fine = recorded(4 * GIB, 8, ("none", "known"));
        assert_eq!(
            held(
                &judged(&needs, TAKEN, &fine),
                &fine,
                &super::acknowledged_findings(&config(""))
            ),
            Ok(atomos_hardware::judged::Held::default())
        );
        // A build, which knows no machine's hardware, never says such an
        // acknowledgement answers nothing.
        assert!(
            crate::warnings::said(
                &acknowledging,
                Vec::new(),
                Some(atomos_catalogue::Known::Tree)
            )
            .iter()
            .all(|said| !said.warning.text.contains("below-recommended")),
            "acknowledged, not raised"
        );
    }

    /// Requirement: D-20261224-0220 item 4 -- a processor's flaw is held as
    /// `processor-vulnerable` until acknowledged; a flaw lacking microcode
    /// lacks the one running now, which is `proprietary-left-out`'s where
    /// the image takes none and not judged where it takes it. Technique:
    /// decision table over the image taking microcode and the
    /// acknowledgement; golden file of the refusal as the installer says it
    /// (`tests/golden/processor-vulnerable/held.txt`, `ATOMOS_BLESS=1`
    /// writes it again). Oracle: the catalogue's entry and decision 0154.
    #[test]
    fn a_processor_s_flaw_is_held_until_acknowledged_and_its_microcode_is_the_image_s() {
        use atomos_hardware::judged::{held, judged};

        let needs = derived(&config(""), &image());
        let vulnerable = recorded(
            4 * GIB,
            4,
            (
                "none",
                "known spec_store_bypass:Vulnerable,tsa:Vulnerable\\x3a\\x20no\\x20microcode",
            ),
        );
        let refused = held(
            &judged(&needs, TAKEN, &vulnerable),
            &vulnerable,
            &super::acknowledged_findings(&config("")),
        )
        .expect_err("held");
        let said = refused.to_string();
        assert!(
            said.contains(
                "the machine's hardware raises what the configuration does not \
                           acknowledge -- the kernel says the processor is affected, and no \
                           mitigation in effect, by spec_store_bypass (Vulnerable) --"
            ) && said.contains("`acknowledge: [{ warning: processor-vulnerable"),
            "{said}"
        );
        atomos_testkit::golden::held(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/golden/processor-vulnerable/held.txt"),
            format!("{said}\n"),
        );
        let acknowledging = config(
            "acknowledge:\n  - warning: processor-vulnerable\n    because: the maker's newest \
             firmware brings no fix\n",
        );
        let answered = held(
            &judged(&needs, TAKEN, &vulnerable),
            &vulnerable,
            &super::acknowledged_findings(&acknowledging),
        )
        .expect("acknowledged");
        assert_eq!(answered.findings[0].rule().id, "processor-vulnerable");
        // Said with its reason, as the catalogue's held entry.
        let said = super::said(
            &super::acknowledged(&acknowledging),
            &judged(&needs, TAKEN, &vulnerable),
        );
        let flaw = said
            .iter()
            .find(|said| said.warning.id() == "processor-vulnerable")
            .expect("said");
        assert_eq!(flaw.warning.entry.kind, atomos_catalogue::Kind::Held);
        assert!(flaw.because.is_some());
        // Without microcode in the image, its own flaw is no finding of the
        // hardware's: only the other is said.
        let mut free = config("");
        free.proprietary.value = false;
        let without = super::configuration(&free);
        assert_eq!((without.microcode, without.uses), (false, Uses::NONE));
        let judgement = judged(
            &needs,
            Some(&fitness::Image {
                configuration: &without,
                running: Running::Another,
                drivers: &Reading::Host,
            }),
            &vulnerable,
        );
        let said = super::said(&super::acknowledged(&acknowledging), &judgement);
        assert_eq!(said.len(), 1);
        assert!(
            !said[0].warning.text.contains("tsa"),
            "{}",
            said[0].warning.text
        );
        let with = super::configuration(&config(""));
        assert_eq!((with.microcode, with.uses), (true, Uses::NONE));
    }

    /// Requirement: D-20261224-0220 item 4 and decision 0308 (detect and
    /// warn) -- a list of the processor's flaws that could not be read is
    /// warned of as operational, and never held. Technique: one case, the
    /// list unread. Oracle: the catalogue's `hardware-unread` entry.
    #[test]
    fn a_processor_s_flaws_unread_are_warned_of_and_never_held() {
        use atomos_hardware::judged::{held, judged};

        let needs = derived(&config(""), &image());
        let unread = recorded(
            4 * GIB,
            8,
            ("none", "error:sys/x\\x20cannot\\x20be\\x20read"),
        );
        assert_eq!(
            held(
                &judged(&needs, TAKEN, &unread),
                &unread,
                &super::acknowledged_findings(&config("")),
            ),
            Ok(atomos_hardware::judged::Held::default()),
            "nothing held"
        );
        let said = super::said(
            &super::acknowledged(&config("")),
            &judged(&needs, TAKEN, &unread),
        );
        assert_eq!(said.len(), 1);
        assert_eq!(said[0].warning.id(), "hardware-unread");
        assert_eq!(
            said[0].warning.entry.kind,
            atomos_catalogue::Kind::Operational
        );
        assert_eq!(
            said[0].warning.text,
            "the processor's flaws, for processor-vulnerable: could not be read: sys/x cannot be \
             read"
        );
    }

    /// Requirement: M8.46 (Q-466; the study hardwarefitness §4.2) -- the
    /// functions a configuration uses are derived from what it contains: a
    /// person's session uses a screen, sound and a camera, a kiosk a screen,
    /// each hardware category its own; Bluetooth only by its category
    /// (decision 0226); nothing else. Technique: equivalence partitioning
    /// over what a configuration contains. Oracle: §4.2's "Used where"
    /// column.
    #[test]
    fn what_a_configuration_uses_is_derived_from_what_it_contains() {
        assert_eq!(super::uses(&config("")), Uses::NONE);
        let session = config(
            "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  users: \
             [ada]\n",
        );
        assert_eq!(
            super::uses(&session),
            Uses {
                display: true,
                sound: true,
                camera: true,
                ..Uses::NONE
            }
        );
        let kiosk = config(
            "users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  url: \
             https://example.com/\n",
        );
        assert_eq!(
            super::uses(&kiosk),
            Uses {
                display: true,
                ..Uses::NONE
            }
        );
        // Wi-Fi's category needs a site whose country is known: the
        // machine's integration test
        // (`a_machine_that_joins_a_wireless_network_uses_wi_fi`).
        for (category, used) in [
            (
                "audio",
                Uses {
                    sound: true,
                    ..Uses::NONE
                },
            ),
            (
                "bluetooth",
                Uses {
                    bluetooth: true,
                    ..Uses::NONE
                },
            ),
            (
                "amd_graphics",
                Uses {
                    display: true,
                    ..Uses::NONE
                },
            ),
        ] {
            assert_eq!(
                super::uses(&config(&format!("hardware: [{category}]\n"))),
                used,
                "{category}"
            );
        }
        assert_eq!(super::configuration(&session).uses, super::uses(&session));
    }

    /// The devices of a machine whose one card, a Wi-Fi controller at PCI
    /// 0000:03:00.0, no module of the running kernel's matches, as the
    /// sysfs-bus-pci ABI's files and the kernel's `modules.alias` say them.
    fn a_wi_fi_card_without_a_driver()
    -> atomos_hardware::fact::Reading<atomos_hardware::devices::Devices> {
        let root = tempfile::tempdir().expect("a directory");
        let put = |path: &str, said: &str| {
            let at = root.path().join(path);
            std::fs::create_dir_all(at.parent().expect("a parent")).expect("made");
            std::fs::write(at, said).expect("written");
        };
        put("proc/sys/kernel/osrelease", "6.12.63+deb13-amd64\n");
        put("usr/lib/modules/6.12.63+deb13-amd64/modules.alias", "");
        for (file, said) in [
            ("class", "0x028000\n"),
            ("vendor", "0x14c3\n"),
            ("device", "0x0616\n"),
            ("revision", "0x00\n"),
            (
                "modalias",
                "pci:v000014C3d00000616sv000014C3sd0000E0CCbc02sc80i00\n",
            ),
        ] {
            put(&format!("sys/bus/pci/devices/0000:03:00.0/{file}"), said);
        }
        atomos_hardware::devices::read(root.path())
    }

    /// Requirement: M8.46 and decision 0154 (one acknowledgement a subject)
    /// -- a device without a driver is held until the machine's file
    /// acknowledges that device, by where it sits; an acknowledgement of
    /// another device answers nothing of it. Technique: decision table over
    /// the acknowledgement's subject; golden file of the refusal as the
    /// installer says it (`tests/golden/device-without-driver/held.txt`,
    /// `ATOMOS_BLESS=1` writes it again). Oracle: the catalogue's entry and
    /// decision 0154.
    #[test]
    fn a_device_without_a_driver_is_held_until_that_device_is_acknowledged() {
        use atomos_hardware::judged::{held, judged};

        let drivers = a_wi_fi_card_without_a_driver();
        let judged_for = fitness::Image {
            configuration: &Configuration {
                microcode: true,
                uses: Uses {
                    wireless: true,
                    ..Uses::NONE
                },
                sockets: Vec::new(),
            },
            running: Running::TheImage,
            drivers: &drivers,
        };
        let needs = derived(&config(""), &image());
        let machine = recorded(4 * GIB, 4, ("none", "known"));
        let judgement = judged(&needs, Some(&judged_for), &machine);
        let refused = held(
            &judgement,
            &machine,
            &super::acknowledged_findings(&config("")),
        )
        .expect_err("held")
        .to_string();
        assert!(
            refused.contains(
                "`acknowledge: [{ warning: device-without-driver, subject: \"0000:03:00.0\", \
                 because: <the reason> }]`"
            ),
            "{refused}"
        );
        atomos_testkit::golden::held(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/golden/device-without-driver/held.txt"),
            format!("{refused}\n"),
        );
        // Another device acknowledged: still held.
        let another = config(
            "acknowledge:\n  - warning: device-without-driver\n    subject: 0000:04:00.0\n    \
             because: its card is taken out\n",
        );
        assert!(
            held(
                &judgement,
                &machine,
                &super::acknowledged_findings(&another)
            )
            .is_err()
        );
        // That device acknowledged: answered, and said with its reason.
        let acknowledging = config(
            "acknowledge:\n  - warning: device-without-driver\n    subject: 0000:03:00.0\n    \
             because: the machine is on a wire\n",
        );
        let acknowledged = super::acknowledged(&acknowledging);
        assert_eq!(
            acknowledged
                .reasons
                .get("device-without-driver of 0000:03:00.0")
                .map(String::as_str),
            Some("the machine is on a wire")
        );
        let answered = held(
            &judgement,
            &machine,
            &super::acknowledged_findings(&acknowledging),
        )
        .expect("acknowledged");
        assert_eq!(answered.findings.len(), 1);
        assert_eq!(answered.findings[0].subject(), Some("0000:03:00.0"));
        let said = super::said(&acknowledged, &judgement);
        let device = said
            .iter()
            .find(|said| said.warning.id() == "device-without-driver")
            .expect("said");
        assert_eq!(device.warning.subject.as_deref(), Some("0000:03:00.0"));
        assert_eq!(device.because.as_deref(), Some("the machine is on a wire"));
        assert_eq!(
            device.warning.text,
            "the image has no driver for the Wi-Fi controller 14c3:0616 at PCI 0000:03:00.0: no \
             module of its kernel matches it, so Wi-Fi does not work on this machine -- a limit \
             of the kernel's support for the hardware, not of this machine"
        );
        // Never stale: a driver a later image brings mends it.
        assert_eq!(
            held(
                &judged(&needs, TAKEN, &machine),
                &machine,
                &super::acknowledged_findings(&acknowledging),
            ),
            Ok(atomos_hardware::judged::Held::default())
        );
    }

    /// Requirement: every rule of the hardware's raises its catalogue's
    /// entry, of its own kind. Technique: exhaustive over the rule table.
    /// Oracle: decision 0154's kinds and the catalogue.
    #[test]
    fn every_rule_of_the_hardware_s_raises_its_entry_of_its_kind() {
        for rule in RULES {
            let entry = super::of_rule(rule.id).expect("an entry of the hardware's");
            let kind = match rule.kind {
                atomos_hardware::fitness::Effect::Refused => atomos_catalogue::Kind::Refused,
                atomos_hardware::fitness::Effect::Held => atomos_catalogue::Kind::Held,
                atomos_hardware::fitness::Effect::Information
                | atomos_hardware::fitness::Effect::Silent => atomos_catalogue::Kind::Information,
            };
            assert_eq!(entry.kind, kind, "{}", rule.id);
            assert_eq!(entry.category, atomos_catalogue::Category::Hardware);
        }
        // An identifier of no entry of the hardware's raises none.
        assert_eq!(super::of_rule("root-over-ssh"), None);
        assert_eq!(super::of_rule("no-such-entry"), None);
    }

    /// Requirement: decision 0099 as amended 2026-12-24 (an acknowledgement
    /// in advance) -- refused as answering nothing only where the fact is
    /// known and contradicts it. Technique: partition -- known and
    /// contradicting, not reported, the host's, mended. Oracle: the brief
    /// fitnessengine item 5.
    #[test]
    fn an_acknowledgement_in_advance_is_stale_only_where_a_known_fact_contradicts_it() {
        use atomos_hardware::judged::{Unmet, judged, stale};

        let needs = derived(&config(""), &image());
        let advance = super::acknowledged_findings(&config(
            "acknowledge:\n  - warning: below-recommended-capabilities\n    because: advised at \
             the build\n  - warning: below-recommended-memory\n    because: advised at the \
             build\n  - warning: processor-vulnerable\n    because: advised at the build\n",
        ));
        // Known and contradicting: every capability and the memory known,
        // nothing short.
        let known = recorded(4 * GIB, 4, ("none", "known"));
        let answered = stale(&advance, &judged(&needs, TAKEN, &known), &known);
        assert_eq!(
            answered,
            ["below-recommended-memory", "below-recommended-capabilities"]
        );
        assert_eq!(
            Unmet::Stale(answered).to_string(),
            "the configuration acknowledges what this machine is known not to raise: \
             \"below-recommended-memory\" is acknowledged, and nothing raises it: take the \
             acknowledgement out; \"below-recommended-capabilities\" is acknowledged, and \
             nothing raises it: take the acknowledgement out"
        );
        // A capability the image needs that is not known: the capabilities
        // are no contradiction; neither, never, is a flaw since mended, nor
        // the host's.
        let guest = recorded(4 * GIB, 4, ("tpm-2.0:host", "host"));
        assert_eq!(
            stale(&advance, &judged(&needs, TAKEN, &guest), &guest),
            ["below-recommended-memory"]
        );
        let unlisted = recorded(4 * GIB, 4, ("uefi:not-reported:none", "not-reported:none"));
        assert_eq!(
            stale(&advance, &judged(&needs, TAKEN, &unlisted), &unlisted),
            ["below-recommended-memory"]
        );
        // Raised: no acknowledgement of it is stale.
        let short = recorded(4 * GIB, 4, ("none", "known mds:Vulnerable"));
        let mut more = needs.clone();
        more.recommended.memory = 8 * GIB;
        assert_eq!(
            stale(&advance, &judged(&more, TAKEN, &short), &short),
            ["below-recommended-capabilities"]
        );
    }

    #[test]
    fn every_dimension_below_its_recommended_level_is_a_warning_of_its_own() {
        use atomos_hardware::judged::{Dimension, Shortfall};
        for dimension in Dimension::ALL {
            let warning = super::below_recommended(&Shortfall {
                dimension,
                bound: atomos_hardware::requirements::Bound::Recommended,
                needed: "more".to_owned(),
                found: "less".to_owned(),
            });
            // One identifier, which the installer's hold names too.
            assert_eq!(warning.id(), dimension.finding());
            assert_eq!(warning.entry.category, atomos_catalogue::Category::Hardware);
            assert_eq!(warning.entry.kind, atomos_catalogue::Kind::Held);
            assert_eq!(warning.entry.known, atomos_catalogue::Known::Hardware);
        }
    }

    #[test]
    fn a_part_not_built_yet_names_an_open_row_of_the_roadmap_and_contributes_nothing() {
        // Requirement: makeshift C1-08 -- every part atomos builds counts by
        // its need, and what waits waits for a part on a live row.
        // Technique: oracle; the roadmap as it is written.
        let roadmap = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/planning/roadmap.md"),
        )
        .expect("docs/planning/roadmap.md");
        let bare = config("");
        for contributor in CONTRIBUTORS {
            assert!(!contributor.basis.is_empty(), "{}", contributor.name);
            if let super::Waits::Building(row) = contributor.waits {
                assert_eq!(live(&roadmap, row), Ok(()), "{}", contributor.name);
                assert_eq!(
                    (contributor.contributes)(&bare, FIXED),
                    super::Contribution::default(),
                    "{}",
                    contributor.name
                );
            }
        }
    }

    /// A project whose one router serves `lan`, the plane on it: the
    /// router's configuration, assembled as `atomos validate` does.
    fn plane_machine() -> Config {
        crate::recommended::on(
            "domain: home.arpa\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: \
             10\n",
            "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: provider\n",
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// The plane's floor, [`super::FLOORS`]'s.
    fn plane_floor() -> &'static super::Floor {
        super::FLOORS
            .iter()
            .find(|floor| floor.name == "the Management Plane")
            .expect("the plane's floor")
    }

    /// Verifies: REQ-PLANE-14. Technique: partition. Oracle: specification.
    #[test]
    fn the_plane_s_floor_is_its_machine_s_alone_and_raises_what_its_image_needs() {
        // Q-513 as Q-622 amended it, through decision 0099: on the plane's
        // machine 16 GiB and an NVMe disk of 256 GB -- raised to, the
        // system's own memory within it, never added to it -- and nothing on
        // any other machine, held from the day it is written.
        let plane = plane_machine();
        assert!(matches!(
            plane.management,
            crate::project::plane::Management::Plane { .. }
        ));
        let level = (plane_floor().holds)(&plane);
        assert_eq!(
            level,
            atomos_hardware::requirements::Level {
                memory: 16 << 30,
                nvme: 256_000_000_000,
                ..atomos_hardware::requirements::Level::default()
            }
        );
        assert_eq!(super::floor(&plane), level);
        let bare = config("");
        assert_eq!(
            (plane_floor().holds)(&bare),
            atomos_hardware::requirements::Level::default()
        );
        assert_eq!(
            super::floor(&bare),
            atomos_hardware::requirements::Level::default()
        );
        // What the build derives and signs: the system's own need is within
        // the 16 GiB, not on top of them.
        let own = derived(&bare, &image());
        assert!(own.minimum.memory > 0 && own.minimum.memory < 16 << 30);
        let held = derived(&plane, &image());
        assert_eq!(held.minimum.memory, 16 << 30, "raised to, not added to");
        assert_eq!(held.minimum.nvme, 256_000_000_000);
        assert_eq!(held.recommended.nvme, 256_000_000_000);
        assert_eq!(own.minimum.nvme, 0);
    }

    /// Requirement: decision 0152 as amended 2026-12-26 (measurement 0412)
    /// -- a workload that declares what it needs holds the machine to the
    /// least memory whose workload's bound holds it, the image's other
    /// slices keeping what its shares keep; a workload that declares
    /// nothing, a kiosk's, raises nothing. Technique: boundary value, a
    /// quarter of a gibibyte below the least. Oracle: the rule worked out
    /// apart for k3s, 836 MiB with its quarter, at 1.75 GiB: a floor of
    /// 224 MiB, a room of 448 MiB with 224 MiB of swap, 896 MiB left.
    #[test]
    fn the_workload_s_declared_need_is_held_beside_what_the_slices_keep() {
        use crate::memory::Shares;
        const MIB: u64 = 1 << 20;
        let k3s = super::K3S.share(1);
        assert_eq!(k3s, 836 * MIB);
        assert_eq!(
            super::least_memory_holding(0, Shares::WITH_SEAT_SESSION.kept()),
            0
        );
        for (kept, least) in [(0, 1792 * MIB), (Shares::WITH_SEAT_SESSION.kept(), 5 << 30)] {
            let least_held = super::least_memory_holding(k3s, kept);
            assert_eq!(least_held, least, "{kept}%");
            assert!(crate::layers::workload_most(least_held, kept) >= k3s);
            assert!(crate::layers::workload_most(least_held - 256 * MIB, kept) < k3s);
        }
        assert_eq!(super::least_memory_holding(u64::MAX, 100), u64::MAX);
        let bare = config("");
        assert_eq!(
            super::declared_need(&bare),
            atomos_hardware::requirements::Level::default()
        );
    }

    /// Verifies: REQ-BOOT-212. Technique: boundary. Oracle: specification.
    #[test]
    fn the_workload_s_task_ceilings_are_refused_where_their_sum_is_beyond_its_bound() {
        // The seated desktop's own units, 264 tasks: within the 988 its
        // bound holds at a shipped desktop's 5 GiB, beyond the 247 at
        // 2 GiB, and fitting from 2,304 MiB on -- the rule worked out apart
        // at each machine's `MemTotal`, as `atomos-init` works it out
        // (measurement 0432's table, measurement 0240's `MemTotal`). A unit
        // that declares no ceiling is named as sharing what is left, never
        // counted; a sum no machine holds is said so.
        use super::{Tasking, tasks_beyond_the_bound};
        use crate::memory::Shares;
        let seat = Shares::WITH_SEAT_SESSION.kept();
        let unit = |unit: &str, most: Option<u64>| Tasking {
            unit: unit.to_owned(),
            most,
        };
        let desktop = [
            unit("atomos-search-feed@.service", Some(64)),
            unit("atomos-scand.service", Some(194)),
            unit("atomos-realtime.service", Some(4)),
            unit("atomos-wake.service", Some(2)),
            unit("web.service", None),
        ];
        assert_eq!(tasks_beyond_the_bound(&desktop, 5 << 30, seat), None);
        assert_eq!(crate::layers::workload_tasks(3 << 30, seat), 393);
        assert_eq!(
            crate::layers::workload_tasks(super::mem_total(5 << 30), seat),
            988
        );
        let refused = tasks_beyond_the_bound(&desktop, 2 << 30, seat).expect("refused");
        assert_eq!(refused.id(), "workload-tasks-beyond-its-bound");
        assert_eq!(
            refused.text,
            "the workload's units declare 264 tasks at most -- atomos-search-feed@.service 64, \
             atomos-scand.service 194, atomos-realtime.service 4, atomos-wake.service 2 -- and \
             its bound holds 247 at the image's least memory, 2048 MiB: the sum fits from 2304 \
             MiB on; web.service declares no ceiling and shares what the others leave"
        );
        assert!(crate::layers::workload_tasks(super::mem_total(2304 << 20), seat) >= 264);
        assert!(crate::layers::workload_tasks(super::mem_total(2048 << 20), seat) < 264);
        // Exactly the bound the machine gets fits; one task more, still
        // within the bound of the installed memory -- 262 --, is refused.
        let at_the_bound = [unit("a.service", Some(247))];
        assert_eq!(tasks_beyond_the_bound(&at_the_bound, 2 << 30, seat), None);
        assert_eq!(crate::layers::workload_tasks(2 << 30, seat), 262);
        let past_it = [unit("a.service", Some(248))];
        assert!(tasks_beyond_the_bound(&past_it, 2 << 30, seat).is_some());
        // Two units that declare no ceiling are named together.
        let two_sharing = [
            unit("a.service", Some(248)),
            unit("k3s.service", None),
            unit("web.service", None),
        ];
        let refused = tasks_beyond_the_bound(&two_sharing, 2 << 30, seat).expect("refused");
        assert!(
            refused.text.ends_with(
                "; k3s.service, web.service declare no ceiling and share what the others leave"
            ),
            "{}",
            refused.text
        );
        let nowhere =
            tasks_beyond_the_bound(&[unit("a.service", Some(2))], 1 << 30, 100).expect("refused");
        assert!(
            nowhere.text.ends_with("the sum fits on no machine"),
            "{}",
            nowhere.text
        );
    }

    /// Verifies: REQ-BOOT-212. Technique: boundary. Oracle: the `MemTotal` measurement 0240 read.
    #[test]
    fn a_machine_s_mem_total_is_never_above_what_the_kernel_counted() {
        // The `MemTotal` measurement 0240 read on 2, 4 and 16 GiB, the
        // first of its three runs and the least: the model never above
        // it, and within 1.1 MiB of it.
        for (installed, counted) in [
            (2_u64 << 30, 2_027_958_272_u64),
            (4 << 30, 4_070_838_272),
            (16 << 30, 16_735_531_008),
        ] {
            let modelled = super::mem_total(installed);
            assert!(modelled <= counted, "{installed}: {modelled} > {counted}");
            assert!(
                counted - modelled < 1_100 << 10,
                "{installed}: {modelled} of {counted}"
            );
        }
        assert_eq!(super::mem_total(0), 0);
    }

    /// Verifies: REQ-BOOT-215. Technique: partition. Oracle: specification.
    #[test]
    fn a_unit_whose_ceiling_is_below_its_start_is_refused_by_name() {
        // None where every start fits; each unit below its start named,
        // with its ceiling and what its start holds.
        use super::{Starting, ceilings_below_their_starts};
        assert_eq!(ceilings_below_their_starts(&[]), None);
        let refused = ceilings_below_their_starts(&[
            Starting {
                unit: "bluetooth.service".to_owned(),
                most: 1,
                start: 2,
            },
            Starting {
                unit: "a.service".to_owned(),
                most: 2,
                start: 3,
            },
        ])
        .expect("refused");
        assert_eq!(refused.id(), "unit-tasks-below-its-start");
        assert_eq!(
            refused.text,
            "bluetooth.service holds 1 at most and its start 2; a.service holds 2 at most and its \
             start 3: systemd's executor and the helpers it forks beside itself while it sets a \
             unit up are refused a task, and the unit fails at every start before its program runs"
        );
    }

    /// Verifies: REQ-PLANE-14, REQ-PLANE-15. Technique: boundary-value. Oracle: specification.
    #[test]
    fn a_plane_machine_is_refused_below_its_floor_by_a_mebibyte_or_a_gigabyte() {
        // The floor (Q-513), held by the one comparison the installer,
        // doctor and the machine's reader share (decision 0099): 16 GiB less
        // a MiB refused, 16 GiB accepted; an NVMe disk of 255 GB refused,
        // 256 GB accepted; a larger disk not on NVMe beside a small NVMe one
        // refused.
        use atomos_hardware::inventory::Inventory;
        use atomos_hardware::judged::{held, judged};
        let needs = derived(&plane_machine(), &image());
        let had: Vec<&str> = needs
            .minimum
            .capabilities
            .iter()
            .map(|capability| capability.word())
            .collect();
        // As the hardware unit records it, read as the installer's reader
        // reads it: every capability and the flaws known.
        let machine = |memory: u64, disks: Vec<String>| {
            atomos_hardware::inventory::read(&format!(
                "memory {memory}\ncores 4\ncapabilities {}\ncapabilities-not-known none\n\
                 secure-boot on\nflaws known\n{}port enp1s0\n",
                had.join(","),
                disks.concat()
            ))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        };
        let nvme = |bytes: u64| {
            format!(
                "disk nvme0n1 {bytes} [nvme0n1] nvme 512/512 write-back not-reported:none \
                 not-reported:none no-raid\n"
            )
        };
        let sata = |bytes: u64| {
            format!(
                "disk sda {bytes} [sda] hdd 512/512 write-back not-reported:none \
                 not-reported:none no-raid\n"
            )
        };
        let acknowledged = super::acknowledged_findings(&plane_machine());
        let held = |inventory: &Inventory| {
            held(&judged(&needs, TAKEN, inventory), inventory, &acknowledged)
        };
        assert_eq!(
            held(&machine(16 * GIB, vec![nvme(256_000_000_000)])),
            Ok(atomos_hardware::judged::Held::default())
        );
        let short = held(&machine(16 * GIB - MIB, vec![nvme(256_000_000_000)]))
            .expect_err("a mebibyte short");
        let short = atomos_error::said(&short);
        assert!(
            short.contains("memory: 16384 MiB at the minimum, and the machine has 16383 MiB"),
            "{short}"
        );
        let small = held(&machine(16 * GIB, vec![nvme(255_000_000_000)])).expect_err("255 GB");
        let small = atomos_error::said(&small);
        assert!(small.contains("an NVMe disk of"), "{small}");
        let beside = held(&machine(
            16 * GIB,
            vec![sata(1_000_000_000_000), nvme(128_000_000_000)],
        ))
        .expect_err("the large disk is not on NVMe");
        let beside = atomos_error::said(&beside);
        assert!(beside.contains("NVMe"), "{beside}");
    }

    /// Whether `row` is open in `roadmap`: a row of its tables not done --
    /// its part built -- not marked dropped, superseded or replaced in its
    /// text, under a milestone not dropped as a whole, and not named gone in
    /// its table of what was dropped or changed -- or why not.
    fn live(roadmap: &str, row: &str) -> Result<(), String> {
        let mut milestone = "";
        let mut found = None;
        let mut gone = false;
        for line in roadmap.lines() {
            if let Some(heading) = line.strip_prefix("## ") {
                milestone = heading;
                gone = heading == "Dropped or changed";
                continue;
            }
            let cells: Vec<&str> = line.split('|').map(str::trim).collect();
            if gone {
                let named = cells.get(1).is_some_and(|what| {
                    what.split(|c: char| !(c.is_ascii_alphanumeric() || c == '.'))
                        .any(|word| word == row)
                });
                let status = cells.get(2).copied().unwrap_or_default();
                if named
                    && [
                        "dropped",
                        "never",
                        "not taken",
                        "not built",
                        "withdrawn",
                        "superseded",
                        "replaced",
                        "merged into",
                    ]
                    .iter()
                    .any(|word| status.starts_with(word))
                {
                    return Err(format!(
                        "{row} is {status}, in the table of what was dropped"
                    ));
                }
            } else if cells.get(1) == Some(&row) {
                found = Some((milestone, line));
            }
        }
        let (milestone, line) = found.ok_or_else(|| format!("{row} is no row of the roadmap"))?;
        if milestone.contains("(dropped") {
            return Err(format!(
                "{row} is of a milestone dropped as a whole: {milestone}"
            ));
        }
        if let Some(marked) = ["**Dropped", "**Superseded", "**Replaced"]
            .iter()
            .find(|marked| line.contains(*marked))
        {
            return Err(format!(
                "{row} is {} in its own text",
                marked.trim_start_matches('*').to_lowercase()
            ));
        }
        // The columns from the end: its days, how much is done, its source;
        // a row's text may hold a `|` of its own.
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        let done = cells
            .len()
            .checked_sub(3)
            .and_then(|at| cells.get(at))
            .and_then(|done| done.parse::<u32>().ok())
            .ok_or_else(|| format!("{row} says no number done"))?;
        if done >= 100 {
            return Err(format!("{row} is done: its part is built"));
        }
        Ok(())
    }

    #[test]
    fn a_row_is_open_only_where_the_roadmap_keeps_it() {
        // The breakers of the test above: each way a roadmap drops a row.
        let roadmap = "## M5 -- Services\n\n| ID | Item | Days | Done | Source |\n\
                       | --- | --- | --- | --- | --- |\n| M5.1 | k3s, `a \\| b` | 4 | 0 | 0047 |\n\
                       | M5.10 | Rook/Ceph **Dropped 2026-12-20** (owner) | 3 | 0 | x |\n\
                       | M5.11 | NFS **Superseded 2026-12-20** (M5.12) | 1 | 0 | x |\n\
                       | M5.12 | NFS **Replaced 2026-12-21** (M5.13) | 1 | 0 | x |\n\
                       | M5.13 | NFS | 1 | 100 | x |\n| M5.14 | NFS | 1 | most | x |\n\
                       | M5.40 | rbd-mirror | 2 | 0 | x |\n| M5.41 | etcd | 2 | 0 | x |\n\
                       | M5.42 | etcd | 2 | 0 | x |\n\
                       ## M13 -- Modules as WebAssembly components (dropped 2026-12-23)\n\
                       | M13.1 | A host | 1 | 0 | x |\n## Dropped or changed\n\n\
                       | What | Status | Why |\n| --- | --- | --- |\n\
                       | rbd-mirror (M5.40, M10.20) | dropped | gone |\n\
                       | an etcd (M5.41) | superseded (M5.42) | one |\n\
                       | k3s's datastore (M5.1) | changed (M5.2) | etcd |\n";
        assert_eq!(live(roadmap, "M5.1"), Ok(()));
        assert_eq!(live(roadmap, "M5.42"), Ok(()));
        for (row, said) in [
            ("M5.10", "M5.10 is dropped in its own text"),
            ("M5.11", "M5.11 is superseded in its own text"),
            ("M5.12", "M5.12 is replaced in its own text"),
            ("M5.13", "M5.13 is done: its part is built"),
            ("M5.14", "M5.14 says no number done"),
            (
                "M5.41",
                "M5.41 is superseded (M5.42), in the table of what was dropped",
            ),
        ] {
            assert_eq!(live(roadmap, row), Err(said.to_owned()));
        }
        assert_eq!(
            live(roadmap, "M5.40"),
            Err("M5.40 is dropped, in the table of what was dropped".to_owned())
        );
        assert_eq!(
            live(roadmap, "M13.1"),
            Err(
                "M13.1 is of a milestone dropped as a whole: M13 -- Modules as WebAssembly \
                 components (dropped 2026-12-23)"
                    .to_owned()
            )
        );
        assert_eq!(
            live(roadmap, "M7.6"),
            Err("M7.6 is no row of the roadmap".to_owned())
        );
    }

    /// A page with its mark is written again from it on, what is before it
    /// kept; a page without one is none (partition), and every
    /// contributor's basis is in what is written (STD-UNI-05: the page and
    /// the code from one place).
    #[test]
    fn a_page_is_written_again_from_its_mark_and_says_every_contributor_s_basis() {
        let written = super::page(&format!("# Requirements\n\nprose\n\n{GENERATED}\n\nold\n"))
            .expect("marked");
        assert_eq!(
            written,
            format!(
                "# Requirements\n\nprose\n\n{GENERATED}\n\n{}\n{}",
                documented(),
                super::judged_beyond()
            )
        );
        assert_eq!(super::page("# Requirements\n"), None);
        for contributor in CONTRIBUTORS {
            assert!(
                documented().contains(contributor.basis),
                "{}",
                contributor.name
            );
        }
    }

    #[test]
    fn the_system_s_basis_names_the_baseline_s_level() {
        // The level the capability is written as is the one the reason
        // gives: the basis says the baseline everything atomos compiles
        // assumes.
        let system = CONTRIBUTORS
            .iter()
            .find(|contributor| contributor.name == "the system")
            .expect("the system contributes");
        assert!(
            system.basis.contains(&format!(
                "{}, which everything atomos compiles assumes",
                BASELINE.word()
            )),
            "{}",
            system.basis
        );
        assert!(
            system.basis.contains(&format!(
                "every {} processor known has both",
                BASELINE.word()
            )),
            "{}",
            system.basis
        );
    }

    #[test]
    fn the_rest_of_a_machine_grows_with_its_memory_as_the_kernel_keeps_it() {
        // Requirement: measurement 0240, amended 2026-12-25 -- the rest of
        // a machine is counted by its memory. Technique: boundary values at
        // 2 GiB, the most a machine has all below 4 GiB, and a byte above;
        // oracle: the rest the vaulted machine held on 2, 4 and 16 GiB, the
        // most of three runs each, within what is counted for it.
        assert_eq!(
            super::the_rest(2 * GIB),
            super::THE_REST.share(1) + (2 * GIB).div_ceil(39)
        );
        assert_eq!(
            super::the_rest(2 * GIB + 1) - super::the_rest(2 * GIB),
            super::ABOVE_FOUR_GIB
        );
        assert_eq!(super::the_rest(0), super::THE_REST.share(1));
        for (given, held) in [
            (2 * GIB, 606_798_272),
            (4 * GIB, 813_170_120),
            (16 * GIB, 1_138_967_080),
        ] {
            assert!(held <= super::the_rest(given), "{held} of {given}");
        }
        // Its fixed part is the gateway's rest on 2 GiB, less what grows
        // with those 2 GiB.
        assert_eq!(
            super::THE_REST.held + super::THE_REST_GROWS.of(2 * GIB),
            650_407_576
        );
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        #[test]
        fn the_memory_required_holds_its_own_rest(
            rest in 0..=64 * GIB,
            pooled in proptest::bool::ANY,
        ) {
            // Requirement: what the rest holds of the memory grows with the
            // memory required; the whole counted holds it, at every size to
            // 64 GiB, four times the most a floor states. Technique:
            // property; oracle: the definitions of the shares, summed.
            let kept: &[super::Kept] = if pooled {
                &[super::THE_REST_GROWS, super::ARC_FLOOR]
            } else {
                &[super::THE_REST_GROWS]
            };
            let whole = super::held_whole(kept, rest);
            let above = if whole > super::BELOW_FOUR_GIB {
                super::ABOVE_FOUR_GIB
            } else {
                0
            };
            let needed = kept
                .iter()
                .map(|share| share.of(whole))
                .fold(rest + above, |sum, share| sum + share);
            proptest::prop_assert!(needed <= whole, "{needed} > {whole}");
            // Below 4 GiB it is the least such whole.
            if whole <= super::BELOW_FOUR_GIB && whole > rest {
                let less = kept
                    .iter()
                    .map(|share| share.of(whole - 1))
                    .fold(rest, |sum, share| sum + share);
                proptest::prop_assert!(less > whole - 1);
            }
        }
    }

    #[test]
    fn the_system_s_basis_says_the_rule_its_memory_is_derived_by() {
        // Requirement: Q-289 -- the requirements page, which each
        // contributor's basis is written into, says how the system's memory
        // is derived, and `atomos test --memory` boots in that memory: the
        // basis says the constants `memory` computes with. Technique:
        // example-based, one assertion per constant. Oracle: the constants,
        // said in the basis's words.
        let basis = CONTRIBUTORS
            .iter()
            .find(|contributor| contributor.name == "the system")
            .expect("the system's row")
            .basis;
        let copies = match BOOT_COPIES {
            1 => "once",
            2 => "twice",
            3 => "three times",
            other => panic!("{other} copies: say them in the basis's words"),
        };
        for (said, holds) in [
            (format!("the boot image {copies} at the boot's peak"), true),
            (
                "in quarters of a gibibyte".to_owned(),
                MEMORY_STEP == GIB / 4,
            ),
        ] {
            assert!(holds, "the constant behind {said:?} changed");
            assert!(basis.contains(&said), "{said:?} in: {basis}");
        }
        assert_eq!(memory(0) % MEMORY_STEP, 0, "a whole number of steps");
        assert!(
            memory(0) >= super::THE_REST.share(1),
            "the rest of the machine within it"
        );
    }
}
