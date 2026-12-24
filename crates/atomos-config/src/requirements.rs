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
//! exact derivation, or an estimate, said as one. A part of atomos whose
//! need is not measured yet, or that is not built yet, is a contributor
//! too, contributing nothing and naming the roadmap row that brings its
//! number -- never a number nobody measured.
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
//! 0099).
//!
//! A machine below the recommended level raises a held finding of the
//! catalogue's `below-recommended-*` (decision 0154): the installer writes
//! nothing until the machine's configuration acknowledges it -- raised by
//! whatever knows the machine, the installer, `atomos doctor` and the
//! updater, never by a build ([`Acknowledged`]).

use std::collections::BTreeMap;

use atomos_hardware::capability::Capability;
use atomos_hardware::judged::{Dimension, Judgement, Shortfall};
use atomos_hardware::requirements::{Bound, Level, Requirements};

use crate::schema::{Config, Target};
use crate::warnings::{self, Said, Warning};

/// The least a boot disk holds (Q-405, decision 0063): 20 GB, as disks are
/// sold -- the system's fixed share and room for a pool's member beside it.
/// Every disk an image asks for holds at least this, a virtual machine's
/// among them, which its build lays out at this size where its pools need
/// less: a sparse image, which costs nothing it does not hold.
pub const BOOT_DISK: u64 = 20_000_000_000;

/// What a machine runs in beyond the boot image's copies (Q-289): a
/// gibibyte. Measured for the configurations `atomos test` boots: each
/// machine of its acceptance runs boots in exactly this and its boot image,
/// and holds every claim of every built module there. A configuration with
/// more of a module -- twenty networks, each served -- is measured by that
/// module's contributor, which [`CONTRIBUTORS`] names the row of.
pub const TO_RUN_IN: u64 = 1 << 30;

/// The step memory is asked for in: a quarter of a gibibyte, which a
/// virtual machine's memory is given in.
pub const MEMORY_STEP: u64 = 256 << 20;

/// How many times a machine holds its boot image at the boot's peak
/// (Q-289): the firmware's copy of the UKI, the stub's copy of its initrd,
/// and the archive the kernel unpacks, each at most the UKI's size.
pub const BOOT_IMAGE_COPIES: u64 = 3;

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
}

/// What a contributor's number waits for, where it is not known yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Waits {
    /// Known: measured or derived, as its basis says.
    Nothing,
    /// Built, and its need not measured yet: the roadmap row that measures
    /// it -- a peak of each of its services' memory in the acceptance runs.
    Measurement(&'static str),
    /// Not built yet: the roadmap row that brings it.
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
    /// Its contribution to the machine `config` describes, built as `image`.
    pub contributes: fn(&Config, &Image) -> Contribution,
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
pub static FLOORS: &[Floor] = &[Floor {
    name: "the Management Plane",
    basis: "The machine the project's plane runs on (`plane`): 16 GiB of memory and a \
            local NVMe disk, on PCI Express, of 256 GB or more, the owner's floor of 2026-12-17 (Q-513) -- a router \
            that runs the plane held to it as any machine (Q-622) -- from the estimate of the \
            plane, k3s, its build and Suricata on three networks, until roadmap M9.57 measures \
            it; below it, the plane runs on another machine",
    holds: plane,
}];

/// What the machine `config` describes is held to at least: every floor
/// that applies to it, each dimension the highest of them.
#[must_use]
pub fn floor(config: &Config) -> Level {
    FLOORS.iter().fold(Level::default(), |floor, each| {
        floor.at_least(&(each.holds)(config))
    })
}

/// Every contributor, in the order the documentation lists them.
pub static CONTRIBUTORS: &[Contributor] = &[
    Contributor {
        name: "the system",
        basis: "Memory: the boot image three times at the boot's peak -- the firmware's copy, \
                the stub's copy of its initrd, the archive the kernel unpacks -- derived, and a \
                gibibyte to run in, measured for the configurations `atomos test` boots, each \
                in exactly this, every built module's claims held there (Q-289); in quarters of \
                a gibibyte. One processor, measured the same way. x86-64-v3, which everything \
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
                it carries -- the journal's, the runtime vault's and the services' state \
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
        name: "the services of each network",
        basis: "Kea's and Unbound's memory for each network the machine serves, beyond the \
                gibibyte measured with the networks `atomos test` serves: to be measured as \
                each service's peak in the acceptance runs",
        waits: Waits::Measurement("M3.14"),
        contributes: nothing,
    },
    Contributor {
        name: "the packet filter",
        basis: "nftables' sets and the XDP program's maps, by the rules and the feeds' \
                entries: to be measured as their peak in the acceptance runs",
        waits: Waits::Measurement("M3.14"),
        contributes: nothing,
    },
    Contributor {
        name: "ZFS",
        basis: "The ARC's floor and each pool's metadata, by its size: to be measured on a \
                pool of the configurations `atomos test` builds",
        waits: Waits::Measurement("M3.14"),
        contributes: nothing,
    },
    Contributor {
        name: "the journal, the vault and the updater",
        basis: "journald's, the keyring's and `atomos-update`'s memory: to be measured as each \
                one's peak in the acceptance runs",
        waits: Waits::Measurement("M3.14"),
        contributes: nothing,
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
        basis: "k3s's memory and processors on a member of a site's cluster, its control plane \
                and etcd beside the system's gibibyte: the highest peak of k3s's unit -- the \
                founder's, at its first start -- in a cluster of three `atomos test` boots, \
                each member asked every claim and one of them taken away and back, and a \
                quarter of a gibibyte beside it, in quarters of a gibibyte, and two \
                processors, k3s's own least for a server (measurement 0136); twice that \
                recommended, for the workloads a cluster runs",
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
/// after which [`documented`] is all there is, as [`page`] writes it (the
/// manual's requirements page ends with it as its build writes it).
pub const GENERATED: &str = "<!-- @generated by `cargo xtask generate requirements` from \
                             atomos_config::requirements::CONTRIBUTORS, from here to the end; \
                             never edited by hand. -->";

/// The page `text`, its part from [`GENERATED`] on written again from what
/// every contributor adds, the rest as it is: what `cargo xtask generate
/// requirements` writes to `docs/requirements.md`. None for a page without
/// the line.
#[must_use]
pub fn page(text: &str) -> Option<String> {
    let (written, _) = text.split_once(GENERATED)?;
    Some(format!("{written}{GENERATED}\n\n{}", documented()))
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
         machine to until the machine's file acknowledges it (decision 0154). Each part below adds to it; a part whose need is not measured yet, or \
         that is not built yet, adds nothing, and names the roadmap row that brings its \
         number; a floor, below, is what a machine carrying something is held to at least, \
         whatever its parts add.\n\n| Part | What it adds, and where each number comes from | \
         Known |\n| --- | --- | --- |\n",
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
        Waits::Measurement(row) => format!("built, not measured yet: roadmap {row}"),
        Waits::Building(row) => format!("not built yet: roadmap {row}"),
    }
}

/// What the image of the machine `config` describes, built as `image`,
/// needs: every contributor's need, joined -- each one's recommended level
/// at least its minimum, so one part's recommendation adds to the others'
/// minimums rather than hiding in them -- raised to its [`floor`], and the
/// memory asked for in quarters of a gibibyte.
#[must_use]
pub fn derived(config: &Config, image: &Image) -> Requirements {
    let (mut minimum, mut recommended) = (Level::default(), Level::default());
    for contributor in CONTRIBUTORS {
        let contribution = (contributor.contributes)(config, image);
        minimum = minimum.joined(&contribution.minimum);
        recommended = recommended.joined(&contribution.recommended.at_least(&contribution.minimum));
    }
    minimum = minimum.at_least(&floor(config));
    for level in [&mut minimum, &mut recommended] {
        level.memory = level
            .memory
            .div_ceil(MEMORY_STEP)
            .saturating_mul(MEMORY_STEP);
    }
    Requirements::new(&minimum, &recommended)
}

/// The memory a machine whose UKI is `uki` bytes boots and runs in, as the
/// system contributes it: what a test of an image boots it in, in bytes.
#[must_use]
pub fn memory(uki: u64) -> u64 {
    let boot = uki.saturating_mul(BOOT_IMAGE_COPIES);
    boot.saturating_add(TO_RUN_IN)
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
    /// Each `below-recommended-*` the configuration acknowledges, by its
    /// identifier, with its reason.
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

/// The reasons the configuration `config` acknowledges its hardware's
/// findings with.
#[must_use]
pub fn acknowledged(config: &Config) -> Acknowledged {
    let raised = Dimension::ALL
        .into_iter()
        .map(|dimension| Warning::new(entry(dimension), String::new()))
        .collect();
    Acknowledged {
        reasons: warnings::said(config, raised, None)
            .into_iter()
            .filter_map(|said| Some((said.warning.id().to_owned(), said.because?)))
            .collect(),
    }
}

/// Why a machine is refused an image.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unmet {
    /// It falls short of the minimum.
    #[error(
        "the machine falls short of what the image needs at the minimum -- {0} -- and it would not run there"
    )]
    Minimum(String),
    /// It falls short of the recommended level, and the configuration does
    /// not acknowledge it (decision 0154).
    #[error(
        "the machine falls short of what the image recommends -- {} -- and the configuration \
         does not acknowledge it: add more, or say why this machine is right anyway, `acknowledge: \
         [{}]`",
        .0.iter().map(|warning| warning.text.as_str()).collect::<Vec<_>>().join("; "),
        .0.iter()
            .map(|warning| format!("{{ warning: {}, because: <the reason> }}", warning.id()))
            .collect::<Vec<_>>()
            .join(", ")
    )]
    Unacknowledged(Vec<Warning>),
}

/// The finding a machine below the image's recommended level in one
/// dimension is.
#[must_use]
pub fn below_recommended(shortfall: &Shortfall) -> Warning {
    Warning::new(entry(shortfall.dimension), shortfall.to_string())
}

/// Each shortfall of `judgement` below the recommended level: a held
/// finding of the catalogue's `below-recommended-*`, with the
/// configuration's reason where `acknowledged` has one -- what [`held`]
/// holds a machine to, and what `atomos doctor` says whether or not the
/// machine falls short of the minimum.
#[must_use]
pub fn said(acknowledged: &Acknowledged, judgement: &Judgement) -> Vec<Said> {
    judgement
        .below(Bound::Recommended)
        .map(|shortfall| {
            let warning = below_recommended(shortfall);
            Said {
                because: acknowledged.reasons.get(warning.id()).cloned(),
                // What lapsed was left out of the reasons as they were read
                // (`warnings::said`).
                lapsed: None,
                warning,
            }
        })
        .collect()
}

/// A machine judged against an image held to the reasons its configuration
/// acknowledged its hardware's findings with, `acknowledged`, as every place
/// that knows a machine's hardware holds it -- the installer before it
/// writes, `atomos doctor`: refused below the minimum; below the
/// recommended level, each shortfall a held finding (the catalogue's
/// `below-recommended-*`), said with its reason where the configuration
/// acknowledged it, and refused where it did not (decision 0154).
///
/// # Errors
///
/// [`Unmet::Minimum`] with every shortfall of the minimum, and
/// [`Unmet::Unacknowledged`] with every finding not acknowledged.
pub fn held(acknowledged: &Acknowledged, judgement: &Judgement) -> Result<Vec<Said>, Unmet> {
    if judgement.refuses() {
        let said: Vec<String> = judgement
            .below(Bound::Minimum)
            .map(ToString::to_string)
            .collect();
        return Err(Unmet::Minimum(said.join("; ")));
    }
    let said = said(acknowledged, judgement);
    let unacknowledged: Vec<Warning> = said
        .iter()
        .filter(|said| warnings::stops(said))
        .map(|said| said.warning.clone())
        .collect();
    if unacknowledged.is_empty() {
        Ok(said)
    } else {
        Err(Unmet::Unacknowledged(unacknowledged))
    }
}

/// What every image needs.
fn system(_: &Config, image: &Image) -> Contribution {
    let boot = image.uki.saturating_mul(BOOT_IMAGE_COPIES);
    Contribution {
        minimum: Level {
            boot,
            memory: memory(image.uki),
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
    }
}

/// What the machine's disks hold: one rule for every disk ([`disk`]).
fn storage(config: &Config, image: &Image) -> Contribution {
    let disks = if config.target.value == Target::Vm {
        // The one disk the installer writes, a member of each pool on it.
        let members = config.virtual_partitions().into_iter();
        vec![disk(
            image.fixed,
            members
                .map(|partition| partition.bytes)
                .fold(0, u64::saturating_add),
        )]
    } else if config.pools.is_empty() {
        vec![disk(image.fixed, 0)]
    } else {
        config
            .pools
            .iter()
            .flat_map(|pool| {
                let least = config.least_member(&pool.name.value);
                let count = usize::try_from(pool.disks.value).unwrap_or(usize::MAX);
                std::iter::repeat_n(disk(image.fixed, least), count)
            })
            .collect()
    };
    Contribution {
        minimum: Level {
            disks,
            ..Level::default()
        },
        recommended: Level::default(),
    }
}

/// The wired ports the machine's networks are on.
fn networks(config: &Config, _: &Image) -> Contribution {
    let mut named = std::collections::BTreeSet::new();
    let mut wired = false;
    for network in config
        .networks
        .iter()
        .filter(|network| network.wifi.is_none())
    {
        wired = true;
        let Some(socket) = &network.socket else {
            continue;
        };
        match config
            .bonds
            .iter()
            .find(|bond| bond.name.value == socket.value)
        {
            Some(bond) => named.extend(bond.sockets.iter().map(|socket| socket.value.as_str())),
            None => {
                named.insert(socket.value.as_str());
            }
        }
    }
    let ports = u32::try_from(named.len())
        .unwrap_or(u32::MAX)
        .max(u32::from(wired));
    Contribution {
        minimum: Level {
            ports,
            ..Level::default()
        },
        recommended: Level::default(),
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

/// The memory k3s needs on a member at its least, beside the system's
/// ([`TO_RUN_IN`]): its unit's highest peak measured, 669 MiB, and a
/// quarter of a gibibyte beside it, in quarters of a gibibyte (measurement
/// 0136).
pub const CLUSTER_MEMORY: u64 = 1 << 30;

/// What a member of a site's cluster needs for k3s (measurement 0136):
/// [`CLUSTER_MEMORY`] and two processors at the least, twice each
/// recommended; nothing for any other machine.
fn containers(config: &Config, _: &Image) -> Contribution {
    if config.cluster.is_none() {
        return Contribution::default();
    }
    Contribution {
        minimum: Level {
            memory: CLUSTER_MEMORY,
            cores: 2,
            ..Level::default()
        },
        recommended: Level {
            memory: 2 * CLUSTER_MEMORY,
            cores: 4,
            ..Level::default()
        },
    }
}

/// What a part not built yet contributes: nothing.
fn nothing(_: &Config, _: &Image) -> Contribution {
    Contribution::default()
}

#[cfg(test)]
mod tests {
    use atomos_hardware::capability::Capability;
    use atomos_hardware::level::BASELINE;

    use super::{
        BOOT_DISK, BOOT_IMAGE_COPIES, CONTRIBUTORS, GENERATED, Image, MEMORY_STEP, TO_RUN_IN,
        derived, documented, memory,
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

    #[test]
    fn a_bare_machine_needs_what_every_image_needs() {
        let bare = derived(&config(""), &image());
        // 300 MiB of boot image and a gibibyte, in quarters of a gibibyte.
        assert_eq!(bare.minimum.boot, 300 * MIB);
        assert_eq!(bare.minimum.memory, 1536 * MIB);
        assert_eq!(bare.minimum.memory, memory(100 * MIB));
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
        // A wired network whose socket the settings name: one port at least.
        let unnamed = crate::recommended::on(lans, "networks:\n  - network: lan\n")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(derived(&unnamed, &image()).minimum.ports, 1);
    }

    #[test]
    fn a_machine_is_refused_below_the_minimum_and_warned_below_the_recommended() {
        use atomos_hardware::inventory::Inventory;
        use atomos_hardware::judged::judged;
        use atomos_hardware::sysfs::SecureBoot;

        let mut needs = derived(&config(""), &image());
        needs.recommended.cores = 8;
        let machine = |memory: u64| Inventory {
            memory,
            cores: 4,
            capabilities: needs.minimum.capabilities.clone(),
            secure_boot: SecureBoot::On,
            disks: vec![atomos_hardware::inventory::Disk {
                name: "sda".to_owned(),
                bytes: 64_000_000_000,
                identity: "sda".to_owned(),
                nvme: false,
            }],
            ports: Vec::new(),
        };
        // Short of memory: refused, whatever is acknowledged.
        let short = judged(&needs, &machine(GIB));
        let refused = super::held(&super::acknowledged(&config("")), &short).expect_err("refused");
        assert_eq!(
            refused.to_string(),
            "the machine falls short of what the image needs at the minimum -- memory: 1536 MiB \
             at the minimum, and the machine has 1024 MiB -- and it would not run there"
        );
        // Fewer processors than recommended: held, on any machine, until
        // acknowledged -- the risk analysis never makes it a warning that
        // lets the install go on (decision 0154).
        let modest = judged(&needs, &machine(4 * GIB));
        let unacknowledged =
            super::held(&super::acknowledged(&config("")), &modest).expect_err("unacknowledged");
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
        let acknowledged = super::acknowledged(&acknowledging);
        assert_eq!(
            acknowledged
                .reasons
                .get("below-recommended-processors")
                .map(String::as_str),
            Some("a router of four cores, measured fast enough")
        );
        let held = super::held(&acknowledged, &modest).expect("acknowledged");
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].warning.id(), "below-recommended-processors");
        assert_eq!(
            held[0].because.as_deref(),
            Some("a router of four cores, measured fast enough")
        );
        // A machine that meets every level: nothing said.
        let mut fine = machine(4 * GIB);
        fine.cores = 8;
        assert_eq!(
            super::held(&super::acknowledged(&config("")), &judged(&needs, &fine)),
            Ok(Vec::new())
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
            assert_eq!(
                warning.id(),
                format!("below-recommended-{}", dimension.word())
            );
            assert_eq!(warning.entry.category, atomos_catalogue::Category::Hardware);
            assert_eq!(warning.entry.kind, atomos_catalogue::Kind::Held);
            assert_eq!(warning.entry.known, atomos_catalogue::Known::Hardware);
        }
    }

    #[test]
    fn a_part_not_built_or_not_measured_yet_names_its_row_and_contributes_nothing() {
        let bare = config("");
        for contributor in CONTRIBUTORS {
            assert!(!contributor.basis.is_empty(), "{}", contributor.name);
            if let super::Waits::Measurement(row) | super::Waits::Building(row) = contributor.waits
            {
                assert!(row.starts_with('M'), "{row}");
                assert_eq!(
                    (contributor.contributes)(&bare, &image()),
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

    /// Verifies: REQ-PLANE-14, REQ-PLANE-15. Technique: boundary-value. Oracle: specification.
    #[test]
    fn a_plane_machine_is_refused_below_its_floor_by_a_mebibyte_or_a_gigabyte() {
        // The floor (Q-513), held by the one comparison the installer,
        // doctor and the machine's reader share (decision 0099): 16 GiB less
        // a MiB refused, 16 GiB accepted; an NVMe disk of 255 GB refused,
        // 256 GB accepted; a larger disk not on NVMe beside a small NVMe one
        // refused.
        use atomos_hardware::inventory::{Disk, Inventory};
        use atomos_hardware::judged::judged;
        use atomos_hardware::sysfs::SecureBoot;
        let needs = derived(&plane_machine(), &image());
        let machine = |memory: u64, disks: Vec<Disk>| Inventory {
            memory,
            cores: 4,
            capabilities: needs.minimum.capabilities.clone(),
            secure_boot: SecureBoot::On,
            disks,
            ports: vec!["enp1s0".to_owned()],
        };
        let nvme = |bytes: u64| Disk {
            name: "nvme0n1".to_owned(),
            bytes,
            identity: "nvme0n1".to_owned(),
            nvme: true,
        };
        let sata = |bytes: u64| Disk {
            name: "sda".to_owned(),
            bytes,
            identity: "sda".to_owned(),
            nvme: false,
        };
        let acknowledged = super::acknowledged(&plane_machine());
        let held = |inventory: &Inventory| super::held(&acknowledged, &judged(&needs, inventory));
        assert_eq!(
            held(&machine(16 * GIB, vec![nvme(256_000_000_000)])),
            Ok(Vec::new())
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
            format!("# Requirements\n\nprose\n\n{GENERATED}\n\n{}", documented())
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
        let copies = match BOOT_IMAGE_COPIES {
            1 => "once",
            2 => "twice",
            3 => "three times",
            other => panic!("{other} copies: say them in the basis's words"),
        };
        for (said, holds) in [
            (format!("the boot image {copies} at the boot's peak"), true),
            ("a gibibyte to run in".to_owned(), TO_RUN_IN == GIB),
            (
                "in quarters of a gibibyte".to_owned(),
                MEMORY_STEP == GIB / 4,
            ),
        ] {
            assert!(holds, "the constant behind {said:?} changed");
            assert!(basis.contains(&said), "{said:?} in: {basis}");
        }
        assert_eq!(memory(0), TO_RUN_IN, "a gibibyte, a whole number of steps");
    }
}
