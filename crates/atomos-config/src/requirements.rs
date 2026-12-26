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
//! updater, never by a build ([`Acknowledged`]). So does a finding of a
//! rule of the hardware's ([`atomos_hardware::fitness::RULES`]), each the
//! catalogue's entry of its identifier, the rules applying by what the
//! configuration contains ([`configuration`]).

use std::collections::BTreeMap;

use atomos_hardware::capability::Capability;
use atomos_hardware::fitness::{Configuration, Finding, RULES, Uses};
use atomos_hardware::inventory::Inventory;
use atomos_hardware::judged::{Dimension, Judgement, Shortfall};
use atomos_hardware::requirements::{Bound, Level, Requirements};

use crate::schema::hardware::Hardware;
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
/// identifier, and where it is about a subject, ` of ` and the subject.
fn reason_key(warning: &Warning) -> String {
    match &warning.subject {
        None => warning.id().to_owned(),
        Some(subject) => format!("{} of {subject}", warning.id()),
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
    /// Its hardware raises held findings -- below the recommended level, or
    /// of a rule -- the configuration does not acknowledge (decision 0154).
    #[error(
        "the machine's hardware raises what the configuration does not acknowledge -- {} -- \
         mend it, or say why this machine is right anyway, `acknowledge: [{}]`",
        .0.iter().map(|warning| warning.text.as_str()).collect::<Vec<_>>().join("; "),
        .0.iter()
            .map(|warning| match &warning.subject {
                None => format!("{{ warning: {}, because: <the reason> }}", warning.id()),
                Some(subject) => format!(
                    "{{ warning: {}, subject: {subject:?}, because: <the reason> }}",
                    warning.id()
                ),
            })
            .collect::<Vec<_>>()
            .join(", ")
    )]
    Unacknowledged(Vec<Warning>),
    /// The configuration acknowledges a finding of the hardware's this
    /// machine is known not to raise (decision 0099 as amended 2026-12-24,
    /// decision 0154): its acknowledgement answers nothing.
    #[error(
        "the configuration acknowledges what this machine is known not to raise: {}",
        .0.iter().map(|warning| warning.text.as_str()).collect::<Vec<_>>().join("; ")
    )]
    Stale(Vec<Warning>),
}

/// Each acknowledgement of `config` of a finding of the hardware's that
/// `inventory`, judged as `judgement`, is known not to raise: an
/// acknowledgement written before the machine was read, from the build's
/// advice, answers nothing only where the facts its finding reads are known
/// and contradict it -- never where they are not reported, unread or a
/// virtual machine's host's, and never where its finding may since have
/// been mended (decision 0099 as amended 2026-12-24, D-20261224-0220).
#[must_use]
pub fn stale(config: &Config, judgement: &Judgement, inventory: &Inventory) -> Vec<Warning> {
    // Raised: a dimension short at either level, and each rule's finding.
    let raised: Vec<&'static str> = judgement
        .shortfalls
        .iter()
        .map(|shortfall| entry(shortfall.dimension).id)
        .chain(
            judgement
                .findings
                .iter()
                .filter_map(|finding| of_rule(finding.rule().id).map(|entry| entry.id)),
        )
        .collect();
    // A capability a level asks for and that is not known leaves the
    // capabilities neither met nor short.
    let capabilities_known = !judgement.not_judged.iter().any(|unknown| {
        Capability::ALL
            .iter()
            .any(|capability| capability.word() == unknown.subject)
    });
    config
        .acknowledge
        .iter()
        .filter(|acknowledged| {
            let id = acknowledged.warning.value.as_str();
            let contradicted = Dimension::ALL
                .into_iter()
                .find(|dimension| entry(*dimension).id == id)
                .map(|dimension| dimension != Dimension::Capabilities || capabilities_known)
                .or_else(|| {
                    RULES
                        .iter()
                        .find(|rule| rule.id == id)
                        .map(|rule| (rule.contradicts)(inventory))
                });
            contradicted == Some(true) && !raised.contains(&id)
        })
        .map(warnings::not_raised)
        .collect()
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
/// configuration's reason where `acknowledged` has one: what [`held`] holds
/// a machine to, and what `atomos doctor` says whether or not the machine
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

/// The wired ports the machine's networks are on: each socket the
/// configuration names, and one at least where a wired network is.
fn networks(config: &Config, _: &Image) -> Contribution {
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
    use atomos_hardware::fact::Reading;
    use atomos_hardware::fitness::{self, Running, Uses};
    use atomos_hardware::level::BASELINE;

    use super::{
        BOOT_DISK, BOOT_IMAGE_COPIES, CONTRIBUTORS, Configuration, GENERATED, Image, MEMORY_STEP,
        RULES, TO_RUN_IN, derived, documented, memory,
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
             {not_known}\nsecure-boot on\nflaws {flaws}\ndisk sda 64000000000 sda\n",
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
        use atomos_hardware::judged::judged;

        let mut needs = derived(&config(""), &image());
        needs.recommended.cores = 8;
        let machine = |memory: u64| recorded(memory, 4, ("none", "known"));
        // Short of memory: refused, whatever is acknowledged.
        let short = judged(&needs, TAKEN, &machine(GIB));
        let refused = super::held(&super::acknowledged(&config("")), &short).expect_err("refused");
        assert_eq!(
            refused.to_string(),
            "the machine falls short of what the image needs at the minimum -- memory: 1536 MiB \
             at the minimum, and the machine has 1024 MiB -- and it would not run there"
        );
        // Fewer processors than recommended: held, on any machine, until
        // acknowledged -- the risk analysis never makes it a warning that
        // lets the install go on (decision 0154).
        let modest = judged(&needs, TAKEN, &machine(4 * GIB));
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
        let fine = recorded(4 * GIB, 8, ("none", "known"));
        assert_eq!(
            super::held(
                &super::acknowledged(&config("")),
                &judged(&needs, TAKEN, &fine)
            ),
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

    /// `said` held to its golden copy, `tests/golden/<entry>/held.txt`, as
    /// a person reads it; `ATOMOS_BLESS=1` writes it again.
    fn held_as_written(entry: &str, said: &str) {
        let golden = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/golden")
            .join(entry)
            .join("held.txt");
        if std::env::var_os("ATOMOS_BLESS").is_some_and(|bless| bless == "1") {
            std::fs::create_dir_all(golden.parent().expect("a directory")).expect("made");
            std::fs::write(&golden, format!("{said}\n")).expect("the golden copy written");
        } else {
            assert!(
                std::fs::read_to_string(&golden).unwrap_or_default() == format!("{said}\n"),
                "{} is not what is held: ATOMOS_BLESS=1 writes it again\n{said}",
                golden.display()
            );
        }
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
        use atomos_hardware::judged::judged;

        let needs = derived(&config(""), &image());
        let vulnerable = recorded(
            4 * GIB,
            4,
            (
                "none",
                "known spec_store_bypass:Vulnerable,tsa:Vulnerable\\x3a\\x20no\\x20microcode",
            ),
        );
        let refused = super::held(
            &super::acknowledged(&config("")),
            &judged(&needs, TAKEN, &vulnerable),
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
        held_as_written("processor-vulnerable", &said);
        let acknowledging = config(
            "acknowledge:\n  - warning: processor-vulnerable\n    because: the maker's newest \
             firmware brings no fix\n",
        );
        let held = super::held(
            &super::acknowledged(&acknowledging),
            &judged(&needs, TAKEN, &vulnerable),
        )
        .expect("acknowledged");
        assert_eq!(held[0].warning.id(), "processor-vulnerable");
        assert_eq!(held[0].warning.entry.kind, atomos_catalogue::Kind::Held);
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
        // A list that could not be read: warned of, operational, never held
        // (decision 0308, detect and warn).
        let unread = recorded(
            4 * GIB,
            8,
            ("none", "error:sys/x\\x20cannot\\x20be\\x20read"),
        );
        let said = super::held(
            &super::acknowledged(&config("")),
            &judged(&needs, TAKEN, &unread),
        )
        .expect("nothing held");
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
        use atomos_hardware::judged::judged;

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
        let drivers = atomos_hardware::devices::read(root.path());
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
        let refused = super::held(&super::acknowledged(&config("")), &judgement)
            .expect_err("held")
            .to_string();
        assert!(
            refused.contains(
                "`acknowledge: [{ warning: device-without-driver, subject: \"0000:03:00.0\", \
                 because: <the reason> }]`"
            ),
            "{refused}"
        );
        held_as_written("device-without-driver", &refused);
        // Another device acknowledged: still held.
        let another = config(
            "acknowledge:\n  - warning: device-without-driver\n    subject: 0000:04:00.0\n    \
             because: its card is taken out\n",
        );
        assert!(super::held(&super::acknowledged(&another), &judgement).is_err());
        // That device acknowledged: said, with its reason.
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
        let held = super::held(&acknowledged, &judgement).expect("acknowledged");
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].warning.id(), "device-without-driver");
        assert_eq!(held[0].warning.subject.as_deref(), Some("0000:03:00.0"));
        assert_eq!(held[0].because.as_deref(), Some("the machine is on a wire"));
        assert_eq!(
            held[0].warning.text,
            "the image has no driver for the Wi-Fi controller 14c3:0616 at PCI 0000:03:00.0: no \
             module of its kernel matches it, so Wi-Fi does not work on this machine -- a limit \
             of the kernel's support for the hardware, not of this machine"
        );
        // Never stale: a driver a later image brings mends it.
        let stale = super::stale(&acknowledging, &judged(&needs, TAKEN, &machine), &machine);
        assert_eq!(stale, Vec::new());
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
        use atomos_hardware::judged::judged;

        let needs = derived(&config(""), &image());
        let advance = config(
            "acknowledge:\n  - warning: below-recommended-capabilities\n    because: advised at \
             the build\n  - warning: below-recommended-memory\n    because: advised at the \
             build\n  - warning: processor-vulnerable\n    because: advised at the build\n",
        );
        // Known and contradicting: every capability and the memory known,
        // nothing short.
        let known = recorded(4 * GIB, 4, ("none", "known"));
        let stale = super::stale(&advance, &judged(&needs, TAKEN, &known), &known);
        let named: Vec<&str> = stale.iter().map(|warning| warning.text.as_str()).collect();
        assert_eq!(stale.len(), 2, "{named:?}");
        assert!(named[0].contains("\"below-recommended-capabilities\" is acknowledged"));
        assert!(
            named[1].contains("\"below-recommended-memory\" is acknowledged (acknowledge, line")
        );
        assert_eq!(stale[0].id(), "acknowledged-but-not-raised");
        assert_eq!(
            super::Unmet::Stale(stale).to_string().split(": ").next(),
            Some("the configuration acknowledges what this machine is known not to raise")
        );
        // A capability the image needs that is not known: the capabilities
        // are no contradiction; neither, never, is a flaw since mended, nor
        // the host's.
        let guest = recorded(4 * GIB, 4, ("tpm-2.0:host", "host"));
        let stale = super::stale(&advance, &judged(&needs, TAKEN, &guest), &guest);
        assert_eq!(stale.len(), 1);
        assert!(stale[0].text.contains("below-recommended-memory"));
        let unlisted = recorded(4 * GIB, 4, ("uefi:not-reported:none", "not-reported:none"));
        let stale = super::stale(&advance, &judged(&needs, TAKEN, &unlisted), &unlisted);
        assert_eq!(stale.len(), 1);
        // Raised: no acknowledgement of it is stale.
        let short = recorded(4 * GIB, 4, ("none", "known mds:Vulnerable"));
        let mut more = needs.clone();
        more.recommended.memory = 8 * GIB;
        let stale = super::stale(&advance, &judged(&more, TAKEN, &short), &short);
        assert_eq!(stale.len(), 1, "{stale:?}");
        assert!(stale[0].text.contains("below-recommended-capabilities"));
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
        use atomos_hardware::inventory::Inventory;
        use atomos_hardware::judged::judged;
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
        let nvme = |bytes: u64| format!("disk nvme0n1 {bytes} nvme0n1 nvme\n");
        let sata = |bytes: u64| format!("disk sda {bytes} sda\n");
        let acknowledged = super::acknowledged(&plane_machine());
        let held =
            |inventory: &Inventory| super::held(&acknowledged, &judged(&needs, TAKEN, inventory));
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
