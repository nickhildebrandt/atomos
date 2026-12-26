// SPDX-License-Identifier: Apache-2.0

//! An image's requirements held to a machine's hardware: the one comparison
//! the build, the installer, the updater and `atomos doctor` all make
//! (Q-318), so that what one of them refuses, each refuses.
//!
//! Each dimension is judged at each level, and every shortfall is said, not
//! the first alone: a person adds what is missing once.
//!
//! - **Memory**: the memory the machine has, at least what the image runs
//!   in;
//! - **processors**: the logical processors online, at least as many;
//! - **capabilities**: each one asked for, there;
//! - **disks**: as many disks as asked for, each at least as large as its
//!   own -- the largest asked for held to the largest there, and so on, the
//!   assignment that fits wherever any does -- and, where a level asks for
//!   one, a disk on `NVMe` at least as large as it asks: the largest of the
//!   machine's disks on `NVMe` held to it, one disk, which may be one of those
//!   listed. One shortfall says whatever of the two falls short;
//! - **network ports**: at least as many wired ports.
//!
//! A capability a level asks for whose reading is not known -- not
//! reported, unread, or a virtual machine's host's ([`crate::fact`]) -- is
//! neither met nor short: it is listed as not judged, with why
//! ([`Judgement::not_judged`]), and only where a level asks for it. Beyond
//! the dimensions, each rule of [`crate::fitness::RULES`] that applies to
//! the image judges what it reads, where that is known: its findings and
//! what it could not judge join the same judgement (decision 0099 as
//! amended 2026-12-24).
//!
//! **An update is held to what it adds** ([`for_an_update`], decision
//! 0099). The version that runs proves the machine meets its own minimum
//! -- it runs there -- so a shortfall of the new version's minimum that the
//! running version's minimum asks as well is no reason to refuse it: it is
//! a reader of atomos's that misreads the machine, or a platform changed
//! under it (Secure Boot turned off), and refusing would keep the machine
//! on the version that misreads it, and unpatched, for good. Such a
//! shortfall is said at the highest priority, and the update is written;
//! what the new version asks beyond the running one, and the machine lacks,
//! refuses it.

use std::collections::BTreeSet;

use serde::Serialize;

use crate::capability::Capability;
use crate::devices::{Bus, Devices, Function};
use crate::fact::Reading;
use crate::fitness::{Finding, Image, NotJudged, Running};
use crate::inventory::Inventory;
use crate::requirements::{
    Bound, Level, Requirements, gigabytes, gigabytes_down, mebibytes, mebibytes_down,
};

/// A dimension of what an image needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Dimension {
    /// The memory it runs in.
    Memory,
    /// The logical processors.
    Processors,
    /// What the processor and the platform can do.
    Capabilities,
    /// The disks, how many and how large, and the one on `NVMe`.
    Disks,
    /// The wired network ports.
    Ports,
}

impl Dimension {
    /// Every dimension, in the order a judgement says them.
    pub const ALL: [Self; 5] = [
        Self::Memory,
        Self::Processors,
        Self::Capabilities,
        Self::Disks,
        Self::Ports,
    ];

    /// The word that names it, in the identifier of the warning that says
    /// a machine below its recommended level: `below-recommended-memory`.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Memory => "memory",
            Self::Processors => "processors",
            Self::Capabilities => "capabilities",
            Self::Disks => "disks",
            Self::Ports => "ports",
        }
    }
}

/// As a person reads it.
impl std::fmt::Display for Dimension {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Memory => "memory",
            Self::Processors => "processors",
            Self::Capabilities => "capabilities",
            Self::Disks => "disks",
            Self::Ports => "network ports",
        })
    }
}

/// One dimension in which a machine falls short of a level.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Shortfall {
    /// Which.
    pub dimension: Dimension,
    /// Of which level: the minimum, or the recommended alone.
    pub bound: Bound,
    /// What the level asks, as a person reads it.
    pub needed: String,
    /// What the machine has, as a person reads it.
    pub found: String,
}

/// As a sentence: `memory: 2048 MiB at the minimum, and the machine has
/// 1024 MiB`.
impl std::fmt::Display for Shortfall {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{}: {} at the {}, and the machine has {}",
            self.dimension,
            self.needed,
            self.bound.word(),
            self.found
        )
    }
}

/// What a machine falls short of: every shortfall, of the minimum first,
/// then of the recommended level where the minimum is met; each finding of
/// a rule; and what a level or a rule needed and could not judge.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct Judgement {
    /// Each shortfall, by level, then by dimension.
    pub shortfalls: Vec<Shortfall>,
    /// Each finding of a rule that applies ([`crate::fitness::RULES`]).
    pub findings: Vec<Finding>,
    /// What a level asks for or a rule that applies reads, and is not known:
    /// neither met nor short, said once.
    pub not_judged: Vec<NotJudged>,
}

impl Judgement {
    /// Whether the machine falls short of the minimum: the image is refused.
    #[must_use]
    pub fn refuses(&self) -> bool {
        self.below(Bound::Minimum).next().is_some()
    }

    /// The shortfalls of `bound`.
    pub fn below(&self, bound: Bound) -> impl Iterator<Item = &Shortfall> {
        self.shortfalls
            .iter()
            .filter(move |shortfall| shortfall.bound == bound)
    }

    /// This judgement with each socket of `named` -- a socket a network is
    /// bound to, as the machine's settings or its build's record
    /// (`Configuration::sockets`) name it by its PCI slot,
    /// `pci-0000:03:00.0` -- that is an
    /// Ethernet controller the image has no driver for, as its drivers read
    /// in `image` say, a shortfall of the minimum's ports: the network
    /// bound to it cannot come up (M8.46; the study hardwarefitness §4.2).
    /// The drivers read are the image's only where the image runs; where
    /// another system runs, the sockets are said as not judged, never
    /// refused by another kernel's drivers. A socket named by its hardware
    /// address names none: a controller without a driver makes no
    /// interface to have one, and the installer says such a socket is not
    /// on the machine.
    #[must_use]
    pub fn with_named_sockets(mut self, named: &[String], image: &Image<'_>) -> Self {
        if !named.iter().any(|socket| socket.starts_with("pci-")) {
            return self;
        }
        if image.running != Running::TheImage {
            self.not_judged.push(NotJudged::of(
                "the drivers of the sockets the networks are bound to",
                Bound::Minimum.word(),
                &Reading::<()>::NotReported(
                    "the drivers read are those of the system that runs, and the image's own \
                     are read only where it runs: Setup on the image's own medium, or `atomos \
                     doctor --image` on the machine once it runs the image, judges them"
                        .into(),
                ),
            ));
            return self;
        }
        let Some(devices) = image.drivers.known() else {
            self.not_judged.push(NotJudged::of(
                "the drivers of the sockets the networks are bound to",
                Bound::Minimum.word(),
                image.drivers,
            ));
            return self;
        };
        let mut at = self.below(Bound::Minimum).count();
        for socket in named {
            let Some(slot) = socket.strip_prefix("pci-") else {
                continue;
            };
            for device in devices
                .without_a_driver(Function::Ethernet)
                .filter(|device| device.bus == Bus::Pci && device.slot == slot)
            {
                self.shortfalls.insert(
                    at,
                    Shortfall {
                        dimension: Dimension::Ports,
                        bound: Bound::Minimum,
                        needed: format!("the socket {socket} a network is bound to"),
                        found: format!(
                            "{device} there, which the running system has no driver for, so {}",
                            Function::Ethernet.costs()
                        ),
                    },
                );
                at += 1;
            }
        }
        self
    }

    /// Each shortfall, a line a sentence, for a person or the journal.
    #[must_use]
    pub fn said(&self) -> String {
        self.shortfalls
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; ")
    }
}

/// `inventory` held to `requirements`: what it falls short of, the
/// minimum's shortfalls first, and of the recommended level each dimension
/// in which it meets the minimum and not the recommended; what each rule
/// that applies to `image` -- what its configuration says, whether it
/// runs, and what the running system's drivers make of the machine's
/// devices -- finds; and what neither could judge. A shortfall of disks or
/// ports names each storage or Ethernet controller the running system has
/// no driver for: what the kernel does not drive, it does not show, and
/// the shortfall is likely behind it. A place that knows no image -- the
/// unit that reads the hardware at every start, which holds the machine to
/// the minimum of the version that runs -- passes none, and no rule is
/// judged there.
#[must_use]
pub fn judged(
    requirements: &Requirements,
    image: Option<&Image<'_>>,
    inventory: &Inventory,
) -> Judgement {
    let unknown = not_known(inventory);
    let mut judgement = judged_against(requirements, &inventory.level(), &unknown);
    // Each once, by the lowest level that asks for it.
    let mut asked = BTreeSet::new();
    for (bound, level) in requirements.levels() {
        for (capability, reading) in &inventory.capabilities {
            if unknown.contains(capability)
                && level.capabilities.contains(capability)
                && asked.insert(*capability)
            {
                judgement
                    .not_judged
                    .push(NotJudged::of(capability.word(), bound.word(), reading));
            }
        }
    }
    if let Some(image) = image {
        let (findings, not_judged) =
            crate::fitness::judged_by(crate::fitness::RULES, image, inventory);
        judgement.findings = findings;
        judgement.not_judged.extend(not_judged);
        if let Some(devices) = image.drivers.known() {
            for shortfall in &mut judgement.shortfalls {
                explained(shortfall, devices);
            }
        }
    }
    judgement
}

/// `shortfall` with the controllers the running system has no driver for
/// named beside what the machine has, where they explain it: a storage
/// controller a shortfall of disks, an Ethernet controller one of ports.
fn explained(shortfall: &mut Shortfall, devices: &Devices) {
    let function = match shortfall.dimension {
        Dimension::Disks => Function::Storage,
        Dimension::Ports => Function::Ethernet,
        Dimension::Memory | Dimension::Processors | Dimension::Capabilities => return,
    };
    for device in devices.without_a_driver(function) {
        use std::fmt::Write as _;
        let _ = write!(
            shortfall.found,
            ", and likely more behind {device}, which the running system has no driver for, \
             so {}",
            function.costs()
        );
    }
}

/// The capabilities of `inventory` whose reading is not known.
fn not_known(inventory: &Inventory) -> BTreeSet<Capability> {
    inventory
        .capabilities
        .iter()
        .filter(|(_, reading)| reading.known().is_none())
        .map(|(capability, _)| *capability)
        .collect()
}

/// A version held to a machine before it is written, that machine running
/// a version whose proven minimum is `running`: what the version adds
/// beyond it, and what the machine was read to lack of what already runs.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Update {
    /// The version's shortfalls, the machine taken to have at least what
    /// the version that runs needs: of the minimum, what refuses it.
    pub judgement: Judgement,
    /// What the machine was read to lack of the running version's own
    /// minimum: a reader's fault or a changed platform, said at the highest
    /// priority, and no reason to refuse.
    pub contradicted: Vec<Shortfall>,
}

/// The version that needs `requirements` held to a machine read as
/// `inventory` -- none where its hardware could not be read -- that runs a
/// version whose minimum, proven by the manifest beside its UKI, is
/// `running`, nothing where none is proven: refused only by what it asks
/// beyond what runs.
#[must_use]
pub fn for_an_update(
    requirements: &Requirements,
    inventory: Option<&Inventory>,
    running: &Level,
) -> Update {
    let read = inventory.map_or_else(Level::default, Inventory::level);
    let unknown = inventory.map_or_else(Default::default, not_known);
    Update {
        judgement: judged_against(requirements, &read.at_least(running), &unknown),
        contradicted: short_of(running, &read, Bound::Minimum, &unknown),
    }
}

/// What a machine that has `has` falls short of in `requirements`, the
/// capabilities `unknown` judged neither way.
fn judged_against(
    requirements: &Requirements,
    has: &Level,
    unknown: &BTreeSet<Capability>,
) -> Judgement {
    let minimum = short_of(&requirements.minimum, has, Bound::Minimum, unknown);
    let recommended = short_of(&requirements.recommended, has, Bound::Recommended, unknown)
        .into_iter()
        .filter(|shortfall| {
            !minimum
                .iter()
                .any(|refused| refused.dimension == shortfall.dimension)
        });
    let shortfalls = minimum.iter().cloned().chain(recommended).collect();
    Judgement {
        shortfalls,
        ..Judgement::default()
    }
}

/// Where a machine that has `has` falls short of `level`, by dimension,
/// the capabilities `unknown` judged neither way.
fn short_of(
    level: &Level,
    has: &Level,
    bound: Bound,
    unknown: &BTreeSet<Capability>,
) -> Vec<Shortfall> {
    let short = |dimension, needed: String, found: String| Shortfall {
        dimension,
        bound,
        needed,
        found,
    };
    let mut shortfalls = Vec::new();
    if has.memory < level.memory {
        shortfalls.push(short(
            Dimension::Memory,
            mebibytes(level.memory),
            mebibytes_down(has.memory),
        ));
    }
    if has.cores < level.cores {
        shortfalls.push(short(
            Dimension::Processors,
            processors(level.cores),
            processors(has.cores),
        ));
    }
    let missing: Vec<Capability> = level
        .capabilities
        .difference(&has.capabilities)
        .filter(|capability| !unknown.contains(capability))
        .copied()
        .collect();
    if !missing.is_empty() {
        shortfalls.push(short(
            Dimension::Capabilities,
            missing
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", "),
            "none of them".to_owned(),
        ));
    }
    // Both the largest first: the largest asked for held to the largest
    // there, and so on.
    let fits = has.disks.len() >= level.disks.len()
        && level
            .disks
            .iter()
            .zip(&has.disks)
            .all(|(needed, there)| there >= needed);
    let (mut needed, mut found) = (Vec::new(), Vec::new());
    if !fits {
        needed.push(disks(&level.disks, gigabytes));
        found.push(disks(&has.disks, gigabytes_down));
    }
    if has.nvme < level.nvme {
        needed.push(format!(
            "an NVMe disk of at least {}",
            gigabytes(level.nvme)
        ));
        found.push(if has.nvme == 0 {
            "none on NVMe".to_owned()
        } else {
            format!("an NVMe disk of {}", gigabytes_down(has.nvme))
        });
    }
    if !needed.is_empty() {
        shortfalls.push(short(
            Dimension::Disks,
            needed.join(" and "),
            found.join(" and "),
        ));
    }
    if has.ports < level.ports {
        shortfalls.push(short(
            Dimension::Ports,
            level.ports.to_string(),
            has.ports.to_string(),
        ));
    }
    shortfalls
}

/// A count of processors, as a person reads it.
fn processors(count: u32) -> String {
    match count {
        1 => "1 processor".to_owned(),
        count => format!("{count} processors"),
    }
}

/// Disks by their sizes, as a person reads them, each said by `said`: what
/// is asked rounded up, what is there rounded down.
fn disks(sizes: &[u64], said: fn(u64) -> String) -> String {
    match sizes {
        [] => "no disk".to_owned(),
        sizes => format!(
            "{} disk{} of {}",
            sizes.len(),
            if sizes.len() == 1 { "" } else { "s" },
            sizes
                .iter()
                .map(|bytes| said(*bytes))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Dimension, Judgement, Shortfall, Update, for_an_update, judged};
    use crate::capability::Capability;
    use crate::fact::{Known, Reading};
    use crate::fitness::{Configuration, Image, NotJudged, Running, Uses};
    use crate::inventory::tests::known;
    use crate::inventory::{Disk, Inventory};
    use crate::requirements::{Bound, Level, Requirements};
    use crate::sysfs::SecureBoot;

    const GIB: u64 = 1 << 30;

    /// An image that takes the processors' microcode.
    const TAKEN: Image<'static> = Image {
        configuration: &Configuration {
            microcode: true,
            uses: Uses::NONE,
            sockets: Vec::new(),
        },
        running: Running::Another,
        drivers: &Reading::Host,
    };
    const GB: u64 = 1_000_000_000;

    fn requirements() -> Requirements {
        Requirements::new(
            &Level {
                boot: GIB / 4,
                memory: 2 * GIB,
                cores: 1,
                capabilities: [Capability::MicroarchitectureLevel, Capability::Tpm2].into(),
                disks: vec![30 * GB, 20 * GB],
                nvme: 0,
                ports: 2,
            },
            &Level {
                memory: 4 * GIB,
                cores: 4,
                capabilities: [Capability::Aes].into(),
                ..Level::default()
            },
        )
    }

    fn machine() -> Inventory {
        Inventory {
            memory: 8 * GIB,
            cores: 8,
            capabilities: known(&[
                Capability::MicroarchitectureLevel,
                Capability::Aes,
                Capability::Tpm2,
            ]),
            secure_boot: SecureBoot::Absent,
            disks: vec![
                Disk {
                    name: "sda".to_owned(),
                    bytes: 20 * GB,
                    identity: "sda".to_owned(),
                    nvme: false,
                },
                Disk {
                    name: "sdb".to_owned(),
                    bytes: 30 * GB,
                    identity: "sdb".to_owned(),
                    nvme: false,
                },
            ],
            ports: vec!["eno1".to_owned(), "eno2".to_owned()],
            flaws: Reading::Known(Known::read(Vec::new())),
        }
    }

    /// The drivers of a machine with a RAID controller and an Ethernet
    /// controller no module matches, the storage controller of its disks
    /// bound.
    fn without_drivers() -> Reading<crate::devices::Devices> {
        use crate::devices::tests::driverless;
        use crate::devices::{Bus, Devices, Function};
        let raid = driverless(
            Function::Storage,
            Bus::Pci,
            "0000:03:00.0",
            [0x1000, 0x0097],
        );
        let ethernet = driverless(
            Function::Ethernet,
            Bus::Pci,
            "0000:04:00.0",
            [0x8086, 0x15f3],
        );
        Reading::Known(Known::read(Devices {
            working: [Function::Storage].into(),
            driverless: vec![raid, ethernet],
        }))
    }

    /// Requirement: M8.46 (the study hardwarefitness §4.2 and §5.3) -- a
    /// shortfall of disks names each storage controller the running system
    /// has no driver for, one of ports each such Ethernet controller, as
    /// its likely reason; nothing is said beside it without an image or
    /// with its drivers not known. Technique: decision table over the
    /// dimension short and the controller's function. Oracle: §4.2's table,
    /// the storage and Ethernet rows.
    #[test]
    fn a_controller_without_a_driver_explains_the_disks_and_ports_it_hides() {
        let drivers = without_drivers();
        let image = Image {
            drivers: &drivers,
            running: Running::TheImage,
            ..TAKEN
        };
        let mut short = machine();
        short.disks.truncate(1);
        short.ports.truncate(1);
        let judgement = judged(&requirements(), Some(&image), &short);
        let said: Vec<String> = judgement
            .shortfalls
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            said,
            [
                "disks: 2 disks of 30.0 GB, 20.0 GB at the minimum, and the machine has 1 disk of \
                 20.0 GB, and likely more behind the storage controller 1000:0097 at PCI \
                 0000:03:00.0, which the running system has no driver for, so the disks behind it \
                 are not seen",
                "network ports: 2 at the minimum, and the machine has 1, and likely more behind \
                 the Ethernet controller 8086:15f3 at PCI 0000:04:00.0, which the running system \
                 has no driver for, so its network sockets do not come up",
            ]
        );
        // Without an image, or with the drivers not known, nothing is said
        // beside the shortfall.
        assert!(
            !judged(&requirements(), None, &short)
                .said()
                .contains("likely")
        );
        let unknown = Reading::NotReported("no tables".into());
        let blind = Image {
            drivers: &unknown,
            ..image
        };
        assert!(
            !judged(&requirements(), Some(&blind), &short)
                .said()
                .contains("likely")
        );
    }

    /// Requirement: M8.46 (the study hardwarefitness §4.2) -- a socket the
    /// settings name by its PCI slot, an Ethernet controller the image has
    /// no driver for, is a shortfall of the minimum's ports where the image
    /// runs, and not judged where another system runs or the drivers are
    /// not known; a socket named by its address, or a controller with a
    /// driver, is none. Technique: decision table over the socket's form,
    /// where the image runs and the reading's state. Oracle: §4.2's table,
    /// the Ethernet row.
    #[test]
    fn a_named_socket_without_a_driver_is_short_where_the_image_runs() {
        let drivers = without_drivers();
        let image = Image {
            drivers: &drivers,
            running: Running::TheImage,
            ..TAKEN
        };
        let unknown = Reading::NotReported("no tables".into());
        let blind = Image {
            drivers: &unknown,
            ..image
        };
        // A socket the settings name by its slot, without a driver: short
        // of the minimum, after the minimum's other shortfalls.
        let named = [
            "pci-0000:04:00.0".to_owned(),
            "pci-0000:03:00.0".to_owned(),
            "52:54:00:12:34:56".to_owned(),
        ];
        let judgement =
            judged(&requirements(), Some(&image), &machine()).with_named_sockets(&named, &image);
        assert!(judgement.refuses());
        assert_eq!(
            judgement.said(),
            "network ports: the socket pci-0000:04:00.0 a network is bound to at the minimum, and the \
             machine has the Ethernet controller 8086:15f3 at PCI 0000:04:00.0 there, which the \
             running system has no driver for, so its network sockets do not come up"
        );
        let mut both = machine();
        both.memory = GIB;
        let judgement =
            judged(&requirements(), Some(&image), &both).with_named_sockets(&named, &image);
        assert_eq!(
            judgement
                .shortfalls
                .iter()
                .map(|shortfall| (shortfall.dimension, shortfall.bound))
                .collect::<Vec<_>>(),
            [
                (Dimension::Memory, Bound::Minimum),
                (Dimension::Ports, Bound::Minimum)
            ]
        );
        // Not known, or read where another system runs: not judged, and
        // nothing refused; no socket named by its slot: nothing said.
        let another = Image {
            running: Running::Another,
            ..image
        };
        for (judging, why) in [
            (&blind, "no tables"),
            (&another, "Setup on the image's own medium"),
        ] {
            let judgement = judged(&requirements(), Some(judging), &machine())
                .with_named_sockets(&named, judging);
            assert!(judgement.shortfalls.is_empty(), "{judgement:?}");
            assert_eq!(
                judgement
                    .not_judged
                    .iter()
                    .map(|not| (not.subject.as_str(), not.needed_by.as_str()))
                    .collect::<Vec<_>>(),
                [(
                    "the drivers of the sockets the networks are bound to",
                    "minimum"
                )]
            );
            assert!(judgement.not_judged[0].why.contains(why), "{judgement:?}");
        }
        assert_eq!(
            judged(&requirements(), Some(&another), &machine())
                .with_named_sockets(&named[2..], &another),
            Judgement::default()
        );
        // Where the image runs: a socket named by its address, or by the
        // slot of a controller that has its driver, is silent.
        for silent in [
            ["52:54:00:12:34:56".to_owned()],
            ["pci-0000:05:00.0".to_owned()],
        ] {
            assert_eq!(
                judged(&requirements(), Some(&image), &machine())
                    .with_named_sockets(&silent, &image),
                Judgement::default(),
                "{silent:?}"
            );
        }
    }

    #[test]
    fn a_machine_that_meets_every_level_falls_short_of_nothing() {
        assert_eq!(
            judged(&requirements(), Some(&TAKEN), &machine()),
            Judgement::default()
        );
        assert!(!Judgement::default().refuses());
    }

    #[test]
    fn a_machine_below_the_minimum_is_refused_with_every_shortfall_said() {
        let short = Inventory {
            memory: GIB + 1,
            cores: 1,
            capabilities: known(&[Capability::MicroarchitectureLevel]),
            secure_boot: SecureBoot::Absent,
            disks: vec![Disk {
                name: "sda".to_owned(),
                bytes: 40 * GB,
                identity: "sda".to_owned(),
                nvme: false,
            }],
            ports: vec!["eno1".to_owned()],
            flaws: Reading::Known(Known::read(Vec::new())),
        };
        let judgement = judged(&requirements(), Some(&TAKEN), &short);
        assert!(judgement.refuses());
        assert_eq!(
            judgement.said(),
            "memory: 2048 MiB at the minimum, and the machine has 1024 MiB; capabilities: TPM \
             2.0 at the minimum, and the machine has none of them; disks: 2 disks of 30.0 GB, \
             20.0 GB at the minimum, and the machine has 1 disk of 40.0 GB; network ports: 2 at \
             the minimum, and the machine has 1; processors: 4 processors at the recommended, \
             and the machine has 1 processor"
        );
        // A dimension short of the minimum is not said again for the
        // recommended level.
        assert_eq!(judgement.below(Bound::Recommended).count(), 1);
        assert_eq!(
            judgement
                .below(Bound::Minimum)
                .map(|shortfall| shortfall.dimension)
                .collect::<Vec<_>>(),
            [
                Dimension::Memory,
                Dimension::Capabilities,
                Dimension::Disks,
                Dimension::Ports
            ]
        );
    }

    #[test]
    fn a_machine_below_the_recommended_alone_is_warned_not_refused() {
        let modest = Inventory {
            memory: 3 * GIB,
            cores: 2,
            capabilities: known(&[Capability::MicroarchitectureLevel, Capability::Tpm2]),
            ..machine()
        };
        let judgement = judged(&requirements(), Some(&TAKEN), &modest);
        assert!(!judgement.refuses());
        assert_eq!(
            judgement
                .below(Bound::Recommended)
                .map(|shortfall| shortfall.dimension)
                .collect::<Vec<_>>(),
            [
                Dimension::Memory,
                Dimension::Processors,
                Dimension::Capabilities
            ]
        );
        let json = serde_json::to_string(&judgement).expect("json");
        assert!(
            json.contains("{\"dimension\":\"memory\",\"bound\":\"recommended\""),
            "{json}"
        );
    }

    #[test]
    fn the_largest_disk_asked_for_is_held_to_the_largest_there() {
        let mut swapped = machine();
        swapped.disks.reverse();
        assert!(!judged(&requirements(), Some(&TAKEN), &swapped).refuses());
        let mut none = machine();
        none.disks.clear();
        assert_eq!(
            judged(&requirements(), Some(&TAKEN), &none).shortfalls[0].found,
            "no disk"
        );
    }

    /// The requirements of a machine hosting the atomos Management Plane,
    /// as far as its disks go: an `NVMe` disk of 256 GB at the minimum,
    /// `recommended` recommended.
    fn plane(recommended: u64) -> Requirements {
        Requirements::new(
            &Level {
                nvme: 256 * GB,
                ..Level::default()
            },
            &Level {
                nvme: recommended,
                ..Level::default()
            },
        )
    }

    /// A machine of `disks`, each by its bytes and whether it is on `NVMe`.
    fn with_disks(disks: &[(u64, bool)]) -> Inventory {
        Inventory {
            disks: disks
                .iter()
                .enumerate()
                .map(|(at, (bytes, nvme))| Disk {
                    name: format!("disk{at}"),
                    bytes: *bytes,
                    identity: format!("disk{at}"),
                    nvme: *nvme,
                })
                .collect(),
            ..machine()
        }
    }

    // Q-513, amended by Q-622: a machine hosting the plane has
    // an NVMe disk of at least 256 GB, and below it the image is refused.
    // Technique: boundary (255 GB, the byte below 256 GB, 256 GB, 512 GB).
    // Oracle: specification.
    /// Verifies: REQ-PLANE-15. Technique: boundary-value. Oracle: specification.
    #[test]
    fn an_nvme_disk_below_the_size_asked_is_refused_and_one_of_it_taken() {
        for (bytes, found) in [
            (255 * GB, "an NVMe disk of 255.0 GB"),
            (256 * GB - 1, "an NVMe disk of 255.9 GB"),
        ] {
            let judgement = judged(&plane(0), None, &with_disks(&[(bytes, true)]));
            assert!(judgement.refuses(), "{bytes}");
            assert_eq!(
                judgement.shortfalls,
                [Shortfall {
                    dimension: Dimension::Disks,
                    bound: Bound::Minimum,
                    needed: "an NVMe disk of at least 256.0 GB".to_owned(),
                    found: found.to_owned(),
                }]
            );
        }
        for bytes in [256 * GB, 512 * GB] {
            assert_eq!(
                judged(&plane(0), None, &with_disks(&[(bytes, true)])),
                Judgement::default(),
                "{bytes}"
            );
        }
    }

    // Q-513, amended by Q-622: the need is one disk on NVMe of
    // the size, never a larger disk on another bus nor a smaller one on
    // NVMe beside it. Technique: partition (no disk on NVMe, a larger disk
    // on SATA beside a smaller one on NVMe, the larger of two on NVMe
    // enough). Oracle: specification.
    /// Verifies: REQ-PLANE-15. Technique: partition. Oracle: specification.
    #[test]
    fn the_nvme_disk_asked_for_is_one_disk_on_nvme() {
        let said = |disks: &[(u64, bool)]| judged(&plane(0), None, &with_disks(disks)).said();
        assert_eq!(
            said(&[(512 * GB, false)]),
            "disks: an NVMe disk of at least 256.0 GB at the minimum, and the machine has none \
             on NVMe"
        );
        assert_eq!(
            said(&[(512 * GB, false), (128 * GB, true)]),
            "disks: an NVMe disk of at least 256.0 GB at the minimum, and the machine has an \
             NVMe disk of 128.0 GB"
        );
        assert_eq!(said(&[(128 * GB, true), (256 * GB, true)]), "");
        // The disks listed and the NVMe disk both short: one shortfall,
        // saying both.
        let mut both = requirements();
        both.minimum.nvme = 256 * GB;
        let judgement = judged(&both, None, &with_disks(&[(40 * GB, false)]));
        assert_eq!(
            judgement
                .below(Bound::Minimum)
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            [
                "disks: 2 disks of 30.0 GB, 20.0 GB and an NVMe disk of at least 256.0 GB at \
                 the minimum, and the machine has 1 disk of 40.0 GB and none on NVMe"
            ]
        );
        // An NVMe disk the recommended level alone asks for is a warning.
        let judgement = judged(&plane(512 * GB), None, &with_disks(&[(256 * GB, true)]));
        assert!(!judgement.refuses());
        assert_eq!(
            judgement.said(),
            "disks: an NVMe disk of at least 512.0 GB at the recommended, and the machine has an \
             NVMe disk of 256.0 GB"
        );
    }

    #[test]
    fn each_dimension_has_its_word_and_its_name() {
        let words: Vec<&str> = Dimension::ALL
            .iter()
            .map(|dimension| dimension.word())
            .collect();
        assert_eq!(
            words,
            ["memory", "processors", "capabilities", "disks", "ports"]
        );
        let said: Vec<String> = Dimension::ALL.iter().map(ToString::to_string).collect();
        assert_eq!(
            said,
            [
                "memory",
                "processors",
                "capabilities",
                "disks",
                "network ports"
            ]
        );
    }

    #[test]
    fn an_update_is_refused_only_for_what_it_adds_beyond_what_runs() {
        // The machine is read without its TPM -- a reader's fault, or a
        // platform changed -- and the version that runs needs one: the
        // update, which needs one too, is written, and the TPM said.
        let misread = Inventory {
            capabilities: known(&[Capability::MicroarchitectureLevel, Capability::Aes]),
            ..machine()
        };
        let running = requirements().minimum;
        let update = for_an_update(&requirements(), Some(&misread), &running);
        assert!(!update.judgement.refuses(), "{update:?}");
        assert_eq!(update.contradicted.len(), 1);
        assert_eq!(
            update.contradicted[0].to_string(),
            "capabilities: TPM 2.0 at the minimum, and the machine has none of them"
        );
        // The new version asks for more memory than what runs and the
        // machine has: refused, for that alone.
        let mut more = requirements();
        more.minimum.memory = 16 * GIB;
        more.recommended.memory = 16 * GIB;
        let update = for_an_update(&more, Some(&misread), &running);
        assert!(update.judgement.refuses());
        assert_eq!(
            update.judgement.said(),
            "memory: 16384 MiB at the minimum, and the machine has 8192 MiB"
        );
        // Hardware that could not be read is held to what runs: nothing
        // it asks beyond refuses, every dimension of what runs said.
        let unread = for_an_update(&requirements(), None, &running);
        assert!(!unread.judgement.refuses(), "{unread:?}");
        assert_eq!(
            unread
                .contradicted
                .iter()
                .map(|shortfall| shortfall.dimension)
                .collect::<Vec<_>>(),
            Dimension::ALL
        );
        assert!(for_an_update(&more, None, &running).judgement.refuses());
        // With no version proven, nothing is taken for granted.
        let strict = for_an_update(&requirements(), Some(&misread), &Level::default());
        assert!(strict.judgement.refuses());
        assert_eq!(strict.contradicted, []);
        // A machine that meets both is told nothing.
        assert_eq!(
            for_an_update(&requirements(), Some(&machine()), &running),
            Update::default()
        );
    }

    /// Requirement: D-20261224-0220 item 2 -- a capability not known is
    /// neither met nor short, and is said once, by the lowest level that
    /// asks for it, only where a level does. Technique: equivalence
    /// partitioning over the three states that are not known, a capability
    /// asked at both levels, at one, and at none. Oracle: decision 0099 as
    /// amended 2026-12-24 (`not_judged`).
    #[test]
    fn a_capability_not_known_is_neither_met_nor_short_and_said_once() {
        let mut unread = machine();
        unread.capabilities.insert(
            Capability::Tpm2,
            Reading::NotReported("no driver says".into()),
        );
        unread.capabilities.insert(Capability::Aes, Reading::Host);
        unread
            .capabilities
            .insert(Capability::Iommu, Reading::Unread("sys/kernel".into()));
        let mut both = requirements();
        both.recommended.capabilities.insert(Capability::Tpm2);
        let judgement = judged(&both, Some(&TAKEN), &unread);
        assert!(!judgement.refuses(), "{judgement:?}");
        assert_eq!(judgement.shortfalls, []);
        assert_eq!(
            judgement.not_judged,
            [
                NotJudged::of(
                    "tpm-2.0",
                    "minimum",
                    &unread.capabilities[&Capability::Tpm2]
                ),
                NotJudged::of("aes", "recommended", &Reading::<bool>::Host),
            ]
        );
        assert_eq!(judgement.findings, []);
        // An update is held to it the same way: neither refused nor
        // contradicted by what is not known.
        let update = for_an_update(&both, Some(&unread), &both.minimum);
        assert_eq!(update, Update::default());
        let json = serde_json::to_string(&judgement).expect("JSON");
        assert!(
            json.contains(r#""not_judged":[{"subject":"tpm-2.0","needed_by":"minimum","state":"not-reported","why":"not reported: no driver says"}"#),
            "{json}"
        );
    }

    /// Requirement: D-20261224-0220 item 4 -- the rules' findings join the
    /// one comparison. Technique: equivalence partitioning, the processor's
    /// flaws known and unmitigated, and a virtual machine's. Oracle: the
    /// rule table ([`crate::fitness::RULES`]).
    #[test]
    fn the_rules_findings_and_what_they_could_not_judge_join_the_judgement() {
        let vulnerable = Inventory {
            flaws: Reading::Known(Known::read(vec![crate::fitness::tests::flaw(
                "spec_store_bypass",
                "Vulnerable",
            )])),
            ..machine()
        };
        let judgement = judged(&requirements(), Some(&TAKEN), &vulnerable);
        assert!(!judgement.refuses());
        assert_eq!(
            judgement
                .findings
                .iter()
                .map(|finding| finding.rule().id)
                .collect::<Vec<_>>(),
            ["processor-vulnerable"]
        );
        // Where no configuration is known, no rule is judged.
        assert_eq!(
            judged(&requirements(), None, &vulnerable),
            Judgement::default()
        );
        let guest = Inventory {
            flaws: Reading::Host,
            ..machine()
        };
        let judgement = judged(&requirements(), Some(&TAKEN), &guest);
        assert_eq!(judgement.findings, []);
        assert_eq!(
            judgement.not_judged,
            [NotJudged::of(
                "the processor's flaws",
                "processor-vulnerable",
                &guest.flaws
            )]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn more_of_anything_never_makes_a_machine_fall_short(
            memory in 0_u64..16 << 30,
            cores in 1_u32..16,
            extra in 0_u64..1 << 30,
        ) {
            let base = Inventory { memory, cores, ..machine() };
            let more = Inventory { memory: memory + extra, cores: cores + 1, ..machine() };
            let before = judged(&requirements(), Some(&TAKEN), &base).shortfalls.len();
            let after = judged(&requirements(), Some(&TAKEN), &more).shortfalls.len();
            prop_assert!(after <= before);
            prop_assert_eq!(judged(&requirements(), Some(&TAKEN), &base).refuses(), memory < 2 * GIB);
        }
    }
}
