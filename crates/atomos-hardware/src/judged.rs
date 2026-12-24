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
//!   assignment that fits wherever any does;
//! - **network ports**: at least as many wired ports.
//!
//! **An update is held to its own minimum** ([`judged_level`], decision
//! 0099, amended 2026-12-23): the machine as it was read, nothing where it
//! was not. What the version that runs needs is not known on the machine
//! -- it depends on the size of the UKI it is in, so no image carries its
//! own -- and is not taken into account.

use serde::Serialize;

use crate::capability::Capability;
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
    /// The disks, how many and how large.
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
/// then of the recommended level where the minimum is met.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct Judgement {
    /// Each shortfall, by level, then by dimension.
    pub shortfalls: Vec<Shortfall>,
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
/// in which it meets the minimum and not the recommended.
#[must_use]
pub fn judged(requirements: &Requirements, inventory: &Inventory) -> Judgement {
    judged_against(requirements, &inventory.level())
}

/// A machine that has `has` -- as it was read, or nothing where it was
/// not -- held to `requirements`: what the updater holds a version to before
/// it writes it (decision 0099, amended 2026-12-23), as [`judged`] holds a
/// machine.
#[must_use]
pub fn judged_level(requirements: &Requirements, has: &Level) -> Judgement {
    judged_against(requirements, has)
}

/// What a machine that has `has` falls short of in `requirements`.
fn judged_against(requirements: &Requirements, has: &Level) -> Judgement {
    let minimum = short_of(&requirements.minimum, has, Bound::Minimum);
    let recommended = short_of(&requirements.recommended, has, Bound::Recommended)
        .into_iter()
        .filter(|shortfall| {
            !minimum
                .iter()
                .any(|refused| refused.dimension == shortfall.dimension)
        });
    let shortfalls = minimum.iter().cloned().chain(recommended).collect();
    Judgement { shortfalls }
}

/// Where a machine that has `has` falls short of `level`, by dimension.
fn short_of(level: &Level, has: &Level, bound: Bound) -> Vec<Shortfall> {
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
    if !fits {
        shortfalls.push(short(
            Dimension::Disks,
            disks(&level.disks, gigabytes),
            disks(&has.disks, gigabytes_down),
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

    use super::{Dimension, Judgement, judged, judged_level};
    use crate::capability::Capability;
    use crate::inventory::{Disk, Inventory};
    use crate::requirements::{Bound, Level, Requirements};
    use crate::sysfs::SecureBoot;

    const GIB: u64 = 1 << 30;
    const GB: u64 = 1_000_000_000;

    fn requirements() -> Requirements {
        Requirements::new(
            &Level {
                boot: GIB / 4,
                memory: 2 * GIB,
                cores: 1,
                capabilities: [Capability::MicroarchitectureLevel, Capability::Tpm2].into(),
                disks: vec![30 * GB, 20 * GB],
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
            capabilities: [
                Capability::MicroarchitectureLevel,
                Capability::Aes,
                Capability::Tpm2,
            ]
            .into(),
            secure_boot: SecureBoot::Absent,
            disks: vec![
                Disk {
                    name: "sda".to_owned(),
                    bytes: 20 * GB,
                },
                Disk {
                    name: "sdb".to_owned(),
                    bytes: 30 * GB,
                },
            ],
            ports: vec!["eno1".to_owned(), "eno2".to_owned()],
        }
    }

    #[test]
    fn a_machine_that_meets_every_level_falls_short_of_nothing() {
        assert_eq!(judged(&requirements(), &machine()), Judgement::default());
        assert!(!Judgement::default().refuses());
    }

    #[test]
    fn a_machine_below_the_minimum_is_refused_with_every_shortfall_said() {
        let short = Inventory {
            memory: GIB + 1,
            cores: 1,
            capabilities: [Capability::MicroarchitectureLevel].into(),
            secure_boot: SecureBoot::Absent,
            disks: vec![Disk {
                name: "sda".to_owned(),
                bytes: 40 * GB,
            }],
            ports: vec!["eno1".to_owned()],
        };
        let judgement = judged(&requirements(), &short);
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
            capabilities: [Capability::MicroarchitectureLevel, Capability::Tpm2].into(),
            ..machine()
        };
        let judgement = judged(&requirements(), &modest);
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
        assert!(!judged(&requirements(), &swapped).refuses());
        let mut none = machine();
        none.disks.clear();
        assert_eq!(
            judged(&requirements(), &none).shortfalls[0].found,
            "no disk"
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
    fn an_update_is_held_to_its_own_minimum_on_the_machine_as_read() {
        // Decision 0099, amended 2026-12-23: what the version that runs
        // needs is not known on the machine, so an update is held to its own
        // minimum alone. The machine read without its TPM refuses one that
        // needs one.
        let misread = Inventory {
            capabilities: [Capability::MicroarchitectureLevel, Capability::Aes].into(),
            ..machine()
        };
        let refused = judged_level(&requirements(), &misread.level());
        assert!(refused.refuses(), "{refused:?}");
        assert_eq!(
            refused.said(),
            "capabilities: TPM 2.0 at the minimum, and the machine has none of them"
        );
        // Hardware that could not be read is held to nothing it has:
        // every dimension of the minimum refuses.
        let unread = judged_level(&requirements(), &Level::default());
        assert_eq!(
            unread
                .shortfalls
                .iter()
                .map(|shortfall| shortfall.dimension)
                .collect::<Vec<_>>(),
            Dimension::ALL
        );
        // A machine that meets it is told nothing, as [`judged`] tells it.
        assert_eq!(
            judged_level(&requirements(), &machine().level()),
            judged(&requirements(), &machine())
        );
        assert!(!judged_level(&requirements(), &machine().level()).refuses());
    }

    proptest! {
        #[test]
        fn more_of_anything_never_makes_a_machine_fall_short(
            memory in 0_u64..16 << 30,
            cores in 1_u32..16,
            extra in 0_u64..1 << 30,
        ) {
            let base = Inventory { memory, cores, ..machine() };
            let more = Inventory { memory: memory + extra, cores: cores + 1, ..machine() };
            let before = judged(&requirements(), &base).shortfalls.len();
            let after = judged(&requirements(), &more).shortfalls.len();
            prop_assert!(after <= before);
            prop_assert_eq!(judged(&requirements(), &base).refuses(), memory < 2 * GIB);
        }
    }
}
