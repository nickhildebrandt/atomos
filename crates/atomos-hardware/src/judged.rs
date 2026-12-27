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
//! **An update is held to its own minimum** ([`judged_level`], decision
//! 0099, amended 2026-12-23): the machine as it was read, nothing where it
//! was not. What the version that runs needs is not known on the machine
//! -- it depends on the size of the UKI it is in, so no image carries its
//! own -- and is not taken into account.

use serde::Serialize;

use crate::capability::Capability;
use crate::graphics::{Card, drawn_on, none_drawn_on, unsupported};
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

    /// The dimension `word` names ([`Self::word`]): none for any other
    /// word.
    #[must_use]
    pub fn named(word: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|dimension| dimension.word() == word)
    }

    /// The identifier of the warning a machine below the recommended level
    /// in it raises, which a configuration acknowledges it by:
    /// `below-recommended-memory`.
    #[must_use]
    pub fn finding(self) -> String {
        format!("below-recommended-{}", self.word())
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
    /// The plain sentence a person is told in its place, where the
    /// machine's own parts say it better: a machine whose only graphics
    /// cards are NVIDIA's (decision 0407).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub told: Option<String>,
}

/// As a sentence: `memory: 2048 MiB at the minimum, and the machine has
/// 1024 MiB`, or the one it is told in its place.
impl std::fmt::Display for Shortfall {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(told) = &self.told {
            return formatter.write_str(told);
        }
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

/// Why a machine is refused an image (decisions 0099 and 0154).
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
        .0.iter().map(ToString::to_string).collect::<Vec<_>>().join("; "),
        .0.iter()
            .map(|shortfall| format!(
                "{{ warning: {}, because: <the reason> }}",
                shortfall.dimension.finding()
            ))
            .collect::<Vec<_>>()
            .join(", ")
    )]
    Unacknowledged(Vec<Shortfall>),
    /// It falls short of the minimum only where a plain sentence says it
    /// better: its only graphics cards are NVIDIA's (decision 0407). The
    /// sentence, alone.
    #[error("{0}")]
    Told(String),
}

/// A machine judged against an image, `judgement`, held as every place that
/// knows a machine's hardware holds it before anything is written -- the
/// installer, on whatever machine it runs: refused below the minimum; below
/// the recommended level, refused in each dimension the image's
/// configuration does not acknowledge, `acknowledged` (decision 0154). Each
/// shortfall it acknowledges, to be said.
///
/// # Errors
///
/// [`Unmet::Minimum`] with every shortfall of the minimum --
/// [`Unmet::Told`] where each of them is told in a plain sentence -- and
/// [`Unmet::Unacknowledged`] with every one of the recommended level not
/// acknowledged.
pub fn held(
    judgement: &Judgement,
    acknowledged: &std::collections::BTreeSet<Dimension>,
) -> Result<Vec<Shortfall>, Unmet> {
    if judgement.refuses() {
        let said = judgement
            .below(Bound::Minimum)
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; ");
        return Err(
            if judgement
                .below(Bound::Minimum)
                .all(|shortfall| shortfall.told.is_some())
            {
                Unmet::Told(said)
            } else {
                Unmet::Minimum(said)
            },
        );
    }
    let (said, unacknowledged): (Vec<Shortfall>, Vec<Shortfall>) = judgement
        .below(Bound::Recommended)
        .cloned()
        .partition(|shortfall| acknowledged.contains(&shortfall.dimension));
    if unacknowledged.is_empty() {
        Ok(said)
    } else {
        Err(Unmet::Unacknowledged(unacknowledged))
    }
}

/// `inventory` held to `requirements`: what it falls short of, the
/// minimum's shortfalls first, and of the recommended level each dimension
/// in which it meets the minimum and not the recommended.
#[must_use]
pub fn judged(requirements: &Requirements, inventory: &Inventory) -> Judgement {
    judged_against(requirements, &inventory.level(), Some(&inventory.graphics))
}

/// A machine that has `has` -- as it was read, or nothing where it was
/// not -- held to `requirements`: what the updater holds a version to before
/// it writes it (decision 0099, amended 2026-12-23), as [`judged`] holds a
/// machine.
#[must_use]
pub fn judged_level(requirements: &Requirements, has: &Level) -> Judgement {
    judged_against(requirements, has, None)
}

/// What a machine that has `has` falls short of in `requirements`; its
/// graphics cards said where it lacks [`Capability::Graphics`] and they were
/// read, `cards`.
fn judged_against(requirements: &Requirements, has: &Level, cards: Option<&[Card]>) -> Judgement {
    let minimum = short_of(&requirements.minimum, has, Bound::Minimum, cards);
    let recommended = short_of(&requirements.recommended, has, Bound::Recommended, cards)
        .into_iter()
        .filter(|shortfall| {
            !minimum
                .iter()
                .any(|refused| refused.dimension == shortfall.dimension)
        });
    let shortfalls = minimum.iter().cloned().chain(recommended).collect();
    Judgement { shortfalls }
}

/// Where a machine that has `has` -- its graphics cards `cards`, where they
/// were read -- falls short of `level`, by dimension.
fn short_of(level: &Level, has: &Level, bound: Bound, cards: Option<&[Card]>) -> Vec<Shortfall> {
    let short = |dimension, needed: String, found: String| Shortfall {
        dimension,
        bound,
        needed,
        found,
        told: None,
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
    let mut missing: Vec<Capability> = level
        .capabilities
        .difference(&has.capabilities)
        .copied()
        .collect();
    // A machine whose cards were read, every one of them NVIDIA's, is told
    // so in a plain sentence of its own, naming them (decision 0407); the
    // other capabilities it lacks are said beside it.
    let undrawn = cards.filter(|cards| !drawn_on(cards) && missing.contains(&Capability::Graphics));
    if let Some(cards) = undrawn {
        missing.retain(|capability| *capability != Capability::Graphics);
        shortfalls.push(Shortfall {
            told: Some(unsupported(cards)),
            ..short(
                Dimension::Capabilities,
                Capability::Graphics.to_string(),
                none_drawn_on(cards),
            )
        });
    }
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

    use super::{Dimension, Judgement, Shortfall, judged, judged_level};
    use crate::capability::Capability;
    use crate::disk::Class;
    use crate::disk::tests::plain;
    use crate::inventory::Inventory;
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
            capabilities: [
                Capability::MicroarchitectureLevel,
                Capability::Aes,
                Capability::Tpm2,
            ]
            .into(),
            secure_boot: SecureBoot::Absent,
            disks: vec![
                plain("sda", 20 * GB, Class::Ssd),
                plain("sdb", 30 * GB, Class::Ssd),
            ],
            ports: vec!["eno1".to_owned(), "eno2".to_owned()],
            graphics: Vec::new(),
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
            disks: vec![plain("sda", 40 * GB, Class::Ssd)],
            ports: vec!["eno1".to_owned()],
            graphics: Vec::new(),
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

    /// Verifies: REQ-PLANE-30. Technique: partition. Oracle: specification.
    #[test]
    fn a_machine_whose_only_graphics_card_is_nvidia_s_is_refused_a_drawn_session_naming_it() {
        use std::collections::BTreeSet;

        use super::{Unmet, held};
        use crate::graphics::Card;
        let card = |address: &str, vendor| Card {
            address: address.to_owned(),
            vendor,
            device: 0x2520,
            model: None,
        };
        let drawn = Requirements::new(
            &Level {
                capabilities: [Capability::Graphics].into(),
                ..Level::default()
            },
            &Level::default(),
        );
        // NVIDIA's card alone (decision 0407): refused, in one plain
        // sentence naming it by its model where udev's database named it,
        // by its identifiers where not.
        let nvidia = Inventory {
            graphics: vec![Card {
                model: Some("GeForce RTX 3060 Mobile".to_owned()),
                ..card("0000:01:00.0", 0x10de)
            }],
            ..machine()
        };
        let judgement = judged(&drawn, &nvidia);
        assert!(judgement.refuses());
        let sentence = "This computer has only an NVIDIA graphics card (GeForce RTX 3060 Mobile, \
                        10de:2520). atomos 1.0 does not support NVIDIA cards, so it cannot show a \
                        desktop or a kiosk here.";
        assert_eq!(judgement.said(), sentence);
        assert_eq!(
            held(&judgement, &BTreeSet::new()),
            Err(Unmet::Told(sentence.to_owned()))
        );
        assert_eq!(
            Unmet::Told(sentence.to_owned()).to_string(),
            sentence,
            "the sentence alone"
        );
        let json = atomos_json::to_string(&judgement).expect("json");
        assert!(
            json.contains(
                "\"found\":\"only NVIDIA's card 10de:2520 at 0000:01:00.0, and atomos 1.0 \
                 supports no NVIDIA graphics\",\"told\":\"This computer"
            ),
            "{json}"
        );
        let unnamed = Inventory {
            graphics: vec![card("0000:01:00.0", 0x10de)],
            ..machine()
        };
        assert!(
            judged(&drawn, &unnamed)
                .said()
                .starts_with("This computer has only an NVIDIA graphics card (10de:2520). ")
        );
        // Intel's beside it: drawn on Intel's, nothing short.
        let mut hybrid = Inventory {
            graphics: vec![card("0000:00:02.0", 0x8086), card("0000:01:00.0", 0x10de)],
            ..machine()
        };
        hybrid.capabilities.insert(Capability::Graphics);
        assert_eq!(judged(&drawn, &hybrid), Judgement::default());
        // A machine judged by its level alone, where no card was read, and
        // a record whose capability disagrees with no card listed: the
        // capability is said missing, as any other.
        let generic = "capabilities: graphics atomos 1.0 draws on (a card other than NVIDIA's, \
                       or none) at the minimum, and the machine has none of them";
        assert_eq!(judged_level(&drawn, &unnamed.level()).said(), generic);
        assert_eq!(judged(&drawn, &machine()).said(), generic);
        // Short of another capability too: the sentence, and the other
        // beside it, and the hold says both as the minimum's.
        let both = Requirements::new(
            &Level {
                capabilities: [Capability::MicroarchitectureLevel, Capability::Graphics].into(),
                ..Level::default()
            },
            &Level::default(),
        );
        let bare = Inventory {
            capabilities: BTreeSet::new(),
            ..unnamed.clone()
        };
        let judgement = judged(&both, &bare);
        assert_eq!(
            judgement.said(),
            "This computer has only an NVIDIA graphics card (10de:2520). atomos 1.0 does not \
             support NVIDIA cards, so it cannot show a desktop or a kiosk here.; capabilities: \
             x86-64-v3 at the minimum, and the machine has none of them"
        );
        assert_eq!(
            held(&judgement, &BTreeSet::new()),
            Err(Unmet::Minimum(judgement.said()))
        );
        // A machine short of another capability alone is said as one
        // whose cards were never read.
        let short = Inventory {
            capabilities: [Capability::MicroarchitectureLevel].into(),
            ..unnamed
        };
        assert_eq!(
            judged(&requirements(), &short),
            judged_level(&requirements(), &short.level())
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
        let json = atomos_json::to_string(&judgement).expect("json");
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
                .map(|(at, (bytes, nvme))| {
                    plain(
                        &format!("disk{at}"),
                        *bytes,
                        if *nvme { Class::Nvme } else { Class::Ssd },
                    )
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
            let judgement = judged(&plane(0), &with_disks(&[(bytes, true)]));
            assert!(judgement.refuses(), "{bytes}");
            assert_eq!(
                judgement.shortfalls,
                [Shortfall {
                    dimension: Dimension::Disks,
                    bound: Bound::Minimum,
                    needed: "an NVMe disk of at least 256.0 GB".to_owned(),
                    found: found.to_owned(),
                    told: None,
                }]
            );
        }
        for bytes in [256 * GB, 512 * GB] {
            assert_eq!(
                judged(&plane(0), &with_disks(&[(bytes, true)])),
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
        let said = |disks: &[(u64, bool)]| judged(&plane(0), &with_disks(disks)).said();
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
        let judgement = judged(&both, &with_disks(&[(40 * GB, false)]));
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
        let judgement = judged(&plane(512 * GB), &with_disks(&[(256 * GB, true)]));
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
        #![proptest_config(atomos_testkit::properties::configuration())]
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
