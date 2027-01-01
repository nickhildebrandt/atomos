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
//! **An update is held to its own minimum** ([`judged_level`], decision
//! 0099, amended 2026-12-23): the machine as it was read, nothing where it
//! was not, a capability not known neither met nor short. What the version that runs needs is not known on the machine
//! -- it depends on the size of the UKI it is in, so no image carries its
//! own -- and is not taken into account.

use std::collections::BTreeSet;

use atomos_catalogue::Kind;
use atomos_gettext::Message;
use atomos_quantity_notation::{Memory, Notation, Rounding, Stored};
use serde::Serialize;

use crate::capability::Capability;
use crate::fitness::{Finding, Image, NotJudged, RULES};
use crate::graphics::{Card, drawn_on, none_drawn_on, unsupported};
use crate::inventory::Inventory;
use crate::requirements::{Bound, Level, Requirements};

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

/// As a sentence: `memory: 2 GiB at the minimum, and the machine has
/// 1.0 GiB`, or the one it is told in its place.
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

/// What an image's configuration acknowledges of what a machine's hardware
/// raises (decision 0154): each dimension below the recommended level, and
/// each rule's finding held until acknowledged -- its entry's kind
/// [`Kind::Held`] -- by its rule's identifier.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Acknowledged {
    /// The dimensions acknowledged below the recommended level.
    pub dimensions: BTreeSet<Dimension>,
    /// The rules whose findings are acknowledged, each one of
    /// [`crate::fitness::RULES`].
    pub rules: BTreeSet<&'static str>,
}

impl Acknowledged {
    /// What a finding's identifier `id` acknowledges: a dimension below the
    /// recommended level by `below-recommended-<dimension>`
    /// ([`Dimension::finding`]), or a rule by its own; none for another.
    #[must_use]
    pub fn of(ids: impl IntoIterator<Item = impl AsRef<str>>) -> Self {
        let mut acknowledged = Self::default();
        for id in ids {
            let id = id.as_ref();
            if let Some(dimension) = Dimension::ALL
                .into_iter()
                .find(|dimension| dimension.finding() == id)
            {
                acknowledged.dimensions.insert(dimension);
            } else if let Some(rule) = RULES.iter().find(|rule| rule.id() == id) {
                acknowledged.rules.insert(rule.id());
            }
        }
        acknowledged
    }
}

/// What a machine judged against an image raises that its configuration
/// acknowledges, to be said: each shortfall of the recommended level, and
/// each finding of a rule.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Held {
    /// The shortfalls of the recommended level acknowledged.
    pub shortfalls: Vec<Shortfall>,
    /// The findings acknowledged.
    pub findings: Vec<Finding>,
}

atomos_error::error! {
    /// Why a machine is refused an image (decisions 0099 and 0154).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unmet {
        /// It falls short of the minimum.
        #[error(
            "the machine falls short of what the image needs at the minimum -- {0} -- and it would not run there"
        )]
        Minimum(String),
        /// Its hardware raises held findings -- below the recommended level, or
        /// of a rule -- the configuration does not acknowledge (decision 0154).
        /// Its text names what to acknowledge by identifier alone; the lines to
        /// copy are the command's to lay out from [`Unmet::unacknowledged`], a
        /// block of their own beneath the text (CONTRIBUTING.md section 6b, "A
        /// message keeps its shape"): a snippet inside a sentence is wrapped at
        /// its spaces, and pasted it is another structure.
        #[error(
            "the machine's hardware raises what the configuration does not acknowledge -- {} -- \
             mend it, or acknowledge in the machine's file, each with why this machine is right \
             anyway: {}",
            said(shortfalls, findings),
            identifiers(shortfalls, findings).join(", ")
        )]
        Unacknowledged {
            /// The shortfalls of the recommended level not acknowledged.
            shortfalls: Vec<Shortfall>,
            /// The findings of the rules not acknowledged.
            findings: Vec<Finding>,
        },
        /// The configuration acknowledges a finding of the hardware's this
        /// machine is known not to raise (decision 0099 as amended 2026-12-24,
        /// decision 0154): its acknowledgement answers nothing.
        #[error(
            "the configuration acknowledges what this machine is known not to raise: {}", .0.iter()
                .map(|id| format!(
                    "{id:?} is acknowledged, and nothing raises it: take the acknowledgement out"
                ))
                .collect::<Vec<_>>()
                .join("; ")
        )]
        Stale(Vec<String>),
        /// It falls short of the minimum only where a plain sentence says it
        /// better: its only graphics cards are NVIDIA's (decision 0407). The
        /// sentence, alone.
        #[error("{0}")]
        Told(String),
    }
}

impl Unmet {
    /// What the configuration is to acknowledge for it to be held no more,
    /// each by the identifier an acknowledgement names, once, in the order
    /// raised: for [`Unmet::Unacknowledged`], its shortfalls' and findings';
    /// none for another refusal, which no acknowledgement answers.
    #[must_use]
    pub fn unacknowledged(&self) -> Vec<String> {
        match self {
            Self::Unacknowledged {
                shortfalls,
                findings,
            } => identifiers(shortfalls, findings),
            Self::Minimum(_) | Self::Stale(_) | Self::Told(_) => Vec::new(),
        }
    }
}

/// The shortfalls and findings, each as a person reads it.
fn said(shortfalls: &[Shortfall], findings: &[Finding]) -> String {
    shortfalls
        .iter()
        .map(ToString::to_string)
        .chain(findings.iter().map(Finding::said))
        .collect::<Vec<_>>()
        .join("; ")
}

/// The identifiers a configuration acknowledges the shortfalls and findings
/// by, each once, in their order.
fn identifiers(shortfalls: &[Shortfall], findings: &[Finding]) -> Vec<String> {
    let mut ids: Vec<String> = shortfalls
        .iter()
        .map(|shortfall| shortfall.dimension.finding())
        .chain(
            findings
                .iter()
                .map(|finding| finding.rule().id().to_owned()),
        )
        .collect();
    let mut seen = std::collections::BTreeSet::new();
    ids.retain(|id| seen.insert(id.clone()));
    ids
}

/// A machine judged against an image, `judgement`, held as every place that
/// knows a machine's hardware holds it before anything is written -- the
/// installer, on whatever machine it runs, for the command line and for
/// atomos Setup alike: refused below the minimum; below the recommended
/// level, or at a finding of a rule that holds or refuses, refused where the
/// image's configuration does not acknowledge it, `acknowledged` (decision
/// 0154); and refused where it acknowledges what this machine, read as
/// `inventory`, is known not to raise ([`stale`]). What it acknowledges, to
/// be said.
///
/// # Errors
///
/// [`Unmet::Minimum`] with every shortfall of the minimum --
/// [`Unmet::Told`] where each of them is told in a plain sentence --
/// [`Unmet::Unacknowledged`] with every shortfall of the recommended level
/// and every finding not acknowledged, and [`Unmet::Stale`] with every
/// acknowledgement that answers nothing.
pub fn held(
    judgement: &Judgement,
    inventory: &Inventory,
    acknowledged: &Acknowledged,
) -> Result<Held, Unmet> {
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
    let (shortfalls, unacknowledged): (Vec<Shortfall>, Vec<Shortfall>) = judgement
        .below(Bound::Recommended)
        .cloned()
        .partition(|shortfall| acknowledged.dimensions.contains(&shortfall.dimension));
    let (findings, unanswered): (Vec<Finding>, Vec<Finding>) = judgement
        .findings
        .iter()
        .filter(|finding| finding.rule().is(Kind::Held) || finding.rule().is(Kind::Refused))
        .cloned()
        .partition(|finding| {
            finding.rule().is(Kind::Held) && acknowledged.rules.contains(finding.rule().id())
        });
    if !unacknowledged.is_empty() || !unanswered.is_empty() {
        return Err(Unmet::Unacknowledged {
            shortfalls: unacknowledged,
            findings: unanswered,
        });
    }
    let stale = stale(acknowledged, judgement, inventory);
    if !stale.is_empty() {
        return Err(Unmet::Stale(stale));
    }
    Ok(Held {
        shortfalls,
        findings,
    })
}

/// Each of `acknowledged` that `inventory`, judged as `judgement`, is known
/// not to raise, by the identifier it is acknowledged by: an
/// acknowledgement written before the machine was read, from the build's
/// advice, answers nothing only where the facts its finding reads are known
/// and contradict it -- never where they are not reported, unread or a
/// virtual machine's host's, and never where its finding may since have
/// been mended (decision 0099 as amended 2026-12-24, D-20261224-0220).
#[must_use]
pub fn stale(
    acknowledged: &Acknowledged,
    judgement: &Judgement,
    inventory: &Inventory,
) -> Vec<String> {
    let short: BTreeSet<Dimension> = judgement
        .shortfalls
        .iter()
        .map(|shortfall| shortfall.dimension)
        .collect();
    let raised: BTreeSet<&str> = judgement
        .findings
        .iter()
        .map(|finding| finding.rule().id())
        .collect();
    // A capability a level asks for and that is not known leaves the
    // capabilities neither met nor short.
    let capabilities_known = !judgement.not_judged.iter().any(|unknown| {
        Capability::ALL
            .iter()
            .any(|capability| capability.word() == unknown.subject)
    });
    acknowledged
        .dimensions
        .iter()
        .filter(|dimension| {
            !short.contains(dimension)
                && (**dimension != Dimension::Capabilities || capabilities_known)
        })
        .map(|dimension| dimension.finding())
        .chain(RULES.iter().filter_map(|rule| {
            (acknowledged.rules.contains(rule.id())
                && !raised.contains(rule.id())
                && (rule.contradicts)(inventory))
            .then_some(rule.id().to_owned())
        }))
        .collect()
}

/// What an image needed of a machine and could not be judged, `unknown`,
/// as one neutral line: none where everything it needed is known, or failed
/// to read -- which is warned of (`hardware-unread`, decision 0308) -- the
/// one line `atomos doctor` and the installer say.
#[must_use]
pub fn not_judged(unknown: &[NotJudged]) -> Option<String> {
    let neutral: Vec<String> = unknown
        .iter()
        .filter(|unknown| !unknown.unread())
        .map(ToString::to_string)
        .collect();
    (!neutral.is_empty())
        .then(|| format!("not judged, neither met nor short: {}", neutral.join("; ")))
}

/// `inventory` held to `requirements`: what it falls short of, the
/// minimum's shortfalls first, and of the recommended level each dimension
/// in which it meets the minimum and not the recommended; what each rule
/// that applies to `image` -- what its configuration says, and whether it
/// runs -- finds; and what neither could judge. A place that knows no
/// image -- the unit that reads the hardware at every start, which
/// holds the machine to the minimum of the version that runs -- passes
/// none, and no rule is judged there.
#[must_use]
pub fn judged(
    requirements: &Requirements,
    image: Option<&Image>,
    inventory: &Inventory,
) -> Judgement {
    let unknown = not_known(inventory);
    let mut judgement = judged_against(
        requirements,
        &inventory.level(),
        &unknown,
        Some(&inventory.graphics),
    );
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
    }
    judgement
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

/// A machine read as `inventory` -- none where its hardware could not be
/// read, which then has nothing -- held to `requirements`, a capability
/// whose reading is not known neither met nor short, its graphics cards
/// said where it lacks [`Capability::Graphics`]: what the updater holds a
/// version to before it writes it (decision 0099, amended 2026-12-23 and
/// 2026-12-24; decision 0407), as [`judged`] holds a machine.
#[must_use]
pub fn judged_level(requirements: &Requirements, inventory: Option<&Inventory>) -> Judgement {
    let read = inventory.map_or_else(Level::default, Inventory::level);
    let unknown = inventory.map_or_else(Default::default, not_known);
    let cards = inventory.map(|read| read.graphics.as_slice());
    judged_against(requirements, &read, &unknown, cards)
}

/// What a machine that has `has` falls short of in `requirements`, the
/// capabilities `unknown` judged neither way; its graphics cards said where
/// it lacks [`Capability::Graphics`] and they were read, `cards`.
fn judged_against(
    requirements: &Requirements,
    has: &Level,
    unknown: &BTreeSet<Capability>,
    cards: Option<&[Card]>,
) -> Judgement {
    let minimum = short_of(&requirements.minimum, has, Bound::Minimum, unknown, cards);
    let recommended = short_of(
        &requirements.recommended,
        has,
        Bound::Recommended,
        unknown,
        cards,
    )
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

/// Where a machine that has `has` -- its graphics cards `cards`, where they
/// were read -- falls short of `level`, by dimension, the capabilities
/// `unknown` judged neither way.
fn short_of(
    level: &Level,
    has: &Level,
    bound: Bound,
    unknown: &BTreeSet<Capability>,
    cards: Option<&[Card]>,
) -> Vec<Shortfall> {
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
            Memory(level.memory).written_rounded(Rounding::Up, &Notation::ENGLISH),
            Memory(has.memory).written_rounded(Rounding::Down, &Notation::ENGLISH),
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
        .filter(|capability| !unknown.contains(capability))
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
        needed.push(disks(&level.disks, Rounding::Up));
        found.push(disks(&has.disks, Rounding::Down));
    }
    if has.nvme < level.nvme {
        needed.push(format!(
            "an NVMe disk of at least {}",
            Stored(level.nvme).written_rounded(Rounding::Up, &Notation::ENGLISH)
        ));
        found.push(if has.nvme == 0 {
            "none on NVMe".to_owned()
        } else {
            format!(
                "an NVMe disk of {}",
                Stored(has.nvme).written_rounded(Rounding::Down, &Notation::ENGLISH)
            )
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

/// A count of processors.
const PROCESSORS: Message = Message::counted("%s processor", "%s processors");

/// A count of disks, and their sizes.
const DISKS: Message = Message::counted("%s disk of %s", "%s disks of %s");

/// A count of processors, as a person reads it.
fn processors(count: u32) -> String {
    PROCESSORS.english_counted(count.into())
}

/// Disks by their sizes, as a person reads them, in decimal units as disks
/// are sold, rounded `rounding`: what is asked up, what is there down.
fn disks(sizes: &[u64], rounding: Rounding) -> String {
    match sizes {
        [] => "no disk".to_owned(),
        sizes => atomos_gettext::filled(
            DISKS.english(Some(sizes.len() as u64)),
            &[
                sizes.len().to_string(),
                sizes
                    .iter()
                    .map(|bytes| Stored(*bytes).written_rounded(rounding, &Notation::ENGLISH))
                    .collect::<Vec<_>>()
                    .join(", "),
            ],
        ),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Acknowledged, Dimension, Judgement, Shortfall, Unmet, held, judged, judged_level};
    use crate::capability::Capability;
    use crate::disk::Class;
    use crate::disk::tests::plain;
    use crate::fact::{Known, Reading};
    use crate::fitness::{Configuration, Image, NotJudged, Running};
    use crate::inventory::Inventory;
    use crate::inventory::tests::known;
    use crate::requirements::{Bound, Level, Requirements};
    use crate::sysfs::SecureBoot;

    const GIB: u64 = 1 << 30;

    /// An image that takes the processors' microcode.
    const TAKEN: Image = Image {
        configuration: Configuration {
            microcode: true,
            desktop: false,
        },
        running: Running::Another,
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
                plain("sda", 20 * GB, Class::Ssd),
                plain("sdb", 30 * GB, Class::Ssd),
            ],
            ports: vec!["eno1".to_owned(), "eno2".to_owned()],
            flaws: Reading::Known(Known::read(Vec::new())),
            ..Inventory::default()
        }
    }

    /// Requirement: the review of outputforms (finding 1), CONTRIBUTING.md
    /// section 6b "A message keeps its shape" -- a refusal held until
    /// acknowledged says what to acknowledge by identifier, and the lines to
    /// copy are the command's to lay out as a block of their own, never YAML
    /// inside the sentence a terminal wraps. Technique: partition of the
    /// refusals -- held, below the minimum, an acknowledgement that answers
    /// nothing. Oracle: the identifiers of the dimensions short, by
    /// `Dimension::finding`.
    #[test]
    fn a_hold_names_what_to_acknowledge_as_data_and_its_text_holds_no_snippet() {
        let short = Inventory {
            cores: 1,
            capabilities: known(&[Capability::MicroarchitectureLevel, Capability::Tpm2]),
            ..machine()
        };
        let judgement = judged(&requirements(), Some(&TAKEN), &short);
        let unmet = held(&judgement, &short, &Acknowledged::default()).expect_err("held");
        let ids = unmet.unacknowledged();
        assert_eq!(ids.len(), 2, "{ids:?}");
        for dimension in [Dimension::Processors, Dimension::Capabilities] {
            assert!(ids.contains(&dimension.finding()), "{ids:?}");
        }
        let text = unmet.to_string();
        assert!(text.ends_with(&ids.join(", ")), "{text}");
        assert!(
            !text.contains('\n') && !text.contains("warning:") && !text.contains('`'),
            "{text}"
        );
        let starved = Inventory {
            memory: GIB,
            ..machine()
        };
        let judgement = judged(&requirements(), Some(&TAKEN), &starved);
        let unmet = held(&judgement, &starved, &Acknowledged::default()).expect_err("minimum");
        assert!(matches!(unmet, Unmet::Minimum(_)), "{unmet:?}");
        assert_eq!(unmet.unacknowledged(), Vec::<String>::new());
        let judgement = judged(&requirements(), Some(&TAKEN), &machine());
        let unmet = held(
            &judgement,
            &machine(),
            &Acknowledged::of([Dimension::Processors.finding()]),
        )
        .expect_err("stale");
        assert!(matches!(unmet, Unmet::Stale(_)), "{unmet:?}");
        assert_eq!(unmet.unacknowledged(), Vec::<String>::new());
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
            disks: vec![plain("sda", 40 * GB, Class::Ssd)],
            ports: vec!["eno1".to_owned()],
            flaws: Reading::Known(Known::read(Vec::new())),
            ..Inventory::default()
        };
        let judgement = judged(&requirements(), Some(&TAKEN), &short);
        assert!(judgement.refuses());
        assert_eq!(
            judgement.said(),
            "memory: 2\u{a0}GiB at the minimum, and the machine has 1.0\u{a0}GiB; capabilities: \
             TPM 2.0 at the minimum, and the machine has none of them; disks: 2 disks of \
             30\u{a0}GB, 20\u{a0}GB at the minimum, and the machine has 1 disk of 40\u{a0}GB; \
             network ports: 2 at \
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
        let judgement = judged(&drawn, None, &nvidia);
        assert!(judgement.refuses());
        let sentence = "This computer has only an NVIDIA graphics card (GeForce RTX 3060 Mobile, \
                        10de:2520). atomos 1.0 does not support NVIDIA cards, so it cannot show a \
                        desktop or a kiosk here.";
        assert_eq!(judgement.said(), sentence);
        assert_eq!(
            held(&judgement, &nvidia, &Acknowledged::default()),
            Err(Unmet::Told(sentence.to_owned()))
        );
        // The sentence alone.
        assert_eq!(Unmet::Told(sentence.to_owned()).to_string(), sentence);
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
            judged(&drawn, None, &unnamed)
                .said()
                .starts_with("This computer has only an NVIDIA graphics card (10de:2520). ")
        );
        // Intel's beside it: drawn on Intel's, nothing short.
        let mut hybrid = Inventory {
            graphics: vec![card("0000:00:02.0", 0x8086), card("0000:01:00.0", 0x10de)],
            ..machine()
        };
        let there = Reading::Known(Known::read(true));
        hybrid.capabilities.insert(Capability::Graphics, there);
        assert_eq!(judged(&drawn, None, &hybrid), Judgement::default());
        // The updater holds a version to the machine as its record says
        // it, its cards with it: the same sentence.
        assert_eq!(
            judged_level(&drawn, Some(&unnamed)),
            judged(&drawn, None, &unnamed)
        );
        // A machine whose hardware was not read, where no card was read,
        // and a record whose capability disagrees with no card listed: the
        // capability is said missing, as any other.
        let generic = "capabilities: graphics atomos 1.0 draws on (a card other than NVIDIA's, \
                       or none) at the minimum, and the machine has none of them";
        assert_eq!(judged_level(&drawn, None).said(), generic);
        assert_eq!(judged(&drawn, None, &machine()).said(), generic);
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
            capabilities: known(&[]),
            ..unnamed.clone()
        };
        let judgement = judged(&both, None, &bare);
        assert_eq!(
            judgement.said(),
            "This computer has only an NVIDIA graphics card (10de:2520). atomos 1.0 does not \
             support NVIDIA cards, so it cannot show a desktop or a kiosk here.; capabilities: \
             x86-64-v3 at the minimum, and the machine has none of them"
        );
        assert_eq!(
            held(&judgement, &bare, &Acknowledged::default()),
            Err(Unmet::Minimum(judgement.said()))
        );
        // A machine short of another capability alone is said as one
        // whose cards were never read.
        let short = Inventory {
            capabilities: known(&[Capability::MicroarchitectureLevel]),
            ..unnamed
        };
        let mut unread = short.clone();
        unread.graphics.clear();
        assert_eq!(
            judged(&requirements(), None, &short),
            judged(&requirements(), None, &unread)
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
            (255 * GB, "an NVMe disk of 255\u{a0}GB"),
            (256 * GB - 1, "an NVMe disk of 255\u{a0}GB"),
        ] {
            let judgement = judged(&plane(0), None, &with_disks(&[(bytes, true)]));
            assert!(judgement.refuses(), "{bytes}");
            assert_eq!(
                judgement.shortfalls,
                [Shortfall {
                    dimension: Dimension::Disks,
                    bound: Bound::Minimum,
                    needed: "an NVMe disk of at least 256\u{a0}GB".to_owned(),
                    found: found.to_owned(),
                    told: None,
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
            "disks: an NVMe disk of at least 256\u{a0}GB at the minimum, and the machine has \
             none on NVMe"
        );
        assert_eq!(
            said(&[(512 * GB, false), (128 * GB, true)]),
            "disks: an NVMe disk of at least 256\u{a0}GB at the minimum, and the machine has an \
             NVMe disk of 128\u{a0}GB"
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
                "disks: 2 disks of 30\u{a0}GB, 20\u{a0}GB and an NVMe disk of at least \
                 256\u{a0}GB at the minimum, and the machine has 1 disk of 40\u{a0}GB and none on \
                 NVMe"
            ]
        );
        // An NVMe disk the recommended level alone asks for is a warning.
        let judgement = judged(&plane(512 * GB), None, &with_disks(&[(256 * GB, true)]));
        assert!(!judgement.refuses());
        assert_eq!(
            judgement.said(),
            "disks: an NVMe disk of at least 512\u{a0}GB at the recommended, and the machine has \
             an NVMe disk of 256\u{a0}GB"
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
            capabilities: known(&[Capability::MicroarchitectureLevel, Capability::Aes]),
            ..machine()
        };
        let refused = judged_level(&requirements(), Some(&misread));
        assert!(refused.refuses(), "{refused:?}");
        assert_eq!(
            refused.said(),
            "capabilities: TPM 2.0 at the minimum, and the machine has none of them"
        );
        // Hardware that could not be read is held to nothing it has:
        // every dimension of the minimum refuses.
        let unread = judged_level(&requirements(), None);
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
            judged_level(&requirements(), Some(&machine())),
            judged(&requirements(), None, &machine())
        );
        assert!(!judged_level(&requirements(), Some(&machine())).refuses());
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
        // An update is held to it the same way: not refused by what is not
        // known.
        assert_eq!(judged_level(&both, Some(&unread)), Judgement::default());
        let json = atomos_json::to_string(&judgement).expect("JSON");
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
                .map(|finding| finding.rule().id())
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

    /// Requirement: decision 0154 -- a configuration acknowledges a
    /// dimension below the recommended level and a rule's finding by the
    /// finding's identifier, and nothing else. Technique: partition -- a
    /// dimension's, a rule's, another's. Oracle: [`Dimension::finding`]
    /// and the rules' identifiers.
    #[test]
    fn an_acknowledgement_is_a_dimension_s_or_a_rule_s_by_its_identifier() {
        let acknowledged = super::Acknowledged::of([
            "below-recommended-memory",
            "processor-vulnerable",
            "root-over-ssh",
        ]);
        assert_eq!(acknowledged.dimensions, [Dimension::Memory].into());
        assert_eq!(acknowledged.rules, ["processor-vulnerable"].into());
        assert_eq!(
            super::Acknowledged::of(Vec::<String>::new()),
            super::Acknowledged::default()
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
