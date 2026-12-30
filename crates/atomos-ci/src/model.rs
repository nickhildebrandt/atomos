// SPDX-License-Identifier: Apache-2.0

//! The pipeline's words: its stages, in the order they run, and the tiers
//! -- the three stages of the test strategy (decision 0059), and the tier
//! run on `develop` after each landing ([`crate::after_landing`]) -- that
//! run each (CONTRIBUTING.md §10).

use std::fmt;
use std::str::FromStr;

/// A tier of the pipeline: one of the three stages of the test strategy,
/// or the run on `develop` after each landing, as the pipeline names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Tier {
    /// Stage 1, every commit: the tree read, nothing of the product compiled.
    Commit,
    /// Stage 2, a block done: compiled, and the tests of what it changed.
    Feature,
    /// After each move of `develop`, on the tree it moved to: what no
    /// single change decides -- the whole tree's coverage, the tests and
    /// the flakes' rounds of the crates the landed range changed, every
    /// corpus replayed, the docs whole -- within
    /// [`crate::after_landing::WALL`], and develop's record of every test
    /// it ran ([`crate::after_landing`]; the study landingdesign's tier P,
    /// decision 0358 point 2's daily coverage
    /// placed in it).
    AfterLanding,
    /// Stage 3: everything over the whole tree, the images booted.
    Release,
}

// A tier by its word, as the history writes it (CLI-027), which a test
// holds to `Tier::word`.
atomos_arguments::choice!(Tier {
    ["commit"] => Commit,
    ["feature"] => Feature,
    ["after-landing"] => AfterLanding,
    ["release"] => Release,
});

impl Tier {
    /// Every tier, the cheapest first.
    pub const ALL: [Self; 4] = [
        Self::Commit,
        Self::Feature,
        Self::AfterLanding,
        Self::Release,
    ];

    /// The word the tier is written with: in the history, and where a
    /// command names the tier a history kept its runs under.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Commit => "commit",
            Self::Feature => "feature",
            Self::AfterLanding => "after-landing",
            Self::Release => "release",
        }
    }

    /// The verb of `cargo xtask` that runs the tier, its stage of the
    /// pipeline (roadmap M3.221): `validate`, `test`, `publish`; the tier
    /// after landing is `test`'s too, asked by its switch ([`Self::words`]).
    #[must_use]
    pub fn verb(self) -> &'static str {
        match self {
            Self::Commit => "validate",
            Self::Feature | Self::AfterLanding => "test",
            Self::Release => "publish",
        }
    }

    /// The words of `cargo xtask` that run the whole tier: its verb, and
    /// for the tier after landing `test`'s switch `--after-landing`.
    #[must_use]
    pub fn words(self) -> &'static [&'static str] {
        match self {
            Self::Commit => &["validate"],
            Self::Feature => &["test"],
            Self::AfterLanding => &["test", "--after-landing"],
            Self::Release => &["publish"],
        }
    }
}

/// A word that is no tier's.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown tier: {word} (expected commit, feature, after-landing or release)")]
pub struct Untiered {
    /// The word.
    pub word: String,
}

impl FromStr for Tier {
    type Err = Untiered;

    fn from_str(word: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|tier| tier.word() == word)
            .ok_or_else(|| Untiered {
                word: word.to_owned(),
            })
    }
}

/// A stage of the pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Stage {
    /// Every commit message of the scope (§9).
    Commit,
    /// rustfmt.
    Format,
    /// The order rules, and the repository's rules read from the syntax
    /// tree.
    Lint,
    /// `unsafe` only where §3 allows it.
    Unsafe,
    /// Licences, advisories, unused and banned dependencies.
    Deps,
    /// No key, password or token in the tree.
    Secrets,
    /// The documentation's structure.
    Docs,
    /// The contracts between configuration, modules, plan and
    /// documentation.
    Contract,
    /// clippy, all features, every warning an error.
    Clippy,
    /// rustdoc, every documented YAML example, every shown command output,
    /// and every crate's doc tests.
    Docbuild,
    /// Every fuzz target built, and run once over every committed input of
    /// its corpus: an ordinary regression test, never fuzzing (§7,
    /// decision 0059).
    Replay,
    /// The formal models of the protocols atomos composes itself, run by
    /// `ProVerif`, each with its guards' breakers (§7; the owner's
    /// D-20261224-1337): stage 3's, as a run takes minutes.
    Models,
    /// The tests of the crates a block changed and of those depending on
    /// them.
    Affected,
    /// Every L1-L2 test.
    Mechanism,
    /// §7's coverage.
    Coverage,
    /// The tests of what changed since the last release, 42 rounds under
    /// varied threads, zones, umasks and networks (measurement 0154).
    Flakes,
    /// The fuzz targets' campaigns, by the router's VM.
    Fuzz,
    /// The acceptance tests, L3-L4, machines booted.
    Effect,
    /// The release's Debian package.
    Package,
    /// The README's way to atomos followed on a new Debian 13.
    Readme,
    /// atomos's builds and tests measured, the release before and the
    /// candidate in turn (roadmap M15.49).
    Bench,
    /// What stage 3 asks for and is not built yet.
    Outstanding,
    /// The measurements that ask services outside the host (§5d rule 33),
    /// run and recorded, and never failing the tier.
    Measurements,
    /// The mutants of what a run holds (decision 0059 as amended
    /// 2026-12-23): of the core's lines a block changed in stage 2, of the
    /// whole core in stage 3 ([`crate::mutation`]); the continuous job
    /// takes every crate's, a part at a time.
    Mutation,
    /// Every absolute performance budget judged on a machine reserved for
    /// it, the run's last job, alone (§5d rule 45, [`crate::budgets`]).
    Budgets,
    /// The feature tier run again under the candidate of Rust's next
    /// release, in a toolchain home of its own (roadmap M0.279).
    Candidate,
    /// The tests and the fuzz targets under AddressSanitizer and
    /// ThreadSanitizer, by the router's VM (decision 0259 §10).
    Sanitizers,
}

impl Stage {
    /// Every stage, in the order they run: cheap and fast first, so that a
    /// typo fails in seconds rather than after a machine was booted.
    pub const ALL: [Self; 27] = [
        Self::Commit,
        Self::Format,
        Self::Lint,
        Self::Unsafe,
        Self::Deps,
        Self::Secrets,
        Self::Docs,
        Self::Contract,
        Self::Clippy,
        Self::Docbuild,
        Self::Replay,
        Self::Models,
        Self::Affected,
        Self::Mechanism,
        Self::Coverage,
        Self::Flakes,
        Self::Fuzz,
        Self::Effect,
        Self::Package,
        Self::Readme,
        Self::Bench,
        Self::Outstanding,
        Self::Measurements,
        Self::Mutation,
        Self::Budgets,
        Self::Candidate,
        Self::Sanitizers,
    ];

    /// The word the stage is written with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Commit => "commit",
            Self::Format => "format",
            Self::Lint => "lint",
            Self::Unsafe => "unsafe",
            Self::Deps => "deps",
            Self::Secrets => "secrets",
            Self::Docs => "docs",
            Self::Contract => "contract",
            Self::Clippy => "clippy",
            Self::Docbuild => "docbuild",
            Self::Replay => "replay",
            Self::Models => "models",
            Self::Affected => "affected",
            Self::Mechanism => "mechanism",
            Self::Coverage => "coverage",
            Self::Flakes => "flakes",
            Self::Fuzz => "fuzz",
            Self::Effect => "effect",
            Self::Package => "package",
            Self::Readme => "readme",
            Self::Bench => "bench",
            Self::Outstanding => "outstanding",
            Self::Measurements => "measurements",
            Self::Budgets => "budgets",
            Self::Mutation => "mutation",
            Self::Candidate => "candidate",
            Self::Sanitizers => "sanitizers",
        }
    }

    /// The tiers that run the stage: none for the fuzz targets' campaigns
    /// and the sanitizers, which the router's VM runs by name -- the gates
    /// replay the fuzz targets' corpora instead -- nor for the candidate,
    /// run by name while a release's candidate is recorded
    /// ([`Stage::named_by`]); the mutants in stages 2 and 3 (decision 0059
    /// as amended 2026-12-23).
    #[must_use]
    pub fn tiers(self) -> &'static [Tier] {
        match self {
            Self::Commit
            | Self::Format
            | Self::Lint
            | Self::Unsafe
            | Self::Deps
            | Self::Secrets => &[Tier::Commit, Tier::Feature, Tier::Release],
            // The docs whole after a landing too: the manual's structure,
            // its prose, rustdoc and every doc test over the tree the
            // batch made.
            Self::Docs => &[
                Tier::Commit,
                Tier::Feature,
                Tier::AfterLanding,
                Tier::Release,
            ],
            Self::Contract | Self::Clippy | Self::Mutation => &[Tier::Feature, Tier::Release],
            // The whole tree's coverage, the corpora and the doc build after
            // each landing as in stages 2 and 3; the tests of the crates the
            // landed range changed, and their rounds, there too.
            Self::Docbuild | Self::Replay | Self::Coverage | Self::Flakes => {
                &[Tier::Feature, Tier::AfterLanding, Tier::Release]
            }
            Self::Affected => &[Tier::Feature, Tier::AfterLanding],
            Self::Mechanism
            | Self::Models
            | Self::Effect
            | Self::Package
            | Self::Readme
            | Self::Bench
            | Self::Outstanding
            | Self::Measurements
            | Self::Budgets => &[Tier::Release],
            Self::Fuzz | Self::Candidate | Self::Sanitizers => &[],
        }
    }

    /// Who names the stage, where no tier runs it; none where a tier does.
    #[must_use]
    pub fn named_by(self) -> Option<&'static str> {
        match self {
            Self::Fuzz | Self::Sanitizers => Some("the router's VM runs it, by its name"),
            Self::Candidate => Some(
                "a gate VM runs it, by its name, while the toolchain snapshot records a candidate",
            ),
            _ => None,
        }
    }

    /// Whether `tier` runs the stage.
    #[must_use]
    pub fn runs_in(self, tier: Tier) -> bool {
        self.tiers().contains(&tier)
    }

    /// Whether the verb of `tier` holds the stage by its meaning: the tier
    /// runs it, or, for a stage no tier runs -- fuzzing and mutation, which
    /// test -- the feature tier's `test`. `validate` holds no stage that
    /// compiles or tests (docs/cli/standard.md: "check without building
    /// anything").
    #[must_use]
    pub fn covered_by(self, tier: Tier) -> bool {
        self.runs_in(tier) || (tier == Tier::Feature && self.tiers().is_empty())
    }

    /// The cheapest tier whose verb holds the stage: the verb a refusal
    /// names.
    #[must_use]
    pub fn covering(self) -> Tier {
        Tier::ALL
            .into_iter()
            .find(|tier| self.covered_by(*tier))
            .unwrap_or(Tier::Feature)
    }

    /// Whether the stage compiles anything: what stage 1 never does, nor
    /// the formal models' proof, which `ProVerif` makes of the models as
    /// written -- so that setting a machine up to compile asks for neither
    /// `ProVerif` nor the `OCaml` it is built with.
    #[must_use]
    pub fn compiles(self) -> bool {
        !self.runs_in(Tier::Commit) && !matches!(self, Self::Models)
    }

    /// What the stage's work is counted in, where its work is the change's
    /// size: the commit stage judges each commit since the base, the
    /// secrets stage reads each file and version the change wrote (in the
    /// release tier every file, which its level there follows) -- a
    /// train of a hundred commits does a hundred times a lane's work, and
    /// its time is judged for that work ([`crate::judge::counted`], roadmap
    /// M0.440). Two stages that compile have work of the change's size too:
    /// `affected` runs the tests of the crates a block changed and of those
    /// depending on them, and `flakes` those of what changed since the last
    /// release. They need no count yet, as a stage that compiles is said
    /// slow and never failed for its time ([`crate::times::Timed::fails`]);
    /// before roadmap M0.213 lets their time fail a run, they say what they
    /// ran and are judged for it, or a train of forty crates is judged
    /// against a level of one. Every other stage reads, or builds, the
    /// whole tree whatever the change -- `coverage` too, which builds and
    /// runs every fixed test and judges the change's lines alone -- and its
    /// moving level follows the tree's growth. `docs` is one of them and
    /// counts nothing (roadmap M0.532): its time follows its rules, not its
    /// tree's size, and a count that grows with every landing would leave
    /// the next base's run beyond the reach of the runs held, judged by
    /// nothing, just where a rule grown dearer is the slowness to find.
    #[must_use]
    pub fn counted(self) -> Option<Unit> {
        match self {
            Self::Commit => Some(Unit {
                one: "commit",
                many: "commits",
                per_unit: false,
                accepted: None,
            }),
            Self::Secrets => Some(Unit {
                one: "file or version",
                many: "files and versions",
                per_unit: true,
                // A time a file the scan is to take from now on, where it
                // is wanted -- a rule the scan is given -- goes here, with
                // why: `Some(Accepted { micros: .., why: ".." })`.
                accepted: None,
            }),
            _ => None,
        }
    }
}

impl fmt::Display for Stage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

/// What a stage's work is counted in ([`Stage::counted`]), as its words say
/// one and many of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unit {
    /// One of it: `commit`.
    pub one: &'static str,
    /// Many of it, or none: `commits`.
    pub many: &'static str,
    /// Whether its time is held per unit above the most its runs did --
    /// on the steeper of the line of its levels and its runs' own time a
    /// unit -- its level never moved past twice by its runs alone
    /// ([`crate::judge::counted`]; decision 0358, amended 2026-12-31): the
    /// secrets scan, whose cost is a start and a time a file and version,
    /// so that a cut is held to what its files take. Else on the line of
    /// its levels alone: the commit stage.
    pub per_unit: bool,
    /// The time a unit it is to take from now on where the time its runs
    /// held is to rise -- a rule the secrets scan is given -- with why: the
    /// one way its level rises past twice what it was, a line of the
    /// repository reviewed as any change is, since three runs more than
    /// twice their level never move it ([`crate::judge::counted`]; decision
    /// 0358, amended 2026-12-31). None where its runs alone hold it.
    pub accepted: Option<Accepted>,
}

/// A time a unit a stage is to take from now on ([`Unit::accepted`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Accepted {
    /// The time a unit, in microseconds of the processor.
    pub micros: u32,
    /// Why the time a unit rises: what the stage does now that it did not.
    pub why: &'static str,
}

impl Unit {
    /// `count` of it, in words: `1 commit`, `40 commits`.
    #[must_use]
    pub fn of(self, count: u64) -> String {
        format!("{count} {}", if count == 1 { self.one } else { self.many })
    }
}

/// A word that is no stage's.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown stage: {word}")]
pub struct Unstaged {
    /// The word.
    pub word: String,
}

impl FromStr for Stage {
    type Err = Unstaged;

    fn from_str(word: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|stage| stage.word() == word)
            .ok_or_else(|| Unstaged {
                word: word.to_owned(),
            })
    }
}

/// The words of the stages, in the order of [`Stage::ALL`]: the one list
/// of them, which the command line's choice is written from.
const STAGE_WORDS: [&str; Stage::ALL.len()] = {
    let mut words = [""; Stage::ALL.len()];
    let mut index = 0;
    while index < words.len() {
        words[index] = Stage::ALL[index].word();
        index += 1;
    }
    words
};

// The command line names a stage by its word, as gnulib's argmatch reads a
// choice (CLI-027): the words of `Stage::word`, in the order of
// `Stage::ALL`, so that a new stage needs no line of the grammar's.
impl atomos_arguments::Choice for Stage {
    const NAMES: &'static [&'static [&'static str]] = &crate::task::grammar::choices(&STAGE_WORDS);
    const VALUES: &'static [Self] = &Self::ALL;
}

/// The tier a history's runs were kept under, as the command line names it
/// (`--tier`): a tier, or none for the stages no tier runs ([`kept_under`],
/// [`kept_word`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Kept(pub Option<Tier>);

impl Kept {
    /// The word the history keeps it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        kept_word(self.0)
    }
}

// A kept tier by its word, as the history writes it (CLI-027): the tiers'
// words, then `none`, which a test holds to `kept_word`.
atomos_arguments::choice!(Kept {
    ["commit"] => COMMIT,
    ["feature"] => FEATURE,
    ["after-landing"] => AFTER_LANDING,
    ["release"] => RELEASE,
    ["none"] => NONE,
});

impl Kept {
    /// The commit tier's runs.
    pub const COMMIT: Self = Self(Some(Tier::Commit));
    /// The feature tier's runs.
    pub const FEATURE: Self = Self(Some(Tier::Feature));
    /// The runs of the tier after landing.
    pub const AFTER_LANDING: Self = Self(Some(Tier::AfterLanding));
    /// The release tier's runs.
    pub const RELEASE: Self = Self(Some(Tier::Release));
    /// The runs of stages no tier runs.
    pub const NONE: Self = Self(None);
}

/// The tier a run's times are kept and judged under (decision 0200,
/// defect D10 of the CI research): the tier of the verb that ran it --
/// `validate`, `test`, `publish` -- where that tier runs every stage named,
/// or the whole tier; otherwise, and where no tier is named, the stages'
/// own: the commit tier for a whole run, and for stages named alone the
/// cheapest tier that runs every one of them, none for a stage no tier
/// runs. A named stage-2 run is the feature tier's, and its times judge the
/// feature tier's runs, not the commit tier's; `test fuzz` is kept under
/// none, as no tier runs the fuzz stage (roadmap M3.221).
#[must_use]
pub fn kept_under(tier: Option<Tier>, stages: &[Stage]) -> Option<Tier> {
    if tier.is_some_and(|tier| stages.iter().all(|stage| stage.runs_in(tier))) {
        return tier;
    }
    if stages.is_empty() {
        return Some(Tier::Commit);
    }
    Tier::ALL
        .into_iter()
        .find(|tier| stages.iter().all(|stage| stage.runs_in(*tier)))
}

/// The word a tier of [`kept_under`] is kept with: `none` for none.
#[must_use]
pub fn kept_word(tier: Option<Tier>) -> &'static str {
    tier.map_or("none", Tier::word)
}

#[cfg(test)]
mod tests {
    use atomos_arguments::Choice;

    use super::{Kept, Stage, Tier, kept_under, kept_word};

    /// Verifies: M3.221, one meaning per verb: `validate` holds what the
    /// commit tier runs, every one a stage that builds nothing, `test` what
    /// the feature tier runs and the stages no tier runs, `publish` what the
    /// release tier runs; the verb named is the cheapest that holds a stage.
    /// Technique: the whole domain. Oracle: specification
    /// (docs/cli/standard.md's verbs) and [`Stage::tiers`].
    #[test]
    fn each_stage_is_held_by_the_verbs_whose_meaning_covers_it() {
        for stage in Stage::ALL {
            // `validate` holds what the commit tier runs, none of which
            // compiles; a stage that compiles nothing may still run in a
            // later tier alone, as the formal models' proof does.
            assert_eq!(
                stage.covered_by(Tier::Commit),
                stage.runs_in(Tier::Commit),
                "{stage}"
            );
            assert!(
                !stage.covered_by(Tier::Commit) || !stage.compiles(),
                "{stage}"
            );
            assert_eq!(
                stage.covered_by(Tier::Feature),
                stage.runs_in(Tier::Feature) || stage.tiers().is_empty(),
                "{stage}"
            );
            assert_eq!(
                stage.covered_by(Tier::Release),
                stage.runs_in(Tier::Release),
                "{stage}"
            );
            let covering = stage.covering();
            assert!(stage.covered_by(covering), "{stage}");
            assert!(
                Tier::ALL
                    .into_iter()
                    .take_while(|tier| *tier != covering)
                    .all(|tier| !stage.covered_by(tier)),
                "{stage}"
            );
        }
        assert_eq!(Stage::Lint.covering(), Tier::Commit);
        assert_eq!(Stage::Clippy.covering(), Tier::Feature);
        assert_eq!(Stage::Fuzz.covering(), Tier::Feature);
        assert_eq!(Stage::Effect.covering(), Tier::Release);
    }

    /// Verifies: M3.221, the command line names a stage, a tier and a kept
    /// tier by the words the run and the history write. Technique: the
    /// whole domain. Oracle: [`Stage::word`], [`Tier::word`] and
    /// [`kept_word`].
    #[test]
    fn the_command_line_s_words_are_the_run_s_own() {
        assert_eq!(Stage::VALUES, Stage::ALL);
        for (names, stage) in Stage::NAMES.iter().zip(Stage::VALUES) {
            assert_eq!(*names, [stage.word()]);
        }
        assert_eq!(Tier::VALUES, Tier::ALL);
        for (names, tier) in Tier::NAMES.iter().zip(Tier::VALUES) {
            assert_eq!(*names, [tier.word()]);
        }
        let kept: Vec<Option<Tier>> = Kept::VALUES.iter().map(|kept| kept.0).collect();
        assert_eq!(
            kept,
            [
                Some(Tier::Commit),
                Some(Tier::Feature),
                Some(Tier::AfterLanding),
                Some(Tier::Release),
                None
            ]
        );
        for (names, kept) in Kept::NAMES.iter().zip(Kept::VALUES) {
            assert_eq!(*names, [kept_word(kept.0)]);
            assert_eq!(kept.word(), kept_word(kept.0));
        }
    }

    #[test]
    fn every_stage_and_tier_reads_back_from_its_word() {
        for stage in Stage::ALL {
            assert_eq!(stage.word().parse::<Stage>(), Ok(stage));
            assert_eq!(stage.to_string(), stage.word());
        }
        for tier in Tier::ALL {
            assert_eq!(tier.word().parse::<Tier>(), Ok(tier));
        }
        assert_eq!(
            "lint2".parse::<Stage>().map_err(|error| error.to_string()),
            Err("unknown stage: lint2".to_owned())
        );
        assert_eq!(
            "nightly".parse::<Tier>().map_err(|error| error.to_string()),
            Err(
                "unknown tier: nightly (expected commit, feature, after-landing or release)"
                    .to_owned()
            )
        );
    }

    #[test]
    fn the_stages_are_the_tiers_of_decision_0059() {
        let in_tier = |tier| -> Vec<&str> {
            Stage::ALL
                .into_iter()
                .filter(|stage| stage.runs_in(tier))
                .map(Stage::word)
                .collect()
        };
        assert_eq!(
            in_tier(Tier::Commit),
            [
                "commit", "format", "lint", "unsafe", "deps", "secrets", "docs"
            ]
        );
        assert_eq!(
            in_tier(Tier::Feature),
            [
                "commit", "format", "lint", "unsafe", "deps", "secrets", "docs", "contract",
                "clippy", "docbuild", "replay", "affected", "coverage", "flakes", "mutation"
            ]
        );
        // After a landing, what no single change decides (the study
        // landingdesign's tier P): the docs whole, the corpora, the tests
        // and rounds of the landed range, the whole tree's coverage --
        // nothing a change's own gate judged again, nothing booted.
        assert_eq!(
            in_tier(Tier::AfterLanding),
            [
                "docs", "docbuild", "replay", "affected", "coverage", "flakes"
            ]
        );
        assert_eq!(in_tier(Tier::Release).len(), 23);
        // The absolute budgets are judged strictly where the machine is the
        // run's alone: stage 3's last stage, on the release machine.
        assert_eq!(Stage::Budgets.tiers(), [Tier::Release]);
        assert_eq!(in_tier(Tier::Release).last(), Some(&"budgets"));
        // The formal models are proven in stage 3, where their minutes
        // belong (docs/ci.md, "The stages").
        assert_eq!(Stage::Models.tiers(), [Tier::Release]);
        // The corpora are replayed in stages 2 and 3 and after a landing,
        // and fuzzed in none.
        assert_eq!(
            Stage::Replay.tiers(),
            [Tier::Feature, Tier::AfterLanding, Tier::Release]
        );
        // A change's tests repeated in stage 2, the landed range's after a
        // landing, every test in stage 3.
        assert_eq!(
            Stage::Flakes.tiers(),
            [Tier::Feature, Tier::AfterLanding, Tier::Release]
        );
        // The measurements ask the world outside the host: stage 3's alone,
        // and never a lower tier's gate (§5d rule 33).
        assert_eq!(Stage::Measurements.tiers(), [Tier::Release]);
        // Fuzzed in no stage; the mutants of a block's change in stage 2
        // and of the whole core in stage 3 (decision 0059 as amended
        // 2026-12-23).
        assert_eq!(Stage::Fuzz.tiers(), []);
        assert_eq!(Stage::Mutation.tiers(), [Tier::Feature, Tier::Release]);
        // The candidate is no tier's: nothing about it turns a gate red.
        assert!(Stage::Candidate.tiers().is_empty() && Stage::Candidate.compiles());
        // The sanitizers' targets are installed on the router's VM alone,
        // and no tier builds for them (Q-642).
        assert!(Stage::Sanitizers.tiers().is_empty() && Stage::Sanitizers.compiles());
        for stage in Stage::ALL {
            assert_eq!(
                stage.named_by().is_some(),
                stage.tiers().is_empty(),
                "{stage}"
            );
        }
        assert!(!Stage::Docs.compiles() && Stage::Clippy.compiles() && Stage::Fuzz.compiles());
        assert!(Stage::Replay.compiles());
    }

    // Requirement: a stage whose work is the change's size says what its
    // work is counted in, and only such a stage (roadmap M0.440): the
    // commit stage's commits, the secrets stage's files and versions; the
    // other stages of stage 1 read the whole tree; `affected` and `flakes`,
    // whose tests are the change's, count nothing yet only because they
    // compile, and a compiling stage's time is never failed. Technique:
    // equivalence partitions over every stage. Oracle: the stages' own
    // work, read in `commits.rs`, `secrets.rs` and `ci/legacy.sh`'s
    // `affected_crates`, and the review of commitperunit, finding 2.
    #[test]
    fn a_stage_whose_work_is_the_change_s_size_says_its_unit() {
        let counted: Vec<(&str, String, String)> = Stage::ALL
            .into_iter()
            .filter_map(|stage| {
                let unit = stage.counted()?;
                Some((stage.word(), unit.of(1), unit.of(40)))
            })
            .collect();
        assert_eq!(
            counted,
            [
                ("commit", "1 commit".to_owned(), "40 commits".to_owned()),
                (
                    "secrets",
                    "1 file or version".to_owned(),
                    "40 files and versions".to_owned()
                ),
            ]
        );
        let unit = Stage::Commit.counted().expect("counted");
        assert_eq!(unit.of(0), "0 commits");
        // Counted by nothing, and so to stay only while their time is said
        // and never failed: the precondition of roadmap M0.213.
        // Counted by nothing, as its time is its rules' and not its tree's
        // size (roadmap M0.532).
        assert!(Stage::Docs.counted().is_none());
        for stage in [Stage::Affected, Stage::Flakes] {
            assert!(
                stage.counted().is_none() && stage.compiles(),
                "{}",
                stage.word()
            );
        }
    }

    /// Verifies: REQ-CI-390. Decision 0200's defect D10. Technique: partition
    /// -- a verb's tier with its whole, with stages it runs, with a stage it
    /// does not; no tier, with nothing, one tier's stages, stages of two,
    /// a stage of none. Oracle: specification (`kept_under`'s rule).
    #[test]
    fn a_run_is_kept_under_the_tier_its_stages_belong_to() {
        assert_eq!(kept_under(Some(Tier::Release), &[]), Some(Tier::Release));
        assert_eq!(
            kept_under(Some(Tier::Release), &[Stage::Effect]),
            Some(Tier::Release)
        );
        assert_eq!(
            kept_under(Some(Tier::Release), &[Stage::Lint]),
            Some(Tier::Release)
        );
        assert_eq!(
            kept_under(Some(Tier::Release), &[Stage::Affected]),
            Some(Tier::Feature)
        );
        assert_eq!(kept_under(Some(Tier::Feature), &[Stage::Fuzz]), None);
        assert_eq!(kept_under(None, &[]), Some(Tier::Commit));
        assert_eq!(
            kept_under(None, &[Stage::Lint, Stage::Docs]),
            Some(Tier::Commit)
        );
        let stage_two = [
            Stage::Contract,
            Stage::Clippy,
            Stage::Docbuild,
            Stage::Coverage,
            Stage::Affected,
        ];
        assert_eq!(kept_under(None, &stage_two), Some(Tier::Feature));
        // The cheapest tier that runs them all: the docs and the corpora
        // are the commit tier's and the feature tier's first.
        assert_eq!(
            kept_under(None, &[Stage::Docs, Stage::Replay]),
            Some(Tier::Feature)
        );
        assert_eq!(
            kept_under(Some(Tier::AfterLanding), &[]),
            Some(Tier::AfterLanding)
        );
        assert_eq!(kept_under(None, &[Stage::Effect]), Some(Tier::Release));
        assert_eq!(kept_under(None, &[Stage::Affected, Stage::Effect]), None);
        assert_eq!(kept_under(None, &[Stage::Fuzz]), None);
        assert_eq!(kept_under(None, &[Stage::Mutation]), Some(Tier::Feature));
        assert_eq!(kept_word(None), "none");
        assert_eq!(kept_word(Some(Tier::Feature)), "feature");
    }
}
