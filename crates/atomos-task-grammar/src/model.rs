// SPDX-License-Identifier: Apache-2.0

//! The pipeline's words the command line takes: the tiers -- the three
//! stages of the test strategy (decision 0059), and the tier run on
//! `develop` after each landing -- the tier a history's runs were kept
//! under, and the stages' words, in the order they run (CONTRIBUTING.md
//! §10). The stages themselves, what each runs and in which tier, are the
//! driver's (`atomos_ci::model::Stage`), held to these words by its test.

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
    /// corpus replayed, the docs whole -- within the wall the driver gives
    /// it (`atomos_ci::after_landing::WALL`), and develop's record of every
    /// test it ran (the study landingdesign's tier P, decision 0358 point
    /// 2's daily coverage placed in it).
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

atomos_error::error! {
    /// A word that is no tier's.
    #[error("unknown tier: {word} (expected commit, feature, after-landing or release)")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Untiered {
        /// The word.
        pub word: String,
    }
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

/// The tier a history's runs were kept under, as the command line names it
/// (`--tier`): a tier, or none for the stages no tier runs
/// (`atomos_ci::model::kept_under`, [`kept_word`]).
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

/// The word a tier a run is kept under is written with
/// (`atomos_ci::model::kept_under`): `none` for none.
#[must_use]
pub fn kept_word(tier: Option<Tier>) -> &'static str {
    tier.map_or("none", Tier::word)
}

/// The words of the stages of the pipeline, in the order they run: what
/// `test` and `publish` take a stage by, the driver's `Stage::word` of each
/// of its `Stage::ALL` in turn, which a test of the driver's holds.
pub const STAGES: [&str; 28] = [
    "commit",
    "format",
    "lint",
    "unsafe",
    "deps",
    "secrets",
    "docs",
    "rustdoc",
    "contract",
    "clippy",
    "docbuild",
    "replay",
    "models",
    "affected",
    "mechanism",
    "coverage",
    "flakes",
    "fuzz",
    "effect",
    "package",
    "readme",
    "bench",
    "outstanding",
    "measurements",
    "mutation",
    "budgets",
    "candidate",
    "sanitizers",
];

/// The stages' words as the command line's choice, as gnulib's argmatch
/// reads one (CLI-027).
pub const STAGE_CHOICES: [&[&str]; STAGES.len()] = crate::grammar::choices(&STAGES);

#[cfg(test)]
mod tests {
    use atomos_arguments::Choice;

    use super::{Kept, Tier, kept_word};

    /// Verifies: M3.221, the command line names a tier and a kept tier by
    /// the words the run and the history write. Technique: the whole
    /// domain. Oracle: [`Tier::word`] and [`kept_word`].
    #[test]
    fn the_command_line_s_tiers_are_the_run_s_own() {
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
        assert_eq!(kept_word(None), "none");
        assert_eq!(kept_word(Some(Tier::Feature)), "feature");
    }

    /// Verifies: M3.221, a tier reads back from its word, and a word that
    /// is none is refused naming the tiers. Technique: the whole domain and
    /// one word outside it. Oracle: [`Tier::word`].
    #[test]
    fn every_tier_reads_back_from_its_word() {
        for tier in Tier::ALL {
            assert_eq!(tier.word().parse::<Tier>(), Ok(tier));
        }
        assert_eq!(
            "nightly".parse::<Tier>().map_err(|error| error.to_string()),
            Err(
                "unknown tier: nightly (expected commit, feature, after-landing or release)"
                    .to_owned()
            )
        );
    }
}
