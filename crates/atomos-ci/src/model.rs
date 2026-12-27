// SPDX-License-Identifier: Apache-2.0

//! The pipeline's words: its stages, in the order they run, and the tiers
//! -- the three stages of the test strategy (decision 0059) -- that run
//! each (CONTRIBUTING.md §10), and the roles a host is bound to in making
//! a release.

use std::fmt;
use std::str::FromStr;

/// One of the three stages of the test strategy, as the pipeline names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Tier {
    /// Stage 1, every commit: the tree read, nothing of the product compiled.
    Commit,
    /// Stage 2, a block done: compiled, and the tests of what it changed.
    Feature,
    /// Stage 3: everything over the whole tree, the images booted.
    Release,
}

impl Tier {
    /// Every tier, the cheapest first.
    pub const ALL: [Self; 3] = [Self::Commit, Self::Feature, Self::Release];

    /// The word the tier is written with: on the command line and in the
    /// history.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Commit => "commit",
            Self::Feature => "feature",
            Self::Release => "release",
        }
    }
}

/// A word that is no tier's.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown tier: {word} (expected commit, feature or release)")]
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
    /// The mutants, by the router's VM.
    Mutation,
}

impl Stage {
    /// Every stage, in the order they run: cheap and fast first, so that a
    /// typo fails in seconds rather than after a machine was booted.
    pub const ALL: [Self; 23] = [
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
    ];

    /// The word the stage is written with.
    #[must_use]
    pub fn word(self) -> &'static str {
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
            Self::Mutation => "mutation",
        }
    }

    /// The tiers that run the stage: none for the fuzz targets' campaigns
    /// and the mutants, which the router's VM runs by name around the
    /// clock; the gates replay the fuzz targets' corpora instead.
    #[must_use]
    pub fn tiers(self) -> &'static [Tier] {
        match self {
            Self::Commit
            | Self::Format
            | Self::Lint
            | Self::Unsafe
            | Self::Deps
            | Self::Secrets
            | Self::Docs => &[Tier::Commit, Tier::Feature, Tier::Release],
            Self::Contract | Self::Clippy | Self::Docbuild | Self::Replay | Self::Coverage => {
                &[Tier::Feature, Tier::Release]
            }
            Self::Affected => &[Tier::Feature],
            Self::Mechanism
            | Self::Flakes
            | Self::Effect
            | Self::Package
            | Self::Readme
            | Self::Bench
            | Self::Outstanding
            | Self::Measurements => &[Tier::Release],
            Self::Fuzz | Self::Mutation => &[],
        }
    }

    /// Whether `tier` runs the stage.
    #[must_use]
    pub fn runs_in(self, tier: Tier) -> bool {
        self.tiers().contains(&tier)
    }

    /// Whether the stage compiles anything: what stage 1 never does.
    #[must_use]
    pub fn compiles(self) -> bool {
        !self.runs_in(Tier::Commit)
    }
}

impl fmt::Display for Stage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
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

/// A role a host is bound to in making a release (decision 0115 as amended
/// 2026-12-26; archreview-r22 R22-12): what the host does, named apart from
/// the host that does it, so that a role moves to another host by one
/// command there, `cargo xtask setup --for <role>` -- or, for the signer's
/// host, which builds nothing, by the owner's steps from the rows that name
/// it (docs/releases.md, "Setting up the release hosts").
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Role {
    /// The publishing builder: it runs stage 3, every stage of the release
    /// tier, and builds the one release.
    ReleaseBuild,
    /// The signer's host: it builds no release, runs no stage and builds
    /// nothing at all; it fetches the one build's request from the
    /// publishing builder, signs it with the release key, which never
    /// leaves it, and returns the answer.
    ReleaseSign,
    /// The publisher: it puts a signed release where it is published, the
    /// project's website (roadmap M14.47, M2.27). Named so that a host is
    /// bound to it as to the others; no row names it until the publish
    /// step is the repository's.
    ReleasePublish,
}

impl Role {
    /// Every role.
    pub const ALL: [Self; 3] = [Self::ReleaseBuild, Self::ReleaseSign, Self::ReleasePublish];

    /// What every role's word begins with, and no stage's or group's: the
    /// one thing `ci/host-setup.sh` knows of the roles, so that a row whose
    /// scope names roles alone is none of a stage's there, whatever roles
    /// there come to be.
    pub const PREFIX: &str = "release-";

    /// The word the role is written with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::ReleaseBuild => "release-build",
            Self::ReleaseSign => "release-sign",
            Self::ReleasePublish => "release-publish",
        }
    }

    /// The stages a host of the role runs, in the pipeline's order: the
    /// publishing builder's, every stage of the release tier; the signer's
    /// host's and the publisher's, none.
    #[must_use]
    pub fn stages(self) -> Vec<Stage> {
        match self {
            Self::ReleaseBuild => Stage::ALL
                .into_iter()
                .filter(|stage| stage.runs_in(Tier::Release))
                .collect(),
            Self::ReleaseSign | Self::ReleasePublish => Vec::new(),
        }
    }

    /// Whether `cargo xtask setup` may set a host up for the role there:
    /// not the signer's host, where nothing is built and nothing of the
    /// driver runs (decision 0115 as amended 2026-12-26) -- its programs
    /// are built on the publishing builder and its rows laid by the owner.
    #[must_use]
    pub fn set_up_by_the_driver(self) -> bool {
        !matches!(self, Self::ReleaseSign)
    }

    /// Every role's word, as a person reads a list of them.
    #[must_use]
    pub fn words() -> String {
        let [rest @ .., last] = Self::ALL.map(Self::word);
        format!("{} or {last}", rest.join(", "))
    }
}

/// A word that is no role's.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown role: {word} (expected {})", Role::words())]
pub struct Unroled {
    /// The word.
    pub word: String,
}

impl FromStr for Role {
    type Err = Unroled;

    fn from_str(word: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|role| role.word() == word)
            .ok_or_else(|| Unroled {
                word: word.to_owned(),
            })
    }
}

/// The tier a run's times are kept and judged under (decision 0200,
/// defect D10 of the CI research): the tier named, or the commit tier for a
/// whole run named by none; for stages named alone, the cheapest tier that
/// runs every one of them, and none for a stage no tier runs. A named
/// stage-2 run is the feature tier's, and its times judge the feature
/// tier's runs, not the commit tier's.
#[must_use]
pub fn kept_under(tier: Option<Tier>, stages: &[Stage]) -> Option<Tier> {
    if tier.is_some() {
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
    use super::{Role, Stage, Tier, kept_under, kept_word};

    /// A role moves to another host by one command, which names it by its
    /// word (D-20261224-0010): every role reads back from its word, a word
    /// of none is refused, and the publishing builder runs the release
    /// tier as `Stage::tiers` says it.
    ///
    /// Verifies: REQ-CI-381. Technique: exhaustive, partition. Oracle: specification.
    #[test]
    fn every_role_reads_back_from_its_word_and_runs_its_tier_s_stages() {
        for role in Role::ALL {
            assert_eq!(role.word().parse::<Role>(), Ok(role));
        }
        assert_eq!(
            "release-sgn"
                .parse::<Role>()
                .map_err(|error| error.to_string()),
            Err(
                "unknown role: release-sgn (expected release-build, release-sign or release-publish)"
                    .to_owned()
            )
        );
        let release: Vec<Stage> = Stage::ALL
            .into_iter()
            .filter(|stage| stage.tiers().contains(&Tier::Release))
            .collect();
        assert_eq!(Role::ReleaseBuild.stages(), release);
        assert_eq!(Role::ReleaseSign.stages(), []);
        assert_eq!(Role::ReleasePublish.stages(), []);
    }

    /// Verifies: REQ-CI-6092. Technique: exhaustive over the roles, the
    /// stages and the groups. Oracle: the one rule `ci/host-setup.sh` reads
    /// a row's scope by -- a word of [`Role::PREFIX`] is a role's, and no
    /// other word is -- and the signer's host, which builds nothing, set up
    /// by no driver (decision 0115 as amended 2026-12-26).
    #[test]
    fn every_role_and_no_stage_or_group_is_written_with_the_roles_prefix() {
        for role in Role::ALL {
            assert!(role.word().starts_with(Role::PREFIX), "{role:?}");
            assert_eq!(role.set_up_by_the_driver(), role != Role::ReleaseSign);
        }
        for stage in Stage::ALL {
            assert!(!stage.word().starts_with(Role::PREFIX), "{stage:?}");
        }
        for group in ["all", "compile", "workspace", "tests"] {
            assert!(!group.starts_with(Role::PREFIX), "{group}");
        }
        let script = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../ci/host-setup.sh"
        ))
        .expect("ci/host-setup.sh");
        assert!(
            script.contains(&format!("word[i] !~ /^{}/", Role::PREFIX)),
            "ci/host-setup.sh tells a role's row by the prefix alone"
        );
        for role in Role::ALL {
            assert!(
                !script.contains(role.word()),
                "ci/host-setup.sh names {role:?}"
            );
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
            Err("unknown tier: nightly (expected commit, feature or release)".to_owned())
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
                "clippy", "docbuild", "replay", "affected", "coverage"
            ]
        );
        assert_eq!(in_tier(Tier::Release).len(), 20);
        // The corpora are replayed in stages 2 and 3, and fuzzed in none.
        assert_eq!(Stage::Replay.tiers(), [Tier::Feature, Tier::Release]);
        assert!(Stage::Flakes.runs_in(Tier::Release) && !Stage::Flakes.runs_in(Tier::Feature));
        // The measurements ask the world outside the host: stage 3's alone,
        // and never a lower tier's gate (§5d rule 33).
        assert_eq!(Stage::Measurements.tiers(), [Tier::Release]);
        assert!(Stage::Fuzz.tiers().is_empty() && Stage::Mutation.tiers().is_empty());
        assert!(!Stage::Docs.compiles() && Stage::Clippy.compiles() && Stage::Fuzz.compiles());
        assert!(Stage::Replay.compiles());
    }

    #[test]
    fn a_run_is_kept_under_the_tier_its_stages_belong_to() {
        assert_eq!(
            kept_under(Some(Tier::Release), &[Stage::Lint]),
            Some(Tier::Release)
        );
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
        assert_eq!(kept_under(None, &[Stage::Effect]), Some(Tier::Release));
        assert_eq!(kept_under(None, &[Stage::Affected, Stage::Effect]), None);
        assert_eq!(kept_under(None, &[Stage::Mutation]), None);
        assert_eq!(kept_word(None), "none");
        assert_eq!(kept_word(Some(Tier::Feature)), "feature");
    }
}
