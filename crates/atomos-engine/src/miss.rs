// SPDX-License-Identifier: Apache-2.0
//! Why a step ran rather than came from the cache (Q-312).
//!
//! A build that is slower than the last tells its operator why, step by
//! step: a step's key is a chain -- its parent's key, its module's epoch,
//! the step and what it reads (`keys`) -- so a step that changed changes
//! every key after it, and a result under an unchanged key can still be
//! gone. The run says what it knows itself: the cache was not asked
//! (`--fresh`), a step that installs packages ran before it, or the
//! archive's state was not known. Everything else is a result the cache did
//! not hold, which the record of the build before, written beside the image
//! it built (§13), explains: no build was there, another atomos built it,
//! the archive moved, the step changed, a step before it changed -- or the
//! key is the same and the result was let go.
//!
//! What the run knew of a step is carried by the step itself, as its
//! [`Outcome`], from the run through the build's manifest, as the build
//! holds it until it ends, to [`explained`]: a reason is never matched to
//! its step by counting.

use crate::manifest;
use crate::recorded::Recorded;

/// What became of a step of a build: its result restored from the cache, or
/// the step run, and why as far as the run knew it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Its result came from the cache.
    FromTheCache,
    /// It ran, for the reason the run knew.
    Ran(Miss),
}

impl Outcome {
    /// Whether the step's result came from the cache: what the build's
    /// record says of it (§13).
    #[must_use]
    pub fn from_the_cache(&self) -> bool {
        matches!(self, Self::FromTheCache)
    }
}

/// Why a step ran.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Miss {
    /// The cache was not asked: a build told to be fresh.
    Unasked,
    /// A step before it that installs packages ran, so the tree it would be
    /// restored onto is not the one its result was made on.
    AfterPackages,
    /// The archive's state was not known, and the result of a step past the
    /// packages is kept under it.
    ArchiveUnknown,
    /// The cache held no result under its key -- before the record of the
    /// build before says why.
    Absent,
    /// No build of this configuration was recorded where this one is.
    FirstBuild,
    /// The build before was built by another atomos, whose modules' epochs
    /// are other ones.
    AtomosChanged {
        /// The atomos that built it.
        was: String,
    },
    /// The archive is in another state than for the build before.
    ArchiveMoved,
    /// The step itself is another than in the build before: what the
    /// configuration says of it, what it reads, or its module.
    StepChanged,
    /// The step is the same, and a step before it changed.
    BuiltOnChanged {
        /// The first step that changed.
        step: String,
    },
    /// The key is the one of the build before, and its result is no longer
    /// in the cache: let go to keep the cache in its bounds, or removed.
    LetGo,
}

impl std::fmt::Display for Miss {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unasked => f.write_str("--fresh: the cache was not asked"),
            Self::AfterPackages => f.write_str("a step that installs packages ran before it"),
            Self::ArchiveUnknown => f.write_str("the archive's state was not known"),
            Self::Absent => f.write_str("the cache held no result for it"),
            Self::FirstBuild => f.write_str("no build here before"),
            Self::AtomosChanged { was } => write!(f, "atomos changed, from {was}"),
            Self::ArchiveMoved => f.write_str("the archive moved"),
            Self::StepChanged => f.write_str("the step changed"),
            Self::BuiltOnChanged { step } => write!(f, "built on {step:?}, which changed"),
            Self::LetGo => f.write_str("the same step, its result let go from the cache"),
        }
    }
}

/// Each step that ran, by its summary, and why: [`Miss::Absent`] explained
/// by the record of the build before, `earlier`, where there is one.
///
/// `steps` are this build's, in the plan's order, as its manifest names
/// them, each with its [`Outcome`]; `archive` is the state of the archive
/// this build stood on, where it knew one.
#[must_use]
pub fn explained(
    steps: &[manifest::Step],
    archive: Option<&str>,
    earlier: Option<&Recorded>,
) -> Vec<(String, Miss)> {
    let first_changed = earlier.and_then(|earlier| {
        steps
            .iter()
            .enumerate()
            .find(|(at, step)| earlier.steps.get(*at).is_none_or(|was| was.key != step.key))
            .map(|(at, step)| (at, step.summary.clone()))
    });
    let earlier_archive = earlier
        .and_then(|earlier| earlier.archive.as_ref())
        .and_then(|archive| archive.state.as_deref());
    steps
        .iter()
        .enumerate()
        .filter_map(|(at, step)| match &step.outcome {
            Outcome::FromTheCache => None,
            Outcome::Ran(miss) => Some((at, step, miss)),
        })
        .map(|(at, step, miss)| {
            let why = match (miss, earlier) {
                (Miss::Absent, None) => Miss::FirstBuild,
                (Miss::Absent, Some(earlier)) if earlier.atomos != crate::recorded::ATOMOS => {
                    Miss::AtomosChanged {
                        was: earlier.atomos.clone(),
                    }
                }
                (Miss::Absent, Some(_)) => match &first_changed {
                    Some((changed, _)) if *changed == at => Miss::StepChanged,
                    Some((changed, first)) if *changed < at => Miss::BuiltOnChanged {
                        step: first.clone(),
                    },
                    _ if earlier_archive.is_some() && earlier_archive != archive => {
                        Miss::ArchiveMoved
                    }
                    _ => Miss::LetGo,
                },
                (other, _) => other.clone(),
            };
            (step.summary.clone(), why)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{Miss, Outcome, explained};
    use crate::manifest;
    use crate::recorded::Recorded;

    fn step(summary: &str, key: &str, outcome: Outcome) -> manifest::Step {
        manifest::Step {
            module: "files",
            summary: summary.to_owned(),
            key: key.to_owned(),
            stored: None,
            cost: (!outcome.from_the_cache()).then(crate::accounting::Cost::default),
            outcome,
        }
    }

    /// A step of `summary` under `key` that ran because `miss`.
    fn ran(summary: &str, key: &str, miss: Miss) -> manifest::Step {
        step(summary, key, Outcome::Ran(miss))
    }

    /// A step of `summary` under `key` whose result came from the cache.
    fn cached(summary: &str, key: &str) -> manifest::Step {
        step(summary, key, Outcome::FromTheCache)
    }

    /// The record of a build by atomos `atomos` of the steps `keys`, its
    /// archive in `state` where it names one: as a build writes it.
    fn earlier(atomos: &'static str, keys: &[&str], state: Option<&str>) -> Recorded {
        let record = manifest::Manifest {
            atomos,
            archive: state.map(|state| manifest::Archive {
                source: "Debian's archive".to_owned(),
                answered: true,
                state: Some(state.to_owned()),
                as_of: None,
                epoch: None,
                releases: Vec::new(),
            }),
            steps: keys.iter().map(|key| ran("s", key, Miss::Absent)).collect(),
            ..manifest::tests::a_record()
        };
        Recorded::earlier(&record.json()).expect("a record")
    }

    const NOW: &str = crate::recorded::ATOMOS;

    /// Verifies: REQ-ENGINE-2. Technique: partition. Oracle: specification
    /// (Q-312: what the run knew is the reason).
    #[test]
    fn what_the_run_knew_itself_is_said_as_it_is() {
        let steps = [
            ran("a", "1", Miss::Unasked),
            ran("b", "2", Miss::AfterPackages),
            ran("c", "3", Miss::ArchiveUnknown),
        ];
        let record = earlier(NOW, &["1", "2", "3"], None);
        assert_eq!(
            explained(&steps, None, Some(&record)),
            vec![
                ("a".to_owned(), Miss::Unasked),
                ("b".to_owned(), Miss::AfterPackages),
                ("c".to_owned(), Miss::ArchiveUnknown),
            ]
        );
    }

    /// Verifies: REQ-ENGINE-2. Technique: partition. Oracle: specification
    /// (Q-312).
    #[test]
    fn with_no_build_before_every_step_is_a_first() {
        let steps = [ran("a", "1", Miss::Absent), cached("b", "2")];
        assert_eq!(
            explained(&steps, None, None),
            vec![("a".to_owned(), Miss::FirstBuild)]
        );
    }

    /// Verifies: REQ-ENGINE-2. Technique: partition. Oracle: specification
    /// (Q-312: "atomos changed").
    #[test]
    fn another_atomos_before_is_named() {
        let steps = [ran("a", "9", Miss::Absent)];
        let record = earlier("0.0.1", &["1"], None);
        assert_eq!(
            explained(&steps, None, Some(&record)),
            vec![(
                "a".to_owned(),
                Miss::AtomosChanged {
                    was: "0.0.1".to_owned()
                }
            )]
        );
    }

    /// Verifies: REQ-ENGINE-2. Technique: partition. Oracle: specification
    /// (Q-312; a key is a chain, so a changed step changes every key after
    /// it).
    #[test]
    fn the_first_step_that_changed_is_named_by_every_step_after_it() {
        let steps = [
            cached("a", "1"),
            ran("b", "7", Miss::Absent),
            ran("c", "8", Miss::Absent),
        ];
        let record = earlier(NOW, &["1", "2", "3"], None);
        assert_eq!(
            explained(&steps, None, Some(&record)),
            vec![
                ("b".to_owned(), Miss::StepChanged),
                (
                    "c".to_owned(),
                    Miss::BuiltOnChanged {
                        step: "b".to_owned()
                    }
                ),
            ]
        );
    }

    /// Verifies: REQ-ENGINE-2. Technique: boundary. Oracle: specification
    /// (Q-312).
    #[test]
    fn a_step_the_build_before_did_not_have_is_one_that_changed() {
        let steps = [cached("a", "1"), ran("b", "2", Miss::Absent)];
        let record = earlier(NOW, &["1"], None);
        assert_eq!(
            explained(&steps, None, Some(&record)),
            vec![("b".to_owned(), Miss::StepChanged)]
        );
    }

    /// Verifies: REQ-ENGINE-2. Technique: partition. Oracle: specification
    /// (Q-312: "the archive moved").
    #[test]
    fn the_same_keys_are_the_archive_moved_or_a_result_let_go() {
        let steps = [ran("a", "1", Miss::Absent)];
        let moved = earlier(NOW, &["1"], Some("aa"));
        assert_eq!(
            explained(&steps, Some("bb"), Some(&moved)),
            vec![("a".to_owned(), Miss::ArchiveMoved)]
        );
        assert_eq!(
            explained(&steps, Some("aa"), Some(&moved)),
            vec![("a".to_owned(), Miss::LetGo)]
        );
        let unknown = earlier(NOW, &["1"], None);
        assert_eq!(
            explained(&steps, Some("bb"), Some(&unknown)),
            vec![("a".to_owned(), Miss::LetGo)],
            "a build before that knew no state is no state to have moved from"
        );
    }

    /// Verifies: REQ-ENGINE-2. Technique: partition. Oracle:
    /// specification (Q-312: the archive moved under an unchanged
    /// configuration, and each step that ran says its own reason, the steps
    /// from the cache between them saying none).
    #[test]
    fn under_an_unchanged_configuration_each_step_that_ran_says_its_own_reason() {
        let keys = ["1", "2", "3", "4", "5"];
        let record = earlier(NOW, &keys, Some("aa"));
        let steps = [
            cached("a", "1"),
            ran("b", "2", Miss::Absent),
            cached("c", "3"),
            ran("d", "4", Miss::AfterPackages),
            ran("e", "5", Miss::Absent),
        ];
        assert_eq!(
            explained(&steps, Some("bb"), Some(&record)),
            vec![
                ("b".to_owned(), Miss::ArchiveMoved),
                ("d".to_owned(), Miss::AfterPackages),
                ("e".to_owned(), Miss::ArchiveMoved),
            ]
        );
        let said: Vec<String> = explained(&steps, Some("bb"), Some(&record))
            .iter()
            .map(|(_, why)| why.to_string())
            .collect();
        assert_eq!(
            said,
            [
                "the archive moved",
                "a step that installs packages ran before it",
                "the archive moved"
            ]
        );
        // Every step from the cache: nothing ran, and nothing is said.
        let served: Vec<manifest::Step> = keys.iter().map(|key| cached("s", key)).collect();
        assert_eq!(explained(&served, Some("bb"), Some(&record)), Vec::new());
    }

    /// Verifies: REQ-ENGINE-2. Technique: partition. Oracle: specification
    /// (Q-312, as the person reads each reason).
    #[test]
    fn each_reason_reads_as_a_reason() {
        let said: Vec<String> = [
            Miss::Unasked,
            Miss::AfterPackages,
            Miss::ArchiveUnknown,
            Miss::Absent,
            Miss::FirstBuild,
            Miss::AtomosChanged {
                was: "0.0.1".to_owned(),
            },
            Miss::ArchiveMoved,
            Miss::StepChanged,
            Miss::BuiltOnChanged {
                step: "Install packages".to_owned(),
            },
            Miss::LetGo,
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            said,
            [
                "--fresh: the cache was not asked",
                "a step that installs packages ran before it",
                "the archive's state was not known",
                "the cache held no result for it",
                "no build here before",
                "atomos changed, from 0.0.1",
                "the archive moved",
                "the step changed",
                "built on \"Install packages\", which changed",
                "the same step, its result let go from the cache",
            ]
        );
    }
}
