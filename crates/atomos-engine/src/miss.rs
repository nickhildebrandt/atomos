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

use crate::manifest;
use crate::recorded::Recorded;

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
/// them; `missed` is what the run said of each that ran, in the same order.
#[must_use]
pub fn explained(
    steps: &[manifest::Step],
    missed: &[Miss],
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
        .filter(|(_, step)| !step.from_cache)
        .zip(missed)
        .map(|((at, step), miss)| {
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
    use super::{Miss, explained};
    use crate::manifest;
    use crate::recorded::Recorded;

    fn step(summary: &str, key: &str, from_cache: bool) -> manifest::Step {
        manifest::Step {
            module: "files",
            summary: summary.to_owned(),
            key: key.to_owned(),
            from_cache,
            cost: crate::accounting::Cost::default(),
        }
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
            steps: keys.iter().map(|key| step("s", key, false)).collect(),
            ..manifest::tests::a_record()
        };
        Recorded::earlier(&record.json()).expect("a record")
    }

    const NOW: &str = crate::recorded::ATOMOS;

    #[test]
    fn what_the_run_knew_itself_is_said_as_it_is() {
        let steps = [
            step("a", "1", false),
            step("b", "2", false),
            step("c", "3", false),
        ];
        let missed = [Miss::Unasked, Miss::AfterPackages, Miss::ArchiveUnknown];
        let record = earlier(NOW, &["1", "2", "3"], None);
        assert_eq!(
            explained(&steps, &missed, None, Some(&record)),
            vec![
                ("a".to_owned(), Miss::Unasked),
                ("b".to_owned(), Miss::AfterPackages),
                ("c".to_owned(), Miss::ArchiveUnknown),
            ]
        );
    }

    #[test]
    fn with_no_build_before_every_step_is_a_first() {
        let steps = [step("a", "1", false), step("b", "2", true)];
        assert_eq!(
            explained(&steps, &[Miss::Absent], None, None),
            vec![("a".to_owned(), Miss::FirstBuild)]
        );
    }

    #[test]
    fn another_atomos_before_is_named() {
        let steps = [step("a", "9", false)];
        let record = earlier("0.0.1", &["1"], None);
        assert_eq!(
            explained(&steps, &[Miss::Absent], None, Some(&record)),
            vec![(
                "a".to_owned(),
                Miss::AtomosChanged {
                    was: "0.0.1".to_owned()
                }
            )]
        );
    }

    #[test]
    fn the_first_step_that_changed_is_named_by_every_step_after_it() {
        let steps = [
            step("a", "1", true),
            step("b", "7", false),
            step("c", "8", false),
        ];
        let record = earlier(NOW, &["1", "2", "3"], None);
        assert_eq!(
            explained(&steps, &[Miss::Absent, Miss::Absent], None, Some(&record)),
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

    #[test]
    fn a_step_the_build_before_did_not_have_is_one_that_changed() {
        let steps = [step("a", "1", true), step("b", "2", false)];
        let record = earlier(NOW, &["1"], None);
        assert_eq!(
            explained(&steps, &[Miss::Absent], None, Some(&record)),
            vec![("b".to_owned(), Miss::StepChanged)]
        );
    }

    #[test]
    fn the_same_keys_are_the_archive_moved_or_a_result_let_go() {
        let steps = [step("a", "1", false)];
        let moved = earlier(NOW, &["1"], Some("aa"));
        assert_eq!(
            explained(&steps, &[Miss::Absent], Some("bb"), Some(&moved)),
            vec![("a".to_owned(), Miss::ArchiveMoved)]
        );
        assert_eq!(
            explained(&steps, &[Miss::Absent], Some("aa"), Some(&moved)),
            vec![("a".to_owned(), Miss::LetGo)]
        );
        let unknown = earlier(NOW, &["1"], None);
        assert_eq!(
            explained(&steps, &[Miss::Absent], Some("bb"), Some(&unknown)),
            vec![("a".to_owned(), Miss::LetGo)],
            "a build before that knew no state is no state to have moved from"
        );
    }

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
