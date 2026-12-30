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
//! the archive moved, an epoch the step was kept under moved, the step
//! changed, a step before it changed -- or the key is the same and the
//! result was let go.
//!
//! **An epoch that moved is said as such**, apart from a step that
//! changed: the epoch of the step's module, which its key holds, or the
//! epoch of the code that runs a step ([`manifest::STEP_RUNNER`]), which the
//! place its result is kept at holds (`crate::store`). Both records keep
//! each epoch's parts (`atomos_epoch::Derived::parts`), so the reason names
//! the epoch and the first of its parts that moved -- `its crate
//! `atomos-init` changed` -- in the words a recipe's key says its own
//! changes in ([`atomos_recipe::key::Change`]): a person sent to the step's
//! configuration when a crate beneath its module changed is sent to the
//! wrong place.
//!
//! What the run knew of a step is carried by the step itself, as its
//! [`Outcome`], from the run through the build's manifest, as the build
//! holds it until it ends, to [`explain`], which gives each step the reason
//! the build says, in its place: a reason is never matched to its step by
//! counting. The record keeps it as the build said it (`ran_because`, beside
//! `from_cache`), so that what a change built again, and why, is read from
//! the records of every kept build ([`said`] reads it back).

use atomos_recipe::key::{Change, Part, changes};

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

/// Why a step ran: written in the record as its kind, `"step_changed"`,
/// or, where the kind names more, as `{"built_on_changed": {"step":
/// "..."}}`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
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
    /// An epoch the step was kept under is another than in the build
    /// before: its module's, which its key holds -- named whatever else of
    /// the step changed with it, the one cause said -- or, its key the same,
    /// the code's that runs a step, which the place its result is kept at
    /// holds.
    EpochMoved {
        /// Whose: [`manifest::STEP_RUNNER`], or the module by its name.
        epoch: String,
        /// The first of its parts that moved.
        #[serde(with = "changed")]
        change: Change,
    },
    /// The step itself is another than in the build before: what the
    /// configuration says of it or what it reads.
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

/// A [`Change`] as the record writes it: its part's name, and each digest in
/// hexadecimal, as the record writes every digest, or none; read back only
/// where each is a SHA-256.
mod changed {
    use atomos_recipe::key::Change;

    /// The change as written.
    #[derive(serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Written {
        /// The part's name.
        part: String,
        /// Its digest in the earlier key, where that had the part.
        earlier: Option<String>,
        /// Its digest now, where the key has the part.
        now: Option<String>,
    }

    /// `change`, its digests in hexadecimal.
    pub(super) fn serialize<S: serde::Serializer>(
        change: &Change,
        to: S,
    ) -> Result<S::Ok, S::Error> {
        let written = Written {
            part: change.part.clone(),
            earlier: change.earlier.map(atomos_hexadecimal::encode),
            now: change.now.map(atomos_hexadecimal::encode),
        };
        serde::Serialize::serialize(&written, to)
    }

    /// A change as written; refused where a digest is no SHA-256.
    pub(super) fn deserialize<'de, D: serde::Deserializer<'de>>(
        from: D,
    ) -> Result<Change, D::Error> {
        let written = <Written as serde::Deserialize>::deserialize(from)?;
        let digest = |text: Option<String>| {
            text.map(|text| {
                crate::recorded::unhex(&text).ok_or_else(|| {
                    <D::Error as serde::de::Error>::custom(format!("`{text}` is no SHA-256"))
                })
            })
            .transpose()
        };
        Ok(Change {
            part: written.part,
            earlier: digest(written.earlier)?,
            now: digest(written.now)?,
        })
    }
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
            Self::EpochMoved { epoch, change } if epoch == manifest::STEP_RUNNER => {
                write!(f, "the epoch of the code that runs a step moved: {change}")
            }
            Self::EpochMoved { epoch, change } => {
                write!(f, "the epoch of its module {epoch} moved: {change}")
            }
            Self::StepChanged => f.write_str("the step changed"),
            Self::BuiltOnChanged { step } => write!(f, "built on {step:?}, which changed"),
            Self::LetGo => f.write_str("the same step, its result let go from the cache"),
        }
    }
}

/// Each step that ran given the reason the build says, in its place:
/// [`Miss::Absent`] explained by the record of the build before, `earlier`,
/// where there is one -- never left as it is -- and every other reason as
/// the run knew it.
///
/// `steps` are this build's, in the plan's order, as its manifest names
/// them, each with its [`Outcome`]; `epochs` the epochs it kept them
/// under, as its manifest names them; `archive` is the state of the
/// archive this build stood on, where it knew one.
pub fn explain(
    steps: &mut [manifest::Step],
    epochs: &[manifest::Epoch],
    archive: Option<&str>,
    earlier: Option<&Recorded>,
) {
    let reasons = reasons((&*steps, epochs), archive, earlier);
    for (step, why) in steps.iter_mut().zip(reasons) {
        if let Some(why) = why {
            step.outcome = Outcome::Ran(why);
        }
    }
}

/// Each step that ran, by its summary, and why, as `steps` say it: what the
/// build says when it ends, once it [`explain`]ed them, and what its record
/// keeps.
#[must_use]
pub fn said(steps: &[manifest::Step]) -> Vec<(String, Miss)> {
    steps
        .iter()
        .filter_map(|step| match &step.outcome {
            Outcome::FromTheCache => None,
            Outcome::Ran(miss) => Some((step.summary.clone(), miss.clone())),
        })
        .collect()
}

/// For each of `steps`, in its place, the reason [`explain`] gives it:
/// none for a step from the cache.
fn reasons(
    (steps, epochs): (&[manifest::Step], &[manifest::Epoch]),
    archive: Option<&str>,
    earlier: Option<&Recorded>,
) -> Vec<Option<Miss>> {
    // The epoch of `of` where it is another than the build before's, with
    // the first of its parts that moved; none where either build kept no
    // such epoch -- a module the build before ran no step of.
    let moved = |of: &str| -> Option<Miss> {
        let now = epochs.iter().find(|epoch| epoch.of == of)?;
        let then = earlier?.epochs.iter().find(|epoch| epoch.of == of)?;
        let parts = |epoch: &manifest::Epoch| -> Vec<Part> {
            epoch
                .parts
                .iter()
                .map(|part| Part {
                    name: part.part.clone(),
                    digest: part.digest,
                })
                .collect()
        };
        let change = changes(&parts(now), &parts(then)).into_iter().next()?;
        Some(Miss::EpochMoved {
            epoch: of.to_owned(),
            change,
        })
    };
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
        .map(|(at, step)| {
            let Outcome::Ran(miss) = &step.outcome else {
                return None;
            };
            let why = match (miss, earlier) {
                (Miss::Absent, None) => Miss::FirstBuild,
                (Miss::Absent, Some(earlier)) if earlier.atomos != crate::recorded::ATOMOS => {
                    Miss::AtomosChanged {
                        was: earlier.atomos.clone(),
                    }
                }
                (Miss::Absent, Some(_)) => match &first_changed {
                    Some((changed, _)) if *changed == at => {
                        moved(step.module).unwrap_or(Miss::StepChanged)
                    }
                    Some((changed, first)) if *changed < at => Miss::BuiltOnChanged {
                        step: first.clone(),
                    },
                    _ => moved(manifest::STEP_RUNNER).unwrap_or_else(|| {
                        if earlier_archive.is_some() && earlier_archive != archive {
                            Miss::ArchiveMoved
                        } else {
                            Miss::LetGo
                        }
                    }),
                },
                (other, _) => other.clone(),
            };
            Some(why)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use atomos_recipe::key::Change;

    use super::{Miss, Outcome, explain, said};
    use crate::manifest;
    use crate::recorded::Recorded;

    /// Each of `steps` that ran, by its summary, with the reason
    /// [`explain`] gives it: what the build says.
    fn explained(
        (steps, epochs): (&[manifest::Step], &[manifest::Epoch]),
        archive: Option<&str>,
        earlier: Option<&Recorded>,
    ) -> Vec<(String, Miss)> {
        let mut steps = steps.to_vec();
        explain(&mut steps, epochs, archive, earlier);
        said(&steps)
    }

    fn step(summary: &str, key: &str, outcome: Outcome) -> manifest::Step {
        manifest::Step {
            module: "files",
            summary: summary.to_owned(),
            key: key.to_owned(),
            cost: (!outcome.from_the_cache()).then(crate::accounting::Cost::default),
            outcome,
            recipes: Vec::new(),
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

    /// The epoch of `of`, `epoch` all its bytes, of the parts `parts`, each
    /// its name and the byte all its digest's bytes are.
    fn epoch(of: &str, epoch: u8, parts: &[(&str, u8)]) -> manifest::Epoch {
        manifest::Epoch {
            of: of.to_owned(),
            epoch: [epoch; 32],
            parts: parts
                .iter()
                .map(|(part, digest)| manifest::EpochPart {
                    part: (*part).to_owned(),
                    digest: [*digest; 32],
                })
                .collect(),
        }
    }

    /// The record of a build of this atomos of the steps `keys`, kept
    /// under `epochs`, as a build writes it.
    fn kept_under(keys: &[&str], epochs: Vec<manifest::Epoch>) -> Recorded {
        let record = manifest::Manifest {
            steps: keys.iter().map(|key| ran("s", key, Miss::Absent)).collect(),
            epochs,
            ..manifest::tests::a_record()
        };
        Recorded::earlier(&record.json()).expect("a record")
    }

    /// Verifies: REQ-ENGINE-11. Technique: partition -- the step's
    /// module's epoch moved, the code's that runs a step moved, the step
    /// changed under the same epochs, and a module the build before ran no
    /// step of. Oracle: specification (an epoch that moved is said, naming
    /// it and the first of its parts that moved, in the words of a
    /// recipe's key; a step changed is said as before).
    #[test]
    fn a_step_kept_under_an_epoch_that_moved_names_the_epoch_and_its_first_part() {
        let before = || {
            vec![
                epoch("STEPS", 1, &[("code", 1), ("crate atomos-init", 1)]),
                epoch("files", 2, &[("code", 2), ("crate atomos-image", 2)]),
            ]
        };
        let record = kept_under(&["1", "2"], before());
        let image = Change {
            part: "crate atomos-image".to_owned(),
            earlier: Some([2; 32]),
            now: Some([3; 32]),
        };

        // The module's epoch moved: the first step's key with it, and
        // every key after it.
        let module_moved = vec![
            epoch("STEPS", 1, &[("code", 1), ("crate atomos-init", 1)]),
            epoch("files", 3, &[("code", 2), ("crate atomos-image", 3)]),
        ];
        let steps = [ran("a", "7", Miss::Absent), ran("b", "8", Miss::Absent)];
        assert_eq!(
            explained((&steps, &module_moved), None, Some(&record)),
            vec![
                (
                    "a".to_owned(),
                    Miss::EpochMoved {
                        epoch: "files".to_owned(),
                        change: image.clone(),
                    }
                ),
                (
                    "b".to_owned(),
                    Miss::BuiltOnChanged {
                        step: "a".to_owned()
                    }
                ),
            ]
        );

        // The code's that runs a step moved, the keys the same: every step
        // is kept at another place.
        let runner_moved = vec![
            epoch("STEPS", 9, &[("code", 1), ("crate atomos-init", 9)]),
            epoch("files", 2, &[("code", 2), ("crate atomos-image", 2)]),
        ];
        let steps = [ran("a", "1", Miss::Absent), ran("b", "2", Miss::Absent)];
        let init = Miss::EpochMoved {
            epoch: "STEPS".to_owned(),
            change: Change {
                part: "crate atomos-init".to_owned(),
                earlier: Some([1; 32]),
                now: Some([9; 32]),
            },
        };
        assert_eq!(
            explained((&steps, &runner_moved), None, Some(&record)),
            vec![("a".to_owned(), init.clone()), ("b".to_owned(), init)]
        );

        // The same epochs and another key: the step itself changed; and
        // so it is where the build before kept no epoch of its module.
        let steps = [cached("a", "1"), ran("b", "8", Miss::Absent)];
        assert_eq!(
            explained((&steps, &before()), None, Some(&record)),
            vec![("b".to_owned(), Miss::StepChanged)]
        );
        let unkept = kept_under(&["1", "2"], Vec::new());
        assert_eq!(
            explained((&steps, &module_moved), None, Some(&unkept)),
            vec![("b".to_owned(), Miss::StepChanged)]
        );
    }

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
            explained((&steps, &[]), None, Some(&record)),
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
            explained((&steps, &[]), None, None),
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
            explained((&steps, &[]), None, Some(&record)),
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
            explained((&steps, &[]), None, Some(&record)),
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
            explained((&steps, &[]), None, Some(&record)),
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
            explained((&steps, &[]), Some("bb"), Some(&moved)),
            vec![("a".to_owned(), Miss::ArchiveMoved)]
        );
        assert_eq!(
            explained((&steps, &[]), Some("aa"), Some(&moved)),
            vec![("a".to_owned(), Miss::LetGo)]
        );
        let unknown = earlier(NOW, &["1"], None);
        assert_eq!(
            explained((&steps, &[]), Some("bb"), Some(&unknown)),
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
            explained((&steps, &[]), Some("bb"), Some(&record)),
            vec![
                ("b".to_owned(), Miss::ArchiveMoved),
                ("d".to_owned(), Miss::AfterPackages),
                ("e".to_owned(), Miss::ArchiveMoved),
            ]
        );
        let said: Vec<String> = explained((&steps, &[]), Some("bb"), Some(&record))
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
        assert_eq!(
            explained((&served, &[]), Some("bb"), Some(&record)),
            Vec::new()
        );
    }

    /// Verifies: REQ-ENGINE-12. Technique: example-based (an epoch that
    /// moved, one part new and one gone, and a digest that is none).
    /// Oracle: the requirement -- the record keeps the reason the build
    /// says, its parts' digests in hexadecimal, and reads it back as it was.
    #[test]
    fn an_epoch_that_moved_is_kept_and_read_back_as_it_was() {
        for change in [
            Change {
                part: "crate atomos-init".to_owned(),
                earlier: Some([0xab; 32]),
                now: Some([0xcd; 32]),
            },
            Change {
                part: "code".to_owned(),
                earlier: None,
                now: Some([1; 32]),
            },
        ] {
            let now = atomos_hexadecimal::encode(change.now.expect("a digest now"));
            let miss = Miss::EpochMoved {
                epoch: "zfs".to_owned(),
                change,
            };
            let written = atomos_json::to_string(&miss).expect("written");
            assert!(written.contains(&now), "{written}");
            let read: Miss = atomos_json::from_str(&written).expect("read");
            assert_eq!(read, miss);
        }
        let unread = atomos_json::from_str::<Miss>(
            r#"{"epoch_moved": {"epoch": "zfs", "change": {"part": "code", "earlier": "ab", "now": null}}}"#,
        );
        assert!(unread.is_err(), "{unread:?}");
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
            Miss::EpochMoved {
                epoch: "zfs".to_owned(),
                change: Change {
                    part: "crate atomos-init".to_owned(),
                    earlier: Some([0xab; 32]),
                    now: Some([0xcd; 32]),
                },
            },
            Miss::EpochMoved {
                epoch: "STEPS".to_owned(),
                change: Change {
                    part: "code".to_owned(),
                    earlier: Some([1; 32]),
                    now: Some([2; 32]),
                },
            },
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
                &*format!(
                    "the epoch of its module zfs moved: its crate `atomos-init` changed: {} -> {}",
                    "ab".repeat(32),
                    "cd".repeat(32)
                ),
                &*format!(
                    "the epoch of the code that runs a step moved: its code changed: {} -> {}",
                    "01".repeat(32),
                    "02".repeat(32)
                ),
                "the step changed",
                "built on \"Install packages\", which changed",
                "the same step, its result let go from the cache",
            ]
        );
    }
}
