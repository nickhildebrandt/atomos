// SPDX-License-Identifier: Apache-2.0

//! Two builds' lists of sums compared byte for byte: `cargo xtask release
//! verify`, the tool that shows whether two builds of one commit made the
//! same bytes -- a rebuild in surroundings changed on purpose (Q-328), or
//! another build of the commit beside the release's. A release is built
//! once and signed as that one build (decision 0115 as amended on
//! 2026-12-24, D-20261224-0010); this comparison is a test of
//! repeatability, never a condition of the signature. No job runs it yet:
//! it compares two directories of a list and a statement each, and no CI
//! build writes those (decision 0115, §6) -- until one does, the
//! repeatability test that runs is `ci/package-check.sh`'s second package
//! of the same commit on the same machine.
//!
//! The comparison is the one way to an [`Agreed`] list: its constructor is
//! private to this module. Where they differ, the refusal names the first
//! artefact, in the order of the names, that is not the same on both
//! sides -- the one `diffoscope` is asked about
//! ([`crate::release::evidence`]) -- or the list that could not be read.

use std::path::Path;

use atomos_release_record::exchange::{self, Unreleased};
use atomos_release_record::provenance::{self, Side, Statement, Unattested};
use atomos_release_record::sums::{Digest, Entry, Malformed, Sums};

use crate::release::evidence;

/// The list two builds both wrote, the same bytes on both sides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Agreed {
    sums: Sums,
}

impl Agreed {
    /// The bytes both builds wrote.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        self.sums.bytes()
    }

    /// The artefacts both lists name, each with its SHA-256.
    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        self.sums.entries()
    }
}

atomos_error::error! {
    /// Why two lists do not agree: an artefact that is not reproduced.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Disagreement {
        /// One side's list is not a list of sums.
        #[error("{side}'s SHA256SUMS is not a list of sums")]
        Unread {
            /// Whose.
            side: Side,
            /// Why.
            #[source]
            why: Malformed,
        },
        /// An artefact both name, made to other bytes.
        #[error(
            "{name} differs: the first build made SHA-256 {first}, the second {second}; it is not reproduced"
        )]
        Differs {
            /// The artefact.
            name: String,
            /// Its SHA-256 by the first build.
            first: Digest,
            /// Its SHA-256 by the second build.
            second: Digest,
        },
        /// An artefact one side made and the other did not.
        #[error("{name} was made by {side} alone: it is not reproduced")]
        Alone {
            /// The artefact.
            name: String,
            /// The side that made it.
            side: Side,
        },
    }
}

impl Disagreement {
    /// The artefact the refusal names, where it names one.
    #[must_use]
    pub fn artefact(&self) -> Option<&str> {
        match self {
            Self::Unread { .. } => None,
            Self::Differs { name, .. } | Self::Alone { name, .. } => Some(name),
        }
    }
}

/// The first build's list `first` and the second's `second` compared: the
/// list they agree on, or the first difference.
///
/// # Errors
///
/// The first difference, in the order of the names, or the list that is
/// not one.
pub fn compare(first: &[u8], second: &[u8]) -> Result<Agreed, Disagreement> {
    let read = |side, bytes| Sums::read(bytes).map_err(|why| Disagreement::Unread { side, why });
    let first = read(Side::First, first)?;
    let second = read(Side::Second, second)?;
    match first_difference(first.entries(), second.entries()) {
        Some(difference) => Err(difference),
        None => Ok(Agreed { sums: first }),
    }
}

/// The first artefact, in the order of the names, in which two ordered
/// lists differ; none where they are the same.
fn first_difference(first: &[Entry], second: &[Entry]) -> Option<Disagreement> {
    let (mut left, mut right) = (first.iter().peekable(), second.iter().peekable());
    loop {
        match (left.peek(), right.peek()) {
            (None, None) => return None,
            (Some(one), None) => return Some(alone(one, Side::First)),
            (None, Some(other)) => return Some(alone(other, Side::Second)),
            (Some(one), Some(other)) if one.name < other.name => {
                return Some(alone(one, Side::First));
            }
            (Some(one), Some(other)) if other.name < one.name => {
                return Some(alone(other, Side::Second));
            }
            (Some(one), Some(other)) if one.digest != other.digest => {
                return Some(Disagreement::Differs {
                    name: one.name.clone(),
                    first: one.digest.clone(),
                    second: other.digest.clone(),
                });
            }
            (Some(_), Some(_)) => {
                left.next();
                right.next();
            }
        }
    }
}

/// `entry`, made by `side` alone.
fn alone(entry: &Entry, side: Side) -> Disagreement {
    Disagreement::Alone {
        name: entry.name.clone(),
        side,
    }
}

atomos_error::error! {
    /// Why two builds do not agree.
    #[derive(Debug)]
    pub enum Refusal {
        /// A build's list or statement could not be read, or is not one.
        #[error("{side} could not be read")]
        Unread {
            /// Whose.
            side: Side,
            /// Why.
            #[source]
            source: Unreleased,
        },
        /// The two lists differ, or one is not a list.
        #[error(transparent)]
        Disagreement(#[from] Disagreement),
        /// A statement does not attest the list both wrote, or the two name
        /// other inputs.
        #[error(transparent)]
        Unattested(#[from] Unattested),
    }
}

/// Two builds' statements checked against the commit they built and the
/// list both wrote: each attests the list ([`provenance::attests`]), and
/// both name the same version and lock list.
///
/// # Errors
///
/// The first thing that does not hold.
pub fn attested(
    first: &Statement,
    second: &Statement,
    commit: &str,
    agreed: &Agreed,
) -> Result<(), Unattested> {
    for (side, statement) in [(Side::First, first), (Side::Second, second)] {
        provenance::attests(side, statement, commit, agreed.entries())?;
    }
    if first.version() != second.version() {
        return Err(Unattested::Inputs {
            what: "the version",
        });
    }
    if first.lock() != second.lock() {
        return Err(Unattested::Inputs {
            what: "the lock list",
        });
    }
    Ok(())
}

/// Two builds' directories compared, as `cargo xtask release verify`
/// does: the list they agree on, the commit both built; or the refusal,
/// kept with `diffoscope`'s report on the first artefact that differs in
/// `evidence` where one is named ([`evidence::kept`]).
///
/// # Errors
///
/// Why they do not agree, and the report's fate where one was asked.
pub fn compared(
    first: &Path,
    second: &Path,
    evidence: Option<&Path>,
) -> Result<(Agreed, String), (Refusal, Option<evidence::Report>)> {
    let read = |side, directory: &Path| {
        exchange::built(directory).map_err(|source| (Refusal::Unread { side, source }, None))
    };
    let (one, other) = (read(Side::First, first)?, read(Side::Second, second)?);
    let commit = one.1.commit().to_owned();
    compare(&one.0, &other.0)
        .map_err(Refusal::from)
        .and_then(|agreed| {
            attested(&one.1, &other.1, &commit, &agreed)?;
            Ok(agreed)
        })
        .map(|agreed| (agreed, commit))
        .map_err(|refusal| {
            let report = match (&refusal, evidence) {
                (Refusal::Disagreement(difference), Some(into)) => {
                    difference.artefact().map(|artefact| {
                        let said = atomos_error::said(&refusal);
                        evidence::kept(first, second, (artefact, &said), into)
                    })
                }
                _ => None,
            };
            (refusal, report)
        })
}

#[cfg(test)]
mod tests {
    use atomos_release_record::provenance::{Made, Side, Statement, Unattested};
    use atomos_release_record::sums::{Digest, Entry, Malformed, Sums};
    use proptest::prelude::{Strategy, prop, prop_assert, prop_assert_eq};
    use proptest::proptest;

    use super::{Disagreement, attested, compare};

    const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
    const L: &str = "3333333333333333333333333333333333333333333333333333333333333333";

    fn listed() -> Vec<Entry> {
        vec![Entry {
            name: "atomos_0.1.0~nightly.20261222-1_amd64.deb".to_owned(),
            digest: Digest::of_text(A).expect("a digest"),
        }]
    }

    /// A build's statement on `host`, as `build release` makes one.
    fn statement(host: &str) -> Statement {
        let release = host == "atomos-build4";
        Statement::of(
            &Made {
                commit: COMMIT.to_owned(),
                version: "0.1.0-nightly.20261222".to_owned(),
                epoch: 1_766_400_000,
                lock: Digest::of_text(L).expect("a digest"),
                toolchain: vec!["rustc 1.99.0".to_owned()],
                environment: if release { "reference" } else { "changed" }.to_owned(),
                surroundings: vec!["CARGO_BUILD_JOBS=4".to_owned()],
                tested_by: release.then(|| "stage3-run-1".to_owned()),
                claims: None,
                host: host.to_owned(),
                invocation: "build".to_owned(),
                times: (
                    jiff::Timestamp::UNIX_EPOCH,
                    jiff::Timestamp::from_second(86_399).expect("a second"),
                ),
            },
            &listed(),
        )
    }

    fn agreed() -> super::Agreed {
        let bytes = format!("{A}  {}\n", listed()[0].name).into_bytes();
        compare(&bytes, &bytes).expect("agreed")
    }

    #[test]
    fn two_builds_of_the_commit_attest_the_list_both_wrote_wherever_they_ran() {
        // Equivalence classes of two builds compared, as `release verify`
        // takes them: the release's package and a build the CI made of the
        // same commit for its own tests, in either order. A tool run by no
        // job and no condition of a signature: the test of repeatability
        // that stays is the package check's second package on the same
        // machine (D-20261224-0010).
        let tested = statement("atomos-build4");
        let ci_build = statement("atomos-build5");
        for (first, second) in [(&tested, &ci_build), (&ci_build, &tested)] {
            assert_eq!(attested(first, second, COMMIT, &agreed()), Ok(()));
        }
    }

    #[test]
    fn two_builds_that_name_other_inputs_or_whose_first_is_not_a_statement_are_refused() {
        // Partition: the version, the lock list, and the first side's form
        // (oracle: decision 0115's comparison names one version and one
        // lock list for both).
        let first = statement("atomos-build4");
        let mut version = statement("router");
        version
            .predicate
            .build_definition
            .external_parameters
            .version = "0.1.0-nightly.20261223".to_owned();
        assert_eq!(
            attested(&first, &version, COMMIT, &agreed()),
            Err(Unattested::Inputs {
                what: "the version"
            })
        );
        let mut locked = statement("router");
        locked.predicate.build_definition.resolved_dependencies[1]
            .digest
            .sha256 = Some(A.to_owned());
        assert_eq!(
            attested(&first, &locked, COMMIT, &agreed()),
            Err(Unattested::Inputs {
                what: "the lock list"
            })
        );
        let mut kind = statement("router");
        kind.predicate_type = "https://slsa.dev/provenance/v0.2".to_owned();
        assert_eq!(
            attested(&kind, &first, COMMIT, &agreed()),
            Err(Unattested::Form { side: Side::First })
        );
    }

    /// An artefact's name: of the characters a name may hold.
    fn names() -> impl Strategy<Value = String> {
        "[A-Za-z0-9_+~][A-Za-z0-9._+~-]{0,20}"
    }

    /// A SHA-256 as a list writes it.
    fn digests() -> impl Strategy<Value = Digest> {
        "[0-9a-f]{64}".prop_map(|text| Digest::of_text(&text).expect("a digest"))
    }

    /// A list of sums, one to six artefacts.
    fn lists() -> impl Strategy<Value = Sums> {
        prop::collection::btree_map(names(), digests(), 1..6).prop_map(|map| {
            let entries: Vec<Entry> = map
                .into_iter()
                .map(|(name, digest)| Entry { name, digest })
                .collect();
            Sums::read(&written(entries)).expect("a list")
        })
    }

    /// `entries` in a list's form: in the order of their names.
    fn written(mut entries: Vec<Entry>) -> Vec<u8> {
        entries.sort();
        entries
            .iter()
            .flat_map(|entry| [entry.digest.as_str(), "  ", &entry.name, "\n"])
            .collect::<String>()
            .into_bytes()
    }

    const A: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const B: &str = "2222222222222222222222222222222222222222222222222222222222222222";

    fn list(entries: &[(&str, &str)]) -> Vec<u8> {
        written(
            entries
                .iter()
                .map(|(name, digest)| Entry {
                    name: (*name).to_owned(),
                    digest: Digest::of_text(digest).expect("a digest"),
                })
                .collect(),
        )
    }

    #[test]
    fn two_lists_of_the_same_bytes_agree_and_the_agreement_is_those_bytes() {
        let both = list(&[("atomos.deb", A), ("atomos.cdx.json", B)]);
        let agreed = compare(&both, &both).expect("agreed");
        assert_eq!(agreed.bytes(), both);
        assert_eq!(agreed.entries().len(), 2);
    }

    #[test]
    fn a_refusal_names_the_first_artefact_that_is_not_reproduced() {
        // Partition of the disagreements, each alone, and the first of two.
        let refused = |first: &[(&str, &str)], second: &[(&str, &str)]| {
            compare(&list(first), &list(second)).expect_err("refused")
        };
        assert_eq!(
            refused(&[("a", A), ("b", A)], &[("a", A), ("b", B)]),
            Disagreement::Differs {
                name: "b".to_owned(),
                first: Digest::of_text(A).expect("a digest"),
                second: Digest::of_text(B).expect("a digest"),
            }
        );
        assert_eq!(
            refused(&[("a", A), ("b", A)], &[("a", A)]).artefact(),
            Some("b")
        );
        assert_eq!(
            refused(&[("a", A)], &[("a", A), ("b", A)]),
            Disagreement::Alone {
                name: "b".to_owned(),
                side: Side::Second
            }
        );
        assert_eq!(
            refused(&[("b", A)], &[("a", A), ("b", A)]),
            Disagreement::Alone {
                name: "a".to_owned(),
                side: Side::Second
            }
        );
        assert_eq!(
            refused(&[("a", A), ("b", A)], &[("b", A)]),
            Disagreement::Alone {
                name: "a".to_owned(),
                side: Side::First
            }
        );
        // Two differences: the first in the order of the names is named.
        assert_eq!(
            refused(&[("a", A), ("c", A)], &[("a", B), ("b", A)]).artefact(),
            Some("a")
        );
        assert_eq!(
            atomos_error::said(&refused(&[("a", A)], &[("a", B)])),
            format!(
                "a differs: the first build made SHA-256 {A}, the second {B}; it is not reproduced"
            )
        );
        assert_eq!(
            atomos_error::said(&refused(&[("a", A)], &[("b", A)])),
            "a was made by the first build alone: it is not reproduced"
        );
    }

    #[test]
    fn a_list_that_is_not_one_is_refused_naming_its_build() {
        let good = list(&[("a", A)]);
        let refused = compare(&good, b"").expect_err("refused");
        assert_eq!(
            refused,
            Disagreement::Unread {
                side: Side::Second,
                why: Malformed::Empty
            }
        );
        assert_eq!(refused.artefact(), None);
        assert_eq!(
            atomos_error::said(&compare(b"x\n", &good).expect_err("refused")),
            "the first build's SHA256SUMS is not a list of sums: line 1 is not a SHA-256 in \
             lower-case hexadecimal, two spaces and an artefact's file name"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn two_lists_agree_exactly_where_they_are_the_same_bytes(
            first in lists(),
            second in lists(),
        ) {
            // Invariant: agreement is byte equality, and
            // what is agreed is the compared bytes.
            let (first, second) = (first.bytes(), second.bytes());
            match compare(&first, &second) {
                Ok(agreed) => {
                    prop_assert_eq!(&first, &second);
                    prop_assert_eq!(agreed.bytes(), first);
                }
                Err(difference) => {
                    prop_assert!(first != second);
                    prop_assert!(difference.artefact().is_some());
                }
            }
        }

        #[test]
        fn one_byte_changed_in_any_artefact_s_sum_is_refused_naming_that_artefact(
            entries in prop::collection::btree_map(names(), digests(), 1..6),
            pick in 0usize..6,
            position in 0usize..64,
        ) {
            // Metamorphic: the same list with one digit of one sum changed
            // is refused, and the refusal names that artefact.
            let entries: Vec<Entry> = entries
                .into_iter()
                .map(|(name, digest)| Entry { name, digest })
                .collect();
            let original = written(entries.clone());
            let mut changed = entries;
            let index = pick % changed.len();
            let mut digits = changed[index].digest.as_str().as_bytes().to_vec();
            digits[position] = if digits[position] == b'0' { b'1' } else { b'0' };
            changed[index].digest =
                Digest::of_text(std::str::from_utf8(&digits).expect("ASCII")).expect("a digest");
            let name = changed[index].name.clone();
            let changed = written(changed);
            let refused = compare(&original, &changed).expect_err("refused");
            prop_assert_eq!(refused.artefact(), Some(name.as_str()));
            let refused = compare(&changed, &original).expect_err("refused");
            prop_assert_eq!(refused.artefact(), Some(name.as_str()));
        }

        #[test]
        fn an_artefact_missing_on_one_side_is_refused_naming_it_and_the_side_that_made_it(
            list in lists().prop_filter("two artefacts at least", |list| list.entries().len() > 1),
            pick in 0usize..6,
        ) {
            let entries = list.entries().to_vec();
            let index = pick % entries.len();
            let mut fewer = entries.clone();
            let gone = fewer.remove(index);
            let fewer = written(fewer);
            prop_assert_eq!(
                compare(&list.bytes(), &fewer),
                Err(Disagreement::Alone { name: gone.name.clone(), side: Side::First })
            );
            prop_assert_eq!(
                compare(&fewer, &list.bytes()),
                Err(Disagreement::Alone { name: gone.name, side: Side::Second })
            );
        }
    }
}
