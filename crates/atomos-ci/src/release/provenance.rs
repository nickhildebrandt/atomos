// SPDX-License-Identifier: Apache-2.0

//! What a builder says it built, checked: its statement, an in-toto
//! statement (v1) with SLSA's provenance predicate (v1), is written and
//! read in its one form by `atomos-release-record`, which the person who
//! checks a published release reads it with too
//! ([the releases](../../../../docs/releases.md)).
//!
//! A builder's statement is not one of its artefacts: when it ran, on which
//! machine and in which surroundings differ between the two builders by
//! design, so it is no line of the list compared. The signer checks it
//! instead (decision 0115, §2): each statement names the commit to be
//! released, both name the same version and lock list, they name two
//! builders and not one twice, one is the release VM's package of the
//! programs a stage-3 run tested and names that run, the other a rebuild
//! that names none, and each names as its subjects exactly the artefacts
//! the agreed list names, with their sums.

use atomos_release_record::statement::{BUILD_TYPE, PREDICATE, STATEMENT, Statement};
use atomos_release_record::sums::{Digest, valid_name};

use crate::machine;
use crate::release::build::Environment;
use crate::release::compare::{Agreed, Side};

/// Why a builder's statement does not attest the agreed list.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unattested {
    /// It is not a statement of this form.
    #[error(
        "{side}'s statement is not an in-toto statement of SLSA provenance v1 of a nightly release"
    )]
    Form {
        /// Whose.
        side: Side,
    },
    /// It names another commit, or none consistently.
    #[error("{side}'s statement says it built {said:?}, not the commit to be released, {commit}")]
    Commit {
        /// Whose.
        side: Side,
        /// What it says.
        said: String,
        /// The commit to be released.
        commit: String,
    },
    /// Its subjects are not the agreed list's artefacts.
    #[error(
        "{side}'s statement is not about exactly the artefacts of the list compared, with their sums"
    )]
    Subjects {
        /// Whose.
        side: Side,
    },
    /// It names no lock list's SHA-256.
    #[error("{side}'s statement names no SHA-256 of Cargo.lock")]
    Lock {
        /// Whose.
        side: Side,
    },
    /// The two name other versions or lock lists.
    #[error("the two statements name other inputs: {what}")]
    Inputs {
        /// Which.
        what: &'static str,
    },
    /// The two name one builder: no independent rebuild.
    #[error(
        "both statements name the builder {builder:?}: a build compared with itself is no independent rebuild"
    )]
    OneBuilder {
        /// The builder.
        builder: String,
    },
    /// The two are not one package of tested programs and one rebuild.
    #[error(
        "the statements say they were built in the {first:?} and the {second:?} surroundings: a release is one package of the programs stage 3 tested, in the reference surroundings, and one rebuild in the changed surroundings that names no stage-3 run (decision 0115, Q-328)"
    )]
    Roles {
        /// What the first says.
        first: String,
        /// What the second says.
        second: String,
    },
    /// The release VM's statement names no stage-3 run as a run is named.
    #[error("{side}'s statement names no stage-3 run that tested what it packaged")]
    Untested {
        /// Whose.
        side: Side,
    },
}

/// The release VM's statement and the rebuild's, in that order, where the
/// two are one of each: built in the reference surroundings and naming the
/// stage-3 run that tested it, and rebuilt in the changed surroundings,
/// naming none.
///
/// # Errors
///
/// Where they are not.
pub fn roles<'a>(
    first: &'a Statement,
    second: &'a Statement,
) -> Result<(&'a Statement, &'a Statement), Unattested> {
    let (reference, changed) = (Environment::Reference.word(), Environment::Changed.word());
    let (tested, rebuilt, side) = match (first.environment(), second.environment()) {
        (one, other) if one == reference && other == changed => (first, second, Side::First),
        (one, other) if one == changed && other == reference => (second, first, Side::Second),
        (one, other) => {
            return Err(Unattested::Roles {
                first: one.to_owned(),
                second: other.to_owned(),
            });
        }
    };
    if !tested.tested_by().is_some_and(valid_name) {
        return Err(Unattested::Untested { side });
    }
    if rebuilt.tested_by().is_some() {
        return Err(Unattested::Roles {
            first: first.environment().to_owned(),
            second: second.environment().to_owned(),
        });
    }
    Ok((tested, rebuilt))
}

/// The two builders' statements checked against the commit to be released
/// and the list both wrote (decision 0115, §2).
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
        held(side, statement, commit, agreed)?;
    }
    if first.predicate.build_definition.external_parameters.version
        != second
            .predicate
            .build_definition
            .external_parameters
            .version
    {
        return Err(Unattested::Inputs {
            what: "the version",
        });
    }
    if first.lock() != second.lock() {
        return Err(Unattested::Inputs {
            what: "the lock list",
        });
    }
    if first.builder() == second.builder() {
        return Err(Unattested::OneBuilder {
            builder: first.builder().to_owned(),
        });
    }
    roles(first, second).map(|_| ())
}

/// One statement checked.
fn held(
    side: Side,
    statement: &Statement,
    commit: &str,
    agreed: &Agreed,
) -> Result<(), Unattested> {
    let definition = &statement.predicate.build_definition;
    if statement.kind != STATEMENT
        || statement.predicate_type != PREDICATE
        || definition.build_type != BUILD_TYPE
        || machine::key(statement.host()).as_deref() != Some(statement.host())
        || !valid_name(&definition.external_parameters.version)
    {
        return Err(Unattested::Form { side });
    }
    let recorded: Vec<&str> = definition
        .resolved_dependencies
        .iter()
        .filter_map(|dependency| dependency.digest.git_commit.as_deref())
        .collect();
    if statement.commit() != commit || recorded != [commit] {
        return Err(Unattested::Commit {
            side,
            said: statement.commit().to_owned(),
            commit: commit.to_owned(),
        });
    }
    let subjects: Vec<(&str, &str)> = statement
        .subject
        .iter()
        .map(|subject| (subject.name.as_str(), subject.digest.sha256.as_str()))
        .collect();
    let listed: Vec<(&str, &str)> = agreed
        .entries()
        .iter()
        .map(|entry| (entry.name.as_str(), entry.digest.as_str()))
        .collect();
    if subjects != listed {
        return Err(Unattested::Subjects { side });
    }
    if statement.lock().and_then(Digest::of_text).is_none() {
        return Err(Unattested::Lock { side });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use atomos_release_record::statement::{BUILDER, Internal, Made, Statement};
    use atomos_release_record::sums::{Digest, Entry};

    use super::{Unattested, attested};
    use crate::release::compare::{Side, compare};

    const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
    const A: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const L: &str = "3333333333333333333333333333333333333333333333333333333333333333";

    fn entries() -> Vec<Entry> {
        vec![Entry {
            name: "atomos_0.1.0~nightly.20261222-1_amd64.deb".to_owned(),
            digest: Digest::of_text(A).expect("a digest"),
        }]
    }

    fn made(host: &str) -> Made {
        Made {
            commit: COMMIT.to_owned(),
            version: "0.1.0-nightly.20261222".to_owned(),
            epoch: 1_766_400_000,
            lock: Digest::of_text(L).expect("a digest"),
            toolchain: vec!["rustc 1.99.0".to_owned()],
            // The release VM builds in the reference surroundings, the
            // rebuild in the changed ones, as the scheduled jobs do.
            environment: if host == "atomos-build4" {
                "reference"
            } else {
                "changed"
            }
            .to_owned(),
            surroundings: vec!["CARGO_BUILD_JOBS=4".to_owned()],
            tested_by: (host == "atomos-build4").then(|| "stage3-run-1".to_owned()),
            host: host.to_owned(),
            invocation: "build".to_owned(),
            times: (0, 86_399),
        }
    }

    fn agreed() -> crate::release::compare::Agreed {
        let bytes = format!("{A}  {}\n", entries()[0].name).into_bytes();
        compare(&bytes, &bytes).expect("agreed")
    }

    #[test]
    fn two_statements_of_two_builders_of_the_commit_attest_the_agreed_list() {
        let (first, second) = (
            Statement::of(&made("atomos-build4"), &entries()),
            Statement::of(&made("router"), &entries()),
        );
        assert_eq!(attested(&first, &second, COMMIT, &agreed()), Ok(()));
    }

    #[test]
    fn a_builder_s_host_and_the_version_are_names_or_the_statement_is_refused() {
        // Partition: what CHECKS.txt and a published file's name take from
        // a statement is a host's name and a version as files are named.
        let first = Statement::of(&made("atomos-build4"), &entries());
        let check = |second: &Statement| attested(&first, second, COMMIT, &agreed());
        for host in ["Router", "router/x", "", "a b"] {
            let mut other = Statement::of(&made("router"), &entries());
            other.predicate.run_details.builder.id = format!("{BUILDER}{host}");
            assert_eq!(
                check(&other),
                Err(Unattested::Form { side: Side::Second }),
                "{host:?}"
            );
        }
        let mut version = Statement::of(&made("router"), &entries());
        version
            .predicate
            .build_definition
            .external_parameters
            .version = "0.1\nx".to_owned();
        assert_eq!(
            check(&version),
            Err(Unattested::Form { side: Side::Second })
        );
        assert_eq!(Statement::of(&made("router"), &entries()).host(), "router");
    }

    #[test]
    fn what_a_statement_must_say_is_refused_each_where_it_does_not() {
        // Partition of the checks of decision 0115's §2, one broken at a time.
        let good = || Statement::of(&made("router"), &entries());
        let first = Statement::of(&made("atomos-build4"), &entries());
        let check = |second: &Statement| attested(&first, second, COMMIT, &agreed());

        let mut kind = good();
        kind.predicate_type = "https://slsa.dev/provenance/v0.2".to_owned();
        assert_eq!(check(&kind), Err(Unattested::Form { side: Side::Second }));
        let mut builder = good();
        builder.predicate.run_details.builder.id = "router".to_owned();
        assert_eq!(
            check(&builder),
            Err(Unattested::Form { side: Side::Second })
        );

        let other = "fedcba9876543210fedcba9876543210fedcba98";
        let mut commit = good();
        commit.predicate.build_definition.external_parameters.commit = other.to_owned();
        assert_eq!(
            check(&commit),
            Err(Unattested::Commit {
                side: Side::Second,
                said: other.to_owned(),
                commit: COMMIT.to_owned()
            })
        );
        let mut recorded = good();
        recorded.predicate.build_definition.resolved_dependencies[0]
            .digest
            .git_commit = Some(other.to_owned());
        assert!(matches!(check(&recorded), Err(Unattested::Commit { .. })));

        let mut subjects = good();
        subjects.subject[0].digest.sha256 = L.to_owned();
        assert_eq!(
            check(&subjects),
            Err(Unattested::Subjects { side: Side::Second })
        );
        let mut more = good();
        more.subject.push(more.subject[0].clone());
        assert_eq!(
            check(&more),
            Err(Unattested::Subjects { side: Side::Second })
        );

        let mut lock = good();
        lock.predicate.build_definition.resolved_dependencies.pop();
        assert_eq!(check(&lock), Err(Unattested::Lock { side: Side::Second }));

        let mut version = good();
        version
            .predicate
            .build_definition
            .external_parameters
            .version = "0.1.0-nightly.20261223".to_owned();
        assert_eq!(
            check(&version),
            Err(Unattested::Inputs {
                what: "the version"
            })
        );
        let mut locked = good();
        locked.predicate.build_definition.resolved_dependencies[1]
            .digest
            .sha256 = Some(A.to_owned());
        assert_eq!(
            check(&locked),
            Err(Unattested::Inputs {
                what: "the lock list"
            })
        );

        let itself = Statement::of(&made("atomos-build4"), &entries());
        assert_eq!(
            check(&itself),
            Err(Unattested::OneBuilder {
                builder: "urn:atomos:builder:atomos-build4".to_owned()
            })
        );
        assert_eq!(
            attested(&kind, &first, COMMIT, &agreed()),
            Err(Unattested::Form { side: Side::First })
        );
        assert_eq!(
            atomos_error::said(&Unattested::OneBuilder {
                builder: "b".to_owned()
            }),
            "both statements name the builder \"b\": a build compared with itself is no independent rebuild"
        );
    }

    /// What a builder chose, of `statement`, to change.
    fn internal(statement: &mut Statement) -> &mut Internal {
        &mut statement.predicate.build_definition.internal_parameters
    }

    #[test]
    fn statements_that_are_not_one_tested_package_and_one_rebuild_are_refused() {
        // Decision 0115 §1 and Q-328, a partition of the roles: two in one
        // surroundings, a package that names no stage-3 run or one that is
        // no name, a rebuild that names one; either order of the two
        // accepted. And a statement's own words are written escaped.
        let rebuilt = || Statement::of(&made("router"), &entries());
        let tested = || Statement::of(&made("atomos-build4"), &entries());
        let check =
            |first: &Statement, second: &Statement| attested(first, second, COMMIT, &agreed());
        assert_eq!(check(&rebuilt(), &tested()), Ok(()));
        let mut unchanged = rebuilt();
        internal(&mut unchanged).environment = "reference".to_owned();
        assert_eq!(
            check(&tested(), &unchanged),
            Err(Unattested::Roles {
                first: "reference".to_owned(),
                second: "reference".to_owned()
            })
        );
        let mut untested = tested();
        internal(&mut untested).tested_by = None;
        assert_eq!(
            check(&rebuilt(), &untested),
            Err(Unattested::Untested { side: Side::Second })
        );
        internal(&mut untested).tested_by = Some("a run".to_owned());
        assert_eq!(
            check(&untested, &rebuilt()),
            Err(Unattested::Untested { side: Side::First })
        );
        let mut claimed = rebuilt();
        internal(&mut claimed).tested_by = Some("stage3-run-1".to_owned());
        assert_eq!(
            check(&tested(), &claimed),
            Err(Unattested::Roles {
                first: "reference".to_owned(),
                second: "changed".to_owned()
            })
        );
        assert_eq!(
            atomos_error::said(&Unattested::Commit {
                side: Side::First,
                said: "a\nb".to_owned(),
                commit: COMMIT.to_owned()
            }),
            format!(
                "the first builder's statement says it built \"a\\nb\", not the commit to be released, {COMMIT}"
            )
        );
    }
}
