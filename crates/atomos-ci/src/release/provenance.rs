// SPDX-License-Identifier: Apache-2.0

//! What a builder says it built: an in-toto statement (v1) with SLSA's
//! provenance predicate (v1), the form a release's provenance has always
//! had ([the releases](../../../../docs/releases.md)) -- the commit, the
//! version, the lock list's hash, the toolchain, the builder, and every
//! artefact of its list of sums as a subject.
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

use serde::{Deserialize, Serialize};

use crate::machine;
use crate::release::build::Environment;
use crate::release::compare::{Agreed, Side};
use crate::release::sums::{Digest, Entry, valid_name};

/// The statement's type: in-toto's statement, v1.
pub const STATEMENT: &str = "https://in-toto.io/Statement/v1";

/// The predicate's type: SLSA's provenance, v1.
pub const PREDICATE: &str = "https://slsa.dev/provenance/v1";

/// What kind of build it is: a nightly release of atomos, as made by
/// `cargo xtask release build`.
pub const BUILD_TYPE: &str = "urn:atomos:release:nightly:v1";

/// The beginning of a builder's ID; its host name follows.
pub const BUILDER: &str = "urn:atomos:builder:";

/// The name of the lock list among the resolved dependencies.
pub const LOCK: &str = "Cargo.lock";

/// An in-toto statement of SLSA provenance, as a builder writes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Statement {
    /// [`STATEMENT`].
    #[serde(rename = "_type")]
    pub kind: String,
    /// What it is about: every artefact of the list.
    pub subject: Vec<Subject>,
    /// [`PREDICATE`].
    #[serde(rename = "predicateType")]
    pub predicate_type: String,
    /// The provenance.
    pub predicate: Predicate,
}

/// One artefact the statement is about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Subject {
    /// Its file's name.
    pub name: String,
    /// Its sums.
    pub digest: Sha256,
}

/// A SHA-256, as in-toto writes one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sha256 {
    /// The 64 lower-case hexadecimal digits.
    pub sha256: String,
}

/// SLSA's provenance predicate, v1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Predicate {
    /// What was built, from what.
    pub build_definition: Definition,
    /// Who built it, and when.
    pub run_details: RunDetails,
}

/// What was built, from what.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Definition {
    /// [`BUILD_TYPE`].
    pub build_type: String,
    /// What the build was asked: the commit and the version.
    pub external_parameters: External,
    /// What the builder chose: the time every file is dated, the
    /// toolchain, and the surroundings it built in.
    pub internal_parameters: Internal,
    /// The commit, as Git names it, and the lock list's SHA-256.
    pub resolved_dependencies: Vec<Dependency>,
}

/// What the build was asked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct External {
    /// The commit built.
    pub commit: String,
    /// The release's version.
    pub version: String,
}

/// What the builder chose.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Internal {
    /// `SOURCE_DATE_EPOCH`: the commit's time.
    pub source_date_epoch: u64,
    /// `rustc -vV` and `cargo -V`, a line each.
    pub toolchain: Vec<String>,
    /// The surroundings it built in, by name ([`crate::release::build`]).
    pub environment: String,
    /// What those surroundings are, a setting a line.
    pub surroundings: Vec<String>,
    /// The stage-3 run that tested the programs packaged: the release
    /// VM's build names it, a rebuild none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tested_by: Option<String>,
}

/// A resolved dependency: the commit, or the lock list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dependency {
    /// The commit's URI, `git+atomos@<commit>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    /// The lock list's name, [`LOCK`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Its digest.
    pub digest: DependencyDigest,
}

/// A dependency's digest: a commit's, or a file's SHA-256.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DependencyDigest {
    /// A commit, as Git names it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_commit: Option<String>,
    /// A file's SHA-256.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

/// Who built it, and when.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunDetails {
    /// The builder.
    pub builder: Builder,
    /// When.
    pub metadata: Metadata,
}

/// The builder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Builder {
    /// [`BUILDER`] and its host name.
    pub id: String,
}

/// When it built.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Metadata {
    /// The build's own ID: its directory's name.
    pub invocation_id: String,
    /// When it started, RFC 3339 in UTC.
    pub started_on: String,
    /// When it ended, RFC 3339 in UTC.
    pub finished_on: String,
}

/// What a build was, for its statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Made {
    /// The commit built.
    pub commit: String,
    /// The release's version.
    pub version: String,
    /// The commit's time, in seconds since the epoch.
    pub epoch: u64,
    /// The lock list's SHA-256.
    pub lock: Digest,
    /// The toolchain, a line each.
    pub toolchain: Vec<String>,
    /// The surroundings' name.
    pub environment: String,
    /// The surroundings, a setting a line.
    pub surroundings: Vec<String>,
    /// The stage-3 run that tested what was packaged, where it was.
    pub tested_by: Option<String>,
    /// The builder's host name.
    pub host: String,
    /// The build's own ID.
    pub invocation: String,
    /// When it started and ended, in seconds since the epoch.
    pub times: (u64, u64),
}

impl Statement {
    /// The statement of `made`, about `artefacts`.
    #[must_use]
    pub fn of(made: &Made, artefacts: &[Entry]) -> Self {
        Self {
            kind: STATEMENT.to_owned(),
            subject: artefacts
                .iter()
                .map(|entry| Subject {
                    name: entry.name.clone(),
                    digest: Sha256 {
                        sha256: entry.digest.as_str().to_owned(),
                    },
                })
                .collect(),
            predicate_type: PREDICATE.to_owned(),
            predicate: Predicate {
                build_definition: Definition {
                    build_type: BUILD_TYPE.to_owned(),
                    external_parameters: External {
                        commit: made.commit.clone(),
                        version: made.version.clone(),
                    },
                    internal_parameters: Internal {
                        source_date_epoch: made.epoch,
                        toolchain: made.toolchain.clone(),
                        environment: made.environment.clone(),
                        surroundings: made.surroundings.clone(),
                        tested_by: made.tested_by.clone(),
                    },
                    resolved_dependencies: vec![
                        Dependency {
                            uri: Some(format!("git+atomos@{}", made.commit)),
                            name: None,
                            digest: DependencyDigest {
                                git_commit: Some(made.commit.clone()),
                                sha256: None,
                            },
                        },
                        Dependency {
                            uri: None,
                            name: Some(LOCK.to_owned()),
                            digest: DependencyDigest {
                                git_commit: None,
                                sha256: Some(made.lock.as_str().to_owned()),
                            },
                        },
                    ],
                },
                run_details: RunDetails {
                    builder: Builder {
                        id: format!("{BUILDER}{}", made.host),
                    },
                    metadata: Metadata {
                        invocation_id: made.invocation.clone(),
                        started_on: rfc3339(made.times.0),
                        finished_on: rfc3339(made.times.1),
                    },
                },
            },
        }
    }

    /// It, written: indented JSON, its keys in the order of the form, a
    /// newline at its end.
    #[must_use]
    pub fn written(&self) -> String {
        // A struct of strings, numbers and lists: nothing serde_json
        // cannot write.
        serde_json::to_string_pretty(self).map_or_else(|_| String::new(), |text| text + "\n")
    }

    /// `text`, read as a builder's statement.
    ///
    /// # Errors
    ///
    /// Where it is not one: not JSON, or not of this form.
    pub fn read(text: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(text)
    }

    /// The commit it names as built.
    #[must_use]
    pub fn commit(&self) -> &str {
        &self.predicate.build_definition.external_parameters.commit
    }

    /// The lock list's SHA-256 it names.
    #[must_use]
    pub fn lock(&self) -> Option<&str> {
        self.predicate
            .build_definition
            .resolved_dependencies
            .iter()
            .find(|dependency| dependency.name.as_deref() == Some(LOCK))
            .and_then(|dependency| dependency.digest.sha256.as_deref())
    }

    /// The builder it names.
    #[must_use]
    pub fn builder(&self) -> &str {
        &self.predicate.run_details.builder.id
    }

    /// The builder's host name, as its ID ends.
    #[must_use]
    pub fn host(&self) -> &str {
        self.builder().strip_prefix(BUILDER).unwrap_or_default()
    }

    /// The stage-3 run it says tested what it packaged.
    #[must_use]
    pub fn tested_by(&self) -> Option<&str> {
        self.predicate
            .build_definition
            .internal_parameters
            .tested_by
            .as_deref()
    }

    /// The name of the surroundings it says it was built in.
    #[must_use]
    pub fn environment(&self) -> &str {
        &self
            .predicate
            .build_definition
            .internal_parameters
            .environment
    }
}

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

/// `seconds` since the epoch, as RFC 3339 writes a moment in UTC, in
/// whole seconds: `1970-01-01T00:00:00Z`. A moment beyond the calendar's
/// last, 9999-12-30T22:00:00Z, is written as that last, as a clock before
/// the epoch is read as the epoch (`build::now`).
#[must_use]
pub fn rfc3339(seconds: u64) -> String {
    let moment = i64::try_from(seconds)
        .ok()
        .and_then(|seconds| jiff::Timestamp::from_second(seconds).ok())
        .unwrap_or(jiff::Timestamp::MAX);
    // No fraction of a second: jiff writes the date, the time and `Z`.
    format!("{moment:.0}")
}

#[cfg(test)]
mod tests {
    use proptest::prelude::prop_assert_eq;
    use proptest::proptest;

    use super::{BUILDER, Made, Statement, Unattested, attested, rfc3339};
    use crate::release::compare::{Side, compare};
    use crate::release::sums::{Digest, Entry};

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
    fn a_statement_written_is_read_back_and_says_what_was_built() {
        let statement = Statement::of(&made("atomos-build4"), &entries());
        let read = Statement::read(&statement.written()).expect("read");
        assert_eq!(read, statement);
        assert_eq!(read.commit(), COMMIT);
        assert_eq!(read.lock(), Some(L));
        assert_eq!(read.builder(), "urn:atomos:builder:atomos-build4");
        assert!(statement.written().ends_with("}\n"));
        assert!(
            statement
                .written()
                .contains("\"startedOn\": \"1970-01-01T00:00:00Z\"")
        );
        // A field the form does not have is refused, not passed over.
        let extra = statement.written().replacen('{', "{\"more\": 1, ", 1);
        assert!(Statement::read(&extra).is_err());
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
    fn internal(statement: &mut Statement) -> &mut super::Internal {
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

    /// Boundary: the epoch, the leap days of the rules of 4 and 400 and
    /// the day a century's rule of 100 ends February on, the turn of a
    /// year, the last second the calendar holds and the seconds beyond it,
    /// held at that last; the oracle is `date -u -d @<seconds>`.
    #[test]
    fn a_moment_is_written_as_rfc_3339_in_utc_at_the_calendar_s_edges() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339(1_709_208_000), "2024-02-29T12:00:00Z");
        assert_eq!(rfc3339(4_107_542_399), "2100-02-28T23:59:59Z");
        assert_eq!(rfc3339(4_107_542_400), "2100-03-01T00:00:00Z");
        assert_eq!(rfc3339(1_798_761_599), "2026-12-31T23:59:59Z");
        assert_eq!(rfc3339(1_798_761_600), "2027-01-01T00:00:00Z");
        assert_eq!(rfc3339(253_402_207_200), "9999-12-30T22:00:00Z");
        assert_eq!(rfc3339(253_402_207_201), "9999-12-30T22:00:00Z");
        assert_eq!(rfc3339(u64::MAX), "9999-12-30T22:00:00Z");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Property (metamorphic) over every second from the epoch to the
        /// calendar's last: each is written in the one width, and before the
        /// next.
        #[test]
        fn a_moment_written_moves_on_by_a_second_as_its_seconds_do(seconds in 0u64..253_402_207_200) {
            // Metamorphic: the next second is the same day's next second,
            // or the next day's first.
            let (now, next) = (rfc3339(seconds), rfc3339(seconds + 1));
            prop_assert_eq!(now.len(), 20);
            prop_assert_eq!(now < next, true);
        }
    }
}
