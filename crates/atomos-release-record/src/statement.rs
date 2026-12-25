// SPDX-License-Identifier: Apache-2.0

//! What a builder says it built: an in-toto statement (v1) with SLSA's
//! provenance predicate (v1), the form a release's provenance has always
//! had ([the releases](../../../docs/releases.md)) -- the commit, the
//! version, the lock list's hash, the toolchain, the builder, and every
//! artefact of its list of sums as a subject -- written by a builder and
//! read, in this one form, by the signer that checks it and by the person
//! who checks a published release.

use serde::{Deserialize, Serialize};

use crate::sums::{Digest, Entry};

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
    /// The surroundings it built in, by name (`atomos-ci`'s `release::build`).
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

/// `seconds` since the epoch, as RFC 3339 writes a moment in UTC:
/// `1970-01-01T00:00:00Z`. The civil date from the days, as Howard
/// Hinnant's `civil_from_days` derives it for the proleptic Gregorian
/// calendar.
#[must_use]
pub fn rfc3339(seconds: u64) -> String {
    let days = seconds / 86_400;
    let rest = seconds % 86_400;
    let shifted = days + 719_468;
    let era = shifted / 146_097;
    let of_era = shifted % 146_097;
    let year_of_era = (of_era - of_era / 1_460 + of_era / 36_524 - of_era / 146_096) / 365;
    let day_of_year = of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use proptest::prelude::prop_assert_eq;
    use proptest::proptest;

    use super::{Made, Statement, rfc3339};
    use crate::sums::{Digest, Entry};

    pub(crate) const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
    pub(crate) const A: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const L: &str = "3333333333333333333333333333333333333333333333333333333333333333";

    pub(crate) fn entries() -> Vec<Entry> {
        vec![Entry {
            name: "atomos_0.1.0~nightly.20261222-1_amd64.deb".to_owned(),
            digest: Digest::of_text(A).expect("a digest"),
        }]
    }

    /// What `host` made: the release VM, `atomos-build4`, in the reference
    /// surroundings and for a stage-3 run, another in the changed ones.
    pub(crate) fn made(host: &str) -> Made {
        Made {
            commit: COMMIT.to_owned(),
            version: "0.1.0-nightly.20261222".to_owned(),
            epoch: 1_766_400_000,
            lock: Digest::of_text(L).expect("a digest"),
            toolchain: vec!["rustc 1.99.0".to_owned()],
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
    fn a_moment_is_written_as_rfc_3339_in_utc_at_the_calendar_s_edges() {
        // Boundary values: the epoch, a leap day, the turn of a century and
        // of a year, from dates `date -u -d @<seconds>` gives.
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339(4_107_542_399), "2100-02-28T23:59:59Z");
        assert_eq!(rfc3339(1_798_761_599), "2026-12-31T23:59:59Z");
        assert_eq!(rfc3339(1_798_761_600), "2027-01-01T00:00:00Z");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_moment_written_moves_on_by_a_second_as_its_seconds_do(seconds in 0u64..253_402_300_799) {
            // Metamorphic: the next second is the same day's next second,
            // or the next day's first.
            let (now, next) = (rfc3339(seconds), rfc3339(seconds + 1));
            prop_assert_eq!(now.len(), 20);
            prop_assert_eq!(now < next, true);
        }
    }
}
