// SPDX-License-Identifier: Apache-2.0

//! What a builder says it built: an in-toto statement (v1) with SLSA's
//! provenance predicate (v1), the form a release's provenance has always
//! had ([the releases](../../../docs/releases.md)) -- the commit, the
//! version, the lock list's hash, the toolchain, the builder, and every
//! artefact of its list of sums as a subject.
//!
//! A builder's statement is not one of its artefacts: when it ran, on which
//! machine and in which surroundings are no line of its list. The signer
//! checks it instead (decision 0115, §2, as amended on 2026-12-24): a
//! release is built once, and its one statement names the commit to be
//! released, is the release VM's package of the programs a stage-3 run
//! tested and names that run, and names as its subjects exactly the
//! artefacts of its list, with their sums ([`released`]). Two builds of one
//! commit compared, as `release verify` does, each attest the list both
//! wrote ([`attests`]).

use std::fmt;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::checks::CHECKS;
use crate::claims::CLAIMS;
use crate::exchange::COMMIT;
use crate::sums::{Digest, Entry, SUMS, Sums, valid_name};

/// The statement's type: in-toto's statement, v1.
pub const STATEMENT: &str = "https://in-toto.io/Statement/v1";

/// The predicate's type: SLSA's provenance, v1.
pub const PREDICATE: &str = "https://slsa.dev/provenance/v1";

/// What kind of build it is: a nightly release of atomos, as made by
/// `cargo xtask build release`.
pub const BUILD_TYPE: &str = "urn:atomos:release:nightly";

/// The beginning of a builder's ID; its host name follows.
pub const BUILDER: &str = "urn:atomos:builder:";

/// The surroundings a build runs in, as its statement names them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Environment {
    /// The driver's own: `C.UTF-8`, UTC, mask `022`, every core.
    Reference,
    /// Changed on purpose (Q-328): another mask, number of cores, home and
    /// user's name. Zone and locale are not changed: the release script
    /// fixes them, and the mask of what it makes, itself.
    Changed,
}

atomos_error::error! {
    /// A word that names no surroundings.
    #[error("unknown environment: {0} (expected reference or changed)")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unknown(pub String);
}

impl std::str::FromStr for Environment {
    type Err = Unknown;

    fn from_str(word: &str) -> Result<Self, Self::Err> {
        match word {
            "reference" => Ok(Self::Reference),
            "changed" => Ok(Self::Changed),
            other => Err(Unknown(other.to_owned())),
        }
    }
}

impl Environment {
    /// The word it is written with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Reference => "reference",
            Self::Changed => "changed",
        }
    }
}

/// A build's statement's file name, in its directory.
pub const STATEMENT_FILE: &str = "provenance.json";

/// The name of the lock list among the resolved dependencies.
pub const LOCK: &str = "Cargo.lock";

/// Whose list or statement a refusal is about: the release's one build,
/// which the signer takes, or one of two builds compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// The one build a release is signed as.
    Release,
    /// The build named first of two compared.
    First,
    /// The build named second of two compared.
    Second,
}

impl fmt::Display for Side {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Release => "the release build",
            Self::First => "the first build",
            Self::Second => "the second build",
        })
    }
}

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
    /// The commit, as Git names it, the lock list's SHA-256 and, of the
    /// release VM's build, the SHA-256 of the claims its tested run
    /// answered ([`CLAIMS`]).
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
    /// The surroundings it built in, by name (`cargo xtask build release`).
    pub environment: String,
    /// What those surroundings are, a setting a line.
    pub surroundings: Vec<String>,
    /// The stage-3 run that tested the programs packaged: the release
    /// VM's build names it, a rebuild none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tested_by: Option<String>,
}

/// A resolved dependency: the commit, the lock list, or the claims the
/// tested run answered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dependency {
    /// The commit's URI, `git+atomos@<commit>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    /// The lock list's name, [`LOCK`], or the claims', [`CLAIMS`].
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
    /// The SHA-256 of the claims that run answered, as the build wrote them
    /// beside its list ([`CLAIMS`]), where it was tested.
    pub claims: Option<Digest>,
    /// The builder's host name.
    pub host: String,
    /// The build's own ID.
    pub invocation: String,
    /// When it started and ended, each to its second, as the CI's driver
    /// holds a moment it writes (its `Second`): a fraction is not written.
    pub times: (Timestamp, Timestamp),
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
                    resolved_dependencies: [
                        Dependency {
                            uri: Some(format!("git+atomos@{}", made.commit)),
                            name: None,
                            digest: DependencyDigest {
                                git_commit: Some(made.commit.clone()),
                                sha256: None,
                            },
                        },
                        file(LOCK, &made.lock),
                    ]
                    .into_iter()
                    .chain(made.claims.as_ref().map(|claims| file(CLAIMS, claims)))
                    .collect(),
                },
                run_details: RunDetails {
                    builder: Builder {
                        id: format!("{BUILDER}{}", made.host),
                    },
                    metadata: Metadata {
                        invocation_id: made.invocation.clone(),
                        started_on: rfc_3339(made.times.0),
                        finished_on: rfc_3339(made.times.1),
                    },
                },
            },
        }
    }

    /// It, written: indented JSON, its keys in the order of the form, a
    /// newline at its end.
    #[must_use]
    pub fn written(&self) -> String {
        // A struct of strings, numbers and lists: nothing atomos-json
        // cannot write.
        atomos_json::to_string_pretty(self).map_or_else(|_| String::new(), |text| text + "\n")
    }

    /// `text`, read as a builder's statement.
    ///
    /// # Errors
    ///
    /// Where it is not one: not JSON, or not of this form.
    pub fn read(text: &str) -> Result<Self, atomos_json::Error> {
        atomos_json::from_str(text)
    }

    /// The commit it names as built.
    #[must_use]
    pub fn commit(&self) -> &str {
        &self.predicate.build_definition.external_parameters.commit
    }

    /// The release's version it names.
    #[must_use]
    pub fn version(&self) -> &str {
        &self.predicate.build_definition.external_parameters.version
    }

    /// The lock list's SHA-256 it names.
    #[must_use]
    pub fn lock(&self) -> Option<&str> {
        self.file(LOCK)
    }

    /// The SHA-256 of the claims its tested run answered, as it records
    /// them: the release VM's build's, which wrote them beside its list.
    #[must_use]
    pub fn claims(&self) -> Option<&str> {
        self.file(CLAIMS)
    }

    /// The SHA-256 of the file `name` among its resolved dependencies.
    fn file(&self, name: &str) -> Option<&str> {
        self.predicate
            .build_definition
            .resolved_dependencies
            .iter()
            .find(|dependency| dependency.name.as_deref() == Some(name))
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

/// A file among a statement's resolved dependencies: its name and SHA-256.
fn file(name: &str, digest: &Digest) -> Dependency {
    Dependency {
        uri: None,
        name: Some(name.to_owned()),
        digest: DependencyDigest {
            git_commit: None,
            sha256: Some(digest.as_str().to_owned()),
        },
    }
}

atomos_error::error! {
    /// Why a build's statement does not attest its list.
    #[derive(Debug, Clone, PartialEq, Eq)]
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
        /// Its subjects are not its list's artefacts.
        #[error("{side}'s statement is not about exactly the artefacts of its list, with their sums")]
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
        /// The release's statement is not of the reference surroundings.
        #[error(
            "{side}'s statement says it was built in the {said:?} surroundings: a release is the package of the programs stage 3 tested, in the reference surroundings (decision 0115)"
        )]
        Surroundings {
            /// Whose.
            side: Side,
            /// What it says.
            said: String,
        },
        /// The release's statement names no stage-3 run as a run is named.
        #[error("{side}'s statement names no stage-3 run that tested what it packaged")]
        Untested {
            /// Whose.
            side: Side,
        },
        /// An artefact of the release bears the name of a file the release
        /// lays beside its artefacts, which it would stand in for.
        #[error(
            "{side}'s artefact {name:?} bears the name of a file the release lays beside its artefacts"
        )]
        Reserved {
            /// Whose.
            side: Side,
            /// The artefact's name.
            name: String,
        },
        /// It names another version or lock list than its commit makes.
        #[error("{side}'s statement names {what} {said:?}, where the commit makes {made:?}")]
        Source {
            /// Whose.
            side: Side,
            /// Which: the version, or the lock list's SHA-256.
            what: &'static str,
            /// What it names.
            said: String,
            /// What the commit makes.
            made: String,
        },
    }
}

/// What a commit makes a release's version and lock list, as read from the
/// repository: the workspace's version at the commit, a nightly of the
/// commit's day (UTC), and the SHA-256 of its `Cargo.lock`
/// (`cargo xtask build release`'s reading of the repository). The build states them, and the
/// signing lane holds the release's statement to them
/// ([`Release::sourced`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    /// The release's version.
    pub version: String,
    /// The lock list's SHA-256.
    pub lock: Digest,
}

/// One build's list and its statement, checked against each other and
/// against the commit to be released: the one thing the release key signs.
/// Its one constructor is [`released`], so that a list that was not so
/// checked cannot be handed to the key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    /// The list, as the build wrote it.
    sums: Sums,
    /// What the build says it built.
    statement: Statement,
}

impl Release {
    /// The bytes of the build's list.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        self.sums.bytes()
    }

    /// The artefacts the list names, each with its SHA-256.
    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        self.sums.entries()
    }

    /// The build's statement.
    #[must_use]
    pub fn statement(&self) -> &Statement {
        &self.statement
    }

    /// The release held to what its commit makes: the version and the lock
    /// list its statement names are the ones `source` read from the
    /// repository. The signer, which reads no repository, holds the build
    /// to the commit the lane names; the lane, which reads it, holds the
    /// build to that commit's version and lock list as well.
    ///
    /// # Errors
    ///
    /// The first of the two that is not the commit's.
    pub fn sourced(&self, source: &Source) -> Result<(), Unattested> {
        let lock = source.lock.as_str();
        for (what, said, made) in [
            (
                "the version",
                self.statement.version(),
                source.version.as_str(),
            ),
            (
                "the lock list's SHA-256",
                self.statement.lock().unwrap_or_default(),
                lock,
            ),
        ] {
            if said != made {
                return Err(Unattested::Source {
                    side: Side::Release,
                    what,
                    said: said.to_owned(),
                    made: made.to_owned(),
                });
            }
        }
        Ok(())
    }
}

/// The release build's list `sums` and its `statement` checked against the
/// commit to be released (decision 0115, §2, as amended on 2026-12-24): a
/// statement of this form, of that commit, of the reference surroundings,
/// naming the stage-3 run that tested what it packaged, and about exactly
/// the artefacts of the list.
///
/// # Errors
///
/// The first thing that does not hold.
pub fn released(sums: Sums, statement: Statement, commit: &str) -> Result<Release, Unattested> {
    let side = Side::Release;
    attests(side, &statement, commit, sums.entries())?;
    if statement.environment() != Environment::Reference.word() {
        return Err(Unattested::Surroundings {
            side,
            said: statement.environment().to_owned(),
        });
    }
    if !statement.tested_by().is_some_and(valid_name) {
        return Err(Unattested::Untested { side });
    }
    if let Some(entry) = sums.entries().iter().find(|entry| reserved(&entry.name)) {
        return Err(Unattested::Reserved {
            side,
            name: entry.name.clone(),
        });
    }
    Ok(Release { sums, statement })
}

/// Whether `name` is one the release lays beside its artefacts, or the
/// exchange's request or answer holds -- the list, `CHECKS.txt`, a
/// signature, a statement, the commit answered, the tested run's claims --
/// so that no artefact can stand in for one of them where the release is
/// laid out or its build carried.
#[must_use]
pub fn reserved(name: &str) -> bool {
    // The names are compared as written, as the web space serves them: a
    // name differing in case is another file.
    let extension = name.rsplit_once('.').map(|(_, extension)| extension);
    [SUMS, CHECKS, STATEMENT_FILE, COMMIT, CLAIMS].contains(&name)
        || extension == Some("sig")
        || (name.starts_with("provenance.") && extension == Some("json"))
}

/// One statement checked against `commit` and the artefacts `listed`, as
/// every build's statement is: of this form, of that commit, with a lock
/// list's SHA-256, and about exactly those artefacts with their sums.
///
/// # Errors
///
/// The first thing that does not hold.
pub fn attests(
    side: Side,
    statement: &Statement,
    commit: &str,
    listed: &[Entry],
) -> Result<(), Unattested> {
    let definition = &statement.predicate.build_definition;
    if statement.kind != STATEMENT
        || statement.predicate_type != PREDICATE
        || definition.build_type != BUILD_TYPE
        || !host_name(statement.host())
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
    let listed: Vec<(&str, &str)> = listed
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

/// `moment` as RFC 3339 writes it, in UTC and to its second, by jiff, the
/// workspace's one calendar (decision 0107, noted 2026-12-28): a fraction
/// of a second is not written.
fn rfc_3339(moment: Timestamp) -> String {
    format!("{moment:.0}")
}

/// Whether `name` is a host's name as DNS's one reader of a host name's
/// text reads one (decision 0271), in lower case, as a statement writes it.
fn host_name(name: &str) -> bool {
    atomos_dns::name::host(name).is_ok() && name == name.to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;

    use super::{
        BUILDER, Environment, Made, Side, Source, Statement, Unattested, attests, released,
    };
    use crate::sums::{Digest, Entry, Sums};

    const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
    const A: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const L: &str = "3333333333333333333333333333333333333333333333333333333333333333";
    const C: &str = "4444444444444444444444444444444444444444444444444444444444444444";
    const RUN: &str = "stage3-run-1";

    fn entries() -> Vec<Entry> {
        vec![Entry {
            name: "atomos_0.1.0~nightly.20261222-1_amd64.deb".to_owned(),
            digest: Digest::of_text(A).expect("a digest"),
        }]
    }

    /// A build on `host`: the release VM's package of tested programs in
    /// the reference surroundings, naming its run; any other a rebuild in
    /// the changed ones, naming none, as `build release` makes them.
    fn made(host: &str) -> Made {
        let release = host == "atomos-build4";
        Made {
            commit: COMMIT.to_owned(),
            version: "0.1.0-nightly.20261222".to_owned(),
            epoch: 1_766_400_000,
            lock: Digest::of_text(L).expect("a digest"),
            toolchain: vec!["rustc 1.99.0".to_owned()],
            environment: if release { "reference" } else { "changed" }.to_owned(),
            surroundings: vec!["CARGO_BUILD_JOBS=4".to_owned()],
            tested_by: release.then(|| RUN.to_owned()),
            claims: release.then(|| Digest::of_text(C).expect("a digest")),
            host: host.to_owned(),
            invocation: "build".to_owned(),
            times: (
                Timestamp::UNIX_EPOCH,
                Timestamp::from_second(86_399).expect("a second"),
            ),
        }
    }

    fn listed() -> Vec<u8> {
        format!("{A}  {}\n", entries()[0].name).into_bytes()
    }

    fn sums() -> Sums {
        Sums::read(&listed()).expect("a list")
    }

    /// What a builder chose, of `statement`, to change.
    fn internal(statement: &mut Statement) -> &mut super::Internal {
        &mut statement.predicate.build_definition.internal_parameters
    }

    #[test]
    fn the_surroundings_are_named_by_their_words_and_no_others() {
        // Partition: each of the two words read and written back, and a
        // word of neither refused naming the two.
        for environment in [Environment::Reference, Environment::Changed] {
            assert_eq!(environment.word().parse(), Ok(environment));
        }
        assert_eq!(Environment::Changed.word(), "changed");
        assert_eq!(
            atomos_error::said(&"other".parse::<Environment>().expect_err("refused")),
            "unknown environment: other (expected reference or changed)"
        );
    }

    #[test]
    fn a_statement_written_is_read_back_and_says_what_was_built() {
        let statement = Statement::of(&made("atomos-build4"), &entries());
        let read = Statement::read(&statement.written()).expect("read");
        assert_eq!(read, statement);
        assert_eq!(read.commit(), COMMIT);
        assert_eq!(read.lock(), Some(L));
        assert_eq!(read.claims(), Some(C));
        assert_eq!(read.builder(), "urn:atomos:builder:atomos-build4");
        // Among the resolved dependencies, by its file's name and SHA-256,
        // as in-toto's resource descriptors name a file.
        let claims = &read.predicate.build_definition.resolved_dependencies[2];
        assert_eq!(claims.name.as_deref(), Some("claims"));
        assert_eq!(claims.digest.sha256.as_deref(), Some(C));
        // A rebuild, tested by no run, records no claims.
        assert_eq!(
            Statement::of(&made("atomos-build2"), &entries()).claims(),
            None
        );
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
    fn the_release_is_its_one_build_s_list_and_statement_checked() {
        // Specification (decision 0115 as amended 2026-12-24): one build,
        // the release VM's package of the programs a stage-3 run tested,
        // is what is signed; the release holds its list and statement.
        let statement = Statement::of(&made("atomos-build4"), &entries());
        let release = released(sums(), statement.clone(), COMMIT).expect("released");
        assert_eq!(release.bytes(), listed());
        assert_eq!(release.entries(), entries().as_slice());
        assert_eq!(release.statement(), &statement);
    }

    #[test]
    fn a_release_is_held_to_the_version_and_lock_list_its_commit_makes() {
        // Partition: both as the commit makes them; the version another
        // (the next day's nightly); the lock list another. Oracle: the
        // commit's own, `made`'s; each refusal names what it found and
        // what the commit makes.
        let release = released(
            sums(),
            Statement::of(&made("atomos-build4"), &entries()),
            COMMIT,
        )
        .expect("released");
        let source = |version: &str, lock: &str| Source {
            version: version.to_owned(),
            lock: Digest::of_text(lock).expect("a digest"),
        };
        assert_eq!(
            release.sourced(&source("0.1.0-nightly.20261222", L)),
            Ok(())
        );
        let next = release.sourced(&source("0.1.0-nightly.20261223", L));
        assert_eq!(
            next,
            Err(Unattested::Source {
                side: Side::Release,
                what: "the version",
                said: "0.1.0-nightly.20261222".to_owned(),
                made: "0.1.0-nightly.20261223".to_owned(),
            })
        );
        assert_eq!(
            atomos_error::said(&next.expect_err("refused")),
            "the release build's statement names the version \"0.1.0-nightly.20261222\", where the commit makes \"0.1.0-nightly.20261223\""
        );
        assert_eq!(
            release.sourced(&source("0.1.0-nightly.20261222", A)),
            Err(Unattested::Source {
                side: Side::Release,
                what: "the lock list's SHA-256",
                said: L.to_owned(),
                made: A.to_owned(),
            })
        );
    }

    /// Verifies: REQ-SIGN-218. Technique: partition -- an artefact's name:
    /// each name the laid-out release or the answer holds beside the
    /// artefacts (the list, CHECKS.txt, a signature, a statement, the
    /// commit, the tested run's claims), and names beside them that are
    /// none. Oracle:
    /// docs/releases.md, "What a release holds".
    #[test]
    fn an_artefact_named_as_a_file_beside_the_artefacts_is_refused() {
        let named = |name: &str| {
            let listed = vec![Entry {
                name: name.to_owned(),
                digest: Digest::of_text(A).expect("a digest"),
            }];
            let sums = Sums::read(format!("{A}  {name}\n").as_bytes()).expect("a list");
            released(sums, Statement::of(&made("atomos-build4"), &listed), COMMIT)
        };
        for name in [
            "SHA256SUMS",
            "CHECKS.txt",
            "SHA256SUMS.sig",
            "CHECKS.txt.sig",
            "atomos.deb.sig",
            "provenance.json",
            "provenance.atomos-build4.json",
            "commit",
            "claims",
        ] {
            assert_eq!(
                named(name).map(|_| ()),
                Err(Unattested::Reserved {
                    side: Side::Release,
                    name: name.to_owned()
                }),
                "{name}"
            );
        }
        for name in [
            "atomos_0.1.0~nightly.20261222-1_amd64.deb",
            "SHA256SUMS.txt",
            "provenance.json.gz",
            "signatures",
            "claims.txt",
        ] {
            assert!(named(name).is_ok(), "{name}");
        }
    }

    #[test]
    fn a_release_build_that_is_not_the_tested_package_of_the_commit_is_refused() {
        // Partition of what the one build's statement must say, one broken
        // at a time: the surroundings, the run, the commit, the subjects.
        let tested = || Statement::of(&made("atomos-build4"), &entries());
        let check = |statement: Statement| released(sums(), statement, COMMIT);
        let side = Side::Release;
        let mut changed = tested();
        internal(&mut changed).environment = "changed".to_owned();
        assert_eq!(
            check(changed),
            Err(Unattested::Surroundings {
                side,
                said: "changed".to_owned()
            })
        );
        let mut untested = tested();
        internal(&mut untested).tested_by = None;
        assert_eq!(check(untested.clone()), Err(Unattested::Untested { side }));
        internal(&mut untested).tested_by = Some("a run".to_owned());
        assert_eq!(check(untested), Err(Unattested::Untested { side }));
        let other = "fedcba9876543210fedcba9876543210fedcba98";
        assert_eq!(
            released(sums(), tested(), other),
            Err(Unattested::Commit {
                side,
                said: COMMIT.to_owned(),
                commit: other.to_owned()
            })
        );
        let mut subjects = tested();
        subjects.subject[0].digest.sha256 = L.to_owned();
        assert_eq!(check(subjects), Err(Unattested::Subjects { side }));
        // A rebuild is no release: its surroundings are the changed ones.
        assert_eq!(
            check(Statement::of(&made("router"), &entries())),
            Err(Unattested::Surroundings {
                side,
                said: "changed".to_owned()
            })
        );
        assert_eq!(
            atomos_error::said(&Unattested::Surroundings {
                side,
                said: "changed".to_owned()
            }),
            "the release build's statement says it was built in the \"changed\" surroundings: a release is the package of the programs stage 3 tested, in the reference surroundings (decision 0115)"
        );
        assert_eq!(
            atomos_error::said(&Unattested::Untested { side }),
            "the release build's statement names no stage-3 run that tested what it packaged"
        );
    }

    #[test]
    fn a_builder_s_host_and_the_version_are_names_or_the_statement_is_refused() {
        // Partition: what CHECKS.txt and a published file's name take from
        // a statement is a host's name and a version as files are named.
        let check = |second: &Statement| attests(Side::Second, second, COMMIT, &entries());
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
        // Partition of the checks of a statement, one broken at a time.
        let good = || Statement::of(&made("router"), &entries());
        let check = |second: &Statement| attests(Side::Second, second, COMMIT, &entries());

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

        assert_eq!(
            attests(Side::First, &kind, COMMIT, &entries()),
            Err(Unattested::Form { side: Side::First })
        );
        assert_eq!(
            atomos_error::said(&Unattested::Commit {
                side: Side::First,
                said: "a\nb".to_owned(),
                commit: COMMIT.to_owned()
            }),
            format!(
                "the first build's statement says it built \"a\\nb\", not the commit to be released, {COMMIT}"
            )
        );
        assert_eq!(
            atomos_error::said(&Unattested::Subjects { side: Side::Second }),
            "the second build's statement is not about exactly the artefacts of its list, with their sums"
        );
    }
}
